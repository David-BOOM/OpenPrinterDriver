//go:build windows

package discovery

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"golang.org/x/sys/windows"
)

const (
	dnsQueryRequestVersion1 = 1
	dnsFreeRecordList       = 1
)

var (
	modDNSAPI             = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsServiceBrowse  = modDNSAPI.NewProc("DnsServiceBrowse")
	procDnsServiceCancel  = modDNSAPI.NewProc("DnsServiceBrowseCancel")
	winBrowseCallbackOnce sync.Once
	winBrowseCallbackPtr  uintptr
	winBrowseHandles      sync.Map // uintptr -> *winBrowseCollector
	winBrowseNextHandle   atomic.Uintptr
)

type dnsServiceBrowseRequest struct {
	Version        uint32
	InterfaceIndex uint32
	QueryName      *uint16
	BrowseCallback uintptr
	QueryContext   uintptr
}

type dnsServiceCancel struct {
	reserved uintptr
}

type winBrowseCollector struct {
	mu      sync.Mutex
	packets []*DNSPacket
}

func getWinBrowseCallback() uintptr {
	winBrowseCallbackOnce.Do(func() {
		winBrowseCallbackPtr = syscall.NewCallback(winDNSServiceBrowseCallback)
	})
	return winBrowseCallbackPtr
}

// winDNSServiceBrowseCallback is invoked on a Windows threadpool thread by dnsapi.dll.
// It converts the native DNS_RECORDW linked list into a pure-Go DNSPacket, frees the
// OS-allocated record list, and never panics.
func winDNSServiceBrowseCallback(status uintptr, queryCtx uintptr, rec *windows.DNSRecord) uintptr {
	if rec != nil {
		defer windows.DnsRecordListFree(rec, dnsFreeRecordList)
	}
	if status != 0 || rec == nil {
		return 0
	}
	val, ok := winBrowseHandles.Load(queryCtx)
	if !ok {
		return 0
	}
	collector, ok := val.(*winBrowseCollector)
	if !ok {
		return 0
	}

	capLimit := scanPacketCap
	if capLimit <= 0 {
		capLimit = MaxScanPackets
	}
	collector.mu.Lock()
	if len(collector.packets) >= capLimit {
		collector.mu.Unlock()
		return 0
	}
	collector.mu.Unlock()

	pkt := convertWinDNSRecords(rec)
	if len(pkt.Answers) > 0 {
		collector.mu.Lock()
		if len(collector.packets) < capLimit {
			collector.packets = append(collector.packets, pkt)
		}
		collector.mu.Unlock()
	}
	return 0
}

func convertWinDNSRecords(head *windows.DNSRecord) *DNSPacket {
	pkt := &DNSPacket{}
	for cur, count := head, 0; cur != nil && count < MaxDNSRecords; cur, count = cur.Next, count+1 {
		name := ""
		if cur.Name != nil {
			name = windows.UTF16PtrToString(cur.Name)
		}
		rr := DNSResourceRecord{
			Name:  name,
			Type:  cur.Type,
			Class: dnsClassIN,
			TTL:   cur.Ttl,
		}
		switch cur.Type {
		case DNSTypePTR:
			ptrData := (*windows.DNSPTRData)(unsafe.Pointer(&cur.Data[0]))
			if ptrData.Host != nil {
				rr.PTR = windows.UTF16PtrToString(ptrData.Host)
			}
		case DNSTypeSRV:
			srvData := (*windows.DNSSRVData)(unsafe.Pointer(&cur.Data[0]))
			target := ""
			if srvData.Target != nil {
				target = windows.UTF16PtrToString(srvData.Target)
			}
			rr.SRV = &DNSSRV{
				Priority: srvData.Priority,
				Weight:   srvData.Weight,
				Port:     srvData.Port,
				Target:   target,
			}
		case DNSTypeA:
			var b [4]byte
			binary.LittleEndian.PutUint32(b[:], binary.LittleEndian.Uint32(cur.Data[0:4]))
			rr.IP = netip.AddrFrom4(b)
		case DNSTypeAAAA:
			var b [16]byte
			copy(b[:], cur.Data[0:16])
			rr.IP = netip.AddrFrom16(b)
		case DNSTypeTXT:
			txtData := (*windows.DNSTXTData)(unsafe.Pointer(&cur.Data[0]))
			n := int(txtData.StringCount)
			if n > 0 && n <= 64 {
				ptrs := unsafe.Slice(&txtData.StringArray[0], n)
				for _, p := range ptrs {
					if p != nil {
						rr.TXT = append(rr.TXT, windows.UTF16PtrToString(p))
					}
				}
			}
		default:
			continue
		}
		pkt.Answers = append(pkt.Answers, rr)
	}
	return pkt
}

// browseMDNSPlatform supplements raw UDP 5353 discovery with Windows native
// dnsapi.dll DnsServiceBrowse so printer discovery survives Windows Defender
// Firewall blocking raw multicast UDP 5353 on Public Wi-Fi profiles.
func browseMDNSPlatform(ctx context.Context, services []string, opts MDNSOptions) []identity.Observation {
	if procDnsServiceBrowse.Find() != nil || procDnsServiceCancel.Find() != nil {
		return nil
	}

	collector := &winBrowseCollector{}
	handle := winBrowseNextHandle.Add(1)
	winBrowseHandles.Store(handle, collector)
	defer winBrowseHandles.Delete(handle)

	cb := getWinBrowseCallback()
	cancels := make([]dnsServiceCancel, 0, len(services))

	for _, svc := range services {
		qName, err := windows.UTF16PtrFromString(strings.TrimSuffix(svc, "."))
		if err != nil {
			continue
		}
		req := dnsServiceBrowseRequest{
			Version:        dnsQueryRequestVersion1,
			InterfaceIndex: 0,
			QueryName:      qName,
			BrowseCallback: cb,
			QueryContext:   handle,
		}
		var cancelTok dnsServiceCancel
		r1, _, _ := procDnsServiceBrowse.Call(
			uintptr(unsafe.Pointer(&req)),
			uintptr(unsafe.Pointer(&cancelTok)),
		)
		// DNS_REQUEST_PENDING == 9506 (0x2522) indicates async browse started cleanly.
		if r1 == 9506 || r1 == 0 {
			cancels = append(cancels, cancelTok)
		}
	}
	if len(cancels) == 0 {
		return nil
	}

	wait := 800 * time.Millisecond
	if d, ok := ctx.Deadline(); ok {
		if rem := time.Until(d); rem > 0 && rem < wait {
			wait = rem
		}
	}
	timer := time.NewTimer(wait)
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	timer.Stop()

	for i := range cancels {
		_, _, _ = procDnsServiceCancel.Call(uintptr(unsafe.Pointer(&cancels[i])))
	}

	collector.mu.Lock()
	pkts := append([]*DNSPacket(nil), collector.packets...)
	collector.mu.Unlock()

	if len(pkts) == 0 {
		return nil
	}
	return MDNSPacketsToObservations(pkts, opts)
}
