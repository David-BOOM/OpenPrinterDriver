//go:build windows

package discovery

import (
	"fmt"
	"net"
	"net/netip"
	"unsafe"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"golang.org/x/sys/windows"
)

const (
	winAFUnspec = 0
	winAFInet   = 2
	winAFInet6  = 23

	// NL_NEIGHBOR_STATE values >= 2 are usable (Probe=2, Delay=3, Stale=4, Reachable=5, Permanent=6).
	nlnsProbe = 2

	maxWindowsARPEntries = 65536
)

var (
	modIPHlpAPI        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIpNetTable2 = modIPHlpAPI.NewProc("GetIpNetTable2")
	procFreeMibTable   = modIPHlpAPI.NewProc("FreeMibTable")
)

// mibIPNetRow2 mirrors Windows MIB_IPNET_ROW2 (88 bytes on 64-bit amd64/arm64).
type mibIPNetRow2 struct {
	Address               [28]byte // SOCKADDR_INET union
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	_                     [3]byte
	ReachabilityTime      uint32
}

// mibIPNetTable2 mirrors Windows MIB_IPNET_TABLE2.
type mibIPNetTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIPNetRow2
}

// SnapshotARPTable reads the Windows kernel ARP/NDP neighbor cache via zero-admin
// iphlpapi.dll GetIpNetTable2 and returns map[normalizedMAC][]netip.Addr.
func SnapshotARPTable() (map[string][]netip.Addr, error) {
	if err := procGetIpNetTable2.Find(); err != nil {
		return nil, fmt.Errorf("iphlpapi.dll GetIpNetTable2 unavailable: %w", err)
	}
	if err := procFreeMibTable.Find(); err != nil {
		return nil, fmt.Errorf("iphlpapi.dll FreeMibTable unavailable: %w", err)
	}

	var table *mibIPNetTable2
	r1, _, _ := procGetIpNetTable2.Call(
		uintptr(winAFUnspec),
		uintptr(unsafe.Pointer(&table)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("GetIpNetTable2 failed: win32 error %d", r1)
	}
	if table == nil {
		return map[string][]netip.Addr{}, nil
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(table)))

	count := int(table.NumEntries)
	if count > maxWindowsARPEntries {
		count = maxWindowsARPEntries
	}
	if count == 0 {
		return map[string][]netip.Addr{}, nil
	}

	rows := unsafe.Slice(&table.Table[0], count)
	entries := make(map[string][]netip.Addr)
	for i := range rows {
		row := &rows[i]
		if row.State < nlnsProbe || row.PhysicalAddressLength != 6 {
			continue
		}
		mac := identity.NormalizeMAC(net.HardwareAddr(row.PhysicalAddress[:6]).String())
		if mac == "" {
			continue
		}
		addr, ok := parseWindowsSockaddrInet(row.Address)
		if !ok {
			continue
		}
		addARPAddr(entries, mac, addr)
	}
	sortARPMap(entries)
	return entries, nil
}

func parseWindowsSockaddrInet(raw [28]byte) (netip.Addr, bool) {
	family := uint16(raw[0]) | uint16(raw[1])<<8
	switch family {
	case winAFInet:
		var b [4]byte
		copy(b[:], raw[4:8])
		return netip.AddrFrom4(b), true
	case winAFInet6:
		var b [16]byte
		copy(b[:], raw[8:24])
		return netip.AddrFrom16(b).Unmap(), true
	default:
		return netip.Addr{}, false
	}
}
