package mockprinter

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	maxCapturedBodyBytes = 256 << 20 // 256 MiB cap matching S7
	maxLPRControlBytes   = 1 << 20   // 1 MiB cap for RFC 1179 control file
	maxSNMPPacketBytes   = 4096      // 4 KiB UDP SNMP packet cap
)

// serveRAW9100 runs the AppSocket / JetDirect TCP 9100 accept loop until ln is closed.
func (m *MockPrinter) serveRAW9100(ln net.Listener, genDone <-chan struct{}) {
	defer m.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		m.trackConn(conn)
		m.wg.Add(1)
		go func(c net.Conn) {
			defer m.wg.Done()
			defer m.untrackConn(c)
			defer c.Close()
			m.handleRAW9100Conn(c, genDone)
		}(conn)
	}
}

func (m *MockPrinter) handleRAW9100Conn(conn net.Conn, genDone <-chan struct{}) {
	cfg := m.Chaos()
	if !m.sleepWithCancel(cfg.SleepDelay, genDone) {
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	raw, err := io.ReadAll(io.LimitReader(conn, maxCapturedBodyBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxCapturedBodyBytes {
		return
	}

	pjl := ExtractPJLCommands(raw)
	jobName := extractPJLJobName(pjl)
	if jobName == "" {
		jobName = "raw9100-job"
	}
	docFormat := SniffDocumentFormat("", raw)
	pages, decodeErr := DecodeCapturedPages(docFormat, raw)

	m.mu.Lock()
	m.nextJobID++
	jobID := m.nextJobID
	m.captured = append(m.captured, CapturedJob{
		JobID:          jobID,
		JobName:        jobName,
		DocumentFormat: docFormat,
		IPPAttrs:       map[string]any{},
		RawBytes:       raw,
		DecodedPages:   pages,
		DecodeErr:      decodeErr,
		ReceivedAt:     time.Now().UTC(),
		Transport:      "raw9100",
		PJLCommands:    pjl,
	})
	m.mu.Unlock()
}

// serveLPR515 runs the RFC 1179 LPR/LPD TCP 515 accept loop until ln is closed.
func (m *MockPrinter) serveLPR515(ln net.Listener, genDone <-chan struct{}) {
	defer m.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		m.trackConn(conn)
		m.wg.Add(1)
		go func(c net.Conn) {
			defer m.wg.Done()
			defer m.untrackConn(c)
			defer c.Close()
			m.handleLPR515Conn(c, genDone)
		}(conn)
	}
}

func (m *MockPrinter) handleLPR515Conn(conn net.Conn, genDone <-chan struct{}) {
	cfg := m.Chaos()
	if !m.sleepWithCancel(cfg.SleepDelay, genDone) {
		return
	}

	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReaderSize(conn, 32*1024)

	// Step 1: Read initial RFC 1179 command line.
	cmdLine, err := readLPRLine(br, 1024)
	if err != nil || len(cmdLine) < 1 {
		return
	}

	cmdCode := cmdLine[0]
	queueName := strings.TrimSpace(string(cmdLine[1:]))

	switch cmdCode {
	case 0x03, 0x04:
		// Send queue state (short/long): return quiet empty queue response.
		_, _ = conn.Write([]byte("no entries\n"))
		return
	case 0x02:
		// Receive a printer job: validate queue name is present and send 0x00 ACK.
		if queueName == "" {
			_, _ = conn.Write([]byte{0x01})
			return
		}
		if _, err := conn.Write([]byte{0x00}); err != nil {
			return
		}
	default:
		_, _ = conn.Write([]byte{0x01})
		return
	}

	var (
		controlFile string
		dataBytes   []byte
		aborted     bool
	)

	// Step 2: Receive control file (0x02) and data file (0x03) subcommands in either order.
	for {
		subLine, err := readLPRLine(br, 1024)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			_, _ = conn.Write([]byte{0x01})
			return
		}
		if len(subLine) == 0 {
			continue
		}

		subCode := subLine[0]
		switch subCode {
		case 0x01:
			// Abort job.
			aborted = true
			controlFile = ""
			dataBytes = nil
			_, _ = conn.Write([]byte{0x00})
			return

		case 0x02, 0x03:
			// Format: <code><count> <name>\n
			rest := strings.TrimSpace(string(subLine[1:]))
			fields := strings.Fields(rest)
			if len(fields) < 2 {
				_, _ = conn.Write([]byte{0x01})
				return
			}
			size, err := strconv.ParseInt(fields[0], 10, 64)
			maxSize := int64(maxCapturedBodyBytes)
			if subCode == 0x02 {
				maxSize = maxLPRControlBytes
			}
			if err != nil || size < 0 || size > maxSize {
				_, _ = conn.Write([]byte{0x01})
				return
			}
			// ACK subcommand header.
			if _, err := conn.Write([]byte{0x00}); err != nil {
				return
			}
			buf := make([]byte, size)
			if _, err := io.ReadFull(br, buf); err != nil {
				_, _ = conn.Write([]byte{0x01})
				return
			}
			// Read mandatory trailing 0x00 terminator byte.
			term, err := br.ReadByte()
			if err != nil || term != 0x00 {
				_, _ = conn.Write([]byte{0x01})
				return
			}
			// ACK payload receipt.
			if _, err := conn.Write([]byte{0x00}); err != nil {
				return
			}
			if subCode == 0x02 {
				controlFile = string(buf)
			} else {
				dataBytes = buf
			}

		default:
			_, _ = conn.Write([]byte{0x01})
			return
		}
	}

	if aborted || len(dataBytes) == 0 {
		return
	}

	jobName := parseLPRJobName(controlFile)
	pjl := ExtractPJLCommands(dataBytes)
	if jobName == "" {
		jobName = extractPJLJobName(pjl)
	}
	if jobName == "" {
		jobName = "lpr515-job"
	}
	docFormat := SniffDocumentFormat("", dataBytes)
	pages, decodeErr := DecodeCapturedPages(docFormat, dataBytes)

	m.mu.Lock()
	m.nextJobID++
	jobID := m.nextJobID
	m.captured = append(m.captured, CapturedJob{
		JobID:          jobID,
		JobName:        jobName,
		DocumentFormat: docFormat,
		IPPAttrs:       map[string]any{},
		RawBytes:       dataBytes,
		DecodedPages:   pages,
		DecodeErr:      decodeErr,
		ReceivedAt:     time.Now().UTC(),
		Transport:      "lpr515",
		QueueName:      queueName,
		ControlFile:    controlFile,
		PJLCommands:    pjl,
	})
	m.mu.Unlock()
}

func readLPRLine(br *bufio.Reader, maxLen int) ([]byte, error) {
	var line []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && len(line) > 0 {
				return line, nil
			}
			return nil, err
		}
		if b == '\n' {
			return line, nil
		}
		if len(line) >= maxLen {
			return nil, errors.New("lpr line too long")
		}
		line = append(line, b)
	}
}

func parseLPRJobName(controlFile string) string {
	var fallback string
	for _, rawLine := range strings.Split(controlFile, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if len(line) < 2 {
			continue
		}
		switch line[0] {
		case 'J':
			return strings.TrimSpace(line[1:])
		case 'N':
			if fallback == "" {
				fallback = strings.TrimSpace(line[1:])
			}
		}
	}
	return fallback
}

// --- Pure-Go stdlib UDP SNMPv1 / SNMPv2c Printer-MIB Responder ---

type snmpValueKind int

const (
	snmpInteger snmpValueKind = iota
	snmpOctetString
	snmpNoSuchObject
	snmpEndOfMibView
)

type snmpEntry struct {
	oid  []int
	kind snmpValueKind
	iVal int
	bVal []byte
}

// serveSNMP runs the pure-Go stdlib SNMPv1/v2c UDP responder until pc is closed.
func (m *MockPrinter) serveSNMP(pc net.PacketConn, genDone <-chan struct{}) {
	defer m.wg.Done()
	buf := make([]byte, maxSNMPPacketBytes)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			select {
			case <-genDone:
				return
			default:
				return
			}
		}
		if n == 0 {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		if resp, ok := m.handleSNMPPacket(pkt); ok {
			_, _ = pc.WriteTo(resp, addr)
		}
	}
}

func (m *MockPrinter) snmpMIB() []snmpEntry {
	m.mu.RLock()
	prof := m.profile
	cfg := m.chaos.Clone()
	markers := append([]MarkerSupply(nil), m.markers...)
	m.mu.RUnlock()

	macBytes := parseMACBytes(prof.MAC)

	// RFC 2790 hrPrinterStatus: 1=other, 2=unknown, 3=idle, 4=printing, 5=warmup
	hrStatus := 3
	switch cfg.effectiveState() {
	case PrinterStateProcessing:
		hrStatus = 4
	case PrinterStateStopped:
		hrStatus = 1
	}

	errBits := hrPrinterErrorStateBits(cfg.effectiveReasons())

	entries := []snmpEntry{
		{oid: []int{1, 3, 6, 1, 2, 1, 1, 1, 0}, kind: snmpOctetString, bVal: []byte(prof.MakeAndModel)},
		{oid: []int{1, 3, 6, 1, 2, 1, 2, 2, 1, 6, 1}, kind: snmpOctetString, bVal: macBytes},
		{oid: []int{1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 3, 1}, kind: snmpOctetString, bVal: []byte(prof.MakeAndModel)},
		{oid: []int{1, 3, 6, 1, 2, 1, 25, 3, 5, 1, 1, 1}, kind: snmpInteger, iVal: hrStatus},
		{oid: []int{1, 3, 6, 1, 2, 1, 25, 3, 5, 1, 2, 1}, kind: snmpOctetString, bVal: errBits},
		{oid: []int{1, 3, 6, 1, 2, 1, 43, 5, 1, 1, 17, 1}, kind: snmpOctetString, bVal: []byte(prof.Serial)},
	}

	for i, mk := range markers {
		idx := i + 1
		entries = append(entries,
			snmpEntry{oid: []int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 6, 1, idx}, kind: snmpOctetString, bVal: []byte(mk.Name)},
			snmpEntry{oid: []int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 8, 1, idx}, kind: snmpInteger, iVal: mk.HighLevel},
			snmpEntry{oid: []int{1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, idx}, kind: snmpInteger, iVal: mk.Level},
		)
	}

	sort.Slice(entries, func(i, j int) bool {
		return compareOID(entries[i].oid, entries[j].oid) < 0
	})
	return entries
}

func parseMACBytes(mac string) []byte {
	cleaned := strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(strings.TrimSpace(mac))
	if len(cleaned) != 12 {
		return nil
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil
	}
	return b
}

func hrPrinterErrorStateBits(reasons []string) []byte {
	var b0, b1 byte
	for _, r := range reasons {
		rl := strings.ToLower(r)
		switch {
		case strings.Contains(rl, "media-low"):
			b0 |= 0x80 // lowPaper (bit 0)
		case strings.Contains(rl, "media-empty"):
			b0 |= 0x40 // noPaper (bit 1)
		case strings.Contains(rl, "marker-supply-low"):
			b0 |= 0x20 // lowToner (bit 2)
		case strings.Contains(rl, "marker-supply-empty"):
			b0 |= 0x10 // noToner (bit 3)
		case strings.Contains(rl, "door-open"), strings.Contains(rl, "cover-open"):
			b0 |= 0x08 // doorOpen (bit 4)
		case strings.Contains(rl, "media-jam"):
			b0 |= 0x04 // jammed (bit 5)
		case strings.Contains(rl, "offline"):
			b0 |= 0x02 // offline (bit 6)
		case strings.Contains(rl, "service"):
			b0 |= 0x01 // serviceRequested (bit 7)
		}
	}
	return []byte{b0, b1}
}

func (m *MockPrinter) handleSNMPPacket(pkt []byte) ([]byte, bool) {
	// Outer SEQUENCE
	tag, body, _, ok := berReadTLV(pkt)
	if !ok || tag != 0x30 {
		return nil, false
	}

	// Version INTEGER (0=v1, 1=v2c)
	tag, val, rest, ok := berReadTLV(body)
	if !ok || tag != 0x02 {
		return nil, false
	}
	version, ok := berDecodeInt(val)
	if !ok || (version != 0 && version != 1) {
		return nil, false
	}

	// Community OCTET STRING
	tag, community, rest, ok := berReadTLV(rest)
	if !ok || tag != 0x04 {
		return nil, false
	}

	// PDU: 0xA0 (GetRequest), 0xA1 (GetNextRequest), 0xA5 (GetBulkRequest)
	pduTag, pduBody, _, ok := berReadTLV(rest)
	if !ok || (pduTag != 0xA0 && pduTag != 0xA1 && pduTag != 0xA5) {
		return nil, false
	}

	// Request ID
	tag, val, pduRest, ok := berReadTLV(pduBody)
	if !ok || tag != 0x02 {
		return nil, false
	}
	reqID, ok := berDecodeInt(val)
	if !ok {
		return nil, false
	}

	// Error status / non-repeaters
	tag, val, pduRest, ok = berReadTLV(pduRest)
	if !ok || tag != 0x02 {
		return nil, false
	}
	nonRepeaters, ok := berDecodeInt(val)
	if !ok {
		return nil, false
	}

	// Error index / max-repetitions
	tag, val, pduRest, ok = berReadTLV(pduRest)
	if !ok || tag != 0x02 {
		return nil, false
	}
	maxReps, ok := berDecodeInt(val)
	if !ok {
		return nil, false
	}

	// VarBindList SEQUENCE
	tag, vbList, _, ok := berReadTLV(pduRest)
	if !ok || tag != 0x30 {
		return nil, false
	}

	var reqOIDs [][]int
	for len(vbList) > 0 {
		var vbBody []byte
		tag, vbBody, vbList, ok = berReadTLV(vbList)
		if !ok || tag != 0x30 {
			return nil, false
		}
		var oidBytes []byte
		tag, oidBytes, _, ok = berReadTLV(vbBody)
		if !ok || tag != 0x06 {
			return nil, false
		}
		oid, ok := berDecodeOID(oidBytes)
		if !ok {
			return nil, false
		}
		reqOIDs = append(reqOIDs, oid)
	}

	mib := m.snmpMIB()
	var (
		respEntries []snmpEntry
		errStatus   int
		errIndex    int
	)

	switch pduTag {
	case 0xA0: // GetRequest
		for i, oid := range reqOIDs {
			if e, found := findExactOID(mib, oid); found {
				respEntries = append(respEntries, e)
			} else if version == 0 {
				errStatus = 2 // noSuchName
				errIndex = i + 1
				respEntries = append(respEntries, snmpEntry{oid: oid, kind: snmpNoSuchObject})
			} else {
				respEntries = append(respEntries, snmpEntry{oid: oid, kind: snmpNoSuchObject})
			}
		}

	case 0xA1: // GetNextRequest
		for i, oid := range reqOIDs {
			if e, found := findNextOID(mib, oid); found {
				respEntries = append(respEntries, e)
			} else if version == 0 {
				errStatus = 2
				errIndex = i + 1
				respEntries = append(respEntries, snmpEntry{oid: oid, kind: snmpEndOfMibView})
			} else {
				respEntries = append(respEntries, snmpEntry{oid: oid, kind: snmpEndOfMibView})
			}
		}

	case 0xA5: // GetBulkRequest (SNMPv2c)
		if nonRepeaters < 0 {
			nonRepeaters = 0
		}
		if nonRepeaters > len(reqOIDs) {
			nonRepeaters = len(reqOIDs)
		}
		if maxReps < 0 {
			maxReps = 0
		}
		if maxReps > 64 {
			maxReps = 64
		}
		for i := 0; i < nonRepeaters; i++ {
			if e, found := findNextOID(mib, reqOIDs[i]); found {
				respEntries = append(respEntries, e)
			} else {
				respEntries = append(respEntries, snmpEntry{oid: reqOIDs[i], kind: snmpEndOfMibView})
			}
		}
		repeaters := make([][]int, len(reqOIDs)-nonRepeaters)
		copy(repeaters, reqOIDs[nonRepeaters:])
		for r := 0; r < maxReps && len(repeaters) > 0; r++ {
			allEnd := true
			for i, oid := range repeaters {
				if e, found := findNextOID(mib, oid); found {
					respEntries = append(respEntries, e)
					repeaters[i] = e.oid
					allEnd = false
				} else {
					respEntries = append(respEntries, snmpEntry{oid: oid, kind: snmpEndOfMibView})
				}
			}
			if allEnd {
				break
			}
		}
	}

	return encodeSNMPResponse(version, community, reqID, errStatus, errIndex, respEntries), true
}

func findExactOID(mib []snmpEntry, target []int) (snmpEntry, bool) {
	idx := sort.Search(len(mib), func(i int) bool {
		return compareOID(mib[i].oid, target) >= 0
	})
	if idx < len(mib) && compareOID(mib[idx].oid, target) == 0 {
		return mib[idx], true
	}
	return snmpEntry{}, false
}

func findNextOID(mib []snmpEntry, target []int) (snmpEntry, bool) {
	idx := sort.Search(len(mib), func(i int) bool {
		return compareOID(mib[i].oid, target) > 0
	})
	if idx < len(mib) {
		return mib[idx], true
	}
	return snmpEntry{}, false
}

func compareOID(a, b []int) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

func encodeSNMPResponse(version int, community []byte, reqID, errStatus, errIndex int, entries []snmpEntry) []byte {
	var vbBuf []byte
	for _, e := range entries {
		var valTLV []byte
		switch e.kind {
		case snmpInteger:
			valTLV = berEncodeTLV(0x02, berEncodeInt(e.iVal))
		case snmpOctetString:
			valTLV = berEncodeTLV(0x04, e.bVal)
		case snmpNoSuchObject:
			if version == 0 {
				valTLV = berEncodeTLV(0x05, nil) // SNMPv1 NULL
			} else {
				valTLV = berEncodeTLV(0x80, nil) // SNMPv2c noSuchObject
			}
		case snmpEndOfMibView:
			if version == 0 {
				valTLV = berEncodeTLV(0x05, nil)
			} else {
				valTLV = berEncodeTLV(0x82, nil) // SNMPv2c endOfMibView
			}
		}
		oidTLV := berEncodeTLV(0x06, berEncodeOID(e.oid))
		vb := make([]byte, 0, len(oidTLV)+len(valTLV))
		vb = append(vb, oidTLV...)
		vb = append(vb, valTLV...)
		vbBuf = append(vbBuf, berEncodeTLV(0x30, vb)...)
	}

	var pduContent []byte
	pduContent = append(pduContent, berEncodeTLV(0x02, berEncodeInt(reqID))...)
	pduContent = append(pduContent, berEncodeTLV(0x02, berEncodeInt(errStatus))...)
	pduContent = append(pduContent, berEncodeTLV(0x02, berEncodeInt(errIndex))...)
	pduContent = append(pduContent, berEncodeTLV(0x30, vbBuf)...)

	var msgContent []byte
	msgContent = append(msgContent, berEncodeTLV(0x02, berEncodeInt(version))...)
	msgContent = append(msgContent, berEncodeTLV(0x04, community)...)
	msgContent = append(msgContent, berEncodeTLV(0xA2, pduContent)...) // GetResponse-PDU

	return berEncodeTLV(0x30, msgContent)
}

// --- Minimal strict ASN.1 BER helpers ---

func berReadTLV(data []byte) (tag byte, value []byte, rest []byte, ok bool) {
	if len(data) < 2 {
		return 0, nil, nil, false
	}
	tag = data[0]
	l := int(data[1])
	pos := 2
	if l&0x80 != 0 {
		numOctets := l & 0x7F
		if numOctets == 0 || numOctets > 4 || len(data) < pos+numOctets {
			return 0, nil, nil, false
		}
		l = 0
		for i := 0; i < numOctets; i++ {
			l = (l << 8) | int(data[pos+i])
		}
		pos += numOctets
	}
	if l < 0 || len(data)-pos < l {
		return 0, nil, nil, false
	}
	return tag, data[pos : pos+l], data[pos+l:], true
}

func berEncodeTLV(tag byte, value []byte) []byte {
	l := len(value)
	var lenBytes []byte
	switch {
	case l < 0x80:
		lenBytes = []byte{byte(l)}
	case l <= 0xFF:
		lenBytes = []byte{0x81, byte(l)}
	case l <= 0xFFFF:
		lenBytes = []byte{0x82, byte(l >> 8), byte(l)}
	default:
		lenBytes = []byte{0x83, byte(l >> 16), byte(l >> 8), byte(l)}
	}
	out := make([]byte, 0, 1+len(lenBytes)+len(value))
	out = append(out, tag)
	out = append(out, lenBytes...)
	out = append(out, value...)
	return out
}

func berDecodeInt(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 4 {
		return 0, false
	}
	var val int32
	if b[0]&0x80 != 0 {
		val = -1
	}
	for _, x := range b {
		val = (val << 8) | int32(x)
	}
	return int(val), true
}

func berEncodeInt(v int) []byte {
	n := int32(v)
	var raw [4]byte
	raw[0] = byte(n >> 24)
	raw[1] = byte(n >> 16)
	raw[2] = byte(n >> 8)
	raw[3] = byte(n)
	start := 0
	for start < 3 {
		if raw[start] == 0x00 && raw[start+1]&0x80 == 0 {
			start++
		} else if raw[start] == 0xFF && raw[start+1]&0x80 != 0 {
			start++
		} else {
			break
		}
	}
	return append([]byte(nil), raw[start:]...)
}

func berDecodeOID(b []byte) ([]int, bool) {
	if len(b) == 0 {
		return nil, false
	}
	first := int(b[0])
	var oid []int
	if first < 80 {
		oid = []int{first / 40, first % 40}
	} else {
		oid = []int{2, first - 80}
	}
	val := 0
	inSub := false
	for _, x := range b[1:] {
		if val > (1<<24) {
			return nil, false
		}
		val = (val << 7) | int(x&0x7F)
		inSub = true
		if x&0x80 == 0 {
			oid = append(oid, val)
			val = 0
			inSub = false
		}
	}
	if inSub {
		return nil, false
	}
	return oid, true
}

func berEncodeOID(oid []int) []byte {
	if len(oid) < 2 {
		return nil
	}
	out := []byte{byte(oid[0]*40 + oid[1])}
	for _, sub := range oid[2:] {
		if sub < 0x80 {
			out = append(out, byte(sub))
			continue
		}
		var tmp [5]byte
		i := len(tmp)
		for v := sub; v > 0; v >>= 7 {
			i--
			tmp[i] = byte(v & 0x7F)
			if i < len(tmp)-1 {
				tmp[i] |= 0x80
			}
		}
		out = append(out, tmp[i:]...)
	}
	return out
}

// formatOID formats an OID slice as dotted decimal (used in tests/debug).
func formatOID(oid []int) string {
	parts := make([]string, len(oid))
	for i, n := range oid {
		parts[i] = fmt.Sprintf("%d", n)
	}
	return strings.Join(parts, ".")
}
