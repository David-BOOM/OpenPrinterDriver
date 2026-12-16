package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	defaultLPRDialTimeout = 6 * time.Second
	defaultLPRIOTimeout   = 30 * time.Second
)

// ErrLPRRejected is returned when an RFC 1179 LPD server returns a non-zero ACK byte.
var ErrLPRRejected = errors.New("lpr515: server rejected command with non-zero ACK")

// LPR515Options configures RFC 1179 LPR/LPD TCP 515 job submission.
type LPR515Options struct {
	Queue                 string // Default "AUTO"
	JobName               string
	UserName              string
	HostName              string
	JobNumber             int // 0..999
	DialTimeout           time.Duration
	IOTimeout             time.Duration
	AllowLoopbackForTests bool
	ExtraAllowedPorts     []uint16
}

// SendLPR515 submits a print payload via RFC 1179 LPR/LPD over TCP 515 using
// security.SafeDialContext and strictly validating the 0x00 ACK byte after
// every command, control file, and data file transfer.
func SendLPR515(ctx context.Context, host string, port uint16, body io.Reader, contentLen int64, opts LPR515Options) (int64, error) {
	if port == 0 {
		port = 515
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultLPRDialTimeout
	}
	if opts.IOTimeout <= 0 {
		opts.IOTimeout = defaultLPRIOTimeout
	}

	queue := sanitizeLPRToken(opts.Queue, 32)
	if queue == "" {
		queue = "AUTO"
	}
	user := sanitizeLPRToken(opts.UserName, 31)
	if user == "" {
		user = "openprinterd"
	}
	localHost := sanitizeLPRToken(opts.HostName, 31)
	if localHost == "" {
		localHost = "openprinterd"
	}
	jobTitle := sanitizeLPRLine(opts.JobName, 64)
	if jobTitle == "" {
		jobTitle = "OpenPrinterDriver"
	}
	jobNum := opts.JobNumber % 1000
	if jobNum < 0 {
		jobNum = -jobNum
	}

	// RFC 1179 requires exact data file byte count in command header.
	var dataReader io.Reader = body
	if body == nil {
		dataReader = bytes.NewReader(nil)
		contentLen = 0
	} else if contentLen < 0 {
		buf, err := io.ReadAll(io.LimitReader(body, ipp.MaxIPPDocumentBytes+1))
		if err != nil {
			return 0, fmt.Errorf("lpr515: buffer payload: %w", err)
		}
		if len(buf) > ipp.MaxIPPDocumentBytes {
			return 0, fmt.Errorf("lpr515: payload exceeds %d byte cap", ipp.MaxIPPDocumentBytes)
		}
		contentLen = int64(len(buf))
		dataReader = bytes.NewReader(buf)
	}

	extraPorts := append([]uint16(nil), opts.ExtraAllowedPorts...)
	if opts.AllowLoopbackForTests && port > 1024 {
		extraPorts = append(extraPorts, port)
	}
	dialFn := security.SafeDialContext(opts.AllowLoopbackForTests, extraPorts...)

	dialCtx, cancel := context.WithTimeout(ctx, opts.DialTimeout)
	defer cancel()

	addr := net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(int(port)))
	conn, err := dialFn(dialCtx, "tcp", addr)
	if err != nil {
		return 0, fmt.Errorf("lpr515: dial %s: %w", addr, err)
	}
	defer conn.Close()

	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-doneWatch:
		}
	}()

	expectACK := func(step string) error {
		_ = conn.SetReadDeadline(time.Now().Add(opts.IOTimeout))
		var ack [1]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil {
			return fmt.Errorf("lpr515: %s read ACK: %w", step, err)
		}
		if ack[0] != 0x00 {
			return fmt.Errorf("%w: %s returned 0x%02x", ErrLPRRejected, step, ack[0])
		}
		return nil
	}

	// Step 1: Receive a printer job (\x02<queue>\n) -> 0x00 ACK.
	_ = conn.SetWriteDeadline(time.Now().Add(opts.IOTimeout))
	if _, err := fmt.Fprintf(conn, "\x02%s\n", queue); err != nil {
		return 0, fmt.Errorf("lpr515: send queue select: %w", err)
	}
	if err := expectACK("queue-select"); err != nil {
		return 0, err
	}

	// Step 2: Send Control File (\x02<cfLen> cfA<num><host>\n -> ACK -> <cf>\x00 -> ACK).
	cfName := fmt.Sprintf("cfA%03d%s", jobNum, localHost)
	dfName := fmt.Sprintf("dfA%03d%s", jobNum, localHost)
	controlFile := fmt.Sprintf("H%s\nP%s\nl%s\nU%s\nN%s\n", localHost, user, dfName, dfName, jobTitle)

	_ = conn.SetWriteDeadline(time.Now().Add(opts.IOTimeout))
	if _, err := fmt.Fprintf(conn, "\x02%d %s\n", len(controlFile), cfName); err != nil {
		return 0, fmt.Errorf("lpr515: send control header: %w", err)
	}
	if err := expectACK("control-header"); err != nil {
		return 0, err
	}

	_ = conn.SetWriteDeadline(time.Now().Add(opts.IOTimeout))
	if _, err := io.WriteString(conn, controlFile+"\x00"); err != nil {
		return 0, fmt.Errorf("lpr515: send control body: %w", err)
	}
	if err := expectACK("control-body"); err != nil {
		return 0, err
	}

	// Step 3: Send Data File (\x03<dfLen> dfA<num><host>\n -> ACK -> <data>\x00 -> ACK).
	_ = conn.SetWriteDeadline(time.Now().Add(opts.IOTimeout))
	if _, err := fmt.Fprintf(conn, "\x03%d %s\n", contentLen, dfName); err != nil {
		return 0, fmt.Errorf("lpr515: send data header: %w", err)
	}
	if err := expectACK("data-header"); err != nil {
		return 0, err
	}

	_ = conn.SetWriteDeadline(time.Now().Add(opts.IOTimeout))
	written, err := io.CopyN(conn, dataReader, contentLen)
	if err != nil {
		return written, fmt.Errorf("lpr515: stream data body: %w", err)
	}
	if _, err := conn.Write([]byte{0x00}); err != nil {
		return written, fmt.Errorf("lpr515: send data terminator: %w", err)
	}
	if err := expectACK("data-body"); err != nil {
		return written, err
	}

	return written, nil
}

func sanitizeLPRToken(s string, maxLen int) string {
	s = security.StripControlAndBidi(s, maxLen)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func sanitizeLPRLine(s string, maxLen int) string {
	s = security.StripControlAndBidi(s, maxLen)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}
