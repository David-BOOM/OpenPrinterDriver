package transport

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
)

const (
	defaultRAW9100DialTimeout  = 6 * time.Second
	defaultRAW9100WriteTimeout = 60 * time.Second
	defaultRAW9100DrainTimeout = 2 * time.Second
	maxRAW9100DrainBytes       = 64 * 1024
)

// RAW9100Options configures AppSocket / HP JetDirect TCP 9100 streaming.
type RAW9100Options struct {
	WrapPJL               bool
	JobName               string
	DialTimeout           time.Duration
	WriteTimeout          time.Duration
	DrainTimeout          time.Duration
	AllowLoopbackForTests bool
	ExtraAllowedPorts     []uint16
}

// SendRAW9100 streams a print payload to a legacy AppSocket / JetDirect TCP 9100
// endpoint through security.SafeDialContext (post-DNS SSRF Unmap guard), optionally
// wraps it in a PJL JOB/EOJ envelope, performs a TCP half-close (CloseWrite), and
// drains trailing response bytes cleanly so consumer lasers flush the final page.
func SendRAW9100(ctx context.Context, host string, port uint16, body io.Reader, opts RAW9100Options) (int64, error) {
	if port == 0 {
		port = 9100
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultRAW9100DialTimeout
	}
	if opts.WriteTimeout <= 0 {
		opts.WriteTimeout = defaultRAW9100WriteTimeout
	}
	if opts.DrainTimeout <= 0 {
		opts.DrainTimeout = defaultRAW9100DrainTimeout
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
		return 0, fmt.Errorf("raw9100: dial %s: %w", addr, err)
	}
	defer conn.Close()

	// Abort active socket I/O immediately if caller cancels ctx.
	doneWatch := make(chan struct{})
	defer close(doneWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-doneWatch:
		}
	}()

	_ = conn.SetWriteDeadline(time.Now().Add(opts.WriteTimeout))

	var totalWritten int64
	if opts.WrapPJL {
		jobName := sanitizePJLString(opts.JobName)
		if jobName == "" {
			jobName = "OpenPrinterDriver"
		}
		hdr := fmt.Sprintf("%s@PJL JOB NAME=\"%s\"\r\n", raster.PJLUniversalExit, jobName)
		n, err := io.WriteString(conn, hdr)
		totalWritten += int64(n)
		if err != nil {
			return totalWritten, fmt.Errorf("raw9100: write PJL header: %w", err)
		}
	}

	if body != nil {
		n, err := io.Copy(conn, body)
		totalWritten += n
		if err != nil {
			return totalWritten, fmt.Errorf("raw9100: stream payload: %w", err)
		}
	}

	if opts.WrapPJL {
		ftr := fmt.Sprintf("%s@PJL EOJ\r\n%s", raster.PJLUniversalExit, raster.PJLUniversalExit)
		n, err := io.WriteString(conn, ftr)
		totalWritten += int64(n)
		if err != nil {
			return totalWritten, fmt.Errorf("raw9100: write PJL trailer: %w", err)
		}
	}

	// Half-close write side so the printer knows EOF arrived while allowing it
	// to finish flushing status bytes before TCP teardown.
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}

	_ = conn.SetReadDeadline(time.Now().Add(opts.DrainTimeout))
	_, _ = io.Copy(io.Discard, io.LimitReader(conn, maxRAW9100DrainBytes))
	return totalWritten, nil
}

func sanitizePJLString(s string) string {
	s = security.StripControlAndBidi(s, 64)
	s = strings.ReplaceAll(s, "\"", "")
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}
