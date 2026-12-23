package security

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestHostAllowlistMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := HostAllowlistMiddleware(16310, 16312)(okHandler)

	allowed := []string{
		"127.0.0.1:16310",
		"localhost:16310",
		"LOCALHOST:16310",
		"[::1]:16310",
		"127.0.0.1:16312",
		"localhost:16312",
		"[::1]:16312",
	}
	for _, host := range allowed {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16310/ipp/printers/hp", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("Host %q: got status %d, want 200", host, rec.Code)
		}
	}

	rejected := []string{
		"",
		"evil.com:16310",
		"evil.com",
		"127.0.0.1",
		"localhost",
		"127.0.0.1:16311",
		"localhost:80",
		"localhost.:16310",
		"127.0.0.1:16310 ",
		" 127.0.0.1:16310",
		"[::ffff:127.0.0.1]:16310",
		"0.0.0.0:16310",
		"127.0.0.2:16310",
		"localhost@evil.com:16310",
		"127.0.0.1.evil.com:16310",
		"localhost:16310:16310",
	}
	for _, host := range rejected {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16310/ipp/printers/hp", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMisdirectedRequest {
			t.Errorf("Host %q: got status %d, want 421", host, rec.Code)
		}
	}

	// Empty allowlist must fail closed.
	empty := HostAllowlistMiddleware()(okHandler)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16310/", nil)
	req.Host = "127.0.0.1:16310"
	rec := httptest.NewRecorder()
	empty.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("empty allowlist got %d, want 421", rec.Code)
	}
}

func TestIPPBrowserBlockMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := IPPBrowserBlockMiddleware(okHandler)

	// Valid spooler POST with application/ipp and no browser headers.
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16310/ipp/printers/hp", strings.NewReader("ipp"))
	req.Header.Set("Content-Type", "application/ipp")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid IPP POST got %d, want 200", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("missing nosniff header")
	}

	// Browser headers MUST be rejected with 403 even on valid Content-Type or empty value.
	browserHeaders := []struct {
		key string
		val string
	}{
		{"Origin", "http://evil.com"},
		{"Origin", ""},
		{"origin", "null"},
		{"Sec-Fetch-Site", "cross-site"},
		{"Sec-Fetch-Site", "same-origin"},
		{"Sec-Fetch-Mode", "no-cors"},
		{"Sec-Fetch-Dest", "empty"},
		{"Referer", "http://evil.com/page"},
	}
	for _, bh := range browserHeaders {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16310/ipp/printers/hp", nil)
		r.Header.Set("Content-Type", "application/ipp")
		r.Header[bh.key] = []string{bh.val}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Errorf("header %s=%q: got %d, want 403", bh.key, bh.val, w.Code)
		}
	}

	// Non-application/ipp POST MUST return 415.
	badCTs := []string{
		"",
		"text/plain",
		"application/x-www-form-urlencoded",
		"multipart/form-data; boundary=abc",
		"application/json",
		"application/ipp-invalid",
		";;;invalid",
	}
	for _, ct := range badCTs {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16310/ipp/printers/hp", nil)
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnsupportedMediaType {
			t.Errorf("Content-Type %q: got %d, want 415", ct, w.Code)
		}
	}
}

func TestUISecurityMiddlewareAndTokenStore(t *testing.T) {
	store, err := NewTokenStore()
	if err != nil {
		t.Fatalf("NewTokenStore: %v", err)
	}
	if len(store.Token()) != 64 {
		t.Fatalf("expected 64-char hex token (256-bit), got len=%d", len(store.Token()))
	}

	// Controllable clock for TTL testing.
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	store.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	mux := http.NewServeMux()
	mux.Handle("/auth/redeem", store.RedeemHandler())
	mux.HandleFunc("/api/printers", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	handler := HostAllowlistMiddleware(16311)(UISecurityMiddleware(store, "/auth/redeem")(mux))

	// 1. Unauthenticated API call rejected with 401 + security headers + zero CORS.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16311/api/printers", nil)
	req.Host = "127.0.0.1:16311"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/printers: got %d, want 401", rec.Code)
	}
	assertUISecurityHeaders(t, rec.Header())

	// 2. CORS preflight OPTIONS rejected with 403 and zero Access-Control-* headers.
	req = httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:16311/api/printers", nil)
	req.Host = "127.0.0.1:16311"
	req.Header.Set("Origin", "http://evil.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("OPTIONS preflight: got %d, want 403", rec.Code)
	}
	assertUISecurityHeaders(t, rec.Header())

	// 3. Valid Bearer token succeeds on GET and same-origin POST.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16311/api/printers", nil)
	req.Host = "127.0.0.1:16311"
	req.Header.Set("Authorization", "Bearer "+store.Token())
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("Bearer GET: got %d, want 200", rec.Code)
	}
	assertUISecurityHeaders(t, rec.Header())

	// 4. Cross-site POST rejected by stdlib http.CrossOriginProtection even with valid Bearer!
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16311/api/printers", nil)
	req.Host = "127.0.0.1:16311"
	req.Header.Set("Authorization", "Bearer "+store.Token())
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-site POST: got %d, want 403", rec.Code)
	}

	// 5. Cross-origin POST via Origin mismatch rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16311/api/printers", nil)
	req.Host = "127.0.0.1:16311"
	req.Header.Set("Authorization", "Bearer "+store.Token())
	req.Header.Set("Origin", "http://evil.com")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin Origin POST: got %d, want 403", rec.Code)
	}

	// 6. Single-use /auth/redeem exchange sets HttpOnly SameSite=Strict cookie & 303 redirects to /.
	nonce, err := store.IssueRedeemNonce()
	if err != nil {
		t.Fatalf("IssueRedeemNonce: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16311/auth/redeem?code="+nonce, nil)
	req.Host = "127.0.0.1:16311"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("redeem valid nonce: got %d, want 303", rec.Code)
	}
	if rec.Header().Get("Location") != "/" {
		t.Errorf("redeem redirect Location=%q, want /", rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("expected 1 Set-Cookie, got %d", len(cookies))
	}
	c := cookies[0]
	if c.Name != SessionCookieName || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Errorf("unexpected session cookie attributes: %+v", c)
	}

	// 7. Reusing the same nonce MUST fail (single-use).
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:16311/auth/redeem?code="+nonce, nil)
	req.Host = "127.0.0.1:16311"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("reused nonce: got %d, want 401", rec.Code)
	}

	// 8. Issued session cookie authenticates API GET and same-origin POST.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:16311/api/printers", nil)
	req.Host = "127.0.0.1:16311"
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(c)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session cookie POST: got %d, want 200", rec.Code)
	}

	// 9. Expired nonce (>60s) MUST fail.
	expNonce, err := store.IssueRedeemNonce()
	if err != nil {
		t.Fatalf("IssueRedeemNonce: %v", err)
	}
	clockMu.Lock()
	curTime = curTime.Add(61 * time.Second)
	clockMu.Unlock()
	if _, ok := store.RedeemNonce(expNonce); ok {
		t.Fatalf("expired nonce unexpectedly redeemed")
	}

	// 10. Weak token rejected by NewTokenStoreWithToken.
	if _, err := NewTokenStoreWithToken("short"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("weak token error=%v, want ErrInvalidToken", err)
	}
	if _, err := NewTokenStoreWithToken(strings.Repeat("a", 31) + "\n"); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("control-char token error=%v, want ErrInvalidToken", err)
	}

	// 11. Concurrent race stress on TokenStore.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := store.IssueRedeemNonce()
			if err != nil {
				return
			}
			tok, ok := store.RedeemNonce(n)
			if ok {
				_ = store.VerifySession(tok)
			}
			_ = store.VerifyBearer(store.Token())
		}()
	}
	wg.Wait()
}

func assertUISecurityHeaders(t *testing.T, h http.Header) {
	t.Helper()
	if got := h.Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy=%q, want no-referrer", got)
	}
	if got := h.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options=%q, want nosniff", got)
	}
	if got := h.Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options=%q, want DENY", got)
	}
	if got := h.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q, want no-store", got)
	}
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") ||
		!strings.Contains(csp, "script-src 'self'") ||
		!strings.Contains(csp, "frame-ancestors 'none'") ||
		strings.Contains(csp, "unsafe-inline") {
		t.Errorf("unexpected CSP: %q", csp)
	}
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Errorf("unexpected CORS header emitted: %s=%v", k, h[k])
		}
	}
}

func TestValidatePrinterAddr(t *testing.T) {
	allowed := []struct {
		ip   string
		port uint16
	}{
		{"192.168.1.50", 631},
		{"10.0.0.5", 9100},
		{"172.16.4.2", 443},
		{"192.168.0.10", 80},
		{"192.168.0.10", 515},
		{"192.168.0.10", 8080},
		{"192.168.0.10", 8443},
		{"192.168.0.10", 9101},
		{"192.168.0.10", 9102},
		{"192.168.0.10", 9103},
		{"192.168.0.10", 9600},
		{"fd12:3456:789a::1", 631},
		{"::ffff:192.168.1.50", 631},
	}
	for _, tc := range allowed {
		addr := netip.MustParseAddr(tc.ip)
		if err := ValidatePrinterAddr(addr, tc.port, false); err != nil {
			t.Errorf("ValidatePrinterAddr(%s, %d, false) = %v, want nil", tc.ip, tc.port, err)
		}
	}

	blocked := []struct {
		ip   string
		port uint16
		want error
	}{
		{"0.0.0.0", 631, ErrBlockedAddr},
		{"0.1.2.3", 631, ErrBlockedAddr},
		{"::", 631, ErrBlockedAddr},
		{"127.0.0.1", 631, ErrBlockedAddr},
		{"127.0.0.2", 9100, ErrBlockedAddr},
		{"::1", 631, ErrBlockedAddr},
		{"::ffff:127.0.0.1", 631, ErrBlockedAddr},
		{"::ffff:127.0.0.1", 9100, ErrBlockedAddr},
		{"169.254.169.254", 80, ErrBlockedAddr},
		{"169.254.170.2", 80, ErrBlockedAddr},
		{"169.254.1.2", 631, ErrBlockedAddr},
		{"::ffff:169.254.169.254", 80, ErrBlockedAddr},
		{"fe80::1", 631, ErrBlockedAddr},
		{"fe80::1%eth0", 631, ErrBlockedAddr},
		{"fd00:ec2::254", 80, ErrBlockedAddr},
		{"fd00:ec2::254%eth0", 80, ErrBlockedAddr},
		{"100.100.100.200", 80, ErrBlockedAddr},
		{"224.0.0.251", 631, ErrBlockedAddr},
		{"ff02::fb", 631, ErrBlockedAddr},
		{"255.255.255.255", 631, ErrBlockedAddr},
		{"8.8.8.8", 443, ErrBlockedAddr},
		{"::ffff:8.8.8.8", 443, ErrBlockedAddr},
		// Non-printing ports on valid private IP:
		{"192.168.1.50", 0, ErrBlockedPort},
		{"192.168.1.50", 22, ErrBlockedPort},    // SSH
		{"192.168.1.50", 445, ErrBlockedPort},   // SMB
		{"192.168.1.50", 3389, ErrBlockedPort},  // RDP
		{"192.168.1.50", 5432, ErrBlockedPort},  // Postgres
		{"192.168.1.50", 6379, ErrBlockedPort},  // Redis
		{"192.168.1.50", 16311, ErrBlockedPort}, // OPD UI
	}
	for _, tc := range blocked {
		addr := netip.MustParseAddr(tc.ip)
		err := ValidatePrinterAddr(addr, tc.port, false)
		if !errors.Is(err, tc.want) {
			t.Errorf("ValidatePrinterAddr(%s, %d, false) = %v, want %v", tc.ip, tc.port, err, tc.want)
		}
	}

	// Custom port > 1024 opted in works, but forbidden ports stay blocked.
	lanIP := netip.MustParseAddr("192.168.1.50")
	if err := ValidatePrinterAddrWithPorts(lanIP, 19100, false, 19100); err != nil {
		t.Errorf("custom port 19100 should succeed: %v", err)
	}
	for _, badCustom := range []uint16{22, 445, 3389, 5432, 6379, 16311} {
		if err := ValidatePrinterAddrWithPorts(lanIP, badCustom, false, badCustom); !errors.Is(err, ErrBlockedPort) {
			t.Errorf("forbidden custom port %d got %v, want ErrBlockedPort", badCustom, err)
		}
	}

	// allowLoopbackForTests permits loopback on printer ports, still blocks metadata and SSH.
	if err := ValidatePrinterAddr(netip.MustParseAddr("127.0.0.1"), 631, true); err != nil {
		t.Errorf("loopback with allowLoopbackForTests=true failed: %v", err)
	}
	if err := ValidatePrinterAddr(netip.MustParseAddr("127.0.0.1"), 22, true); !errors.Is(err, ErrBlockedPort) {
		t.Errorf("loopback port 22 must still fail: %v", err)
	}
	if err := ValidatePrinterAddr(netip.MustParseAddr("169.254.169.254"), 80, true); !errors.Is(err, ErrBlockedAddr) {
		t.Errorf("metadata IP must still fail with allowLoopbackForTests=true: %v", err)
	}
}

func TestSafeDialContextAndRejectRedirects(t *testing.T) {
	secretHit := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/redirect":
			http.Redirect(w, r, "/secret", http.StatusFound)
		case "/secret":
			secretHit = true
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	// Production SafeHTTPClient (allowLoopbackForTests=false) MUST block dialing loopback.
	prodClient := SafeHTTPClient(3*time.Second, nil, false)
	if _, err := prodClient.Get(srv.URL + "/ok"); !errors.Is(err, ErrBlockedAddr) {
		t.Fatalf("prod client dialing loopback got %v, want ErrBlockedAddr", err)
	}

	// Post-DNS resolution check: "localhost" resolves to 127.0.0.1/::1 and MUST be blocked.
	u, _ := url.Parse(srv.URL)
	localhostURL := "http://localhost:" + u.Port() + "/ok"
	if _, err := prodClient.Get(localhostURL); !errors.Is(err, ErrBlockedAddr) {
		t.Fatalf("prod client dialing localhost got %v, want ErrBlockedAddr", err)
	}

	// Test client (allowLoopbackForTests=true) reaches /ok cleanly.
	testClient := SafeHTTPClient(3*time.Second, nil, true)
	resp, err := testClient.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatalf("test client /ok failed: %v", err)
	}
	_ = resp.Body.Close()

	// 302 redirect MUST be rejected and /secret MUST never be hit.
	if _, err := testClient.Get(srv.URL + "/redirect"); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("redirect got %v, want ErrRedirectBlocked", err)
	}
	if secretHit {
		t.Fatalf("redirect target /secret was unexpectedly requested")
	}
}

func TestSpoolCryptoRoundTripAndTamper(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	if len(dek) != DEKSize {
		t.Fatalf("DEK len=%d, want %d", len(dek), DEKSize)
	}

	sizes := []int{0, 1, 13, SpoolChunkSize - 1, SpoolChunkSize, SpoolChunkSize + 1, 3*SpoolChunkSize + 777}
	for _, sz := range sizes {
		plain := make([]byte, sz)
		if sz > 0 {
			for i := range plain {
				plain[i] = byte((i*31 + 7) & 0xFF)
			}
			if sz >= 32 {
				copy(plain, "CONFIDENTIAL-TAX-RETURN-99887766")
			}
		}

		var enc bytes.Buffer
		nEnc, err := EncryptStream(&enc, bytes.NewReader(plain), dek)
		if err != nil {
			t.Fatalf("size=%d EncryptStream: %v", sz, err)
		}
		if nEnc != int64(sz) {
			t.Fatalf("size=%d EncryptStream n=%d, want %d", sz, nEnc, sz)
		}
		if sz >= 32 && bytes.Contains(enc.Bytes(), []byte("CONFIDENTIAL-TAX-RETURN-99887766")) {
			t.Fatalf("plaintext leaked into encrypted spool output")
		}

		var dec bytes.Buffer
		nDec, err := DecryptStream(&dec, bytes.NewReader(enc.Bytes()), dek)
		if err != nil {
			t.Fatalf("size=%d DecryptStream: %v", sz, err)
		}
		if nDec != int64(sz) || !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("size=%d round-trip mismatch (n=%d)", sz, nDec)
		}
	}

	// Build a 3-chunk ciphertext to test truncation, flag-flip, reordering, and trailing data.
	multiPlain := bytes.Repeat([]byte("A"), 2*SpoolChunkSize+123)
	var multiEnc bytes.Buffer
	if _, err := EncryptStream(&multiEnc, bytes.NewReader(multiPlain), dek); err != nil {
		t.Fatalf("EncryptStream multi: %v", err)
	}
	raw := multiEnc.Bytes()

	// Wrong DEK fails auth.
	wrongDEK, _ := GenerateDEK()
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(raw), wrongDEK); !errors.Is(err, ErrSpoolCorrupted) {
		t.Errorf("wrong DEK got %v, want ErrSpoolCorrupted", err)
	}

	// Short DEK rejected.
	if _, err := EncryptStream(&bytes.Buffer{}, bytes.NewReader(nil), []byte("short")); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short DEK encrypt got %v, want ErrInvalidKey", err)
	}
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(raw), []byte("short")); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("short DEK decrypt got %v, want ErrInvalidKey", err)
	}

	// Locate chunk 0 and chunk 1 offsets.
	c0Start := spoolHeaderSize
	c0Len := int(binary.BigEndian.Uint32(raw[c0Start+1 : c0Start+5]))
	c1Start := c0Start + chunkHeaderSize + c0Len
	c1Len := int(binary.BigEndian.Uint32(raw[c1Start+1 : c1Start+5]))
	c2Start := c1Start + chunkHeaderSize + c1Len

	// 1) Truncation after chunk 0 (missing final chunk) MUST fail.
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(raw[:c1Start]), dek); !errors.Is(err, ErrSpoolCorrupted) {
		t.Errorf("truncated stream got %v, want ErrSpoolCorrupted", err)
	}

	// 2) Truncation + flipping chunk 0 flag to flagFinal MUST fail GCM AAD auth!
	flagFlipped := append([]byte(nil), raw[:c1Start]...)
	flagFlipped[c0Start] = flagFinal
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(flagFlipped), dek); !errors.Is(err, ErrSpoolCorrupted) {
		t.Errorf("flag-flipped truncated stream got %v, want ErrSpoolCorrupted", err)
	}

	// 3) Swapping chunk 0 and chunk 1 MUST fail GCM nonce/AAD auth!
	reordered := make([]byte, 0, len(raw))
	reordered = append(reordered, raw[:c0Start]...)
	reordered = append(reordered, raw[c1Start:c2Start]...)
	reordered = append(reordered, raw[c0Start:c1Start]...)
	reordered = append(reordered, raw[c2Start:]...)
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(reordered), dek); !errors.Is(err, ErrSpoolCorrupted) {
		t.Errorf("reordered chunks got %v, want ErrSpoolCorrupted", err)
	}

	// 4) Bit-flip in ciphertext payload MUST fail auth.
	tampered := append([]byte(nil), raw...)
	tampered[c0Start+chunkHeaderSize+10] ^= 0x01
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(tampered), dek); !errors.Is(err, ErrSpoolCorrupted) {
		t.Errorf("tampered ciphertext got %v, want ErrSpoolCorrupted", err)
	}

	// 5) Appending trailing byte after final chunk MUST fail.
	appended := append(append([]byte(nil), raw...), 0x42)
	if _, err := DecryptStream(&bytes.Buffer{}, bytes.NewReader(appended), dek); !errors.Is(err, ErrSpoolCorrupted) {
		t.Errorf("trailing byte got %v, want ErrSpoolCorrupted", err)
	}

	// Zeroize scrubs key material.
	Zeroize(dek)
	for i, b := range dek {
		if b != 0 {
			t.Fatalf("Zeroize left non-zero byte at index %d", i)
		}
	}
}

func TestKeyProtectorRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	kp, err := NewKeyProtector(dir)
	if err != nil {
		t.Fatalf("NewKeyProtector: %v", err)
	}
	defer kp.Close()

	dek, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	wrapped, err := kp.WrapKey(dek)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}
	if bytes.Equal(wrapped, dek) {
		t.Fatalf("wrapped key equals plaintext DEK")
	}

	unwrapped, err := kp.UnwrapKey(wrapped)
	if err != nil {
		t.Fatalf("UnwrapKey: %v", err)
	}
	if !bytes.Equal(unwrapped, dek) {
		t.Fatalf("unwrapped DEK mismatch")
	}

	// Tampered wrapped blob MUST fail unwrap.
	bad := append([]byte(nil), wrapped...)
	bad[len(bad)-1] ^= 0xFF
	if _, err := kp.UnwrapKey(bad); err == nil {
		t.Fatalf("tampered wrapped blob unexpectedly unwrapped")
	}
}

func TestTOFUTLSConfig(t *testing.T) {
	certA, x509A := mustSelfSignedCert(t, "Printer-A")
	certB, _ := mustSelfSignedCert(t, "Printer-B")
	wantSPKI := CertSPKISHA256(x509A)
	if len(wantSPKI) != 64 {
		t.Fatalf("unexpected SPKI length %d", len(wantSPKI))
	}

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{certA}}
	srv.StartTLS()
	defer srv.Close()

	// 1. First-seen pairing (no pin yet) records SPKI.
	var seen string
	c1 := SafeHTTPClient(5*time.Second, TOFUTLSConfig("", func(spki string) { seen = spki }), true)
	resp, err := c1.Get(srv.URL)
	if err != nil {
		t.Fatalf("TOFU first-seen connect failed: %v", err)
	}
	_ = resp.Body.Close()
	if seen != wantSPKI {
		t.Fatalf("onFirstSeen got %q, want %q", seen, wantSPKI)
	}

	// 2. Pinned match (including formatted uppercase sha256: prefix) succeeds.
	formatted := "SHA256:" + strings.ToUpper(wantSPKI[:8]) + ":" + strings.ToUpper(wantSPKI[8:])
	c2 := SafeHTTPClient(5*time.Second, TOFUTLSConfig(formatted, nil), true)
	resp, err = c2.Get(srv.URL)
	if err != nil {
		t.Fatalf("pinned match connect failed: %v", err)
	}
	_ = resp.Body.Close()

	// 3. Server swaps cert -> client with pin A MUST hard-fail with ErrCertPinMismatch!
	srvB := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srvB.TLS = &tls.Config{Certificates: []tls.Certificate{certB}}
	srvB.StartTLS()
	defer srvB.Close()

	c3 := SafeHTTPClient(5*time.Second, TOFUTLSConfig(wantSPKI, nil), true)
	if _, err := c3.Get(srvB.URL); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("cert swap got err=%v, want ErrCertPinMismatch", err)
	}

	// 4. Malformed non-empty pin MUST fail closed with ErrCertPinMismatch.
	c4 := SafeHTTPClient(5*time.Second, TOFUTLSConfig("not-a-valid-pin", nil), true)
	if _, err := c4.Get(srv.URL); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("malformed pin got err=%v, want ErrCertPinMismatch", err)
	}
}

func TestSanitizersAndCommandInjection(t *testing.T) {
	// StripControlAndBidi
	raw := "HP\x00Smart\r\nTank\x1b[31m\u202Eevil\u2066\u0085 580"
	clean := StripControlAndBidi(raw, 64)
	if clean != "HPSmartTank[31mevil 580" {
		t.Errorf("StripControlAndBidi=%q, want %q", clean, "HPSmartTank[31mevil 580")
	}
	// Multi-byte UTF-8 truncation must never split a rune.
	jp := StripControlAndBidi("日本語テスト", 7)
	if !utf8.ValidString(jp) || len(jp) > 7 || jp != "日本" {
		t.Errorf("UTF-8 truncation got %q (len=%d)", jp, len(jp))
	}

	// ValidatePrinterSlug
	for _, good := range []string{"hp-580", "a", "office_printer-1", "0123456789"} {
		if err := ValidatePrinterSlug(good); err != nil {
			t.Errorf("ValidatePrinterSlug(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"", "-hp", "_hp", "HP", "a..b", "a/b", "a\\b", "$(id)", "a b", strings.Repeat("a", 49)} {
		if err := ValidatePrinterSlug(bad); err == nil {
			t.Errorf("ValidatePrinterSlug(%q) = nil, want error", bad)
		}
	}

	// ValidateQueueName (all command-injection vectors from PLAN.md)
	for _, good := range []string{"HP Smart Tank 580", "Brother_HL-L2350DW.2", "Office Printer 1"} {
		if err := ValidateQueueName(good); err != nil {
			t.Errorf("ValidateQueueName(%q) = %v, want nil", good, err)
		}
	}
	badQueues := []string{
		"",
		"$(calc)",
		"`id`",
		`"; Remove-Printer *`,
		"--delete-all",
		"-v evil",
		`..\foo`,
		"foo/../bar",
		"foo\r\nbar",
		"foo\x00bar",
		"foo;bar",
		"foo|bar",
		"foo&bar",
		"foo<bar",
		"foo>bar",
		"foo'bar",
		`foo"bar`,
		"foo/bar",
		`foo\bar`,
		"foo --flag",
		" leading",
		"trailing ",
		".hidden",
		strings.Repeat("a", 65),
	}
	for _, bad := range badQueues {
		if err := ValidateQueueName(bad); err == nil {
			t.Errorf("ValidateQueueName(%q) = nil, want error", bad)
		}
	}

	// ValidateJobID
	for _, good := range []string{"j", "job-123", "Job_ABC-09", strings.Repeat("a", 64)} {
		if err := ValidateJobID(good); err != nil {
			t.Errorf("ValidateJobID(%q) = %v, want nil", good, err)
		}
	}
	for _, bad := range []string{"", "-job", "_job", "../job", "job/1", "job\\1", "job 1", "job.1", "job\x00", strings.Repeat("a", 65)} {
		if err := ValidateJobID(bad); !errors.Is(err, ErrInvalidJobID) {
			t.Errorf("ValidateJobID(%q) = %v, want ErrInvalidJobID", bad, err)
		}
	}

	// ValidateAdminURL
	for _, good := range []string{
		"http://192.168.1.50/",
		"https://10.0.0.12:8443/status",
		"http://172.16.1.20:8080/hp/device/webAccess",
		"http://hp-laserjet.local/",
		"https://hp-laserjet.local./status",
		"http://office-printer/",
		"http://NPI308D99:8080/info",
	} {
		if _, err := ValidateAdminURL(good); err != nil {
			t.Errorf("ValidateAdminURL(%q) = %v, want nil", good, err)
		}
	}
	badURLs := []string{
		"",
		"javascript:alert(1)",
		"JAVASCRIPT:alert(1)",
		"file:///etc/passwd",
		"data:text/html,<script>alert(1)</script>",
		"ftp://192.168.1.50/",
		"http://127.0.0.1/",
		"http://localhost/",
		"http://localhost.local/",
		"http://sub.localhost/",
		"http://[::1]/",
		"http://[::ffff:127.0.0.1]/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::ffff:169.254.169.254]/",
		"http://[fd00:ec2::254]/",
		"http://[fe80::1]/",
		"http://metadata.google.internal/",
		"http://8.8.8.8/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.1/",
		"http://192.168.1.1@evil.com/",
		"http://192.168.1.50:22/",
		"http://192.168.1.50:3389/",
		"http://192.168.1.50/a\r\nb",
		`http://192.168.1.50\evil`,
		// CSO-05: multi-label public Internet domains MUST be rejected.
		"https://phishing.example.com/",
		"http://127.0.0.1.nip.io/",
		"http://evil.com/admin",
		"https://printer.corp.example.org/status",
		"http://com./",
		"http://.local/",
	}
	for _, bad := range badURLs {
		if _, err := ValidateAdminURL(bad); err == nil {
			t.Errorf("ValidateAdminURL(%q) = nil, want error", bad)
		}
	}

	// ValidateResourcePath
	rpTests := []struct {
		in   string
		want string
	}{
		{"", "/"},
		{"ipp/print", "/ipp/print"},
		{"/ipp/print", "/ipp/print"},
		{"printers/HP_580-1.ipp", "/printers/HP_580-1.ipp"},
	}
	for _, tc := range rpTests {
		got, err := ValidateResourcePath(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ValidateResourcePath(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
	badRPs := []string{
		"../admin",
		"/ipp/../admin",
		"/ipp/print?foo=bar",
		"/ipp/print#frag",
		"/ipp/print\r\nX-Inject: 1",
		"/ipp/print\x00",
		"/ipp/print%2e%2e",
		"http://evil.com/ipp",
		"//evil.com/ipp",
		"/ipp//print",
		"/ipp/@evil",
		"/ipp/.",
		"/ipp/foo..bar",
	}
	for _, bad := range badRPs {
		if _, err := ValidateResourcePath(bad); err == nil {
			t.Errorf("ValidateResourcePath(%q) = nil, want error", bad)
		}
	}

	// ValidateUUID & ValidateMIMEType
	if err := ValidateUUID("urn:uuid:550e8400-e29b-41d4-a716-446655440000"); err != nil {
		t.Errorf("valid UUID rejected: %v", err)
	}
	if err := ValidateUUID("not-a-uuid"); err == nil {
		t.Errorf("invalid UUID accepted")
	}
	if err := ValidateMIMEType("image/pwg-raster"); err != nil {
		t.Errorf("valid MIME rejected: %v", err)
	}
	if err := ValidateMIMEType("text/html; charset=utf-8"); err == nil {
		t.Errorf("MIME with params unexpectedly accepted")
	}
}

func TestPrivateDirAndFileCrossPlatform(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spool")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	filePath := filepath.Join(dir, "job1.enc")
	f, err := CreatePrivateFile(filePath)
	if err != nil {
		t.Fatalf("CreatePrivateFile: %v", err)
	}
	_, _ = f.WriteString("secret")
	_ = f.Close()

	// Creating the same file exclusively a second time MUST fail with os.ErrExist.
	if _, err := CreatePrivateFile(filePath); !errors.Is(err, os.ErrExist) {
		t.Errorf("second CreatePrivateFile got %v, want os.ErrExist", err)
	}

	rf, err := OpenPrivateFile(filePath)
	if err != nil {
		t.Fatalf("OpenPrivateFile: %v", err)
	}
	_ = rf.Close()

	// WritePrivateFileAtomic creates and atomically replaces a private file.
	atomicPath := filepath.Join(dir, "atomic.json")
	if err := WritePrivateFileAtomic(atomicPath, []byte("first")); err != nil {
		t.Fatalf("WritePrivateFileAtomic(first): %v", err)
	}
	if err := WritePrivateFileAtomic(atomicPath, []byte("second")); err != nil {
		t.Fatalf("WritePrivateFileAtomic(second): %v", err)
	}
	af, err := OpenPrivateFile(atomicPath)
	if err != nil {
		t.Fatalf("OpenPrivateFile(atomic): %v", err)
	}
	buf := make([]byte, 16)
	n, _ := af.Read(buf)
	_ = af.Close()
	if string(buf[:n]) != "second" {
		t.Fatalf("atomic file content = %q, want \"second\"", string(buf[:n]))
	}
}

// FuzzHostAndSSRFGuard fuzzes the Host allowlist, browser-header detector,
// Unmap() IP/port SSRF validator, and mDNS/queue/adminurl sanitizers.
func FuzzHostAndSSRFGuard(f *testing.F) {
	seeds := []struct {
		s    string
		port uint16
	}{
		{"127.0.0.1:16310", 631},
		{"localhost:16311", 80},
		{"[::1]:16310", 443},
		{"evil.com:16310", 22},
		{"::ffff:127.0.0.1", 631},
		{"::ffff:169.254.169.254", 80},
		{"169.254.169.254", 80},
		{"fd00:ec2::254", 80},
		{"fe80::1%eth0", 631},
		{"192.168.1.50", 9100},
		{"http://192.168.1.50/admin", 80},
		{"https://phishing.example.com/", 443},
		{"http://127.0.0.1.nip.io/", 80},
		{"http://hp-laserjet.local/", 80},
		{"javascript:alert(1)", 80},
		{"http://0x7f000001/", 80},
		{"/ipp/../admin?x=1", 631},
		{"$(calc); rm -rf /", 631},
		{"\u202Eevil\x00\r\n", 631},
	}
	for _, sd := range seeds {
		f.Add(sd.s, sd.port)
	}

	f.Fuzz(func(t *testing.T, input string, port uint16) {
		// 1. Host allowlist invariant.
		if ValidateHost(input, 16310, 16311) {
			l := strings.ToLower(input)
			if l != "127.0.0.1:16310" && l != "localhost:16310" && l != "[::1]:16310" &&
				l != "127.0.0.1:16311" && l != "localhost:16311" && l != "[::1]:16311" {
				t.Fatalf("ValidateHost accepted unexpected host %q", input)
			}
		}

		// 2. SSRF IP/port validator invariants (must never allow loopback/metadata/unspecified/non-private).
		if addr, err := netip.ParseAddr(input); err == nil {
			if err := ValidatePrinterAddr(addr, port, false); err == nil {
				u := addr.WithZone("").Unmap()
				if u.IsLoopback() || u.IsUnspecified() || u.IsMulticast() ||
					u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() ||
					!u.IsPrivate() || u == addrAWSMetadataV6 || u == addrAlibabaMetaV4 {
					t.Fatalf("ValidatePrinterAddr allowed forbidden IP %q (unmapped=%s)", input, u)
				}
				if !IsAllowedPrinterPort(port) {
					t.Fatalf("ValidatePrinterAddr allowed non-allowlisted port %d", port)
				}
			}
		}

		// 3. StripControlAndBidi invariants.
		stripped := StripControlAndBidi(input, 128)
		if !utf8.ValidString(stripped) || len(stripped) > 128 {
			t.Fatalf("StripControlAndBidi violated UTF-8 or length bound: %q", stripped)
		}
		for _, r := range stripped {
			if isControlOrBidi(r) {
				t.Fatalf("StripControlAndBidi left control/bidi rune %U", r)
			}
		}

		// 4. Slug / QueueName invariants.
		if ValidatePrinterSlug(input) == nil {
			if len(input) == 0 || len(input) > 48 || input[0] == '-' || strings.Contains(input, "..") {
				t.Fatalf("ValidatePrinterSlug accepted bad slug %q", input)
			}
		}
		if ValidateQueueName(input) == nil {
			if len(input) == 0 || len(input) > 64 || input[0] == '-' || input[0] == '.' ||
				strings.ContainsAny(input, "$`;|&<>\"'\\/\r\n\x00") ||
				strings.Contains(input, "--") || strings.Contains(input, "..") {
				t.Fatalf("ValidateQueueName accepted unsafe queue name %q", input)
			}
		}
		if ValidateJobID(input) == nil {
			if len(input) == 0 || len(input) > 64 || input[0] == '-' || input[0] == '_' ||
				strings.ContainsAny(input, "./\\\r\n\x00 ") {
				t.Fatalf("ValidateJobID accepted unsafe job ID %q", input)
			}
		}
		_ = ValidateCUPSQueueID(input)

		// 5. AdminURL invariants (including CSO-05: no public multi-label domains).
		if cleaned, err := ValidateAdminURL(input); err == nil {
			u, perr := url.Parse(cleaned)
			if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
				t.Fatalf("ValidateAdminURL accepted unsafe URL %q -> %q", input, cleaned)
			}
			h := u.Hostname()
			if addr, aerr := netip.ParseAddr(h); aerr == nil {
				if err := ValidatePrinterIP(addr, false); err != nil {
					t.Fatalf("ValidateAdminURL accepted unsafe IP %q -> %q", input, cleaned)
				}
			} else {
				lh := strings.ToLower(strings.TrimSuffix(h, "."))
				if strings.Contains(lh, ".") && !strings.HasSuffix(lh, ".local") {
					t.Fatalf("ValidateAdminURL accepted non-.local multi-label domain %q -> %q", input, cleaned)
				}
			}
		}

		// 6. ResourcePath invariants.
		if rp, err := ValidateResourcePath(input); err == nil {
			if !strings.HasPrefix(rp, "/") || strings.Contains(rp, "..") ||
				strings.Contains(rp, "//") || strings.ContainsAny(rp, "?#@\\\r\n\x00%") {
				t.Fatalf("ValidateResourcePath accepted unsafe path %q -> %q", input, rp)
			}
		}

		_ = ValidateUUID(input)
		_ = ValidateMIMEType(input)
	})
}

func mustSelfSignedCert(t *testing.T, cn string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        parsed,
	}, parsed
}
