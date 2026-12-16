// Package security implements defense-in-depth HTTP guards, SSRF egress controls,
// authenticated spool encryption, OS key wrapping and ACLs, TLS TOFU pinning,
// and strict input sanitizers for OpenPrinterDriver.
package security

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// SessionCookieName is the HttpOnly, SameSite=Strict cookie issued by /auth/redeem.
	SessionCookieName = "opd_session"
	// RedeemNonceTTL is the single-use lifetime of a /auth/redeem nonce.
	RedeemNonceTTL = 60 * time.Second
	// TokenByteLen is the raw entropy size (256 bits) of generated tokens and nonces.
	TokenByteLen = 32
	// DefaultCSP is the strict Content-Security-Policy emitted on the local Web UI port.
	DefaultCSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

	maxPendingNonces = 64
	maxSessions      = 64
	sessionTTL       = 24 * time.Hour
)

var (
	// ErrInvalidToken indicates a configured bearer token does not meet minimum strength rules.
	ErrInvalidToken = errors.New("security: token must be at least 32 printable non-whitespace ASCII bytes")
)

// ValidateHost reports whether host strictly matches a loopback Host header
// (127.0.0.1:<port>, localhost:<port>, or [::1]:<port>) for one of allowedPorts.
func ValidateHost(host string, allowedPorts ...int) bool {
	if host == "" || len(allowedPorts) == 0 {
		return false
	}
	lower := strings.ToLower(host)
	for _, port := range allowedPorts {
		if port < 1 || port > 65535 {
			continue
		}
		p := fmt.Sprintf("%d", port)
		if lower == "127.0.0.1:"+p || lower == "localhost:"+p || lower == "[::1]:"+p {
			return true
		}
	}
	return false
}

// HostAllowlistMiddleware rejects any request whose Host header is not an exact
// loopback match (127.0.0.1:<port>, localhost:<port>, [::1]:<port>) for one of
// allowedPorts, returning 421 Misdirected Request to block DNS rebinding.
func HostAllowlistMiddleware(allowedPorts ...int) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(allowedPorts)*3)
	for _, port := range allowedPorts {
		if port < 1 || port > 65535 {
			continue
		}
		allowed[fmt.Sprintf("127.0.0.1:%d", port)] = struct{}{}
		allowed[fmt.Sprintf("localhost:%d", port)] = struct{}{}
		allowed[fmt.Sprintf("[::1]:%d", port)] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if _, ok := allowed[strings.ToLower(r.Host)]; !ok {
				http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// HasBrowserHeaders reports whether h carries any header browsers attach to
// cross-origin or navigation requests (Origin, Sec-Fetch-*, Referer).
func HasBrowserHeaders(h http.Header) bool {
	for k := range h {
		switch strings.ToLower(k) {
		case "origin", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "referer":
			return true
		}
	}
	return false
}

// IPPBrowserBlockMiddleware protects the loopback IPP port (:16310) against
// drive-by browser requests:
//   - Rejects ANY request carrying Origin, Sec-Fetch-Site, Sec-Fetch-Mode,
//     Sec-Fetch-Dest, or Referer with 403 Forbidden.
//   - Requires Content-Type: application/ipp on POST requests, returning
//     415 Unsupported Media Type otherwise.
func IPPBrowserBlockMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		if HasBrowserHeaders(r.Header) {
			http.Error(w, "browser requests forbidden on IPP port", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || mt != "application/ipp" {
				http.Error(w, "unsupported media type: application/ipp required", http.StatusUnsupportedMediaType)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// TokenStore manages a 256-bit API bearer token, single-use 60-second /auth/redeem
// nonces, and HttpOnly SameSite=Strict session cookie tokens.
type TokenStore struct {
	mu       sync.Mutex
	apiToken string
	nonces   map[string]time.Time
	sessions map[string]time.Time
	now      func() time.Time
}

// NewTokenStore creates a TokenStore with a fresh 256-bit CSPRNG bearer token.
func NewTokenStore() (*TokenStore, error) {
	tok, err := randomHexToken(TokenByteLen)
	if err != nil {
		return nil, err
	}
	return &TokenStore{
		apiToken: tok,
		nonces:   make(map[string]time.Time),
		sessions: make(map[string]time.Time),
		now:      time.Now,
	}, nil
}

// NewTokenStoreWithToken initializes a TokenStore from a persisted bearer token.
func NewTokenStoreWithToken(token string) (*TokenStore, error) {
	if len(token) < TokenByteLen {
		return nil, ErrInvalidToken
	}
	for i := 0; i < len(token); i++ {
		if token[i] <= 0x20 || token[i] >= 0x7F {
			return nil, ErrInvalidToken
		}
	}
	return &TokenStore{
		apiToken: token,
		nonces:   make(map[string]time.Time),
		sessions: make(map[string]time.Time),
		now:      time.Now,
	}, nil
}

// Token returns the API bearer token.
func (s *TokenStore) Token() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.apiToken
}

// VerifyBearer checks candidate against the API bearer token in constant time.
func (s *TokenStore) VerifyBearer(candidate string) bool {
	if candidate == "" {
		return false
	}
	s.mu.Lock()
	expected := s.apiToken
	s.mu.Unlock()
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

// IssueRedeemNonce mints a single-use 256-bit nonce valid for 60 seconds.
func (s *TokenStore) IssueRedeemNonce() (string, error) {
	nonce, err := randomHexToken(TokenByteLen)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	pruneExpired(s.nonces, now)
	if len(s.nonces) >= maxPendingNonces {
		evictOldest(s.nonces)
	}
	s.nonces[nonce] = now.Add(RedeemNonceTTL)
	return nonce, nil
}

// RedeemNonce consumes a valid, unexpired single-use nonce and returns a fresh
// 256-bit session cookie token. Expired, unknown, or reused nonces return ("", false).
func (s *TokenStore) RedeemNonce(nonce string) (string, bool) {
	if nonce == "" {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	pruneExpired(s.nonces, now)

	var matched string
	for k := range s.nonces {
		if subtle.ConstantTimeCompare([]byte(nonce), []byte(k)) == 1 {
			matched = k
		}
	}
	if matched == "" {
		return "", false
	}
	delete(s.nonces, matched)

	sessionToken, err := randomHexToken(TokenByteLen)
	if err != nil {
		return "", false
	}
	pruneExpired(s.sessions, now)
	if len(s.sessions) >= maxSessions {
		evictOldest(s.sessions)
	}
	s.sessions[sessionToken] = now.Add(sessionTTL)
	return sessionToken, true
}

// VerifySession checks sessionToken against active sessions in constant time.
func (s *TokenStore) VerifySession(sessionToken string) bool {
	if sessionToken == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	pruneExpired(s.sessions, now)
	matched := 0
	for k := range s.sessions {
		matched |= subtle.ConstantTimeCompare([]byte(sessionToken), []byte(k))
	}
	return matched == 1
}

// VerifyRequest authenticates r via either Authorization: Bearer <token>
// or the HttpOnly SameSite=Strict session cookie.
func (s *TokenStore) VerifyRequest(r *http.Request) bool {
	if s == nil {
		return false
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		const prefix = "Bearer "
		if len(auth) > len(prefix) && strings.EqualFold(auth[:len(prefix)], prefix) {
			if s.VerifyBearer(auth[len(prefix):]) {
				return true
			}
		}
	}
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		if s.VerifySession(c.Value) {
			return true
		}
	}
	return false
}

// RedeemHandler returns an http.Handler for GET /auth/redeem?code=<nonce>.
// On success it sets an HttpOnly, SameSite=Strict session cookie and redirects
// 303 See Other to / with Referrer-Policy: no-referrer.
func (s *TokenStore) RedeemHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setUISecurityHeaders(w)
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		code := r.URL.Query().Get("code")
		sessionToken, ok := s.RedeemNonce(code)
		if !ok {
			http.Error(w, "invalid or expired redeem code", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     SessionCookieName,
			Value:    sessionToken,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
}

// UISecurityMiddleware protects the local Web UI / REST API port (:16311):
//   - Wraps Go 1.27 stdlib http.NewCrossOriginProtection() (Fetch Metadata + Origin CSRF guard).
//   - Rejects CORS preflight (OPTIONS) and emits ZERO Access-Control-* headers.
//   - Sets Referrer-Policy: no-referrer, X-Content-Type-Options: nosniff,
//     X-Frame-Options: DENY, Cache-Control: no-store, and strict Content-Security-Policy.
//   - Requires valid Bearer token or session cookie on all routes except GET/HEAD
//     requests to explicitly listed publicPaths (e.g., "/auth/redeem").
func UISecurityMiddleware(tokens *TokenStore, publicPaths ...string) func(http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	public := make(map[string]struct{}, len(publicPaths))
	for _, p := range publicPaths {
		public[p] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		authed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			isPublicGet := false
			if r.Method == http.MethodGet || r.Method == http.MethodHead {
				_, isPublicGet = public[r.URL.Path]
			}
			if !isPublicGet {
				if tokens == nil || !tokens.VerifyRequest(r) {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
		csrfGuarded := cop.Handler(authed)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			setUISecurityHeaders(w)
			if r.Method == http.MethodOptions {
				http.Error(w, "cors preflight forbidden", http.StatusForbidden)
				return
			}
			csrfGuarded.ServeHTTP(w, r)
		})
	}
}

func setUISecurityHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", DefaultCSP)
	h.Set("Cache-Control", "no-store")
}

func randomHexToken(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("security: csprng read failed: %w", err)
	}
	defer Zeroize(buf)
	return hex.EncodeToString(buf), nil
}

func pruneExpired(m map[string]time.Time, now time.Time) {
	for k, exp := range m {
		if !now.Before(exp) {
			delete(m, k)
		}
	}
}

func evictOldest(m map[string]time.Time) {
	var oldestKey string
	var oldestExp time.Time
	first := true
	for k, exp := range m {
		if first || exp.Before(oldestExp) {
			oldestKey = k
			oldestExp = exp
			first = false
		}
	}
	if !first {
		delete(m, oldestKey)
	}
}
