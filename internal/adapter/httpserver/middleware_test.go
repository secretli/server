package httpserver

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"

	apperrors "github.com/secretli/server/internal/platform/errors"
)

func TestHTTPErrorHandler(t *testing.T) {
	t.Run("converts app error to JSON response", func(t *testing.T) {
		e := echo.New()
		e.HTTPErrorHandler = httpErrorHandler
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		httpErrorHandler(c, apperrors.BadRequestError("test error"))

		if rec.Code != http.StatusBadRequest {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
		}

		var resp apperrors.ErrorResponse
		if err := json.UnmarshalRead(rec.Body, &resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if resp.Error != "test error" {
			t.Errorf("error = %q, want %q", resp.Error, "test error")
		}
	})

	t.Run("converts unknown error to 500", func(t *testing.T) {
		e := echo.New()
		e.HTTPErrorHandler = httpErrorHandler
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		httpErrorHandler(c, errors.New("boom"))

		if rec.Code != http.StatusInternalServerError {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
		}
	})

	t.Run("keeps status of echo client errors", func(t *testing.T) {
		e := echo.New()
		e.HTTPErrorHandler = httpErrorHandler
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		httpErrorHandler(c, echo.ErrStatusRequestEntityTooLarge)

		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
		}
		var resp apperrors.ErrorResponse
		if err := json.UnmarshalRead(rec.Body, &resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if resp.Error != "Request Entity Too Large" {
			t.Errorf("error = %q, want %q", resp.Error, "Request Entity Too Large")
		}
	})

	t.Run("hides message of echo server errors", func(t *testing.T) {
		e := echo.New()
		e.HTTPErrorHandler = httpErrorHandler
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		httpErrorHandler(c, echo.NewHTTPError(http.StatusBadGateway, "upstream detail"))

		if rec.Code != http.StatusBadGateway {
			t.Errorf("status = %d, want %d", rec.Code, http.StatusBadGateway)
		}
		var resp apperrors.ErrorResponse
		if err := json.UnmarshalRead(rec.Body, &resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if resp.Error != "internal server error" {
			t.Errorf("error = %q, want %q", resp.Error, "internal server error")
		}
	})

	t.Run("a client that left is no server error", func(t *testing.T) {
		failed := apperrors.InternalError("failed to read", fmt.Errorf("query: %w", context.Canceled))
		answer := func(ctx context.Context) int {
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
			rec := httptest.NewRecorder()
			httpErrorHandler(e.NewContext(req, rec), failed)
			return rec.Code
		}

		left, leave := context.WithCancel(t.Context())
		leave()
		if code := answer(left); code != middleware.StatusCodeContextCanceled {
			t.Errorf("the client left: status = %d, want %d", code, middleware.StatusCodeContextCanceled)
		}
		// Something of the server's own was cancelled.
		if code := answer(t.Context()); code != http.StatusInternalServerError {
			t.Errorf("the client waits: status = %d, want %d", code, http.StatusInternalServerError)
		}
	})

	t.Run("does not write to committed response", func(t *testing.T) {
		e := echo.New()
		e.HTTPErrorHandler = httpErrorHandler
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rec := httptest.NewRecorder()
		c := e.NewContext(req, rec)

		// Commit the response by writing a status
		c.NoContent(http.StatusOK)

		httpErrorHandler(c, apperrors.BadRequestError("should not appear"))

		// Status should remain 200, not be changed to 400
		if rec.Code != http.StatusOK {
			t.Errorf("status = %d, want %d (should not change after commit)", rec.Code, http.StatusOK)
		}
	})
}

// --- parseOrigins tests ---

func TestParseOrigins(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{"empty string returns nil", "", nil},
		{"single origin", "https://example.com", []string{"https://example.com"}},
		{"multiple origins", "https://a.com, https://b.com", []string{"https://a.com", "https://b.com"}},
		{"trims whitespace", "  https://a.com , https://b.com  ", []string{"https://a.com", "https://b.com"}},
		{"filters empty entries", "https://a.com,,https://b.com", []string{"https://a.com", "https://b.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseOrigins(tt.input)
			if tt.want == nil {
				if got != nil {
					t.Errorf("parseOrigins(%q) = %v, want nil", tt.input, got)
				}
				return
			}
			if len(got) != len(tt.want) {
				t.Fatalf("parseOrigins(%q) = %v (len %d), want %v (len %d)", tt.input, got, len(got), tt.want, len(tt.want))
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("parseOrigins(%q)[%d] = %q, want %q", tt.input, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestParseTrustedProxies(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		want    []string
		wantErr bool
	}{
		{name: "empty", value: "", want: nil},
		{name: "whitespace and commas", value: " , ,", want: nil},
		{name: "single cidr", value: "10.0.0.0/8", want: []string{"10.0.0.0/8"}},
		{name: "bare ipv4 becomes /32", value: "192.168.1.10", want: []string{"192.168.1.10/32"}},
		{name: "bare ipv6 becomes /128", value: "fd00::1", want: []string{"fd00::1/128"}},
		{name: "mixed list", value: "10.0.0.0/8, 172.16.0.1", want: []string{"10.0.0.0/8", "172.16.0.1/32"}},
		{name: "invalid entry", value: "not-an-ip", wantErr: true},
		{name: "invalid cidr", value: "10.0.0.0/33", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseTrustedProxies(tt.value)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("got %d ranges, want %d", len(got), len(tt.want))
			}
			for i, r := range got {
				if r.String() != tt.want[i] {
					t.Errorf("range[%d] = %s, want %s", i, r, tt.want[i])
				}
			}
		})
	}
}

func TestNewIPExtractor(t *testing.T) {
	tests := []struct {
		name           string
		trustedProxies string
		remoteAddr     string
		xff            []string
		realIP         string
		want           string
	}{
		{
			name:       "no proxies ignores forwarded header",
			remoteAddr: "203.0.113.7:4321",
			xff:        []string{"198.51.100.99"},
			want:       "203.0.113.7",
		},
		{
			name:       "no proxies ignores real ip header",
			remoteAddr: "203.0.113.7:4321",
			realIP:     "198.51.100.99",
			want:       "203.0.113.7",
		},
		{
			name:       "no proxies trusts no private peer's header either",
			remoteAddr: "10.1.2.3:4321",
			xff:        []string{"198.51.100.99"},
			want:       "10.1.2.3",
		},
		{
			name:           "trusted proxy resolves client from forwarded header",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			xff:            []string{"198.51.100.99"},
			want:           "198.51.100.99",
		},
		{
			name:           "trusted proxy without forwarded header is the client",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			want:           "10.1.2.3",
		},
		{
			name:           "untrusted peer cannot spoof through forwarded header",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "203.0.113.7:4321",
			xff:            []string{"198.51.100.99"},
			want:           "203.0.113.7",
		},
		{
			name:           "untrusted peer cannot spoof through real ip header",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "203.0.113.7:4321",
			realIP:         "10.9.9.9",
			want:           "203.0.113.7",
		},
		{
			name:           "untrusted peer cannot spoof with both headers",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "203.0.113.7:4321",
			xff:            []string{"10.9.9.9, 198.51.100.99"},
			realIP:         "198.51.100.99",
			want:           "203.0.113.7",
		},
		{
			name:           "trusted proxy does not read the real ip header",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			realIP:         "198.51.100.99",
			want:           "10.1.2.3",
		},
		{
			name:           "trust is only what is configured, not every private network",
			trustedProxies: "10.42.0.0/16",
			remoteAddr:     "192.168.1.5:4321",
			xff:            []string{"198.51.100.99"},
			want:           "192.168.1.5",
		},
		{
			name:           "forwarded chain stops at first untrusted hop",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			xff:            []string{"1.2.3.4, 198.51.100.99, 10.9.9.9"},
			want:           "198.51.100.99",
		},
		{
			name:           "forwarded hops over several header lines",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			xff:            []string{"1.2.3.4", "198.51.100.99", "10.9.9.9"},
			want:           "198.51.100.99",
		},
		{
			name:           "forwarded chain of trusted hops resolves to the furthest",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			xff:            []string{"10.5.5.5, 10.9.9.9"},
			want:           "10.5.5.5",
		},
		{
			name:           "unparsable hop falls back to the peer",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			xff:            []string{"198.51.100.99, not-an-ip"},
			want:           "10.1.2.3",
		},
		{
			name:           "ipv6 client through a trusted proxy",
			trustedProxies: "10.0.0.0/8",
			remoteAddr:     "10.1.2.3:4321",
			xff:            []string{"[2001:db8::1]"},
			want:           "2001:db8::1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extractor, err := newIPExtractor(tt.trustedProxies)
			if err != nil {
				t.Fatalf("newIPExtractor: %v", err)
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tt.remoteAddr
			for _, hop := range tt.xff {
				req.Header.Add(echo.HeaderXForwardedFor, hop)
			}
			if tt.realIP != "" {
				req.Header.Set(echo.HeaderXRealIP, tt.realIP)
			}
			if got := extractor(req); got != tt.want {
				t.Errorf("extracted IP = %q, want %q", got, tt.want)
			}
		})
	}

	if _, err := newIPExtractor("garbage"); err == nil {
		t.Error("expected error for invalid trusted proxy list")
	}
}

func TestMetricsAuth(t *testing.T) {
	tests := []struct {
		name       string
		authHeader string
		wantStatus int
	}{
		{name: "missing token", wantStatus: http.StatusUnauthorized},
		{name: "wrong scheme", authHeader: "Basic metrics-secret", wantStatus: http.StatusUnauthorized},
		{name: "wrong token", authHeader: "Bearer wrong", wantStatus: http.StatusUnauthorized},
		{name: "valid token", authHeader: "Bearer metrics-secret", wantStatus: http.StatusOK},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := echo.New()
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			if tt.authHeader != "" {
				req.Header.Set(echo.HeaderAuthorization, tt.authHeader)
			}
			rec := httptest.NewRecorder()
			c := e.NewContext(req, rec)

			handler := metricsAuth("metrics-secret")(func(c *echo.Context) error {
				return c.NoContent(http.StatusOK)
			})

			if err := handler(c); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if tt.wantStatus == http.StatusUnauthorized && rec.Header().Get(echo.HeaderWWWAuthenticate) == "" {
				t.Error("missing WWW-Authenticate header")
			}
		})
	}
}

func TestSecurityHeadersKeepEverythingFirstParty(t *testing.T) {
	e := echo.New()
	e.Use(securityHeaders())
	e.GET("/", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	// A zero-knowledge app must not let the browser contact third parties:
	// every source in the policy stays on this origin.
	csp := rec.Header().Get("Content-Security-Policy")
	if csp == "" {
		t.Fatal("Content-Security-Policy header missing")
	}
	for directive := range strings.SplitSeq(csp, ";") {
		fields := strings.Fields(directive)
		if len(fields) == 0 {
			continue
		}
		for _, source := range fields[1:] {
			if strings.Contains(source, "://") || source == "*" || source == "https:" || source == "http:" {
				t.Errorf("CSP allows external source %q in %q", source, strings.TrimSpace(directive))
			}
		}
	}

	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
}

func TestSecurityHeadersLimitCameraToThisOrigin(t *testing.T) {
	e := echo.New()
	e.Use(securityHeaders())
	e.GET("/", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	rec := httptest.NewRecorder()
	e.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	// The QR scanner needs the camera; nothing else on the page or in a frame does.
	want := "camera=(self), microphone=(), geolocation=()"
	if got := rec.Header().Get("Permissions-Policy"); got != want {
		t.Errorf("Permissions-Policy = %q, want %q", got, want)
	}
}

func TestCORSMiddlewareAllowsRangeAPIHeaders(t *testing.T) {
	e := echo.New()
	cors, err := corsMiddleware([]string{"https://app.example"})
	if err != nil {
		t.Fatalf("corsMiddleware: %v", err)
	}
	handler := cors(func(c *echo.Context) error {
		c.Response().Header().Set("Content-Range", "bytes 0-1/10")
		return c.NoContent(http.StatusPartialContent)
	})

	preflight := httptest.NewRequest(http.MethodOptions, "/api/v1/secrets/id/blob", nil)
	preflight.Header.Set(echo.HeaderOrigin, "https://app.example")
	preflight.Header.Set(echo.HeaderAccessControlRequestMethod, http.MethodGet)
	preflight.Header.Set(echo.HeaderAccessControlRequestHeaders, "Authorization, Range, X-Blob-Token, X-Request-ID")
	preflightRec := httptest.NewRecorder()
	if err := handler(e.NewContext(preflight, preflightRec)); err != nil {
		t.Fatalf("preflight: %v", err)
	}

	allowHeaders := preflightRec.Header().Get(echo.HeaderAccessControlAllowHeaders)
	for _, header := range []string{"Authorization", "Range", HeaderBlobToken, echo.HeaderXRequestID} {
		if !headerListContains(allowHeaders, header) {
			t.Fatalf("Allow-Headers %q missing %q", allowHeaders, header)
		}
	}

	uploadPreflight := httptest.NewRequest(http.MethodOptions, "/api/v1/secrets/uploads/id/parts/1", nil)
	uploadPreflight.Header.Set(echo.HeaderOrigin, "https://app.example")
	uploadPreflight.Header.Set(echo.HeaderAccessControlRequestMethod, http.MethodPut)
	uploadPreflight.Header.Set(echo.HeaderAccessControlRequestHeaders, "Authorization, Content-Type, X-Request-ID, X-Part-Offset, X-Part-Size, X-Part-SHA256")
	uploadPreflightRec := httptest.NewRecorder()
	if err := handler(e.NewContext(uploadPreflight, uploadPreflightRec)); err != nil {
		t.Fatalf("upload preflight: %v", err)
	}

	uploadAllowHeaders := uploadPreflightRec.Header().Get(echo.HeaderAccessControlAllowHeaders)
	for _, header := range []string{"Authorization", "Content-Type", echo.HeaderXRequestID, HeaderPartOffset, HeaderPartSize, HeaderPartSHA256} {
		if !headerListContains(uploadAllowHeaders, header) {
			t.Fatalf("Upload Allow-Headers %q missing %q", uploadAllowHeaders, header)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/id/blob", nil)
	req.Header.Set(echo.HeaderOrigin, "https://app.example")
	rec := httptest.NewRecorder()
	if err := handler(e.NewContext(req, rec)); err != nil {
		t.Fatalf("request: %v", err)
	}

	exposeHeaders := rec.Header().Get(echo.HeaderAccessControlExposeHeaders)
	for _, header := range []string{echo.HeaderXRequestID, "Content-Range", "Accept-Ranges", "Content-Length"} {
		if !headerListContains(exposeHeaders, header) {
			t.Fatalf("Expose-Headers %q missing %q", exposeHeaders, header)
		}
	}
}

func headerListContains(list, header string) bool {
	header = strings.ToLower(header)
	for item := range strings.SplitSeq(list, ",") {
		if strings.ToLower(strings.TrimSpace(item)) == header {
			return true
		}
	}
	return false
}

func TestRequestLoggerKeepsErrorLevelForServerFaults(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	e := echo.New()
	e.HTTPErrorHandler = httpErrorHandler
	e.Use(requestLogger())
	e.GET("/ok", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	e.GET("/gone", func(*echo.Context) error {
		return apperrors.GoneError("transfer has ended", map[string]any{"reason": "cancelled"})
	})
	e.GET("/conflict", func(*echo.Context) error { return apperrors.ConflictError("transfer already claimed") })
	e.GET("/broken", func(*echo.Context) error { return apperrors.InternalError("failed", errors.New("db down")) })

	want := map[string]struct {
		level    string
		hasError bool
	}{
		"/ok":       {"INFO", false},
		"/gone":     {"INFO", true},
		"/conflict": {"INFO", true},
		"/broken":   {"ERROR", true},
	}
	for path := range want {
		e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil))
	}

	for line := range strings.SplitSeq(strings.TrimSpace(logs.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		if entry["msg"] != "request" {
			continue
		}
		// These routes have no parameters, so the route is the path.
		route, _ := entry["route"].(string)
		expected, ok := want[route]
		if !ok {
			continue
		}
		_, hasError := entry["error"]
		if entry["level"] != expected.level || hasError != expected.hasError {
			t.Errorf("%s: level %v, error logged %v; want %s, %v", route, entry["level"], hasError, expected.level, expected.hasError)
		}
		delete(want, route)
	}
	if len(want) > 0 {
		t.Errorf("no request log for %v", want)
	}
}

func TestRequestLoggerNamesTheRouteNotThePath(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	e := echo.New()
	e.HTTPErrorHandler = httpErrorHandler
	e.Use(requestLogger())
	e.GET("/api/v1/secrets/:publicID/meta", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	publicID := testPublicID("logged route")

	tests := []struct {
		path  string
		route string
	}{
		{path: "/api/v1/secrets/" + publicID + "/meta", route: "/api/v1/secrets/:publicID/meta"},
		// A path no route matches still names no secret.
		{path: "/api/v1/unknown/" + publicID, route: "/*"},
	}
	for _, tt := range tests {
		logs.Reset()
		e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, tt.path, nil))

		line := strings.TrimSpace(logs.String())
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode log line %q: %v", line, err)
		}
		if entry["route"] != tt.route {
			t.Errorf("%s: route = %v, want %q", tt.path, entry["route"], tt.route)
		}
		if _, ok := entry["path"]; ok {
			t.Errorf("%s: log has a path: %s", tt.path, line)
		}
		// The log must not tell which secret was asked for when.
		if strings.Contains(line, publicID) {
			t.Errorf("%s: log line names the public id: %s", tt.path, line)
		}
	}
}

func TestClientKey(t *testing.T) {
	for ip, want := range map[string]string{
		"198.51.100.7":         "198.51.100.7",
		"::ffff:198.51.100.7":  "198.51.100.7",
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::9": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
	} {
		if got := clientKey(ip); got != want {
			t.Errorf("clientKey(%q) = %q, want %q", ip, got, want)
		}
	}
}

// The rate limits remember a client for a few minutes after its last request,
// and forget it then without waiting for another one.
func TestRateLimitForgetsOnAQuietSite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &forgetfulStore{config: middleware.RateLimiterMemoryStoreConfig{
			Rate: 1.0 / 3600, Burst: 1, ExpiresIn: rateLimitMemory,
		}}
		allow := func() bool {
			ok, err := s.Allow("198.51.100.7")
			if err != nil {
				t.Fatal(err)
			}
			return ok
		}
		remembers := func() bool {
			synctest.Wait()
			s.mu.Lock()
			defer s.mu.Unlock()
			return s.store != nil
		}
		if !allow() || allow() {
			t.Fatal("want one request allowed and the next refused")
		}
		time.Sleep(2 * time.Minute)
		if allow() {
			t.Error("allowed again after two minutes")
		}
		time.Sleep(2 * time.Minute) // four after the first, two after the last
		if !remembers() {
			t.Error("forgot a client two minutes after its last request")
		}
		time.Sleep(time.Minute + time.Second)
		if remembers() {
			t.Error("still remembers a client three minutes after its last request")
		}
		if !allow() {
			t.Error("a forgotten client was refused")
		}
		time.Sleep(rateLimitMemory + time.Second) // the timer ends before the test
	})
}

// IPv6 addresses in one /64 share an allowance; the next /64 has its own.
func TestRateLimitCountsAnIPv6NetworkOnce(t *testing.T) {
	e := echo.NewWithConfig(echo.Config{IPExtractor: echo.ExtractIPDirect()})
	e.Use(rateLimiter(1, time.Minute))
	e.GET("/", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	from := func(addr string) int {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, tc := range []struct {
		addr string
		want int
	}{
		{"[2001:db8::1]:40000", http.StatusOK},
		{"[2001:db8::2]:40001", http.StatusTooManyRequests},
		{"[2001:db8::ffff:1]:40002", http.StatusTooManyRequests},
		{"[2001:db8:0:1::1]:40003", http.StatusOK},
		{"198.51.100.7:40004", http.StatusOK},
		{"198.51.100.8:40005", http.StatusOK},
	} {
		if got := from(tc.addr); got != tc.want {
			t.Errorf("%s: %d, want %d", tc.addr, got, tc.want)
		}
	}
}

// A client's request id goes into every log line of the request, so only a
// short token is kept; anything else is replaced by a generated one.
func TestRequestIDsAreShortTokens(t *testing.T) {
	e := echo.New()
	e.Use(dropUnfitRequestID())
	e.Use(middleware.RequestIDWithConfig(middleware.RequestIDConfig{TargetHeader: echo.HeaderXRequestID}))
	e.GET("/", func(c *echo.Context) error { return c.NoContent(http.StatusOK) })
	idFor := func(sent string) string {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if sent != "" {
			req.Header.Set(echo.HeaderXRequestID, sent)
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		return rec.Header().Get(echo.HeaderXRequestID)
	}
	for _, kept := range []string{"0b7f2c1e-3a4d-4c5b-8e6f-7a8b9c0d1e2f", "req-abc123", strings.Repeat("a", 64)} {
		if got := idFor(kept); got != kept {
			t.Errorf("%q came back as %q", kept, got)
		}
	}
	for _, replaced := range []string{strings.Repeat("a", 65), "two words", "line\nbreak", `{"json":1}`, "ünïcode"} {
		got := idFor(replaced)
		if got == replaced || !requestIDPattern.MatchString(got) {
			t.Errorf("%q came back as %q, want a generated id", replaced, got)
		}
	}
	if got := idFor(""); !requestIDPattern.MatchString(got) {
		t.Errorf("no id sent, got %q", got)
	}
}
