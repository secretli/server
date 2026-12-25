package httpserver

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/secretli/server/internal/platform/config"
)

// fullMockRepo satisfies domain.Repo so the complete route table, including
// multipart uploads and transfers, is registered. The secret and upload mocks
// keep separate rows: these tests drive uploads, not reads of their secrets.
type fullMockRepo struct {
	*mockSecretRepo
	*uploadMockRepo
	*transferMockRepo
}

func newTestApp(t *testing.T, cfg config.Config) *App {
	t.Helper()
	repo := fullMockRepo{mockSecretRepo: newMockRepo(), uploadMockRepo: newUploadMockRepo(), transferMockRepo: newTransferMockRepo()}
	app, err := New(cfg, "test", nil, repo, newUploadMockStore(), nil, prometheus.NewRegistry())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return app
}

func createSessionBody(t *testing.T, label string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"public_id":       testPublicID(label),
		"metadata_token":  testToken(label + " metadata"),
		"blob_token":      testToken(label + " blob"),
		"deletion_token":  testToken(label + " deletion"),
		"encrypted_meta":  testEncryptedMeta(),
		"expiration":      "1d",
		"burn_after_read": false,
		"blob_size":       1024,
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestApp_RejectsInvalidTrustedProxies(t *testing.T) {
	repo := fullMockRepo{mockSecretRepo: newMockRepo(), uploadMockRepo: newUploadMockRepo(), transferMockRepo: newTransferMockRepo()}
	if _, err := New(config.Config{TrustedProxies: "nope"}, "test", nil, repo, newUploadMockStore(), nil, prometheus.NewRegistry()); err == nil {
		t.Fatal("expected error for invalid TRUSTED_PROXIES")
	}
}

func TestApp_SpoofedForwardedForDoesNotBypassRateLimit(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})

	// The upload-session create route allows 10 requests per minute per client.
	var statuses []int
	for i := range 12 {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", bytes.NewReader(createSessionBody(t, fmt.Sprintf("spoof-%d", i))))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		req.RemoteAddr = "203.0.113.7:4321"
		// Rotate the forwarded header on every request as an attacker would.
		req.Header.Set(echo.HeaderXForwardedFor, fmt.Sprintf("198.51.100.%d", i+1))
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		statuses = append(statuses, rec.Code)
	}

	for i, code := range statuses[:10] {
		if code != http.StatusCreated {
			t.Fatalf("request %d: status = %d, want %d", i, code, http.StatusCreated)
		}
	}
	for i, code := range statuses[10:] {
		if code != http.StatusTooManyRequests {
			t.Fatalf("request %d: status = %d, want %d (rate limit bypassed via X-Forwarded-For)", i+10, code, http.StatusTooManyRequests)
		}
	}
}

func TestApp_RateLimitMultiplierRaisesTheLimits(t *testing.T) {
	createSessions := func(app *App, client string, n int) (created, limited int) {
		for i := range n {
			req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", bytes.NewReader(createSessionBody(t, fmt.Sprintf("%s-%d", client, i))))
			req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
			req.RemoteAddr = client + ":4321"
			rec := httptest.NewRecorder()
			app.echo.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusCreated:
				created++
			case http.StatusTooManyRequests:
				limited++
			default:
				t.Fatalf("status = %d", rec.Code)
			}
		}
		return created, limited
	}

	// The real limit: 10 new secrets a minute.
	if created, limited := createSessions(newTestApp(t, config.Config{MaxFileSize: 1 << 20, RateLimitMultiplier: 1}), "203.0.113.10", 11); created != 10 || limited != 1 {
		t.Errorf("multiplier 1: %d created, %d limited; want 10 and 1", created, limited)
	}
	// Raised three times for a test environment.
	if created, limited := createSessions(newTestApp(t, config.Config{MaxFileSize: 1 << 20, RateLimitMultiplier: 3}), "203.0.113.11", 31); created != 30 || limited != 1 {
		t.Errorf("multiplier 3: %d created, %d limited; want 30 and 1", created, limited)
	}
}

func TestApp_TrustedProxyKeysRateLimitOnForwardedClient(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20, TrustedProxies: "10.0.0.0/8"})

	send := func(label, client string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", bytes.NewReader(createSessionBody(t, label)))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		req.RemoteAddr = "10.1.2.3:4321" // the trusted proxy
		req.Header.Set(echo.HeaderXForwardedFor, client)
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		return rec.Code
	}

	for i := range 10 {
		if code := send(fmt.Sprintf("client-a-%d", i), "198.51.100.1"); code != http.StatusCreated {
			t.Fatalf("client A request %d: status = %d, want %d", i, code, http.StatusCreated)
		}
	}
	if code := send("client-a-over", "198.51.100.1"); code != http.StatusTooManyRequests {
		t.Fatalf("client A over limit: status = %d, want %d", code, http.StatusTooManyRequests)
	}
	// A different client behind the same proxy has its own bucket.
	if code := send("client-b", "198.51.100.2"); code != http.StatusCreated {
		t.Fatalf("client B: status = %d, want %d", code, http.StatusCreated)
	}
}

func TestApp_SessionOperationsDoNotSpendTheCreateBudget(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})

	// Ten sessions exhaust the create budget.
	sessions := make([]struct{ id, token string }, 0, 10)
	for i := range 10 {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", bytes.NewReader(createSessionBody(t, fmt.Sprintf("budget-%d", i))))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create %d: status = %d, want %d", i, rec.Code, http.StatusCreated)
		}
		var body struct {
			SessionID   string `json:"session_id"`
			UploadToken string `json:"upload_token"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode create %d: %v", i, err)
		}
		sessions = append(sessions, struct{ id, token string }{body.SessionID, body.UploadToken})
	}

	// Each of those sessions can still be aborted: that route has its own budget.
	for i, session := range sessions {
		req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/uploads/"+session.id, nil)
		req.Header.Set(echo.HeaderAuthorization, "Bearer "+session.token)
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		if rec.Code != http.StatusNoContent {
			t.Fatalf("abort %d: status = %d, want %d", i, rec.Code, http.StatusNoContent)
		}
	}
}

func TestApp_RejectsOversizedJSONBody(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 30})

	huge := `{"encrypted_meta":"` + strings.Repeat("A", 256*1024) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", strings.NewReader(huge))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	app.echo.ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestVersionRouteServesTheVersionPassedToNew(t *testing.T) {
	app := newTestApp(t, config.Config{})
	rec := httptest.NewRecorder()

	app.echo.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/version", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if body := strings.TrimSpace(rec.Body.String()); body != `{"version":"test"}` {
		t.Errorf("body = %s, want the version passed to New", body)
	}
}

func TestApp_UntrustedPeerBehindConfiguredProxiesCannotSpoofItsWayPastTheLimit(t *testing.T) {
	// Production trusts the gateway pods only; a peer outside that range
	// keys on its own address whatever it claims.
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20, TrustedProxies: "10.42.0.0/16"})

	var statuses []int
	for i := range 11 {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", bytes.NewReader(createSessionBody(t, fmt.Sprintf("untrusted-%d", i))))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		req.RemoteAddr = "203.0.113.7:4321"
		req.Header.Set(echo.HeaderXForwardedFor, fmt.Sprintf("198.51.100.%d, 10.42.0.%d", i+1, i+1))
		req.Header.Set(echo.HeaderXRealIP, fmt.Sprintf("198.51.100.%d", i+101))
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		statuses = append(statuses, rec.Code)
	}

	for i, code := range statuses[:10] {
		if code != http.StatusCreated {
			t.Fatalf("request %d: status = %d, want %d", i, code, http.StatusCreated)
		}
	}
	if statuses[10] != http.StatusTooManyRequests {
		t.Fatalf("request 10: status = %d, want %d (rate limit bypassed via forwarding headers)", statuses[10], http.StatusTooManyRequests)
	}
}

func TestApp_RateLimitedResponsesKeepTheirHeaders(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})

	send := func(i int) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", bytes.NewReader(createSessionBody(t, fmt.Sprintf("headers-%d", i))))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		return rec
	}

	for i := range 11 {
		rec := send(i)
		want := http.StatusCreated
		if i == 10 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("request %d: status = %d, want %d", i, rec.Code, want)
		}
		// The API does not announce its limits or the remaining budget.
		for _, header := range []string{"X-RateLimit-Limit", "X-RateLimit-Remaining"} {
			if got := rec.Header().Get(header); got != "" {
				t.Errorf("request %d: %s = %q, want none", i, header, got)
			}
		}
		if i == 10 {
			if got := rec.Header().Get("Retry-After"); got != "60" {
				t.Errorf("Retry-After = %q, want 60", got)
			}
			if body := strings.TrimSpace(rec.Body.String()); body != `{"error":"rate limit exceeded","code":"rate_limited"}` {
				t.Errorf("body = %s", body)
			}
		} else if got := rec.Header().Get("Retry-After"); got != "" {
			t.Errorf("request %d: Retry-After = %q, want none", i, got)
		}
	}
}

func TestApp_SmallRequestBodyLimitIs64000Bytes(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 30})

	send := func(size int) int {
		// Not JSON a handler accepts; only whether the limit lets it through
		// matters.
		req := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/claim", strings.NewReader(strings.Repeat(" ", size)))
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		return rec.Code
	}

	if code := send(64_000); code == http.StatusRequestEntityTooLarge {
		t.Errorf("64000 bytes: status = %d, want it past the limit", code)
	}
	if code := send(64_001); code != http.StatusRequestEntityTooLarge {
		t.Errorf("64001 bytes: status = %d, want %d", code, http.StatusRequestEntityTooLarge)
	}

	// In chunks, a body doesn't say how long it is.
	chunked := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/claim", strings.NewReader(`"`+strings.Repeat("x", 64_000)+`"`))
	chunked.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	chunked.ContentLength = -1
	rec := httptest.NewRecorder()
	app.echo.ServeHTTP(rec, chunked)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("64002 bytes in chunks: status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestApp_EchoErrorsKeepTheirStatusAndShape(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})

	tests := []struct {
		name   string
		method string
		path   string
		status int
		body   string
	}{
		{"unknown route", http.MethodGet, "/api/v1/unknown", http.StatusNotFound, `{"error":"Not Found","code":"not_found"}`},
		{"unknown route under a group", http.MethodGet, "/api/v1/secrets/" + testPublicID("echo errors") + "/unknown", http.StatusNotFound, `{"error":"Not Found","code":"not_found"}`},
		{"wrong method", http.MethodPost, "/api/v1/version", http.StatusMethodNotAllowed, `{"error":"Method Not Allowed","code":"method_not_allowed"}`},
		{"wrong method under a group", http.MethodPut, "/api/v1/secrets/" + testPublicID("echo errors"), http.StatusMethodNotAllowed, `{"error":"Method Not Allowed","code":"method_not_allowed"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			app.echo.ServeHTTP(rec, httptest.NewRequest(tt.method, tt.path, nil))
			if rec.Code != tt.status {
				t.Fatalf("status = %d, want %d", rec.Code, tt.status)
			}
			if body := strings.TrimSpace(rec.Body.String()); body != tt.body {
				t.Errorf("body = %s, want %s", body, tt.body)
			}
		})
	}
}

// requestMetrics returns how many requests the metrics count, by method, route
// and status code, and how many they take to be in flight.
func requestMetrics(t *testing.T, app *App) (counts map[string]float64, inFlight float64) {
	t.Helper()
	families, err := app.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	counts = map[string]float64{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			switch family.GetName() {
			case "secretli_http_in_flight_requests":
				inFlight = metric.GetGauge().GetValue()
			case "secretli_http_requests_total":
				labels := map[string]string{}
				for _, label := range metric.GetLabel() {
					labels[label.GetName()] = label.GetValue()
				}
				counts[labels["method"]+" "+labels["route"]+" "+labels["status_code"]] = metric.GetCounter().GetValue()
			}
		}
	}
	return counts, inFlight
}

func TestApp_HTTPMetricsLabelRouteAndStatus(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})
	publicID := testPublicID("metrics")

	requests := []*http.Request{
		httptest.NewRequest(http.MethodGet, "/api/v1/version", nil),
		// A handler's error, written by the error handler.
		httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/meta", nil),
		// Echo's own errors.
		httptest.NewRequest(http.MethodGet, "/api/v1/unknown/"+publicID, nil),
		httptest.NewRequest(http.MethodPost, "/api/v1/version", nil),
		// Methods the client made up.
		httptest.NewRequest("BREW", "/api/v1/version", nil),
		httptest.NewRequest("WHEN", "/api/v1/version", nil),
	}
	oversized := httptest.NewRequest(http.MethodPost, "/api/v1/transfers/claim", strings.NewReader(strings.Repeat(" ", 64_001)))
	oversized.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	requests = append(requests, oversized)
	for _, req := range requests {
		app.echo.ServeHTTP(httptest.NewRecorder(), req)
	}

	got, _ := requestMetrics(t, app)
	want := map[string]float64{
		"GET /api/v1/version 200":                1,
		"GET /api/v1/secrets/:publicID/meta 400": 1,
		"GET /* 404":                             1,
		"POST /api/v1/version 405":               1,
		"other /api/v1/version 405":              2,
		"POST /api/v1/transfers/claim 413":       1,
	}
	for key, count := range want {
		if got[key] != count {
			t.Errorf("%s: count = %v, want %v (all: %v)", key, got[key], count, got)
		}
	}
	for key := range got {
		if strings.Contains(key, publicID) {
			t.Errorf("metric labels name the public id: %s", key)
		}
	}
}

func TestApp_RejectsInvalidAllowedOrigins(t *testing.T) {
	repo := fullMockRepo{mockSecretRepo: newMockRepo(), uploadMockRepo: newUploadMockRepo(), transferMockRepo: newTransferMockRepo()}
	if _, err := New(config.Config{AllowedOrigins: "https://secretli.app/"}, "test", nil, repo, newUploadMockStore(), nil, prometheus.NewRegistry()); err == nil {
		t.Fatal("expected error for an allowed origin with a path")
	}
	if _, err := New(config.Config{AllowedOrigins: "https://secretli.app, http://localhost:5173"}, "test", nil, repo, newUploadMockStore(), nil, prometheus.NewRegistry()); err != nil {
		t.Fatalf("valid origins: %v", err)
	}
}

func TestApp_PanicIsAnInternalServerError(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	app := newTestApp(t, config.Config{})
	app.echo.GET("/panic", func(*echo.Context) error { panic("boom") })

	rec := httptest.NewRecorder()
	app.echo.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panic", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if body := strings.TrimSpace(rec.Body.String()); body != `{"error":"internal server error","code":"internal"}` {
		t.Errorf("body = %s", body)
	}
	if !strings.Contains(logs.String(), "boom") {
		t.Errorf("panic not logged: %s", logs.String())
	}
	// It is a request like any other, or the alert on server errors stays silent.
	if !strings.Contains(logs.String(), `"msg":"request","method":"GET","route":"/panic","status":500`) {
		t.Errorf("request not logged: %s", logs.String())
	}
	counts, inFlight := requestMetrics(t, app)
	if counts["GET /panic 500"] != 1 || inFlight != 0 {
		t.Errorf("counted %v, %v still in flight; want one 500 and none", counts, inFlight)
	}
}

// Only a route's own requests may use up its rate limit.
func TestApp_UnknownPathsLeaveTheRateLimitsAlone(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})
	send := func(method, path string) int {
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec.Code
	}

	secret := "/api/v1/secrets/" + testPublicID("unknown paths")
	for range 100 {
		send(http.MethodGet, secret+"/unknown")
	}
	if code := send(http.MethodDelete, secret); code == http.StatusTooManyRequests {
		t.Error("requests for paths that don't exist used up the deletes")
	}
}

func TestApp_ValidationNamesTheFieldsAsTheClientDoes(t *testing.T) {
	app := newTestApp(t, config.Config{MaxFileSize: 1 << 20})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/uploads", strings.NewReader(`{}`))
	req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	rec := httptest.NewRecorder()
	app.echo.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"public_id is required"`) {
		t.Errorf("%d %s; want a 400 that says public_id is required", rec.Code, rec.Body.String())
	}
}
