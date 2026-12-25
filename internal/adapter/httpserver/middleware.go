package httpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"

	"github.com/secretli/server/internal/adapter/metrics"
	"github.com/secretli/server/internal/platform/correlation"
	"github.com/secretli/server/internal/platform/crypto"
	apperrors "github.com/secretli/server/internal/platform/errors"
)

func httpErrorHandler(c *echo.Context, err error) {
	if resp, unwrapErr := echo.UnwrapResponse(c.Response()); unwrapErr == nil && resp.Committed {
		return
	}

	// A client that leaves cancels its request, and with it the query or the
	// wait that the handler was in. Nobody reads this answer; its status keeps
	// the request out of the server's errors, and out of the alert on them.
	if errors.Is(err, context.Canceled) && c.Request().Context().Err() != nil {
		_ = c.NoContent(middleware.StatusCodeContextCanceled)
		return
	}

	// Errors raised by Echo itself (body limit, router, method not allowed)
	// carry their own status; do not collapse them into 500s. Echo's
	// predefined errors are not *echo.HTTPError, so ask for the status. The
	// handlers' own errors are left to the branch below.
	if _, isAppErr := errors.AsType[*apperrors.Error](err); !isAppErr {
		if status := echo.StatusCode(err); status != 0 {
			message := http.StatusText(status)
			if status >= http.StatusInternalServerError {
				slog.ErrorContext(c.Request().Context(), "unhandled http error", "status", status, "error", err)
				message = "internal server error"
			} else if httpErr, ok := errors.AsType[*echo.HTTPError](err); ok && httpErr.Message != "" {
				message = httpErr.Message
			}
			_ = c.JSON(status, apperrors.ErrorResponse{Error: message, Code: codeOfStatus(status)})
			return
		}
	}

	appErr := apperrors.AsAppError(err)

	if appErr.Type == apperrors.Internal {
		slog.ErrorContext(c.Request().Context(), appErr.Message, "error", appErr.Cause)
	}

	_ = c.JSON(appErr.HTTPStatus(), appErr.ToResponse())
}

// codeOfStatus is the code of an error Echo raised itself.
func codeOfStatus(status int) apperrors.Code {
	switch status {
	case http.StatusForbidden:
		return apperrors.CodeForbidden
	case http.StatusNotFound:
		return apperrors.CodeNotFound
	case http.StatusMethodNotAllowed:
		return apperrors.CodeMethodNotAllowed
	case http.StatusRequestEntityTooLarge:
		return apperrors.CodeBodyTooLarge
	case http.StatusServiceUnavailable:
		return apperrors.CodeUnavailable
	}
	if status >= http.StatusInternalServerError {
		return apperrors.CodeInternal
	}
	return apperrors.CodeBadRequest
}

func parseOrigins(origins string) []string {
	if origins == "" {
		return nil
	}

	var result []string
	for o := range strings.SplitSeq(origins, ",") {
		o = strings.TrimSpace(o)
		if o != "" {
			result = append(result, o)
		}
	}

	return result
}

// requestIDPattern is what a client's X-Request-ID may be: a UUID, as the
// CLI and Envoy send, or another short token.
var requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// dropUnfitRequestID removes a client's X-Request-ID that isn't a short
// token, so that the RequestID middleware after it makes one up. The id
// goes into every log line of the request; a client could otherwise make
// those lines as long as it likes, or write into them what it likes.
func dropUnfitRequestID() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			header := c.Request().Header
			if id := header.Get(echo.HeaderXRequestID); id != "" && !requestIDPattern.MatchString(id) {
				header.Del(echo.HeaderXRequestID)
			}
			return next(c)
		}
	}
}

func correlationMiddleware() echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			id := c.Response().Header().Get(echo.HeaderXRequestID)
			if id != "" {
				ctx := correlation.WithRequestID(c.Request().Context(), id)
				c.SetRequest(c.Request().WithContext(ctx))
			}
			return next(c)
		}
	}
}

// requestLogger logs one line per request. It names the route, not the
// path: a path holds the secret's public id, and the log should not tell
// which secret was asked for when.
func requestLogger() echo.MiddlewareFunc {
	return middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogMethod:   true,
		LogStatus:   true,
		LogLatency:  true,
		HandleError: true,
		LogValuesFunc: func(c *echo.Context, v middleware.RequestLoggerValues) error {
			route := c.Path()
			if route == "" {
				route = "/*"
			}
			attrs := []any{
				"method", metrics.Method(v.Method),
				"route", route,
				"status", v.Status,
				"duration_ms", v.Latency.Milliseconds(),
			}
			if v.Error != nil {
				attrs = append(attrs, "error", v.Error)
			}
			slog.Log(c.Request().Context(), requestLogLevel(v.Status), "request", attrs...)
			return nil
		},
	})
}

// requestLogLevel keeps ERROR for server faults. A 4xx is a client mistake or
// an expected outcome, such as a transfer the other side ended or a claim
// already taken, so it is logged at INFO together with its error.
func requestLogLevel(status int) slog.Level {
	if status >= http.StatusInternalServerError {
		return slog.LevelError
	}
	return slog.LevelInfo
}

// permissionsPolicy lets the QR scanner use the camera on this origin only and
// turns off the other powerful features Secretli never needs.
const permissionsPolicy = "camera=(self), microphone=(), geolocation=()"

func securityHeaders() echo.MiddlewareFunc {
	secure := middleware.SecureWithConfig(middleware.SecureConfig{
		XSSProtection:         "",
		ContentTypeNosniff:    "nosniff",
		XFrameOptions:         "DENY",
		ContentSecurityPolicy: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:",
		ReferrerPolicy:        "no-referrer",
	})

	// Echo's SecureConfig has no Permissions-Policy field.
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		handler := secure(next)
		return func(c *echo.Context) error {
			c.Response().Header().Set("Permissions-Policy", permissionsPolicy)
			return handler(c)
		}
	}
}

// corsMiddleware fails for an origin that is not a bare scheme://host[:port];
// Echo v5 checks them when the middleware is built.
func corsMiddleware(origins []string) (echo.MiddlewareFunc, error) {
	return middleware.CORSConfig{
		AllowOrigins:     origins,
		AllowMethods:     []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions},
		AllowHeaders:     []string{"Content-Type", echo.HeaderAuthorization, echo.HeaderXRequestID, "Range", HeaderMetadataToken, HeaderBlobToken, HeaderDeletionToken, HeaderSessionToken, HeaderPartOffset, HeaderPartSize, HeaderPartSHA256},
		ExposeHeaders:    []string{echo.HeaderXRequestID, "Accept-Ranges", "Content-Range", "Content-Length", HeaderSessionExpiresAt},
		AllowCredentials: true,
		MaxAge:           86400,
	}.ToMiddleware()
}

func metricsAuth(token string) echo.MiddlewareFunc {
	const prefix = "Bearer "

	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c *echo.Context) error {
			auth := c.Request().Header.Get(echo.HeaderAuthorization)
			if !strings.HasPrefix(auth, prefix) || !crypto.TokensEqual(strings.TrimPrefix(auth, prefix), token) {
				c.Response().Header().Set(echo.HeaderWWWAuthenticate, `Bearer realm="metrics"`)
				return c.NoContent(http.StatusUnauthorized)
			}
			return next(c)
		}
	}
}

// newIPExtractor returns the client IP resolver used by the rate limiters.
// With no trusted proxies the TCP peer address is used and forwarding headers
// are ignored, so clients cannot spoof their identity. When proxy CIDRs are
// configured, X-Forwarded-For is walked from the right, skipping trusted hops.
func newIPExtractor(trustedProxies string) (echo.IPExtractor, error) {
	ranges, err := parseTrustedProxies(trustedProxies)
	if err != nil {
		return nil, err
	}
	if len(ranges) == 0 {
		return echo.ExtractIPDirect(), nil
	}
	options := make([]echo.TrustOption, 0, len(ranges)+3)
	options = append(options, echo.TrustLoopback(false), echo.TrustLinkLocal(false), echo.TrustPrivateNet(false))
	for _, r := range ranges {
		options = append(options, echo.TrustIPRange(r))
	}
	return echo.ExtractIPFromXFFHeader(options...), nil
}

func parseTrustedProxies(value string) ([]*net.IPNet, error) {
	var ranges []*net.IPNet
	for entry := range strings.SplitSeq(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if ip := net.ParseIP(entry); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				entry = fmt.Sprintf("%s/%d", ip, bits)
			}
		}
		_, ipNet, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: %w", entry, err)
		}
		ranges = append(ranges, ipNet)
	}
	return ranges, nil
}

// limited allows limit requests per window from each client, raised by
// RATE_LIMIT_MULTIPLIER in test environments. An unset multiplier is 1.
func (a *App) limited(limit int, window time.Duration) echo.MiddlewareFunc {
	return rateLimiter(limit*max(a.cfg.RateLimitMultiplier, 1), window)
}

// rateLimitMemory is how long the rate limits remember a client that sends
// nothing more.
const rateLimitMemory = 3 * time.Minute

// forgetfulStore is Echo's memory store, dropped as a whole once nobody has
// asked for rateLimitMemory. Echo's forgets old clients only while it handles
// another request, so on a quiet site it would keep the last ones' addresses
// for as long as nobody comes.
//
// It has only Allow. Echo's store also offers AllowContext, which the
// middleware prefers and which adds X-RateLimit-Limit and
// X-RateLimit-Remaining to every limited response; the API has never sent
// those.
type forgetfulStore struct {
	config middleware.RateLimiterMemoryStoreConfig

	mu    sync.Mutex
	store middleware.RateLimiterStore // nil while there is nothing to remember
	last  time.Time
}

func (s *forgetfulStore) Allow(identifier string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.store == nil {
		s.store = middleware.NewRateLimiterMemoryStoreWithConfig(s.config)
		time.AfterFunc(s.config.ExpiresIn, s.forget)
	}
	s.last = time.Now()
	return s.store.Allow(identifier)
}

// forget drops the store if it has been quiet for long enough, and otherwise
// looks again when it could be.
func (s *forgetfulStore) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if left := s.config.ExpiresIn - time.Since(s.last); left > 0 {
		time.AfterFunc(left, s.forget)
		return
	}
	s.store = nil
}

func rateLimiter(limit int, window time.Duration) echo.MiddlewareFunc {
	return middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		Store: &forgetfulStore{config: middleware.RateLimiterMemoryStoreConfig{
			Rate:      float64(limit) / window.Seconds(),
			Burst:     limit,
			ExpiresIn: rateLimitMemory,
		}},
		IdentifierExtractor: func(c *echo.Context) (string, error) {
			return clientKey(c.RealIP()), nil
		},
		DenyHandler: func(c *echo.Context, identifier string, err error) error {
			c.Response().Header().Set("Retry-After", "60")
			return c.JSON(http.StatusTooManyRequests, apperrors.ErrorResponse{Error: "rate limit exceeded", Code: apperrors.CodeRateLimited})
		},
	})
}

// clientKey is who a request counts against, for the rate limits and the
// upload budget: its address, and of an IPv6 address the /64 it is in. A
// device's IPv6 address changes within its /64 (privacy extensions), and
// each new one would start with a full allowance. An IPv4 address is the
// key as it is.
func clientKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}
