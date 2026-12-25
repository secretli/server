package httpserver

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/labstack/echo/v5"

	"github.com/secretli/server/internal/domain"
	"github.com/secretli/server/internal/platform/crypto"
	apperrors "github.com/secretli/server/internal/platform/errors"
)

const (
	// Header names, not credentials.
	HeaderMetadataToken = "X-Metadata-Token" //nolint:gosec // a header name, not a credential
	HeaderBlobToken     = "X-Blob-Token"     //nolint:gosec // a header name, not a credential
	HeaderDeletionToken = "X-Deletion-Token" //nolint:gosec // a header name, not a credential
	HeaderSessionToken  = "X-Session-Token"  //nolint:gosec // a header name, not a credential

	// HeaderSessionExpiresAt tells with every range when the session ends
	// unless it reads on.
	HeaderSessionExpiresAt = "X-Session-Expires-At"

	// retrievalSessionTTL is how long a session stays open after its last
	// sign of life: its start, a range request, or a range still being read.
	retrievalSessionTTL = 15 * time.Minute
	// retrievalSessionRenewal is how often a range that takes long keeps its
	// session open while bytes flow. A range may take longer than a session
	// lasts, up to the gateway's 30 minutes, and the next one needs it.
	retrievalSessionRenewal = 5 * time.Minute
	// objectCheckTimeout bounds the storage check before a one-time secret
	// closes, which runs while the secret's row is locked.
	objectCheckTimeout = 10 * time.Second
	// maxRangeBytes caps a single range request. The client coalesces at most
	// 64 MiB of plaintext per request; without a cap one session could pull
	// the full blob hundreds of times per minute.
	maxRangeBytes = 128 * 1024 * 1024
)

// SecretHandler serves everything a client does with an existing secret:
// metadata, retrieval sessions, range reads and deletion. Secrets are created
// through UploadHandler's multipart upload sessions.
type SecretHandler struct {
	repo      domain.SecretRepo
	fileStore domain.FileStore
	// renewEvery is retrievalSessionRenewal; tests shorten it.
	renewEvery time.Duration
}

func NewSecretHandler(repo domain.SecretRepo, fileStore domain.FileStore) *SecretHandler {
	return &SecretHandler{repo: repo, fileStore: fileStore, renewEvery: retrievalSessionRenewal}
}

func (h *SecretHandler) StartRetrievalSession(c *echo.Context) error {
	publicID := c.Param("publicID")
	if publicID == "" {
		return apperrors.BadRequestError("missing public_id")
	}
	if !domain.ValidPublicID(publicID) {
		return apperrors.BadRequestError("malformed public_id")
	}

	token := c.Request().Header.Get(HeaderBlobToken)
	if token == "" {
		return apperrors.BadRequestError("missing " + HeaderBlobToken + " header")
	}
	if !domain.ValidToken(token) {
		return apperrors.BadRequestError("malformed " + HeaderBlobToken + " header")
	}

	// The owner link carries the deletion token too. With it, the owner
	// opening their own secret is told apart from a recipient getting it.
	var deletionTokenHash string
	if deletionToken := c.Request().Header.Get(HeaderDeletionToken); deletionToken != "" {
		if !domain.ValidToken(deletionToken) {
			return apperrors.BadRequestError("malformed " + HeaderDeletionToken + " header")
		}
		deletionTokenHash = crypto.TokenHash(deletionToken)
	}

	sessionToken, err := retrievalSessionToken(c.Request().Header.Get(HeaderSessionToken))
	if err != nil {
		return err
	}
	now := time.Now()

	session, err := h.repo.StartRetrievalSession(
		c.Request().Context(),
		publicID,
		crypto.TokenHash(token),
		deletionTokenHash,
		crypto.TokenHash(sessionToken),
		now.Add(retrievalSessionTTL),
		now,
		h.checkObject(c.Request().Context()),
	)
	if errors.Is(err, domain.ErrNotFound) {
		return apperrors.NotFoundError("secret not found").WithCode(apperrors.CodeSecretNotFound)
	}
	if errors.Is(err, domain.ErrConflict) {
		return apperrors.ConflictError("session token already used; choose another").WithCode(apperrors.CodeSessionTokenTaken)
	}
	// How many more wrong passwords the secret takes before it is deleted,
	// so that a client can say so.
	if wrong, ok := errors.AsType[*domain.WrongBlobTokenError](err); ok {
		return &apperrors.Error{
			Type:    apperrors.Forbidden,
			Code:    apperrors.CodeWrongBlobToken,
			Message: "invalid blob token",
			Context: map[string]any{"attempts_left": wrong.AttemptsLeft},
		}
	}
	if errors.Is(err, domain.ErrForbidden) {
		return apperrors.ForbiddenError("invalid blob token").WithCode(apperrors.CodeWrongBlobToken)
	}
	if err != nil {
		return storageFailed(c, "failed to start retrieval session", err)
	}

	return c.JSON(http.StatusCreated, map[string]any{
		"session_token":   sessionToken,
		"blob_size":       session.Secret.BlobSize,
		"expires_at":      session.ExpiresAt.UTC().Format(time.RFC3339),
		"burn_after_read": session.Secret.BurnAfterRead,
	})
}

func (h *SecretHandler) RetrieveSecretRange(c *echo.Context) error {
	publicID := c.Param("publicID")
	if publicID == "" {
		return apperrors.BadRequestError("missing public_id")
	}
	if !domain.ValidPublicID(publicID) {
		return apperrors.BadRequestError("malformed public_id")
	}

	sessionToken, err := bearerToken(c.Request().Header.Get("Authorization"))
	if err != nil {
		return apperrors.BadRequestError(err.Error())
	}
	if !domain.ValidToken(sessionToken) {
		return apperrors.BadRequestError("malformed Authorization header")
	}

	sessionTokenHash := crypto.TokenHash(sessionToken)
	session, err := h.useSession(c.Request().Context(), publicID, sessionTokenHash)
	if errors.Is(err, domain.ErrForbidden) {
		return apperrors.ForbiddenError("invalid retrieval session").WithCode(apperrors.CodeSessionEnded)
	}
	if err != nil {
		return apperrors.InternalError("failed to validate retrieval session", err)
	}
	secret := session.Secret

	start, end, err := parseBoundedRange(c.Request().Header.Get("Range"), secret.BlobSize)
	if errors.Is(err, errRangeOutOfBounds) {
		c.Response().Header().Set("Content-Range", fmt.Sprintf("bytes */%d", secret.BlobSize))
		return c.NoContent(http.StatusRequestedRangeNotSatisfiable)
	}
	if err != nil {
		return apperrors.BadRequestError(err.Error())
	}

	ctx := c.Request().Context()
	obj, err := h.fileStore.GetRange(ctx, secret.StorageKey, start, end)
	if err != nil {
		return storageFailed(c, "failed to get blob range from S3", err)
	}
	defer func() { _ = obj.Close() }()

	contentLength := end - start + 1
	resp := c.Response()
	resp.Header().Set("Accept-Ranges", "bytes")
	resp.Header().Set("Content-Type", "application/octet-stream")
	resp.Header().Set("Content-Length", strconv.FormatInt(contentLength, 10))
	resp.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, secret.BlobSize))
	resp.Header().Set(HeaderSessionExpiresAt, session.ExpiresAt.UTC().Format(time.RFC3339))
	resp.WriteHeader(http.StatusPartialContent)

	body := &renewingReader{Reader: obj, every: h.renewEvery, last: time.Now(), renew: func() {
		if _, err := h.useSession(ctx, publicID, sessionTokenHash); err != nil && ctx.Err() == nil {
			slog.WarnContext(ctx, "failed to keep a retrieval session open", "error", err)
		}
	}}
	if _, err := io.Copy(resp, body); err != nil {
		// A client that stops its download cancels the request; then the
		// request log's line, which has the error, is enough. Otherwise it was
		// storage that broke off.
		if ctx.Err() == nil {
			slog.ErrorContext(ctx, "failed to stream blob range to client", "error", err)
		}
		return err
	}

	return nil
}

func (h *SecretHandler) SecretMetadata(c *echo.Context) error {
	secret, err := h.authenticateMetadata(c)
	if err != nil {
		return err
	}

	return c.JSON(http.StatusOK, domain.SecretMetadataResponse{
		EncryptedMeta: secret.EncryptedMeta,
		BlobSize:      secret.BlobSize,
		BurnAfterRead: secret.BurnAfterRead,
		ExpiresAt:     secret.ExpiresAt.UTC().Format(time.RFC3339),
		CreatedAt:     secret.CreatedAt.UTC().Format(time.RFC3339),
		Opened:        secret.Opened,
	})
}

func (h *SecretHandler) DeleteSecret(c *echo.Context) error {
	secret, err := h.authenticateMetadata(c)
	if err != nil {
		return err
	}

	r := c.Request()
	ctx := r.Context()

	deletionToken := r.Header.Get(HeaderDeletionToken)
	if deletionToken == "" {
		return apperrors.BadRequestError("missing " + HeaderDeletionToken + " header")
	}
	if !domain.ValidToken(deletionToken) {
		return apperrors.BadRequestError("malformed " + HeaderDeletionToken + " header")
	}

	if !crypto.TokensEqual(crypto.TokenHash(deletionToken), secret.DeletionTokenHash) {
		return apperrors.ForbiddenError("invalid deletion token").WithCode(apperrors.CodeWrongDeletionToken)
	}

	// Deleting removes the secret at once and dooms its object: from now on
	// nothing reads it, its link gets 404 like any other, and the cleanup
	// removes the object within a cycle. If the secret expired or was opened
	// since it was read above, it is over either way.
	if err := h.repo.Delete(ctx, secret.PublicID, time.Now()); err != nil && !errors.Is(err, domain.ErrNotFound) {
		return apperrors.InternalError("failed to delete secret", err)
	}

	return c.NoContent(http.StatusNoContent)
}

func (h *SecretHandler) authenticateMetadata(c *echo.Context) (*domain.Secret, error) {
	publicID := c.Param("publicID")
	if publicID == "" {
		return nil, apperrors.BadRequestError("missing public_id")
	}
	if !domain.ValidPublicID(publicID) {
		return nil, apperrors.BadRequestError("malformed public_id")
	}

	r := c.Request()
	token := r.Header.Get(HeaderMetadataToken)
	if token == "" {
		return nil, apperrors.BadRequestError("missing " + HeaderMetadataToken + " header")
	}
	if !domain.ValidToken(token) {
		return nil, apperrors.BadRequestError("malformed " + HeaderMetadataToken + " header")
	}
	tokenHash := crypto.TokenHash(token)
	now := time.Now()

	secret, err := h.repo.GetSecret(r.Context(), publicID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, apperrors.NotFoundError("secret not found").WithCode(apperrors.CodeSecretNotFound)
	}
	if err != nil {
		return nil, apperrors.InternalError("failed to get secret", err)
	}

	// An upload under way, a secret past its expiry, or an opened one-time
	// secret whose last download is still running: there is nothing to tell,
	// the same as for a secret that was deleted or never existed.
	if !secret.Readable(now) {
		return nil, apperrors.NotFoundError("secret not found").WithCode(apperrors.CodeSecretNotFound)
	}
	if !crypto.TokensEqual(tokenHash, secret.MetadataTokenHash) {
		return nil, apperrors.ForbiddenError("invalid token").WithCode(apperrors.CodeWrongMetadataToken)
	}
	return secret, nil
}

var expirationDurations = map[string]time.Duration{
	"5m":  5 * time.Minute,
	"10m": 10 * time.Minute,
	"15m": 15 * time.Minute,
	"1h":  1 * time.Hour,
	"4h":  4 * time.Hour,
	"12h": 12 * time.Hour,
	"1d":  24 * time.Hour,
	"3d":  72 * time.Hour,
	"7d":  168 * time.Hour,
}

func parseExpiration(s string) (time.Duration, error) {
	d, ok := expirationDurations[s]
	if !ok {
		return 0, errors.New("invalid expiration: must be one of 5m, 10m, 15m, 1h, 4h, 12h, 1d, 3d, 7d")
	}
	return d, nil
}

// useSession finds a running session and keeps it open for another
// retrievalSessionTTL.
func (h *SecretHandler) useSession(ctx context.Context, publicID, sessionTokenHash string) (*domain.RetrievalSession, error) {
	now := time.Now()
	return h.repo.UseRetrievalSession(ctx, publicID, sessionTokenHash, now.Add(retrievalSessionTTL), now)
}

// renewingReader calls renew while it is read from, at most once per every.
type renewingReader struct {
	io.Reader
	every time.Duration
	last  time.Time
	renew func()
}

func (r *renewingReader) Read(p []byte) (int, error) {
	if now := time.Now(); now.Sub(r.last) >= r.every {
		r.last = now
		r.renew()
	}
	return r.Reader.Read(p)
}

// retrievalSessionToken is the token of the session to start: the one the
// client chose, so that it can repeat the request after losing the answer,
// or a new one.
func retrievalSessionToken(chosen string) (string, error) {
	if chosen != "" {
		if !domain.ValidToken(chosen) {
			return "", apperrors.BadRequestError("malformed " + HeaderSessionToken + " header")
		}
		return chosen, nil
	}
	token, err := newRetrievalSessionToken()
	if err != nil {
		return "", apperrors.InternalError("failed to create retrieval session", err)
	}
	return token, nil
}

func newRetrievalSessionToken() (string, error) {
	token := make([]byte, 32)
	if _, err := cryptorand.Read(token); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(token), nil
}

func bearerToken(header string) (string, error) {
	if header == "" {
		return "", errors.New("missing Authorization header")
	}
	prefix, token, ok := strings.Cut(header, " ")
	if !ok || prefix != "Bearer" || token == "" || strings.Contains(token, " ") {
		return "", errors.New("malformed Authorization header")
	}
	return token, nil
}

var errRangeOutOfBounds = errors.New("range out of bounds")

func parseBoundedRange(header string, size int64) (int64, int64, error) {
	if header == "" {
		return 0, 0, errors.New("missing Range header")
	}
	unit, span, ok := strings.Cut(header, "=")
	if !ok || unit != "bytes" || strings.Contains(span, ",") {
		return 0, 0, errors.New("malformed Range header")
	}
	startText, endText, ok := strings.Cut(span, "-")
	if !ok || startText == "" || endText == "" {
		return 0, 0, errors.New("malformed Range header")
	}
	start, err := strconv.ParseInt(startText, 10, 64)
	if err != nil || start < 0 {
		return 0, 0, errors.New("malformed Range header")
	}
	end, err := strconv.ParseInt(endText, 10, 64)
	if err != nil || end < start {
		return 0, 0, errors.New("malformed Range header")
	}
	if size <= 0 || start >= size || end >= size {
		return 0, 0, errRangeOutOfBounds
	}
	if end-start+1 > maxRangeBytes {
		return 0, 0, errRangeOutOfBounds
	}
	return start, end, nil
}

// checkObject checks that storage holds an object, within objectCheckTimeout.
func (h *SecretHandler) checkObject(ctx context.Context) func(storageKey string) error {
	return func(storageKey string) error {
		ctx, cancel := context.WithTimeout(ctx, objectCheckTimeout)
		defer cancel()
		return h.fileStore.Head(ctx, storageKey)
	}
}
