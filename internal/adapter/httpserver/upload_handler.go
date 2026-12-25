package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strconv"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/labstack/echo/v5"

	"github.com/secretli/server/internal/adapter/metrics"
	"github.com/secretli/server/internal/domain"
	tokencrypto "github.com/secretli/server/internal/platform/crypto"
	apperrors "github.com/secretli/server/internal/platform/errors"
)

const (
	HeaderPartOffset = "X-Part-Offset"
	HeaderPartSize   = "X-Part-Size"
	HeaderPartSHA256 = "X-Part-SHA256"

	uploadSessionTTL = 24 * time.Hour
	// multipartUploadPartSize is the part_size every upload session states.
	// Part n starts at (n-1) times it and is exactly that long, but for the
	// last part, which holds what is left (FORMAT.md section 9).
	multipartUploadPartSize = 32 * 1024 * 1024
	s3MinimumPartSize       = 5 * 1024 * 1024

	// completesAtOnce is how many completes one instance runs at once.
	// Each holds a database connection, and a row lock, while storage
	// assembles the object, which takes as long as storage takes; the pool
	// has max(4, CPUs) connections. Bounded, slow storage slows completes,
	// not every request that needs the database.
	completesAtOnce = 2
	// completeWait is how long a complete waits for its turn before it is
	// told to come back; clients retry a 503 after Retry-After, and a
	// complete is safe to repeat.
	completeWait           = 10 * time.Second
	maxMultipartPartNumber = 10000

	// finishTimeout bounds what is finished whether or not its client waits
	// for the answer. Storage's three attempts of ten seconds fit well inside
	// it, and what the database does around them.
	finishTimeout = 2 * time.Minute

	// storageFullRetryAfter is the Retry-After, in seconds, when storage is
	// at its cap.
	storageFullRetryAfter = "600"
)

type UploadHandler struct {
	repo        domain.UploadRepo
	fileStore   domain.MultipartFileStore
	maxFileSize int64
	// partSize is multipartUploadPartSize; tests use smaller parts.
	partSize int64
	// budget limits the bytes one address may declare for new uploads; nil
	// allows everything.
	budget *uploadBudget
	// slots bounds the part bodies spooled at once; nil bounds nothing.
	slots    *partSlots
	metrics  *metrics.SecretMetrics
	validate *validator.Validate
	// completes holds a token for each complete under way, and a complete
	// waits completeWait for one; tests wait less.
	completes    chan struct{}
	completeWait time.Duration
}

type createUploadSessionRequest struct {
	PublicID      string `json:"public_id" validate:"required,public_id"`
	MetadataToken string `json:"metadata_token" validate:"required,secret_token"`
	BlobToken     string `json:"blob_token" validate:"required,secret_token"`
	DeletionToken string `json:"deletion_token" validate:"required,secret_token"`
	EncryptedMeta string `json:"encrypted_meta" validate:"required,encrypted_meta"`
	Expiration    string `json:"expiration" validate:"required,expiration"`
	BurnAfterRead bool   `json:"burn_after_read"`
	BlobSize      int64  `json:"blob_size"`
}

func NewUploadHandler(repo domain.UploadRepo, fileStore domain.MultipartFileStore, maxFileSize int64, m *metrics.SecretMetrics) *UploadHandler {
	return &UploadHandler{
		repo:         repo,
		fileStore:    fileStore,
		maxFileSize:  maxFileSize,
		partSize:     multipartUploadPartSize,
		metrics:      m,
		validate:     newValidator(),
		completes:    make(chan struct{}, completesAtOnce),
		completeWait: completeWait,
	}
}

func (h *UploadHandler) CreateUploadSession(c *echo.Context) error {
	var req createUploadSessionRequest
	if err := c.Bind(&req); err != nil {
		return apperrors.BadRequestError("invalid request body")
	}
	if details := h.validateRequest(&req); details != nil {
		return validationError(details)
	}
	if req.BlobSize <= 0 {
		return apperrors.BadRequestError("blob_size must be positive")
	}
	if req.BlobSize > h.maxFileSize {
		return apperrors.BadRequestError("file exceeds maximum size limit").WithCode(apperrors.CodeFileTooLarge)
	}

	duration, err := parseExpiration(req.Expiration)
	if err != nil {
		return apperrors.BadRequestError(err.Error())
	}

	// The declared size comes out of this address's budget before anything
	// is filed, and goes back unless the session is created.
	release, wait, ok := h.budget.reserve(clientKey(c.RealIP()), req.BlobSize)
	if !ok {
		c.Response().Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds(wait)))
		return c.JSON(http.StatusTooManyRequests, apperrors.ErrorResponse{
			Error: "too much uploaded from this address for now; try again later",
			Code:  apperrors.CodeUploadBudgetSpent,
		})
	}
	created := false
	defer func() {
		if !created {
			release()
		}
	}()

	sessionID, err := newRetrievalSessionToken()
	if err != nil {
		return apperrors.InternalError("failed to create upload session", err)
	}
	uploadToken, err := newRetrievalSessionToken()
	if err != nil {
		return apperrors.InternalError("failed to create upload session", err)
	}

	ctx := c.Request().Context()
	now := time.Now()
	storageKey := domain.UploadStorageKey(sessionID)
	// Until the upload completes, the secret's expiry is the one it would get
	// if it completed now; completing sets it for good.
	_, expiresAt := domain.SecretTimes(now, duration)
	secret := &domain.Secret{
		PublicID:          req.PublicID,
		State:             domain.SecretUploading,
		StorageKey:        storageKey,
		MetadataTokenHash: tokencrypto.TokenHash(req.MetadataToken),
		BlobTokenHash:     tokencrypto.TokenHash(req.BlobToken),
		DeletionTokenHash: tokencrypto.TokenHash(req.DeletionToken),
		EncryptedMeta:     req.EncryptedMeta,
		BlobSize:          req.BlobSize,
		BurnAfterRead:     req.BurnAfterRead,
		ExpiresAt:         expiresAt,
	}
	upload := &domain.Upload{
		SessionID:       sessionID,
		PublicID:        req.PublicID,
		UploadTokenHash: tokencrypto.TokenHash(uploadToken),
		State:           domain.UploadUploading,
		ExpiresAt:       domain.KeptTime(now.Add(uploadSessionTTL)),
		Lifetime:        duration,
		StorageKey:      storageKey,
		BlobSize:        req.BlobSize,
		SecretExpiresAt: secret.ExpiresAt,
	}

	// The secret, the upload and its object are on file before anything
	// reaches storage: a taken public id is refused first, and nothing written
	// can be lost track of. A client that leaves doesn't stop this: a commit
	// that is broken off may have happened all the same.
	filing, cancel := finishing(ctx)
	defer cancel()
	if err := h.repo.StartUpload(filing, secret, upload); err != nil {
		if errors.Is(err, domain.ErrDuplicate) {
			return apperrors.ConflictError("secret with this public_id already exists").WithCode(apperrors.CodePublicIDTaken)
		}
		if errors.Is(err, domain.ErrStorageFull) {
			// Room comes back as secrets expire; clients cap how long they
			// wait before retrying.
			c.Response().Header().Set("Retry-After", storageFullRetryAfter)
			return apperrors.UnavailableError("the server has no room for more secrets right now; try again later").WithCode(apperrors.CodeStorageFull)
		}
		return apperrors.InternalError("failed to create upload session", err)
	}

	uploadID, err := h.fileStore.CreateMultipartUpload(ctx, storageKey)
	if err != nil {
		h.abandon(ctx, sessionID)
		return storageFailed(c, "failed to create multipart upload", err)
	}
	if err := h.repo.RecordS3UploadID(ctx, storageKey, uploadID); err != nil {
		// The cleanup finds the multipart upload by its key.
		h.abandon(ctx, sessionID)
		return apperrors.InternalError("failed to create upload session", err)
	}
	upload.S3UploadID = uploadID

	created = true
	return c.JSON(http.StatusCreated, uploadSessionResponse(upload, uploadToken, h.partSize))
}

func (h *UploadHandler) UploadPart(c *echo.Context) error {
	// Until the body is read, the answer closes the connection: the client
	// may still be sending, and on a kept connection the rest of its body
	// would be taken for the next request.
	c.Response().Header().Set("Connection", "close")

	upload, parts, _, err := h.authenticateUploadSession(c)
	if err != nil {
		return err
	}
	if err := validatePendingUpload(upload); err != nil {
		return err
	}

	partNumber, err := parsePartNumber(c.Param("partNumber"))
	if err != nil {
		return apperrors.BadRequestError(err.Error())
	}
	offset, err := parseInt64Header(c.Request(), HeaderPartOffset)
	if err != nil {
		return apperrors.BadRequestError(err.Error())
	}
	size, err := parseInt64Header(c.Request(), HeaderPartSize)
	if err != nil {
		return apperrors.BadRequestError(err.Error())
	}
	if size <= 0 {
		return apperrors.BadRequestError("invalid " + HeaderPartSize + " header")
	}
	if err := validatePartPlacement(h.partSize, upload.BlobSize, partNumber, offset, size); err != nil {
		return apperrors.BadRequestError(err.Error())
	}
	if c.Request().ContentLength >= 0 && c.Request().ContentLength != size {
		return apperrors.BadRequestError("request body size does not match " + HeaderPartSize)
	}
	partSHA256 := c.Request().Header.Get(HeaderPartSHA256)
	if !isSHA256Hex(partSHA256) {
		return apperrors.BadRequestError("invalid " + HeaderPartSHA256 + " header")
	}

	for _, existing := range parts {
		if existing.PartNumber != partNumber {
			continue
		}
		// A part sent again, after a lost answer say: the answer doesn't
		// need the body, but read it to the end, so that the client gets
		// the answer rather than a reset connection.
		drainPart(c, size)
		if existing.Offset == offset && existing.Size == size && existing.SHA256 == partSHA256 {
			return c.JSON(http.StatusOK, uploadPartResponse(existing))
		}
		return apperrors.ConflictError("part already uploaded with different content").WithCode(apperrors.CodePartDiffers)
	}

	if h.slots != nil {
		release, ok := h.slots.acquire(c, clientKey(c.RealIP()))
		if !ok {
			return nil
		}
		defer release()
	}
	setPartBodyDeadline(c)
	partFile, cleanup, err := spoolValidatedPart(c, size, partSHA256)
	if err != nil {
		return err
	}
	defer cleanup()
	c.Response().Header().Del("Connection")

	etag, err := h.fileStore.UploadPart(
		c.Request().Context(),
		upload.StorageKey,
		upload.S3UploadID,
		partNumber,
		partFile,
		size,
	)
	if err != nil {
		return storageFailed(c, "failed to upload part to S3", err)
	}

	recorded, err := h.repo.RecordUploadPart(c.Request().Context(), &domain.UploadPart{
		SessionID:  upload.SessionID,
		PartNumber: partNumber,
		Offset:     offset,
		Size:       size,
		SHA256:     partSHA256,
		ETag:       etag,
	})
	if errors.Is(err, domain.ErrConflict) {
		return apperrors.ConflictError("part already uploaded with different content").WithCode(apperrors.CodePartDiffers)
	}
	if err != nil {
		return apperrors.InternalError("failed to record uploaded part", err)
	}

	return c.JSON(http.StatusOK, uploadPartResponse(*recorded))
}

func (h *UploadHandler) CompleteUploadSession(c *echo.Context) error {
	upload, _, _, err := h.authenticateUploadSession(c)
	if err != nil {
		return err
	}

	ctx := c.Request().Context()
	waiting, cancel := context.WithTimeout(ctx, h.completeWait)
	select {
	case h.completes <- struct{}{}:
		cancel()
		defer func() { <-h.completes }()
	case <-waiting.Done():
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		c.Response().Header().Set("Retry-After", "5")
		return c.JSON(http.StatusServiceUnavailable, apperrors.ErrorResponse{
			Error: "the server is busy completing other uploads; try again shortly",
			Code:  apperrors.CodeServerBusy,
		})
	}
	// The client may leave from here on; its upload is completed all the same.
	// If leaving stopped it once storage had assembled the object, a repeated
	// complete would name a multipart upload that is gone, and storage may
	// refuse that: the whole upload would be lost.
	ctx, cancel = finishing(ctx)
	defer cancel()
	// stored records that storage assembled the object, so a later failure
	// leaves an object that no live secret references.
	stored := false
	completed, err := h.repo.CompleteUpload(ctx, upload.SessionID, time.Now(), func(locked *domain.Upload, parts []domain.UploadPart) error {
		// The session's own expiry bounds an upload. The secret's provisional
		// expiry does not: completing gives the secret its lifetime from now.
		if time.Now().After(locked.ExpiresAt) {
			return apperrors.ConflictError("upload session has expired").WithCode(apperrors.CodeUploadOver)
		}
		completedParts, err := validateUploadParts(locked, parts)
		if err != nil {
			return apperrors.BadRequestError(err.Error())
		}
		if err := h.fileStore.CompleteMultipartUpload(ctx, locked.StorageKey, locked.S3UploadID, completedParts); err != nil {
			return err
		}
		stored = true
		return nil
	})
	if err != nil {
		return h.completeUploadFailed(c, upload, stored, err)
	}

	// A repeated complete finds the upload already completed and answers the
	// same way without creating anything.
	if stored {
		h.metrics.SecretsCreated.Inc()
	}
	// The expiry completing gave the secret, or for a repeat the one it got
	// then. Only a repeat long after the secret expired finds it gone.
	if completed.SecretExpiresAt.IsZero() {
		return apperrors.ConflictError("upload session already completed").WithCode(apperrors.CodeUploadOver)
	}

	return c.JSON(http.StatusCreated, map[string]string{
		"expires_at": completed.SecretExpiresAt.UTC().Format(time.RFC3339),
	})
}

func (h *UploadHandler) completeUploadFailed(c *echo.Context, upload *domain.Upload, stored bool, err error) error {
	ctx := c.Request().Context()
	if stored {
		// Storage assembled the object, but the secret did not go live.
		h.abandon(ctx, upload.SessionID)
		return apperrors.InternalError("failed to create secret", err)
	}

	switch {
	case errors.Is(err, domain.ErrNotFound):
		return apperrors.NotFoundError("upload session not found").WithCode(apperrors.CodeUploadNotFound)
	case errors.Is(err, domain.ErrConflict):
		return apperrors.ConflictError("upload session is not pending").WithCode(apperrors.CodeUploadOver)
	case errors.Is(err, domain.ErrInvalidParts):
		// Recorded parts no longer match storage (for example a concurrent
		// re-upload of the same part number with different content). Forget
		// them so the client can upload the parts again.
		if clearErr := h.repo.ClearUploadParts(ctx, upload.SessionID); clearErr != nil {
			return apperrors.InternalError("failed to reset upload parts", clearErr)
		}
		return apperrors.ConflictError("uploaded parts were rejected by storage; upload the parts again").WithCode(apperrors.CodePartsRejected)
	case errors.Is(err, domain.ErrUploadNotFound):
		h.abandon(ctx, upload.SessionID)
		return apperrors.ConflictError("upload session is no longer valid; start a new upload").WithCode(apperrors.CodeUploadOver)
	}
	if appErr, ok := errors.AsType[*apperrors.Error](err); ok {
		return appErr
	}
	return storageFailed(c, "failed to complete multipart upload", err)
}

// finishing returns a context for work that a client must not stop by leaving.
// It has the request's values, such as the id in the log, but not its end.
func finishing(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
}

// abandon ends an upload that can no longer become a secret. Its object is
// doomed with it, and the cleanup removes whatever storage holds under its
// key. If this fails too (the database is down, say), the upload's expiry
// does the same; if a concurrent request completed the upload meanwhile, the
// object belongs to that secret and stays.
//
// It is done also for a client that left, which may be why the upload failed.
// The upload would otherwise hold its declared size against the storage cap
// until it counts as idle, while the client has its budget back: by leaving
// again and again, one address could fill the storage.
func (h *UploadHandler) abandon(ctx context.Context, sessionID string) {
	ctx, cancel := finishing(ctx)
	defer cancel()
	if err := h.repo.AbortUpload(ctx, sessionID, time.Now()); err != nil && !errors.Is(err, domain.ErrConflict) {
		slog.ErrorContext(ctx, "failed to abandon upload", "error", err)
	}
}

func (h *UploadHandler) AbortUploadSession(c *echo.Context) error {
	upload, _, _, err := h.authenticateUploadSession(c)
	if err != nil {
		return err
	}
	// The multipart upload and anything stored go with the object, which the
	// cleanup removes within a cycle.
	err = h.repo.AbortUpload(c.Request().Context(), upload.SessionID, time.Now())
	if errors.Is(err, domain.ErrConflict) {
		return apperrors.ConflictError("upload session already completed").WithCode(apperrors.CodeUploadOver)
	}
	if errors.Is(err, domain.ErrNotFound) {
		return apperrors.NotFoundError("upload session not found").WithCode(apperrors.CodeUploadNotFound)
	}
	if err != nil {
		return apperrors.InternalError("failed to abort upload session", err)
	}
	return c.NoContent(http.StatusNoContent)
}

func (h *UploadHandler) authenticateUploadSession(c *echo.Context) (*domain.Upload, []domain.UploadPart, string, error) {
	sessionID := c.Param("sessionID")
	if sessionID == "" {
		return nil, nil, "", apperrors.BadRequestError("missing session_id")
	}
	if !domain.ValidToken(sessionID) {
		return nil, nil, "", apperrors.BadRequestError("malformed session_id")
	}

	uploadToken, err := bearerToken(c.Request().Header.Get("Authorization"))
	if err != nil {
		return nil, nil, "", apperrors.BadRequestError(err.Error())
	}
	if !domain.ValidToken(uploadToken) {
		return nil, nil, "", apperrors.BadRequestError("malformed Authorization header")
	}

	upload, parts, err := h.repo.GetUpload(c.Request().Context(), sessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, "", apperrors.NotFoundError("upload session not found").WithCode(apperrors.CodeUploadNotFound)
	}
	if err != nil {
		return nil, nil, "", apperrors.InternalError("failed to get upload session", err)
	}
	if !tokencrypto.TokensEqual(tokencrypto.TokenHash(uploadToken), upload.UploadTokenHash) {
		return nil, nil, "", apperrors.ForbiddenError("invalid upload token").WithCode(apperrors.CodeWrongUploadToken)
	}
	return upload, parts, uploadToken, nil
}

func (h *UploadHandler) validateRequest(v any) []string {
	err := h.validate.Struct(v)
	if err == nil {
		return nil
	}
	errs, ok := errors.AsType[validator.ValidationErrors](err)
	if !ok {
		return []string{"unknown validation error"}
	}
	details := make([]string, len(errs))
	for i, fe := range errs {
		details[i] = fieldErrorMessage(fe)
	}
	return details
}

func uploadSessionResponse(upload *domain.Upload, uploadToken string, partSize int64) map[string]any {
	return map[string]any{
		"session_id":        upload.SessionID,
		"public_id":         upload.PublicID,
		"part_size":         partSize,
		"blob_size":         upload.BlobSize,
		"expires_at":        upload.SecretExpiresAt.UTC().Format(time.RFC3339),
		"upload_expires_at": upload.ExpiresAt.UTC().Format(time.RFC3339),
		"state":             domain.UploadStatePending,
		"upload_token":      uploadToken,
	}
}

func uploadPartResponse(part domain.UploadPart) map[string]any {
	return map[string]any{
		"part_number": part.PartNumber,
		"offset":      part.Offset,
		"size":        part.Size,
		"sha256":      part.SHA256,
		"etag":        part.ETag,
	}
}

func validatePendingUpload(upload *domain.Upload) error {
	// Without a recorded multipart upload the start failed half-way.
	if upload.State != domain.UploadUploading || upload.S3UploadID == "" {
		return apperrors.ConflictError("upload session is not pending").WithCode(apperrors.CodeUploadOver)
	}
	if time.Now().After(upload.ExpiresAt) {
		return apperrors.ConflictError("upload session has expired").WithCode(apperrors.CodeUploadOver)
	}
	return nil
}

func validateUploadParts(upload *domain.Upload, parts []domain.UploadPart) ([]domain.CompletedPart, error) {
	if len(parts) == 0 {
		return nil, errors.New("upload session has no parts")
	}
	sort.Slice(parts, func(i, j int) bool {
		return parts[i].PartNumber < parts[j].PartNumber
	})

	completed := make([]domain.CompletedPart, 0, len(parts))
	var expectedOffset int64
	for i, part := range parts {
		expectedPartNumber := i + 1
		if part.PartNumber != expectedPartNumber {
			return nil, fmt.Errorf("missing upload part %d", expectedPartNumber)
		}
		if part.Offset != expectedOffset {
			return nil, fmt.Errorf("upload part %d has invalid offset", part.PartNumber)
		}
		if i < len(parts)-1 && part.Size < s3MinimumPartSize {
			return nil, fmt.Errorf("upload part %d is below minimum size", part.PartNumber)
		}
		expectedOffset += part.Size
		if expectedOffset > upload.BlobSize {
			return nil, errors.New("uploaded parts exceed expected size")
		}
		completed = append(completed, domain.CompletedPart{
			PartNumber: part.PartNumber,
			ETag:       part.ETag,
		})
	}
	if expectedOffset != upload.BlobSize {
		return nil, errors.New("upload is missing parts")
	}
	return completed, nil
}

// validatePartPlacement accepts a part only where it belongs: part n starts
// at (n-1)*partSize and is exactly partSize long, but for the last part,
// which holds the rest of the declared size. Every part number then has one
// valid offset and size, and there are at most ceil(blobSize/partSize) of
// them, so a session can never put more than its declared size into storage
// (a part sent again replaces the one before). Both clients cut their parts
// this way (FORMAT.md section 9).
func validatePartPlacement(partSize, blobSize int64, partNumber int, offset, size int64) error {
	if blobSize <= 0 || partSize <= 0 {
		return errors.New("upload session has no size")
	}
	parts := (blobSize + partSize - 1) / partSize
	if partNumber < 1 || int64(partNumber) > parts {
		return errors.New("part number exceeds the number of parts for the declared blob size")
	}
	wantOffset := int64(partNumber-1) * partSize
	if offset != wantOffset {
		return fmt.Errorf("invalid %s header: part %d starts at %d", HeaderPartOffset, partNumber, wantOffset)
	}
	if wantSize := min(partSize, blobSize-wantOffset); size != wantSize {
		return fmt.Errorf("invalid %s header: part %d is %d bytes", HeaderPartSize, partNumber, wantSize)
	}
	return nil
}

func parsePartNumber(value string) (int, error) {
	partNumber, err := strconv.Atoi(value)
	if err != nil || partNumber <= 0 || partNumber > maxMultipartPartNumber {
		return 0, errors.New("invalid part number")
	}
	return partNumber, nil
}

func parseInt64Header(r *http.Request, header string) (int64, error) {
	value := r.Header.Get(header)
	if value == "" {
		return 0, errors.New("missing " + header + " header")
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil || parsed < 0 {
		return 0, errors.New("invalid " + header + " header")
	}
	return parsed, nil
}

func spoolValidatedPart(c *echo.Context, expectedSize int64, expectedSHA256 string) (*os.File, func(), error) {
	partFile, err := os.CreateTemp("", "secretli-upload-part-*")
	if err != nil {
		return nil, nil, apperrors.InternalError("failed to create temporary upload part", err)
	}
	cleanup := func() {
		_ = partFile.Close()
		_ = os.Remove(partFile.Name())
	}

	body := http.MaxBytesReader(c.Response(), c.Request().Body, expectedSize+1)
	hasher := sha256.New()
	written, err := io.Copy(partFile, io.TeeReader(body, hasher))
	if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
		cleanup()
		return nil, nil, apperrors.BadRequestError("part exceeds declared size")
	}
	if err != nil {
		cleanup()
		return nil, nil, apperrors.BadRequestError("failed to read part body")
	}
	if written > expectedSize {
		cleanup()
		return nil, nil, apperrors.BadRequestError("part exceeds declared size")
	}
	if written != expectedSize {
		cleanup()
		return nil, nil, apperrors.BadRequestError("request body size does not match " + HeaderPartSize)
	}
	if got := hex.EncodeToString(hasher.Sum(nil)); got != expectedSHA256 {
		cleanup()
		return nil, nil, apperrors.BadRequestError("part SHA-256 mismatch")
	}
	if _, err := partFile.Seek(0, io.SeekStart); err != nil {
		cleanup()
		return nil, nil, apperrors.InternalError("failed to prepare upload part", err)
	}
	return partFile, cleanup, nil
}

// setPartBodyDeadline gives the part's body partBodyTimeout to arrive from
// now, rather than the server's read timeout for every request.
func setPartBodyDeadline(c *echo.Context) {
	_ = http.NewResponseController(c.Response()).SetReadDeadline(time.Now().Add(partBodyTimeout))
}

// drainPart reads and drops a part's body of size bytes. When it was all
// there, the connection can stay open.
func drainPart(c *echo.Context, size int64) {
	setPartBodyDeadline(c)
	n, err := io.Copy(io.Discard, io.LimitReader(c.Request().Body, size+1))
	if err == nil && n == size {
		c.Response().Header().Del("Connection")
	}
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, r := range value {
		if r >= '0' && r <= '9' {
			continue
		}
		if r >= 'a' && r <= 'f' {
			continue
		}
		return false
	}
	return true
}
