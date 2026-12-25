package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/secretli/server/internal/adapter/metrics"
	"github.com/secretli/server/internal/domain"
	tokencrypto "github.com/secretli/server/internal/platform/crypto"
)

func testMetrics() *metrics.SecretMetrics {
	return metrics.NewSecretMetrics(prometheus.NewRegistry())
}

func newEchoContext(req *http.Request, rec *httptest.ResponseRecorder) *echo.Context {
	e := echo.New()
	e.HTTPErrorHandler = httpErrorHandler
	return e.NewContext(req, rec)
}

func callHandler(c *echo.Context, handler echo.HandlerFunc) {
	if err := handler(c); err != nil {
		c.Echo().HTTPErrorHandler(c, err)
	}
}

// mockSecretRepo implements domain.SecretRepo the way the database does: a
// secret's row stays in whatever state until the cleanup takes it.
type mockSecretRepo struct {
	mu       sync.Mutex
	secrets  map[string]*domain.Secret
	sessions map[string]mockRetrievalSession
	// doomed lists the objects of the secrets Delete removed.
	doomed    []string
	deleteErr error
	// wrongBlobTokens counts the wrong blob tokens tried on each secret.
	wrongBlobTokens map[string]int
	// uses counts the calls of UseRetrievalSession.
	uses int
}

type mockRetrievalSession struct {
	publicID  string
	expiresAt time.Time
}

func newMockRepo() *mockSecretRepo {
	return &mockSecretRepo{
		secrets:         make(map[string]*domain.Secret),
		sessions:        make(map[string]mockRetrievalSession),
		wrongBlobTokens: make(map[string]int),
	}
}

func (m *mockSecretRepo) GetSecret(_ context.Context, publicID string) (*domain.Secret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.secrets[publicID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	secret := *s
	return &secret, nil
}

func (m *mockSecretRepo) StartRetrievalSession(_ context.Context, publicID, blobTokenHash, deletionTokenHash, sessionTokenHash string, openUntil, now time.Time, checkObject func(storageKey string) error) (*domain.RetrievalSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	// The same session again opens nothing.
	if session, err := m.useSession(publicID, sessionTokenHash, openUntil, now); err == nil {
		return session, nil
	}
	s, ok := m.secrets[publicID]
	if !ok || !s.Readable(now) {
		return nil, domain.ErrNotFound
	}
	if !tokencrypto.TokensEqual(blobTokenHash, s.BlobTokenHash) {
		// The last wrong blob token deletes the secret, as Delete does.
		m.wrongBlobTokens[publicID]++
		left := max(0, domain.MaxWrongBlobTokens-m.wrongBlobTokens[publicID])
		if left == 0 {
			m.doomed = append(m.doomed, s.StorageKey)
			delete(m.secrets, publicID)
			for token, session := range m.sessions {
				if session.publicID == publicID {
					delete(m.sessions, token)
				}
			}
		}
		return nil, &domain.WrongBlobTokenError{AttemptsLeft: left}
	}
	if _, taken := m.sessions[sessionTokenHash]; taken {
		return nil, domain.ErrConflict
	}
	byOwner := deletionTokenHash != "" && tokencrypto.TokensEqual(deletionTokenHash, s.DeletionTokenHash)
	// Like the database, the caller gets the secret as it was read, with the
	// new state set.
	read := *s
	switch {
	case s.BurnAfterRead:
		if err := checkObject(s.StorageKey); err != nil {
			return nil, err
		}
		// A one-time secret closes whoever opens it: it keeps only its
		// object, for the download that opened it.
		s.State = domain.SecretClosing
		s.CreatedAt = nil
		s.MetadataTokenHash = ""
		s.EncryptedMeta = ""
		s.BlobTokenHash = ""
		s.DeletionTokenHash = ""
		read.State = s.State
	case !byOwner && !s.Opened:
		s.Opened = true
		read.Opened = true
	}
	expiresAt := earlier(openUntil, s.ExpiresAt)
	m.sessions[sessionTokenHash] = mockRetrievalSession{publicID: publicID, expiresAt: expiresAt}
	return &domain.RetrievalSession{Secret: &read, ExpiresAt: expiresAt}, nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func (m *mockSecretRepo) UseRetrievalSession(_ context.Context, publicID, sessionTokenHash string, openUntil, now time.Time) (*domain.RetrievalSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.uses++
	return m.useSession(publicID, sessionTokenHash, openUntil, now)
}

func (m *mockSecretRepo) useSession(publicID, sessionTokenHash string, openUntil, now time.Time) (*domain.RetrievalSession, error) {
	session, ok := m.sessions[sessionTokenHash]
	if !ok || session.publicID != publicID || !session.expiresAt.After(now) {
		return nil, domain.ErrForbidden
	}
	// Not the state: the session that opened a one-time secret still reads
	// it. Deleting the secret, which dooms its object, ends a download.
	s, ok := m.secrets[publicID]
	if !ok || !s.ExpiresAt.After(now) {
		return nil, domain.ErrForbidden
	}
	session.expiresAt = earlier(openUntil, s.ExpiresAt)
	m.sessions[sessionTokenHash] = session
	secret := *s
	return &domain.RetrievalSession{Secret: &secret, ExpiresAt: session.expiresAt}, nil
}

func (m *mockSecretRepo) Delete(_ context.Context, publicID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.deleteErr != nil {
		return m.deleteErr
	}
	s, ok := m.secrets[publicID]
	if !ok || !s.Readable(now) {
		return domain.ErrNotFound
	}
	// The row goes, and its sessions with it.
	m.doomed = append(m.doomed, s.StorageKey)
	delete(m.secrets, publicID)
	for token, session := range m.sessions {
		if session.publicID == publicID {
			delete(m.sessions, token)
		}
	}
	return nil
}

// mockFileStore implements domain.FileStore for testing
type mockFileStore struct {
	objects   map[string][]byte
	headErr   error
	getErr    error
	deleteErr error
}

func newMockFileStore() *mockFileStore {
	return &mockFileStore{objects: make(map[string][]byte)}
}

func (m *mockFileStore) GetRange(_ context.Context, key string, start, end int64) (io.ReadCloser, error) {
	if m.getErr != nil {
		return nil, m.getErr
	}
	data, ok := m.objects[key]
	if !ok {
		return nil, fmt.Errorf("object %q not found", key)
	}
	if start < 0 || end < start || end >= int64(len(data)) {
		return nil, fmt.Errorf("range %d-%d out of bounds", start, end)
	}
	return io.NopCloser(bytes.NewReader(data[start : end+1])), nil
}

func (m *mockFileStore) Head(_ context.Context, key string) error {
	if m.headErr != nil {
		return m.headErr
	}
	if _, ok := m.objects[key]; !ok {
		return fmt.Errorf("object %q not found", key)
	}
	return nil
}

func (m *mockFileStore) Delete(_ context.Context, key string) error {
	if m.deleteErr != nil {
		return m.deleteErr
	}
	delete(m.objects, key)
	return nil
}

// --- Helpers ---

func startTestRetrievalSession(t *testing.T, h *SecretHandler, publicID, blobToken string) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, blobToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.StartRetrievalSession)

	if rec.Code != http.StatusCreated {
		t.Fatalf("start retrieval session status = %d, want %d. body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		SessionToken string `json:"session_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode retrieval session: %v", err)
	}
	return body.SessionToken
}

func testPublicID(label string) string {
	sum := sha256.Sum256([]byte("public_id:" + label))
	return base64.RawURLEncoding.EncodeToString(sum[:16])
}

func testToken(label string) string {
	sum := sha256.Sum256([]byte("token:" + label))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func testStorageKey(publicID string) string {
	return domain.UploadStorageKey(testToken("upload " + publicID))
}

func testEncryptedMeta() string {
	nonce := base64.RawURLEncoding.EncodeToString([]byte("123456789012123456789012"))
	ciphertext := base64.RawURLEncoding.EncodeToString([]byte("ciphertext"))
	return "v2$" + nonce + "$" + ciphertext
}

func seedSecret(repo *mockSecretRepo, fs *mockFileStore, publicID, token, deletionToken string, burnAfterRead bool) {
	seedSecretWithTokens(repo, fs, publicID, token, token, deletionToken, burnAfterRead)
}

func seedSecretWithTokens(repo *mockSecretRepo, fs *mockFileStore, publicID, metadataToken, blobToken, deletionToken string, burnAfterRead bool) {
	blobData := []byte("encryptedcontent-fixture-data")
	createdAt := time.Now().Add(-time.Minute)
	secret := &domain.Secret{
		PublicID:          publicID,
		State:             domain.SecretLive,
		CreatedAt:         &createdAt,
		MetadataTokenHash: tokencrypto.TokenHash(metadataToken),
		BlobTokenHash:     tokencrypto.TokenHash(blobToken),
		DeletionTokenHash: tokencrypto.TokenHash(deletionToken),
		EncryptedMeta:     testEncryptedMeta(),
		BlobSize:          int64(len(blobData)),
		BurnAfterRead:     burnAfterRead,
		ExpiresAt:         time.Now().Add(time.Hour),
		StorageKey:        testStorageKey(publicID),
	}
	fs.objects[secret.StorageKey] = blobData
	repo.secrets[publicID] = secret
}

// --- Retrieve Tests ---

func TestStartRetrievalSession_Success(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("session success")
	blobToken := testToken("session blob")
	deletionToken := testToken("session deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, blobToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.StartRetrievalSession)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	var body struct {
		SessionToken  string `json:"session_token"`
		BlobSize      int64  `json:"blob_size"`
		BurnAfterRead bool   `json:"burn_after_read"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !domain.ValidToken(body.SessionToken) {
		t.Fatalf("session token has invalid format: %q", body.SessionToken)
	}
	if body.BlobSize != repo.secrets[publicID].BlobSize {
		t.Errorf("blob_size = %d, want %d", body.BlobSize, repo.secrets[publicID].BlobSize)
	}
	if body.BurnAfterRead {
		t.Error("burn_after_read = true, want false")
	}
}

func TestStartRetrievalSession_InvalidBlobToken(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("session invalid blob")
	blobToken := testToken("session invalid blob token")
	deletionToken := testToken("session invalid deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, testToken("wrong session blob"))
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.StartRetrievalSession)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
	if len(repo.sessions) != 0 {
		t.Error("invalid blob token should not create a retrieval session")
	}
	if left := attemptsLeft(t, rec); left != domain.MaxWrongBlobTokens-1 {
		t.Errorf("attempts_left = %d, want %d", left, domain.MaxWrongBlobTokens-1)
	}
}

// attemptsLeft reads details.attempts_left from a 403 answer.
func attemptsLeft(t *testing.T, rec *httptest.ResponseRecorder) int {
	t.Helper()
	var body struct {
		Error   string `json:"error"`
		Details struct {
			AttemptsLeft *int `json:"attempts_left"`
		} `json:"details"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %s: %v", rec.Body.String(), err)
	}
	if body.Error != "invalid blob token" {
		t.Errorf("error = %q, want %q", body.Error, "invalid blob token")
	}
	if body.Details.AttemptsLeft == nil {
		t.Fatalf("body = %s, want details.attempts_left", rec.Body.String())
	}
	return *body.Details.AttemptsLeft
}

func TestStartRetrievalSession_LastWrongBlobTokenDeletesTheSecret(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("session guessed at")
	blobToken := testToken("session guessed at blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("session guessed at deletion"), false)

	open := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
		req.Header.Set(HeaderBlobToken, token)
		rec := httptest.NewRecorder()
		c := newEchoContext(req, rec)
		c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})
		callHandler(c, h.StartRetrievalSession)
		return rec
	}

	for want := domain.MaxWrongBlobTokens - 1; want >= 0; want-- {
		rec := open(testToken("wrong guess"))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
		}
		if left := attemptsLeft(t, rec); left != want {
			t.Errorf("attempts_left = %d, want %d", left, want)
		}
	}
	if len(repo.doomed) != 1 {
		t.Errorf("doomed objects = %v, want the secret's", repo.doomed)
	}
	// Gone: the right blob token finds nothing either.
	if rec := open(blobToken); rec.Code != http.StatusNotFound {
		t.Errorf("status after the last wrong blob token = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestStartRetrievalSession_BurnAfterReadClaimsOnce(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("session burn")
	blobToken := testToken("session burn blob")
	deletionToken := testToken("session burn deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, true)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, blobToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.StartRetrievalSession)

	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
	if got := repo.secrets[publicID]; got.State != domain.SecretClosing {
		t.Fatalf("state = %q; opening a one-time secret should close it", got.State)
	}
	if repo.secrets[publicID].StorageKey == "" {
		t.Fatal("the object must stay for the download that opened the secret")
	}

	req = httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, blobToken)
	rec = httptest.NewRecorder()
	c = newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.StartRetrievalSession)

	if rec.Code != http.StatusNotFound {
		t.Errorf("second session status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

// openWithSession starts a retrieval session with a token the client chose.
func openWithSession(h *SecretHandler, publicID, blobToken, sessionToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, blobToken)
	req.Header.Set(HeaderSessionToken, sessionToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})
	callHandler(c, h.StartRetrievalSession)
	return rec
}

func TestStartRetrievalSession_TheSameSessionAgainIsAnsweredTheSame(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("lost answer")
	blobToken := testToken("lost answer blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("lost answer deletion"), true)
	chosen := testToken("chosen session")

	for _, attempt := range []string{"first", "repeated"} {
		rec := openWithSession(h, publicID, blobToken, chosen)
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s: status = %d, want %d. body: %s", attempt, rec.Code, http.StatusCreated, rec.Body.String())
		}
		var body struct {
			SessionToken  string `json:"session_token"`
			BlobSize      int64  `json:"blob_size"`
			BurnAfterRead bool   `json:"burn_after_read"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v", attempt, err)
		}
		if body.SessionToken != chosen || body.BlobSize == 0 || !body.BurnAfterRead {
			t.Errorf("%s: body = %+v, want the chosen token and the secret's size", attempt, body)
		}
	}

	if rec := openWithSession(h, publicID, blobToken, testToken("another session")); rec.Code != http.StatusNotFound {
		t.Errorf("another session: status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestStartRetrievalSession_RefusesAnUnfitSessionToken(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	blobToken := testToken("unfit session blob")
	for _, label := range []string{"unfit one", "unfit two"} {
		seedSecret(repo, fs, testPublicID(label), blobToken, testToken("unfit deletion"), true)
	}

	if rec := openWithSession(h, testPublicID("unfit one"), blobToken, "too-short"); rec.Code != http.StatusBadRequest {
		t.Errorf("malformed token: status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
	if got := repo.secrets[testPublicID("unfit one")]; got.State != domain.SecretLive {
		t.Errorf("a malformed token opened the secret: state = %q", got.State)
	}

	taken := testToken("taken session")
	if rec := openWithSession(h, testPublicID("unfit one"), blobToken, taken); rec.Code != http.StatusCreated {
		t.Fatalf("first use: status = %d, want %d", rec.Code, http.StatusCreated)
	}
	if rec := openWithSession(h, testPublicID("unfit two"), blobToken, taken); rec.Code != http.StatusConflict {
		t.Errorf("taken token: status = %d, want %d", rec.Code, http.StatusConflict)
	}
	if got := repo.secrets[testPublicID("unfit two")]; got.State != domain.SecretLive {
		t.Errorf("a taken token opened the secret: state = %q", got.State)
	}
}

func TestRetrievalSession_TellsWhenItReallyEnds(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("nearly over")
	blobToken := testToken("nearly over blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("nearly over deletion"), false)
	expiresAt := time.Now().Add(5 * time.Minute)
	repo.secrets[publicID].ExpiresAt = expiresAt
	want := expiresAt.UTC().Format(time.RFC3339)

	rec := openWithSession(h, publicID, blobToken, testToken("nearly over session"))
	var body struct {
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.ExpiresAt != want {
		t.Errorf("expires_at = %q, want the secret's own expiry %q", body.ExpiresAt, want)
	}

	rec = readTestRange(h, publicID, testToken("nearly over session"), "bytes=0-3")
	if rec.Code != http.StatusPartialContent {
		t.Fatalf("range status = %d, want %d", rec.Code, http.StatusPartialContent)
	}
	if got := rec.Header().Get(HeaderSessionExpiresAt); got != want {
		t.Errorf("%s = %q, want %q", HeaderSessionExpiresAt, got, want)
	}
}

func readTestRange(h *SecretHandler, publicID, sessionToken, byteRange string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("Range", byteRange)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})
	callHandler(c, h.RetrieveSecretRange)
	return rec
}

// A range that takes longer than a session lasts keeps the session open
// while its bytes flow, so that the next range still finds it.
func TestRetrieveSecretRange_KeepsTheSessionOpenWhileBytesFlow(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	h.renewEvery = 0
	publicID := testPublicID("slow range")
	blobToken := testToken("slow range blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("slow range deletion"), false)
	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)

	before := repo.uses
	if rec := readTestRange(h, publicID, sessionToken, "bytes=0-8"); rec.Code != http.StatusPartialContent {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusPartialContent)
	}
	if renewals := repo.uses - before - 1; renewals < 1 {
		t.Errorf("the session was renewed %d times while the range was read, want at least once", renewals)
	}

	h.renewEvery = time.Hour
	before = repo.uses
	readTestRange(h, publicID, sessionToken, "bytes=0-8")
	if uses := repo.uses - before; uses != 1 {
		t.Errorf("a quick range used the session %d times, want once", uses)
	}
}

func TestRetrieveSecretRange_Success(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range success")
	blobToken := testToken("range blob")
	deletionToken := testToken("range deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, false)

	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("Range", "bytes=3-8")
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.RetrieveSecretRange)

	if rec.Code != http.StatusPartialContent {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusPartialContent, rec.Body.String())
	}
	if got, want := rec.Header().Get("Content-Range"), "bytes 3-8/29"; got != want {
		t.Errorf("Content-Range = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Accept-Ranges"), "bytes"; got != want {
		t.Errorf("Accept-Ranges = %q, want %q", got, want)
	}
	if got, want := rec.Header().Get("Content-Length"), "6"; got != want {
		t.Errorf("Content-Length = %q, want %q", got, want)
	}
	if got, want := rec.Body.String(), "rypted"; got != want {
		t.Errorf("body = %q, want %q", got, want)
	}
}

func TestRetrieveSecretRange_InvalidSession(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range invalid session")
	blobToken := testToken("range invalid blob")
	deletionToken := testToken("range invalid deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
	req.Header.Set("Authorization", "Bearer "+testToken("wrong session"))
	req.Header.Set("Range", "bytes=0-1")
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.RetrieveSecretRange)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestRetrieveSecretRange_ExpiredSession(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range expired session")
	blobToken := testToken("range expired blob")
	sessionToken := testToken("range expired session token")
	deletionToken := testToken("range expired deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, false)
	repo.sessions[tokencrypto.TokenHash(sessionToken)] = mockRetrievalSession{
		publicID:  publicID,
		expiresAt: time.Now().Add(-time.Minute),
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("Range", "bytes=0-1")
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.RetrieveSecretRange)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusForbidden, rec.Body.String())
	}
}

// rangeRequest reads the first bytes of a secret's blob with a session.
func rangeRequest(h *SecretHandler, publicID, sessionToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
	req.Header.Set("Authorization", "Bearer "+sessionToken)
	req.Header.Set("Range", "bytes=0-1")
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})
	callHandler(c, h.RetrieveSecretRange)
	return rec
}

func TestRetrieveSecretRange_OpenedOneTimeSecretStillDownloads(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range one-time")
	blobToken := testToken("range one-time blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("range one-time deletion"), true)

	// Opening closes the secret, but the session that opened it must still
	// get the whole blob.
	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)

	if rec := rangeRequest(h, publicID, sessionToken); rec.Code != http.StatusPartialContent {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusPartialContent, rec.Body.String())
	}
}

func TestRetrieveSecretRange_DeleteEndsARunningDownload(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range deleted")
	token := testToken("range deleted token")
	deletionToken := testToken("range deleted deletion")
	seedSecret(repo, fs, publicID, token, deletionToken, false)
	sessionToken := startTestRetrievalSession(t, h, publicID, token)

	if rec := deleteSecretAs(t, h, publicID, token, deletionToken); rec.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d. body: %s", rec.Code, rec.Body.String())
	}

	if rec := rangeRequest(h, publicID, sessionToken); rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d: a deleted secret must not be read any more", rec.Code, http.StatusForbidden)
	}
}

func TestStartRetrievalSession_UnreadableSecretIsNotFound(t *testing.T) {
	tests := []struct {
		name   string
		change func(*domain.Secret)
	}{
		{name: "uploading", change: func(s *domain.Secret) { s.State = domain.SecretUploading; s.CreatedAt = nil }},
		{name: "expired", change: func(s *domain.Secret) { s.ExpiresAt = time.Now().Add(-time.Minute) }},
		{name: "closing", change: func(s *domain.Secret) {
			s.State, s.CreatedAt, s.BurnAfterRead = domain.SecretClosing, nil, true
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newMockRepo()
			fs := newMockFileStore()
			h := NewSecretHandler(repo, fs)
			publicID := testPublicID("unreadable " + tt.name)
			token := testToken("unreadable token " + tt.name)
			seedSecret(repo, fs, publicID, token, testToken("unreadable deletion "+tt.name), false)
			tt.change(repo.secrets[publicID])

			rec := startSessionAs(t, h, publicID, token, "")

			if rec.Code != http.StatusNotFound {
				t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusNotFound, rec.Body.String())
			}
			if len(repo.sessions) != 0 {
				t.Error("no session may be opened for a secret nobody can read")
			}
		})
	}
}

func TestRetrieveSecretRange_AuthorizationValidation(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range auth validation")

	tests := []struct {
		name          string
		authorization string
	}{
		{name: "missing", authorization: ""},
		{name: "wrong scheme", authorization: "Token " + testToken("range wrong scheme")},
		{name: "missing token", authorization: "Bearer "},
		{name: "extra segment", authorization: "Bearer " + testToken("range auth extra") + " extra"},
		{name: "malformed token", authorization: "Bearer short"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
			if tt.authorization != "" {
				req.Header.Set("Authorization", tt.authorization)
			}
			req.Header.Set("Range", "bytes=0-1")
			rec := httptest.NewRecorder()
			c := newEchoContext(req, rec)
			c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

			callHandler(c, h.RetrieveSecretRange)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestParseBoundedRange_CapsRangeLength(t *testing.T) {
	size := int64(maxRangeBytes) * 3
	if _, _, err := parseBoundedRange(fmt.Sprintf("bytes=0-%d", maxRangeBytes-1), size); err != nil {
		t.Fatalf("range of exactly the cap should be accepted: %v", err)
	}
	if _, _, err := parseBoundedRange(fmt.Sprintf("bytes=0-%d", maxRangeBytes), size); !errors.Is(err, errRangeOutOfBounds) {
		t.Fatalf("range above the cap: err = %v, want errRangeOutOfBounds", err)
	}
}

func TestRetrieveSecretRange_RangeValidation(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range validation")
	blobToken := testToken("range validation blob")
	deletionToken := testToken("range validation deletion")
	seedSecret(repo, fs, publicID, blobToken, deletionToken, false)
	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)

	tests := []struct {
		name             string
		rangeValue       string
		wantStatus       int
		wantContentRange string
	}{
		{name: "missing", rangeValue: "", wantStatus: http.StatusBadRequest},
		{name: "malformed", rangeValue: "bytes=1-", wantStatus: http.StatusBadRequest},
		{name: "multi range", rangeValue: "bytes=1-2,3-4", wantStatus: http.StatusBadRequest},
		{name: "out of bounds", rangeValue: "bytes=0-99", wantStatus: http.StatusRequestedRangeNotSatisfiable, wantContentRange: "bytes */29"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/blob", nil)
			req.Header.Set("Authorization", "Bearer "+sessionToken)
			req.Header.Set("Range", tt.rangeValue)
			rec := httptest.NewRecorder()
			c := newEchoContext(req, rec)
			c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

			callHandler(c, h.RetrieveSecretRange)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d. body: %s", rec.Code, tt.wantStatus, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Range"); got != tt.wantContentRange {
				t.Errorf("Content-Range = %q, want %q", got, tt.wantContentRange)
			}
		})
	}
}

func TestSecretMetadata_Success(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("metadata success")
	metadataToken := testToken("metadata success token")
	deletionToken := testToken("metadata success deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/meta", nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.SecretMetadata)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusOK, rec.Body.String())
	}

	var resp domain.SecretMetadataResponse
	if err := json.UnmarshalRead(rec.Body, &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.EncryptedMeta != testEncryptedMeta() {
		t.Errorf("encrypted_meta = %q, want fixture", resp.EncryptedMeta)
	}
	if resp.BlobSize == 0 {
		t.Error("blob_size should be populated")
	}
	if resp.Opened {
		t.Error("opened = true, want false: nobody has opened it yet")
	}
	if _, err := time.Parse(time.RFC3339, resp.CreatedAt); err != nil {
		t.Errorf("created_at = %q, want RFC 3339", resp.CreatedAt)
	}
}

func TestSecretMetadata_BurnAfterRead_AlreadyRetrieved(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("burn metadata")
	metadataToken := testToken("burn metadata token")
	deletionToken := testToken("burn metadata deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, true)
	startTestRetrievalSession(t, h, publicID, metadataToken)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/meta", nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.SecretMetadata)

	// The link is told nothing, not even that the secret was there.
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("encrypted_meta")) {
		t.Errorf("body = %s, want no metadata of an opened one-time secret", rec.Body.String())
	}
}

func TestSecretMetadata_BlobTokenCannotFetchMetadata(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("metadata split")
	metadataToken := testToken("metadata split metadata")
	blobToken := testToken("metadata split blob")
	deletionToken := testToken("metadata split deletion")
	seedSecretWithTokens(repo, fs, publicID, metadataToken, blobToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/"+publicID+"/meta", nil)
	req.Header.Set(HeaderMetadataToken, blobToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.SecretMetadata)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestSecretHandlers_MalformedPublicID(t *testing.T) {
	tests := []struct {
		name       string
		method     string
		pathSuffix string
		setup      func(*http.Request)
		handler    func(*SecretHandler) echo.HandlerFunc
	}{
		{
			name:       "metadata",
			method:     http.MethodGet,
			pathSuffix: "/meta",
			setup: func(req *http.Request) {
				req.Header.Set(HeaderMetadataToken, testToken("malformed public metadata"))
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.SecretMetadata },
		},
		{
			name:       "start retrieval session",
			method:     http.MethodPost,
			pathSuffix: "/retrieval-session",
			setup: func(req *http.Request) {
				req.Header.Set(HeaderBlobToken, testToken("malformed public session"))
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.StartRetrievalSession },
		},
		{
			name:       "retrieve range",
			method:     http.MethodGet,
			pathSuffix: "/blob",
			setup: func(req *http.Request) {
				req.Header.Set("Authorization", "Bearer "+testToken("malformed public range"))
				req.Header.Set("Range", "bytes=0-1")
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.RetrieveSecretRange },
		},
		{
			name:       "delete",
			method:     http.MethodDelete,
			pathSuffix: "",
			setup: func(req *http.Request) {
				req.Header.Set(HeaderMetadataToken, testToken("malformed public delete metadata"))
				req.Header.Set(HeaderDeletionToken, testToken("malformed public delete deletion"))
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.DeleteSecret },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newMockRepo()
			fs := newMockFileStore()
			h := NewSecretHandler(repo, fs)
			publicID := "short"

			req := httptest.NewRequest(tt.method, "/api/v1/secrets/"+publicID+tt.pathSuffix, nil)
			tt.setup(req)
			rec := httptest.NewRecorder()
			c := newEchoContext(req, rec)
			c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

			callHandler(c, tt.handler(h))

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestSecretHandlers_MalformedTokenHeaders(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		path    func(string) string
		setup   func(*mockSecretRepo, *mockFileStore, string, *http.Request)
		handler func(*SecretHandler) echo.HandlerFunc
	}{
		{
			name:   "start retrieval session blob token",
			method: http.MethodPost,
			path:   func(publicID string) string { return "/api/v1/secrets/" + publicID + "/retrieval-session" },
			setup: func(_ *mockSecretRepo, _ *mockFileStore, _ string, req *http.Request) {
				req.Header.Set(HeaderBlobToken, "short")
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.StartRetrievalSession },
		},
		{
			name:   "retrieve range authorization token",
			method: http.MethodGet,
			path:   func(publicID string) string { return "/api/v1/secrets/" + publicID + "/blob" },
			setup: func(_ *mockSecretRepo, _ *mockFileStore, _ string, req *http.Request) {
				req.Header.Set("Authorization", "Bearer short")
				req.Header.Set("Range", "bytes=0-1")
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.RetrieveSecretRange },
		},
		{
			name:   "metadata token",
			method: http.MethodGet,
			path:   func(publicID string) string { return "/api/v1/secrets/" + publicID + "/meta" },
			setup: func(_ *mockSecretRepo, _ *mockFileStore, _ string, req *http.Request) {
				req.Header.Set(HeaderMetadataToken, "short")
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.SecretMetadata },
		},
		{
			name:   "delete metadata token",
			method: http.MethodDelete,
			path:   func(publicID string) string { return "/api/v1/secrets/" + publicID },
			setup: func(_ *mockSecretRepo, _ *mockFileStore, _ string, req *http.Request) {
				req.Header.Set(HeaderMetadataToken, "short")
				req.Header.Set(HeaderDeletionToken, testToken("delete malformed metadata deletion"))
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.DeleteSecret },
		},
		{
			name:   "delete deletion token",
			method: http.MethodDelete,
			path:   func(publicID string) string { return "/api/v1/secrets/" + publicID },
			setup: func(repo *mockSecretRepo, fs *mockFileStore, publicID string, req *http.Request) {
				metadataToken := testToken("delete malformed deletion metadata")
				seedSecret(repo, fs, publicID, metadataToken, testToken("delete malformed deletion"), false)
				req.Header.Set(HeaderMetadataToken, metadataToken)
				req.Header.Set(HeaderDeletionToken, "short")
			},
			handler: func(h *SecretHandler) echo.HandlerFunc { return h.DeleteSecret },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := newMockRepo()
			fs := newMockFileStore()
			h := NewSecretHandler(repo, fs)
			publicID := testPublicID("malformed token " + tt.name)

			req := httptest.NewRequest(tt.method, tt.path(publicID), nil)
			tt.setup(repo, fs, publicID, req)
			rec := httptest.NewRecorder()
			c := newEchoContext(req, rec)
			c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

			callHandler(c, tt.handler(h))

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

// --- Delete Tests ---

func TestDeleteSecret_Success(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete success")
	metadataToken := testToken("delete metadata")
	deletionToken := testToken("delete deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	req.Header.Set(HeaderDeletionToken, deletionToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNoContent)
	}

	// The secret goes at once; its object is doomed and left to the cleanup.
	assertDeleted(t, repo, publicID)
	if _, ok := fs.objects[testStorageKey(publicID)]; !ok {
		t.Error("the delete must not touch storage; the cleanup removes the object")
	}
}

// assertDeleted checks that a secret is gone and gave its object up to the
// cleanup.
func assertDeleted(t *testing.T, repo *mockSecretRepo, publicID string) {
	t.Helper()
	if secret, err := repo.GetSecret(context.Background(), publicID); !errors.Is(err, domain.ErrNotFound) {
		t.Errorf("secret after delete = %+v, %v; want it gone", secret, err)
	}
	if len(repo.doomed) != 1 || repo.doomed[0] != testStorageKey(publicID) {
		t.Errorf("doomed objects = %v, want the secret's own %q", repo.doomed, testStorageKey(publicID))
	}
}

func TestDeleteSecret_InvalidDeletionToken(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete invalid deletion")
	metadataToken := testToken("delete metadata")
	deletionToken := testToken("delete deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	req.Header.Set(HeaderDeletionToken, testToken("wrong deletion"))
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestDeleteSecret_MissingDeletionToken(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete missing deletion")
	metadataToken := testToken("delete metadata")
	deletionToken := testToken("delete deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestDeleteSecret_NotFound(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete nonexistent")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, testToken("delete metadata"))
	req.Header.Set(HeaderDeletionToken, testToken("delete deletion"))
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestDeleteSecret_MissingMetadataToken(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)

	publicID := testPublicID("delete missing metadata")
	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderDeletionToken, testToken("delete deletion"))
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestDeleteSecret_MissingPublicID(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/", nil)
	req.Header.Set(HeaderMetadataToken, testToken("missing delete public id metadata"))
	req.Header.Set(HeaderDeletionToken, testToken("missing delete public id deletion"))
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestDeleteSecret_InvalidMetadataToken(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete invalid metadata")
	metadataToken := testToken("delete metadata")
	deletionToken := testToken("delete deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, testToken("wrong metadata"))
	req.Header.Set(HeaderDeletionToken, deletionToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestDeleteSecret_SecretThatEndedMeanwhileReturnsNoContent(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete raced")
	metadataToken := testToken("delete raced metadata")
	deletionToken := testToken("delete raced deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)
	// Simulate the secret expiring between auth and delete.
	repo.deleteErr = domain.ErrNotFound

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	req.Header.Set(HeaderDeletionToken, deletionToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
}

func TestDeleteSecret_StorageDownDoesNotMatter(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	fs.deleteErr = errors.New("S3 connection failed")
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete s3 down")
	metadataToken := testToken("delete s3 metadata")
	deletionToken := testToken("delete s3 deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)

	if rec := deleteSecretAs(t, h, publicID, metadataToken, deletionToken); rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusNoContent, rec.Body.String())
	}
	assertDeleted(t, repo, publicID)
}

func TestDeleteSecret_DatabaseError(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("delete db error")
	metadataToken := testToken("delete db metadata")
	deletionToken := testToken("delete db deletion")
	seedSecret(repo, fs, publicID, metadataToken, deletionToken, false)
	repo.deleteErr = errors.New("database connection lost")

	req := httptest.NewRequest(http.MethodDelete, "/api/v1/secrets/"+publicID, nil)
	req.Header.Set(HeaderMetadataToken, metadataToken)
	req.Header.Set(HeaderDeletionToken, deletionToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

	callHandler(c, h.DeleteSecret)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
	if !repo.secrets[publicID].Readable(time.Now()) {
		t.Errorf("secret should stay live when the delete failed, state = %q", repo.secrets[publicID].State)
	}
}

// --- parseExpiration ---

func TestParseExpiration(t *testing.T) {
	tests := []struct {
		input    string
		expected time.Duration
		wantErr  bool
	}{
		{"5m", 5 * time.Minute, false},
		{"10m", 10 * time.Minute, false},
		{"15m", 15 * time.Minute, false},
		{"1h", time.Hour, false},
		{"4h", 4 * time.Hour, false},
		{"12h", 12 * time.Hour, false},
		{"1d", 24 * time.Hour, false},
		{"3d", 72 * time.Hour, false},
		{"7d", 168 * time.Hour, false},
		{"99d", 0, true},
		{"", 0, true},
		{"invalid", 0, true},
	}

	for _, tt := range tests {
		d, err := parseExpiration(tt.input)
		if tt.wantErr && err == nil {
			t.Errorf("parseExpiration(%q) expected error", tt.input)
		}
		if !tt.wantErr && err != nil {
			t.Errorf("parseExpiration(%q) unexpected error: %v", tt.input, err)
		}
		if d != tt.expected {
			t.Errorf("parseExpiration(%q) = %v, want %v", tt.input, d, tt.expected)
		}
	}
}

func TestRetrieveSecretRange_WhileStorageIsUnavailable(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range unavailable")
	blobToken := testToken("range unavailable blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("range unavailable deletion"), false)
	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)
	fs.getErr = fmt.Errorf("get object range: %w", domain.ErrStorageUnavailable)

	rec := rangeRequest(h, publicID, sessionToken)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != storageUnavailableRetryAfter {
		t.Errorf("Retry-After = %q, want %q", got, storageUnavailableRetryAfter)
	}

	fs.getErr = nil
	if rec := rangeRequest(h, publicID, sessionToken); rec.Code != http.StatusPartialContent {
		t.Errorf("retry status = %d, want %d. body: %s", rec.Code, http.StatusPartialContent, rec.Body.String())
	}
}

func TestRetrieveSecretRange_OtherStorageErrorsAreInternal(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("range storage refused")
	blobToken := testToken("range storage refused blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("range storage refused deletion"), false)
	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)
	fs.getErr = errors.New("access denied")

	if rec := rangeRequest(h, publicID, sessionToken); rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
}

func postRetrievalSession(h *SecretHandler, publicID, blobToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets/"+publicID+"/retrieval-session", nil)
	req.Header.Set(HeaderBlobToken, blobToken)
	rec := httptest.NewRecorder()
	c := newEchoContext(req, rec)
	c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})
	callHandler(c, h.StartRetrievalSession)
	return rec
}

// Opening a one-time secret while storage is down tells the client to come
// back and leaves the secret live, so the same link opens it later.
func TestStartRetrievalSession_OneTimeSecretWhileStorageIsUnavailable(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("open one-time unavailable")
	blobToken := testToken("open one-time unavailable blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("open one-time unavailable deletion"), true)
	fs.headErr = fmt.Errorf("head object: %w", domain.ErrStorageUnavailable)

	rec := postRetrievalSession(h, publicID, blobToken)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != storageUnavailableRetryAfter {
		t.Errorf("Retry-After = %q, want %q", got, storageUnavailableRetryAfter)
	}
	if !repo.secrets[publicID].Readable(time.Now()) {
		t.Fatalf("state = %q, want the secret still live", repo.secrets[publicID].State)
	}

	fs.headErr = nil
	sessionToken := startTestRetrievalSession(t, h, publicID, blobToken)
	if rec := rangeRequest(h, publicID, sessionToken); rec.Code != http.StatusPartialContent {
		t.Errorf("download status = %d, want %d. body: %s", rec.Code, http.StatusPartialContent, rec.Body.String())
	}
}

// Storage refusing the check is a server fault, but the secret stays live too.
func TestStartRetrievalSession_OneTimeSecretWhoseObjectIsMissing(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("open one-time missing")
	blobToken := testToken("open one-time missing blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("open one-time missing deletion"), true)
	fs.headErr = errors.New("not found")

	if rec := postRetrievalSession(h, publicID, blobToken); rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want %d. body: %s", rec.Code, http.StatusInternalServerError, rec.Body.String())
	}
	if !repo.secrets[publicID].Readable(time.Now()) {
		t.Errorf("state = %q, want the secret still live", repo.secrets[publicID].State)
	}
}

// A reusable secret doesn't close, so opening it needs no storage check.
func TestStartRetrievalSession_ReusableSecretWhileStorageIsUnavailable(t *testing.T) {
	repo := newMockRepo()
	fs := newMockFileStore()
	h := NewSecretHandler(repo, fs)
	publicID := testPublicID("open reusable unavailable")
	blobToken := testToken("open reusable unavailable blob")
	seedSecret(repo, fs, publicID, blobToken, testToken("open reusable unavailable deletion"), false)
	fs.headErr = fmt.Errorf("head object: %w", domain.ErrStorageUnavailable)

	if rec := postRetrievalSession(h, publicID, blobToken); rec.Code != http.StatusCreated {
		t.Errorf("status = %d, want %d. body: %s", rec.Code, http.StatusCreated, rec.Body.String())
	}
}

// brokenOffStore starts to send an object and breaks off with err.
type brokenOffStore struct {
	*mockFileStore
	err error
}

func (s brokenOffStore) GetRange(context.Context, string, int64, int64) (io.ReadCloser, error) {
	return io.NopCloser(io.MultiReader(strings.NewReader("a"), iotest.ErrReader(s.err))), nil
}

func TestRetrieveSecretRange_BrokenOff(t *testing.T) {
	tests := []struct {
		name       string
		clientLeft bool
		err        error
	}{
		{"by storage", false, io.ErrUnexpectedEOF},
		{"by the client", true, context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			repo, fs := newMockRepo(), newMockFileStore()
			publicID, sessionToken := testPublicID("range cut"), testToken("range cut session")
			seedSecret(repo, fs, publicID, testToken("range cut blob"), testToken("range cut deletion"), false)
			repo.sessions[tokencrypto.TokenHash(sessionToken)] = mockRetrievalSession{publicID: publicID, expiresAt: time.Now().Add(time.Minute)}
			h := NewSecretHandler(repo, brokenOffStore{fs, tt.err})

			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			if tt.clientLeft {
				leave()
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+sessionToken)
			req.Header.Set("Range", "bytes=0-1")
			c := newEchoContext(req, httptest.NewRecorder())
			c.SetPathValues(echo.PathValues{{Name: "publicID", Value: publicID}})

			// The line in the request log has the error either way.
			if err := h.RetrieveSecretRange(c); !errors.Is(err, tt.err) {
				t.Errorf("error = %v, want %v", err, tt.err)
			}
			// Only storage's is the server's own.
			if logged := strings.Contains(logs.String(), `"level":"ERROR"`); logged == tt.clientLeft {
				t.Errorf("logged as an error: %v; log: %s", logged, logs.String())
			}
		})
	}
}
