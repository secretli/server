// Package apitest checks a running Secretli server through its HTTP API
// alone: uploads, metadata, retrieval, gone secrets, deletion and the
// short-code relay, against the real database and object store.
//
// Every answer is also held to openapi.yaml.
//
// It needs no client and no format library. The server never decrypts
// anything, so random bytes stand in for ciphertext and random tokens for
// the ones a client would derive; only the metadata envelope has to have
// the right shape.
//
// The tests run when SECRETLI_SERVER names the server and skip otherwise:
//
//	SECRETLI_SERVER=http://localhost:8080 go test ./apitest
//
// They send more requests than the rate limits allow from one address, so
// the server under test runs with RATE_LIMIT_MULTIPLIER raised (CI uses
// 100). The real limits are checked by the httpserver package's tests.
package apitest

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/secretli/server/internal/apispec"
)

type api struct {
	t    *testing.T
	base string
}

type reply struct {
	status int
	header http.Header
	body   []byte
}

// server returns the API of the server under test, or skips the test. The
// test runs in parallel with the others that ask for it.
func server(t *testing.T) api {
	t.Helper()
	a := serverInTurn(t)
	t.Parallel()
	return a
}

// serverInTurn is server for a test that runs by itself, before the
// parallel ones start. A transfer that is open while those run holds one of
// the 999 nameplates, and TestClaimsNeedAValidOpenNameplate counts on one of
// them being free; a test that takes its turn and ends its transfers adds
// nothing to that chance.
func serverInTurn(t *testing.T) api {
	t.Helper()
	base := strings.TrimRight(os.Getenv("SECRETLI_SERVER"), "/")
	if base == "" {
		t.Skip("set SECRETLI_SERVER to the server under test")
	}
	return api{t: t, base: base}
}

func (a api) do(method, path string, header map[string]string, body []byte) reply {
	a.t.Helper()
	req, err := http.NewRequestWithContext(a.t.Context(), method, a.base+path, bytes.NewReader(body))
	if err != nil {
		a.t.Fatal(err)
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	if body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatalf("%s %s: read body: %v", method, path, err)
	}
	if err := spec().Check(method, path, resp.StatusCode, resp.Header, data); err != nil {
		a.t.Errorf("%s %s does not answer as openapi.yaml says: %v", method, path, err)
	}
	return reply{status: resp.StatusCode, header: resp.Header, body: data}
}

// spec is the API description, which every answer is checked against.
var spec = sync.OnceValue(func() *apispec.Spec {
	spec, err := apispec.Load("../openapi.yaml")
	if err != nil {
		panic(err)
	}
	return spec
})

func (a api) post(path string, header map[string]string, payload any) reply {
	a.t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		a.t.Fatal(err)
	}
	return a.do(http.MethodPost, path, header, body)
}

// expect fails the test unless the reply has the status, and decodes its
// JSON body into out when out is set.
func (r reply) expect(t *testing.T, what string, status int, out any) {
	t.Helper()
	if r.status != status {
		t.Fatalf("%s: status %d, want %d; body %s", what, r.status, status, r.body)
	}
	if out != nil {
		if err := json.Unmarshal(r.body, out); err != nil {
			t.Fatalf("%s: decode %s: %v", what, r.body, err)
		}
	}
}

// gone is the body of a 410: why a transfer ended.
type gone struct {
	Details map[string]any `json:"details"`
}

// expectNotThere checks that a secret is not there for either of its links:
// the metadata, opening it as a recipient or as its owner, and deleting it
// all get the 404 a secret that never was gets, which tells nothing about
// what became of it.
func (a api) expectNotThere(s secret, when string) {
	a.t.Helper()
	never := a.metadata(newSecret(a.t, 1, false), s.metadataToken)
	never.expect(a.t, "metadata of a secret that never was", http.StatusNotFound, nil)
	for what, r := range map[string]reply{
		"metadata":                    a.metadata(s, s.metadataToken),
		"metadata, wrong token":       a.metadata(s, b64(randomBytes(a.t, 32))),
		"opening":                     a.startRetrieval(s, s.blobToken, ""),
		"opening with the owner link": a.startRetrieval(s, s.blobToken, s.deletionToken),
		"deleting":                    a.deleteSecret(s, s.deletionToken),
	} {
		r.expect(a.t, what+" "+when, http.StatusNotFound, nil)
		if !bytes.Equal(r.body, never.body) {
			a.t.Errorf("%s %s answers %s; a secret that never was answers %s", what, when, r.body, never.body)
		}
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func bearer(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token}
}

// secret is what a client would make: random tokens, a metadata envelope
// of the right shape, and random bytes as the encrypted bundle.
type secret struct {
	publicID, metadataToken, blobToken, deletionToken string
	envelope                                          string
	blob                                              []byte
	oneTime                                           bool
	// expiration is the lifetime as the API names it, 1h unless a test
	// chooses another.
	expiration string
}

func newSecret(t *testing.T, size int, oneTime bool) secret {
	t.Helper()
	return secret{
		publicID:      b64(randomBytes(t, 16)),
		metadataToken: b64(randomBytes(t, 32)),
		blobToken:     b64(randomBytes(t, 32)),
		deletionToken: b64(randomBytes(t, 32)),
		envelope:      "v2$" + b64(randomBytes(t, 24)) + "$" + b64(randomBytes(t, 80)),
		blob:          randomBytes(t, size),
		oneTime:       oneTime,
		expiration:    "1h",
	}
}

type uploadSession struct {
	SessionID   string `json:"session_id"`
	UploadToken string `json:"upload_token"`
	PublicID    string `json:"public_id"`
	PartSize    int64  `json:"part_size"`
	BlobSize    int64  `json:"blob_size"`
	// ExpiresAt is the secret's expiry if the upload completed at once.
	ExpiresAt       time.Time `json:"expires_at"`
	UploadExpiresAt time.Time `json:"upload_expires_at"`
}

// completed is the answer to completing an upload.
type completed struct {
	ExpiresAt time.Time `json:"expires_at"`
}

func (a api) startUpload(s secret) reply {
	a.t.Helper()
	return a.post("/api/v1/secrets/uploads", nil, map[string]any{
		"public_id":       s.publicID,
		"metadata_token":  s.metadataToken,
		"blob_token":      s.blobToken,
		"deletion_token":  s.deletionToken,
		"encrypted_meta":  s.envelope,
		"expiration":      s.expiration,
		"burn_after_read": s.oneTime,
		"blob_size":       len(s.blob),
	})
}

func (a api) putPart(session uploadSession, number int, offset int, data []byte) reply {
	a.t.Helper()
	return a.putPartWithHash(session, number, offset, data, data)
}

// putPartWithHash sends data but declares the hash of hashed.
func (a api) putPartWithHash(session uploadSession, number int, offset int, data, hashed []byte) reply {
	a.t.Helper()
	sum := sha256.Sum256(hashed)
	header := bearer(session.UploadToken)
	header["Content-Type"] = "application/octet-stream"
	header["X-Part-Offset"] = fmt.Sprint(offset)
	header["X-Part-Size"] = fmt.Sprint(len(data))
	header["X-Part-SHA256"] = hex.EncodeToString(sum[:])
	return a.do(http.MethodPut, fmt.Sprintf("/api/v1/secrets/uploads/%s/parts/%d", session.SessionID, number), header, data)
}

// upload makes the secret through an upload session in parts of the given
// sizes, or in one part, and returns the answer to completing it.
func (a api) upload(s secret, parts ...int) completed {
	a.t.Helper()
	if len(parts) == 0 {
		parts = []int{len(s.blob)}
	}
	var session uploadSession
	a.startUpload(s).expect(a.t, "start upload", http.StatusCreated, &session)
	offset := 0
	for i, size := range parts {
		a.putPart(session, i+1, offset, s.blob[offset:offset+size]).expect(a.t, fmt.Sprintf("part %d", i+1), http.StatusOK, nil)
		offset += size
	}
	var done completed
	a.completeUpload(session).expect(a.t, "complete upload", http.StatusCreated, &done)
	return done
}

type metadata struct {
	EncryptedMeta string    `json:"encrypted_meta"`
	BlobSize      int64     `json:"blob_size"`
	BurnAfterRead bool      `json:"burn_after_read"`
	ExpiresAt     time.Time `json:"expires_at"`
	CreatedAt     time.Time `json:"created_at"`
	// Opened is a pointer, so that a reply without the field shows as nil and
	// not as false.
	Opened *bool `json:"opened"`
}

// expectOpened checks that the metadata says whether someone other than the
// owner has opened the secret. A reply without the field fails, even for false.
func (m metadata) expectOpened(t *testing.T, when string, want bool) {
	t.Helper()
	switch {
	case m.Opened == nil:
		t.Errorf("%s: the metadata has no opened field", when)
	case *m.Opened != want:
		t.Errorf("%s: opened = %t, want %t", when, *m.Opened, want)
	}
}

func (a api) metadata(s secret, token string) reply {
	a.t.Helper()
	return a.do(http.MethodGet, "/api/v1/secrets/"+s.publicID+"/meta", map[string]string{"X-Metadata-Token": token}, nil)
}

// expectOpened fetches the secret's metadata and checks what it says about the
// secret having been opened.
func (a api) expectOpened(s secret, when string, want bool) {
	a.t.Helper()
	var meta metadata
	a.metadata(s, s.metadataToken).expect(a.t, "metadata "+when, http.StatusOK, &meta)
	meta.expectOpened(a.t, when, want)
}

// deleteSecret asks to delete the secret with the given deletion token.
func (a api) deleteSecret(s secret, deletionToken string) reply {
	a.t.Helper()
	return a.do(http.MethodDelete, "/api/v1/secrets/"+s.publicID, map[string]string{
		"X-Metadata-Token": s.metadataToken,
		"X-Deletion-Token": deletionToken,
	}, nil)
}

// abortUpload ends an upload session under way.
func (a api) abortUpload(session uploadSession) reply {
	a.t.Helper()
	return a.do(http.MethodDelete, "/api/v1/secrets/uploads/"+session.SessionID, bearer(session.UploadToken), nil)
}

// completeUpload completes an upload session.
func (a api) completeUpload(session uploadSession) reply {
	a.t.Helper()
	return a.do(http.MethodPost, "/api/v1/secrets/uploads/"+session.SessionID+"/complete", bearer(session.UploadToken), nil)
}

type retrievalSession struct {
	SessionToken  string `json:"session_token"`
	BlobSize      int64  `json:"blob_size"`
	BurnAfterRead bool   `json:"burn_after_read"`
	// ExpiresAt is when the session ends unless it reads on.
	ExpiresAt time.Time `json:"expires_at"`
}

// startRetrievalAs opens a secret as the session the client chose, so that
// it can be asked for again.
func (a api) startRetrievalAs(s secret, sessionToken string) reply {
	a.t.Helper()
	return a.do(http.MethodPost, "/api/v1/secrets/"+s.publicID+"/retrieval-session", map[string]string{
		"X-Blob-Token":    s.blobToken,
		"X-Session-Token": sessionToken,
	}, nil)
}

func (a api) startRetrieval(s secret, blobToken, deletionToken string) reply {
	a.t.Helper()
	header := map[string]string{"X-Blob-Token": blobToken}
	if deletionToken != "" {
		header["X-Deletion-Token"] = deletionToken
	}
	return a.do(http.MethodPost, "/api/v1/secrets/"+s.publicID+"/retrieval-session", header, nil)
}

// readRange reads bytes start to end, both inclusive, and checks them.
func (a api) readRange(s secret, session retrievalSession, start, end int) {
	a.t.Helper()
	header := bearer(session.SessionToken)
	header["Range"] = fmt.Sprintf("bytes=%d-%d", start, end)
	r := a.do(http.MethodGet, "/api/v1/secrets/"+s.publicID+"/blob", header, nil)
	r.expect(a.t, fmt.Sprintf("range %d-%d", start, end), http.StatusPartialContent, nil)
	if want := fmt.Sprintf("bytes %d-%d/%d", start, end, len(s.blob)); r.header.Get("Content-Range") != want {
		a.t.Errorf("Content-Range = %q, want %q", r.header.Get("Content-Range"), want)
	}
	if !bytes.Equal(r.body, s.blob[start:end+1]) {
		a.t.Errorf("range %d-%d: %d bytes back, not the ones uploaded", start, end, len(r.body))
	}
}
