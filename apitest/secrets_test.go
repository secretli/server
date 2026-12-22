package apitest

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHealthAndVersion(t *testing.T) {
	a := server(t)
	a.do(http.MethodGet, "/api/v1/health/live", nil, nil).expect(t, "liveness", http.StatusOK, nil)
	a.do(http.MethodGet, "/api/v1/health/ready", nil, nil).expect(t, "readiness", http.StatusOK, nil)
	var version struct {
		Version string `json:"version"`
	}
	a.do(http.MethodGet, "/api/v1/version", nil, nil).expect(t, "version", http.StatusOK, &version)
	if version.Version == "" {
		t.Error("the version is empty")
	}
}

func TestAOneTimeSecretOpensOnceAndItsDownloadCompletes(t *testing.T) {
	a := server(t)
	s := newSecret(t, 4096, true)
	a.upload(s)

	// The metadata needs the metadata token, and hands the envelope back as it was.
	a.metadata(s, b64(randomBytes(t, 32))).expect(t, "metadata, wrong token", http.StatusForbidden, nil)
	var meta metadata
	r := a.metadata(s, s.metadataToken)
	r.expect(t, "metadata", http.StatusOK, &meta)
	if meta.EncryptedMeta != s.envelope || meta.BlobSize != int64(len(s.blob)) || !meta.BurnAfterRead {
		t.Errorf("metadata = %+v", meta)
	}
	// Nobody has opened it, and it never tells when anyone did.
	meta.expectOpened(t, "metadata before opening", false)
	if strings.Contains(string(r.body), "opened_at") {
		t.Errorf("metadata tells when the secret was opened: %s", r.body)
	}

	// Reading needs the blob token; starting the session is what uses the secret up.
	a.startRetrieval(s, b64(randomBytes(t, 32)), "").expect(t, "retrieval, wrong token", http.StatusForbidden, nil)
	var session retrievalSession
	a.startRetrieval(s, s.blobToken, "").expect(t, "retrieval", http.StatusCreated, &session)
	if session.BlobSize != int64(len(s.blob)) || !session.BurnAfterRead {
		t.Errorf("session = %+v", session)
	}
	a.readRange(s, session, 0, 99)

	// Gone for everyone now, with either link, as if it never was.
	a.expectNotThere(s, "after opening")

	// The download that opened it still completes.
	a.readRange(s, session, 100, len(s.blob)-1)
	a.readRange(s, session, 0, len(s.blob)-1)
}

func TestOpeningCanBeRepeatedAfterALostAnswer(t *testing.T) {
	a := server(t)
	s := newSecret(t, 4096, true)
	a.upload(s)

	chosen := b64(randomBytes(t, 32))
	var first, again retrievalSession
	a.startRetrievalAs(s, chosen).expect(t, "open", http.StatusCreated, &first)
	a.startRetrievalAs(s, chosen).expect(t, "the same again", http.StatusCreated, &again)
	if first.SessionToken != chosen || again.SessionToken != chosen || again.BlobSize != first.BlobSize || !again.BurnAfterRead {
		t.Errorf("sessions = %+v, then %+v; want the chosen one twice", first, again)
	}
	a.readRange(s, again, 0, len(s.blob)-1)

	// It stays opened once: another session finds nothing.
	a.startRetrievalAs(s, b64(randomBytes(t, 32))).expect(t, "another session", http.StatusNotFound, nil)
	a.expectNotThere(s, "after opening")

	// A token that is not one opens nothing, and neither does one in use.
	other := newSecret(t, 256, true)
	a.upload(other)
	a.startRetrievalAs(other, "short").expect(t, "malformed session token", http.StatusBadRequest, nil)
	a.startRetrievalAs(other, chosen).expect(t, "session token in use", http.StatusConflict, nil)
	a.startRetrieval(other, other.blobToken, "").expect(t, "open after both", http.StatusCreated, nil)
}

func TestASessionEndsWithItsSecretAtTheLatest(t *testing.T) {
	a := server(t)
	s := newSecret(t, 1024, true)
	s.expiration = "5m"
	done := a.upload(s)

	var session retrievalSession
	a.startRetrieval(s, s.blobToken, "").expect(t, "open", http.StatusCreated, &session)
	if !session.ExpiresAt.Equal(done.ExpiresAt) {
		t.Errorf("the session ends at %v, want the secret's expiry %v", session.ExpiresAt, done.ExpiresAt)
	}
	header := bearer(session.SessionToken)
	header["Range"] = "bytes=0-99"
	r := a.do(http.MethodGet, "/api/v1/secrets/"+s.publicID+"/blob", header, nil)
	r.expect(t, "range", http.StatusPartialContent, nil)
	if got, want := r.header.Get("X-Session-Expires-At"), done.ExpiresAt.UTC().Format(time.RFC3339); got != want {
		t.Errorf("X-Session-Expires-At = %q, want %q", got, want)
	}
}

func TestAOneTimeSecretOpenedByItsOwnerIsGoneToo(t *testing.T) {
	a := server(t)
	s := newSecret(t, 512, true)
	a.upload(s)

	// A one-time secret closes whoever opens it.
	var session retrievalSession
	a.startRetrieval(s, s.blobToken, s.deletionToken).expect(t, "owner's retrieval", http.StatusCreated, &session)
	a.expectNotThere(s, "after the owner opened it")
	a.readRange(s, session, 0, len(s.blob)-1)
}

// partSize is the part_size every upload session states: every part but
// the last is exactly this long.
const partSize = 32 << 20

func TestAReusableSecretInSeveralPartsOpensAgain(t *testing.T) {
	a := server(t)
	const mib = 1 << 20
	s := newSecret(t, partSize+mib+123, false)
	a.upload(s, partSize, mib+123)

	for i := range 2 {
		var session retrievalSession
		a.startRetrieval(s, s.blobToken, "").expect(t, "retrieval", http.StatusCreated, &session)
		a.readRange(s, session, 0, len(s.blob)-1)
		a.readRange(s, session, partSize-10, partSize+10) // across the part boundary
		a.expectOpened(s, fmt.Sprintf("after opening %d", i+1), true)
	}
}

// A part goes only where it belongs: part n at (n-1) times the part size,
// exactly that long but for the last. So an upload can't put more into
// storage than it declared.
func TestAPartOutOfPlaceIsRefused(t *testing.T) {
	a := server(t)
	const mib = 1 << 20
	s := newSecret(t, partSize+mib+123, false)
	var session uploadSession
	a.startUpload(s).expect(t, "start", http.StatusCreated, &session)

	a.putPart(session, 1, 0, s.blob[:5*mib]).expect(t, "a first part shorter than the part size", http.StatusBadRequest, nil)
	a.putPart(session, 2, 5*mib, s.blob[5*mib:6*mib]).expect(t, "a second part not where it belongs", http.StatusBadRequest, nil)
	a.putPart(session, 3, 2*partSize, s.blob[:mib]).expect(t, "a part past the declared size", http.StatusBadRequest, nil)
	a.putPart(session, 2, partSize, s.blob[partSize:]).expect(t, "the last part where it belongs", http.StatusOK, nil)
	a.putPart(session, 1, 0, s.blob[:partSize]).expect(t, "the first part where it belongs", http.StatusOK, nil)
	a.completeUpload(session).expect(t, "complete", http.StatusCreated, nil)
}

func TestAReusableSecretTellsWhetherARecipientOpenedIt(t *testing.T) {
	a := server(t)
	s := newSecret(t, 1024, false)
	a.upload(s)

	var meta metadata
	a.metadata(s, s.metadataToken).expect(t, "metadata", http.StatusOK, &meta)
	if meta.EncryptedMeta != s.envelope || meta.BlobSize != int64(len(s.blob)) || meta.BurnAfterRead {
		t.Errorf("metadata = %+v", meta)
	}
	meta.expectOpened(t, "before anyone opened it", false)

	// The owner looking at their own secret does not count, and can read it.
	var ownerSession retrievalSession
	a.startRetrieval(s, s.blobToken, s.deletionToken).expect(t, "owner's retrieval", http.StatusCreated, &ownerSession)
	a.readRange(s, ownerSession, 0, len(s.blob)-1)
	a.expectOpened(s, "after the owner opened it", false)

	// Nor does a refused attempt.
	a.startRetrieval(s, b64(randomBytes(t, 32)), "").expect(t, "retrieval, wrong blob token", http.StatusForbidden, nil)
	a.expectOpened(s, "after a refused attempt", false)

	// A recipient does, and it stays so.
	a.startRetrieval(s, s.blobToken, "").expect(t, "recipient's retrieval", http.StatusCreated, nil)
	a.expectOpened(s, "after a recipient opened it", true)
	a.startRetrieval(s, s.blobToken, s.deletionToken).expect(t, "owner's second retrieval", http.StatusCreated, nil)
	a.expectOpened(s, "after the owner opened it again", true)
}

func TestTheTenthWrongBlobTokenDeletesTheSecret(t *testing.T) {
	a := server(t)
	s := newSecret(t, 4096, false)
	a.upload(s)

	// Each wrong blob token says how many more the secret takes, and the
	// right one still opens it until the last.
	var refused gone
	for left := 9; left > 0; left-- {
		a.startRetrieval(s, b64(randomBytes(t, 32)), "").expect(t, "retrieval, wrong blob token", http.StatusForbidden, &refused)
		if got := refused.Details["attempts_left"]; got != float64(left) {
			t.Fatalf("attempts_left = %v, want %d", got, left)
		}
	}
	var session retrievalSession
	a.startRetrieval(s, s.blobToken, "").expect(t, "retrieval before the last wrong blob token", http.StatusCreated, &session)

	// The tenth is refused like the others, and deletes the secret: gone for
	// everyone, as if it never was, and the running download ends.
	a.startRetrieval(s, b64(randomBytes(t, 32)), "").expect(t, "the tenth wrong blob token", http.StatusForbidden, &refused)
	if got := refused.Details["attempts_left"]; got != float64(0) {
		t.Fatalf("attempts_left = %v, want 0", got)
	}
	a.expectNotThere(s, "after the tenth wrong blob token")
	header := bearer(session.SessionToken)
	header["Range"] = "bytes=0-99"
	a.do(http.MethodGet, "/api/v1/secrets/"+s.publicID+"/blob", header, nil).
		expect(t, "range read after the deletion", http.StatusForbidden, nil)
}

func TestAWrongDeletionTokenDoesNotMakeARecipientTheOwner(t *testing.T) {
	a := server(t)
	s := newSecret(t, 256, false)
	a.upload(s)

	// A deletion token that is not the secret's own proves nothing, so the
	// opening counts.
	a.startRetrieval(s, s.blobToken, b64(randomBytes(t, 32))).expect(t, "retrieval with a wrong deletion token", http.StatusCreated, nil)
	a.expectOpened(s, "after opening with a wrong deletion token", true)
}

func TestOnlyTheDeletionTokenDeletes(t *testing.T) {
	a := server(t)
	s := newSecret(t, 256, false)
	a.upload(s)

	a.deleteSecret(s, b64(randomBytes(t, 32))).expect(t, "delete, wrong token", http.StatusForbidden, nil)
	a.deleteSecret(s, s.deletionToken).expect(t, "delete", http.StatusNoContent, nil)

	a.expectNotThere(s, "after deletion")
}

func TestDeletingASecretEndsRunningDownloads(t *testing.T) {
	a := server(t)
	s := newSecret(t, 1024, false)
	a.upload(s)
	var session retrievalSession
	a.startRetrieval(s, s.blobToken, "").expect(t, "retrieval", http.StatusCreated, &session)
	a.readRange(s, session, 0, 99)

	a.deleteSecret(s, s.deletionToken).expect(t, "delete", http.StatusNoContent, nil)

	// The session would last a quarter of an hour, but what it reads is gone.
	header := bearer(session.SessionToken)
	header["Range"] = "bytes=0-99"
	a.do(http.MethodGet, "/api/v1/secrets/"+s.publicID+"/blob", header, nil).
		expect(t, "range read after deletion", http.StatusForbidden, nil)
}

func TestUploadRules(t *testing.T) {
	a := server(t)
	s := newSecret(t, 1024, false)
	var session uploadSession
	a.startUpload(s).expect(t, "start upload", http.StatusCreated, &session)
	a.startUpload(s).expect(t, "the same public id again", http.StatusConflict, nil)

	// A part has to match its declared hash.
	part := s.blob
	tampered := append([]byte{}, part...)
	tampered[0] ^= 1
	a.putPartWithHash(session, 1, 0, tampered, part).expect(t, "part with a wrong hash", http.StatusBadRequest, nil)

	// Repeating a part with the same bytes is safe; other bytes are refused.
	a.putPart(session, 1, 0, part).expect(t, "part", http.StatusOK, nil)
	a.putPart(session, 1, 0, part).expect(t, "the same part again", http.StatusOK, nil)
	a.putPart(session, 1, 0, tampered).expect(t, "the part with other bytes", http.StatusConflict, nil)

	// The upload token is checked.
	other := session
	other.UploadToken = b64(randomBytes(t, 32))
	a.putPart(other, 1, 0, part).expect(t, "part with a wrong upload token", http.StatusForbidden, nil)

	// An abandoned upload cannot be completed afterwards.
	a.abortUpload(session).expect(t, "abort", http.StatusNoContent, nil)
	a.completeUpload(session).expect(t, "complete after abort", http.StatusConflict, nil)
}

func TestASecretIsNotThereUntilItsUploadCompletes(t *testing.T) {
	a := server(t)
	s := newSecret(t, 512, false)
	var session uploadSession
	a.startUpload(s).expect(t, "start upload", http.StatusCreated, &session)

	// An upload under way is nobody's secret yet, not even its owner's.
	notThere := func(when string) {
		t.Helper()
		a.metadata(s, s.metadataToken).expect(t, "metadata "+when, http.StatusNotFound, nil)
		a.startRetrieval(s, s.blobToken, "").expect(t, "retrieval "+when, http.StatusNotFound, nil)
		a.deleteSecret(s, s.deletionToken).expect(t, "delete "+when, http.StatusNotFound, nil)
	}
	notThere("before the first part")
	a.putPart(session, 1, 0, s.blob).expect(t, "part", http.StatusOK, nil)
	notThere("before the upload completes")

	a.completeUpload(session).expect(t, "complete upload", http.StatusCreated, nil)
	var meta metadata
	a.metadata(s, s.metadataToken).expect(t, "metadata after the upload completed", http.StatusOK, &meta)
	if meta.EncryptedMeta != s.envelope {
		t.Errorf("metadata = %+v", meta)
	}
}

func TestAnAbandonedUploadFreesItsPublicID(t *testing.T) {
	a := server(t)
	s := newSecret(t, 512, false)
	var abandoned uploadSession
	a.startUpload(s).expect(t, "start upload", http.StatusCreated, &abandoned)
	a.putPart(abandoned, 1, 0, s.blob).expect(t, "part", http.StatusOK, nil)
	a.abortUpload(abandoned).expect(t, "abort", http.StatusNoContent, nil)
	a.abortUpload(abandoned).expect(t, "abort again", http.StatusNoContent, nil)

	// Nothing of the secret is left, and its public id can be used again.
	a.metadata(s, s.metadataToken).expect(t, "metadata after the abort", http.StatusNotFound, nil)
	a.upload(s)

	// The abandoned session still cannot make anything, nor undo the new secret.
	a.completeUpload(abandoned).expect(t, "complete the abandoned upload", http.StatusConflict, nil)
	var meta metadata
	a.metadata(s, s.metadataToken).expect(t, "metadata of the second upload", http.StatusOK, &meta)
	if meta.EncryptedMeta != s.envelope {
		t.Errorf("metadata = %+v", meta)
	}
}

func TestMalformedRequestsAreRefused(t *testing.T) {
	a := server(t)
	a.do(http.MethodPost, "/api/v1/secrets/uploads", nil, []byte("{not json")).expect(t, "upload, not JSON", http.StatusBadRequest, nil)
	s := newSecret(t, 16, false)
	s.envelope = "v1$whatever"
	a.startUpload(s).expect(t, "upload, wrong envelope", http.StatusBadRequest, nil)
	a.do(http.MethodGet, "/api/v1/secrets/not-an-id/meta", map[string]string{"X-Metadata-Token": b64(randomBytes(t, 32))}, nil).
		expect(t, "metadata, malformed id", http.StatusBadRequest, nil)
}

func TestDeletedSecretsAreGoneWhetherOrNotSomeoneOpenedThem(t *testing.T) {
	a := server(t)

	// A one-time secret deleted before anyone opened it.
	oneTime := newSecret(t, 256, true)
	a.upload(oneTime)
	a.deleteSecret(oneTime, oneTime.deletionToken).expect(t, "delete the one-time secret", http.StatusNoContent, nil)
	a.expectNotThere(oneTime, "after deleting the one-time secret")

	// A reusable secret a recipient had opened, then deleted.
	reusable := newSecret(t, 256, false)
	a.upload(reusable)
	a.startRetrieval(reusable, reusable.blobToken, "").expect(t, "recipient's retrieval", http.StatusCreated, nil)
	a.expectOpened(reusable, "after a recipient opened it", true)
	a.deleteSecret(reusable, reusable.deletionToken).expect(t, "delete the opened reusable secret", http.StatusNoContent, nil)
	a.expectNotThere(reusable, "after deleting the opened reusable secret")
}

// TestTimesAreKeptToTheMinute checks the times a secret is told: to the
// minute, the lifetime counted from the completed upload and never shorter
// than chosen, and the same span between creation and expiry for every
// secret of a lifetime, so that they do not tell how long the upload took.
func TestTimesAreKeptToTheMinute(t *testing.T) {
	for expiration, lifetime := range map[string]time.Duration{"5m": 5 * time.Minute, "1h": time.Hour, "7d": 7 * 24 * time.Hour} {
		t.Run(expiration, func(t *testing.T) {
			a := server(t)
			s := newSecret(t, 512, false)
			s.expiration = expiration
			toTheMinute := func(what string, at time.Time) {
				t.Helper()
				if at.IsZero() || !at.Equal(at.Truncate(time.Minute)) {
					t.Errorf("%s = %v, want a time to the minute", what, at)
				}
			}

			var session uploadSession
			a.startUpload(s).expect(t, "start upload", http.StatusCreated, &session)
			toTheMinute("the upload's provisional expires_at", session.ExpiresAt)
			toTheMinute("upload_expires_at", session.UploadExpiresAt)
			a.putPart(session, 1, 0, s.blob).expect(t, "part", http.StatusOK, nil)

			before := time.Now()
			var done completed
			a.completeUpload(session).expect(t, "complete upload", http.StatusCreated, &done)
			var meta metadata
			a.metadata(s, s.metadataToken).expect(t, "metadata", http.StatusOK, &meta)

			toTheMinute("the completed upload's expires_at", done.ExpiresAt)
			toTheMinute("created_at", meta.CreatedAt)
			toTheMinute("expires_at", meta.ExpiresAt)
			if !meta.ExpiresAt.Equal(done.ExpiresAt) {
				t.Errorf("metadata expires_at = %v, the completed upload said %v", meta.ExpiresAt, done.ExpiresAt)
			}
			if span := meta.ExpiresAt.Sub(meta.CreatedAt); span != lifetime+time.Minute {
				t.Errorf("expires_at - created_at = %v, want %v and a minute", span, lifetime)
			}
			// The server's clock is the test's, give or take a little.
			const skew = 5 * time.Second
			if left := done.ExpiresAt.Sub(before); left < lifetime-skew {
				t.Errorf("the secret lives %v from completing, want at least %v", left, lifetime)
			}
			if created := meta.CreatedAt; created.Before(before.Add(-time.Minute-skew)) || created.After(time.Now().Add(skew)) {
				t.Errorf("created_at = %v, want the minute the upload completed in, at about %v", created, before)
			}
		})
	}
}

// TestAGoneSecretsLinkCannotBeReused plays someone who intercepted a link:
// they can derive everything a secret under it needs, so after opening a
// one-time secret, or after its owner deleted it, they try to upload their
// own content under the same link for its recipient to read. The id stays
// taken until the secret's expiry, so that is refused like any id in use,
// and the link still finds nothing.
func TestAGoneSecretsLinkCannotBeReused(t *testing.T) {
	a := server(t)

	// What an upload under an id in use is told.
	inUse := newSecret(t, 1, false)
	var session uploadSession
	a.startUpload(inUse).expect(t, "an upload", http.StatusCreated, &session)
	duplicate := newSecret(t, 1, false)
	duplicate.publicID = inUse.publicID
	taken := a.startUpload(duplicate)
	taken.expect(t, "an upload under an id in use", http.StatusConflict, nil)
	a.abortUpload(session).expect(t, "abort the upload", http.StatusNoContent, nil)

	for _, end := range []string{"opened", "deleted"} {
		s := newSecret(t, 512, true)
		a.upload(s)
		switch end {
		case "opened":
			a.startRetrieval(s, s.blobToken, "").expect(t, "the interceptor opens it", http.StatusCreated, nil)
		case "deleted":
			a.deleteSecret(s, s.deletionToken).expect(t, "the owner deletes it", http.StatusNoContent, nil)
		}

		// Everything but the owner's deletion token comes from the link.
		fake := newSecret(t, 512, true)
		fake.publicID, fake.metadataToken, fake.blobToken = s.publicID, s.metadataToken, s.blobToken
		r := a.startUpload(fake)
		r.expect(t, "an upload under the link of a secret that was "+end, http.StatusConflict, nil)
		if !bytes.Equal(r.body, taken.body) {
			t.Errorf("reusing the link of a secret that was %s answers %s; an id in use gets %s", end, r.body, taken.body)
		}
		a.expectNotThere(s, "after the reuse was refused, "+end)
	}
}
