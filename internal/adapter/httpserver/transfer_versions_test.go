package httpserver

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/secretli/server/internal/domain"
	"github.com/secretli/server/internal/platform/config"
	tokencrypto "github.com/secretli/server/internal/platform/crypto"
)

// Version 2 of the hand-over through the relay, and what becomes of a
// request that speaks version 1: the relay opens and claims no transfer of
// that version any more. A version 1 transfer it opened before can still
// run to its end; the tests put one into the repository as it would be left.

var (
	offerShare       = filled(domain.TransferShareBytes, 'a')
	encapsulationKey = filled(domain.TransferEncapsulationKeyBytes, 'k')
	answerCiphertext = filled(domain.TransferCiphertextBytes, 'c')
)

// claimedV2 is the answer to claiming a version 2 transfer.
type claimedV2 struct {
	TransferID    string `json:"transfer_id"`
	ReceiverToken string `json:"receiver_token"`
	Offer         string `json:"offer"`
	Version       int    `json:"version"`
	EK            string `json:"ek"`
}

// leftoverV1 is a version 1 transfer as the relay opened it before it stopped
// doing so, claimed or not, and the tokens of its two sides.
func (s *transferTestServer) leftoverV1(t *testing.T, claimed bool) (opened openedTransfer, receiverToken string) {
	t.Helper()
	opened = openedTransfer{TransferID: newTransferID(t), SenderToken: newTransferID(t)}
	now := time.Now()
	transfer := &domain.Transfer{
		TransferID:      opened.TransferID,
		SenderTokenHash: tokencrypto.TokenHash(opened.SenderToken),
		Version:         domain.TransferVersion1,
		Offer:           offerShare,
		CreatedAt:       now,
		ExpiresAt:       now.Add(transferTTL),
	}
	if claimed {
		receiverToken = newTransferID(t)
		transfer.ReceiverTokenHash = tokencrypto.TokenHash(receiverToken)
	}
	if err := s.repo.CreateTransfer(context.Background(), transfer, maxTransferNameplate, now); err != nil {
		t.Fatal(err)
	}
	opened.Nameplate = transfer.Nameplate
	return opened, receiverToken
}

// refusal is the body of a refused request.
type refusal struct {
	Error   string            `json:"error"`
	Details map[string]string `json:"details"`
}

func (s *transferTestServer) createV2(t *testing.T, transferID string, ek []byte) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, http.MethodPost, "/api/v1/transfers", "", map[string]any{
		"transfer_id": transferID, "offer": b64(offerShare), "version": 2, "ek": b64(ek),
	})
}

func (s *transferTestServer) openV2(t *testing.T) openedTransfer {
	t.Helper()
	id := newTransferID(t)
	rec := s.createV2(t, id, encapsulationKey)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: status = %d, body = %s", rec.Code, rec.Body)
	}
	opened := decode[openedTransfer](t, rec)
	opened.TransferID = id
	return opened
}

// claimAs claims as a receiver that speaks version; 0 is one that names
// none, as the clients of version 1 do.
func (s *transferTestServer) claimAs(t *testing.T, nameplate, version int) *httptest.ResponseRecorder {
	t.Helper()
	body := map[string]int{"nameplate": nameplate}
	if version != 0 {
		body["version"] = version
	}
	return s.do(t, http.MethodPost, "/api/v1/transfers/claim", "", body)
}

func (s *transferTestServer) claimV2(t *testing.T, nameplate int) claimedV2 {
	t.Helper()
	rec := s.claimAs(t, nameplate, 2)
	if rec.Code != http.StatusOK {
		t.Fatalf("claim: status = %d, body = %s", rec.Code, rec.Body)
	}
	return decode[claimedV2](t, rec)
}

func (s *transferTestServer) answerV2(t *testing.T, transferID, token string, share, ciphertext, confirmation []byte) *httptest.ResponseRecorder {
	t.Helper()
	return s.do(t, http.MethodPost, legPath(transferID, "answer"), token,
		map[string]string{"share": b64(share), "ct": b64(ciphertext), "confirmation": b64(confirmation)})
}

// keys are the names in a JSON object, sorted.
func keys(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	return slices.Sorted(maps.Keys(decode[map[string]any](t, rec)))
}

// expectRefusedFor checks a request refused over its version: a 400
// that names who has to update, in words for the person and as a reason for
// the client.
func expectRefusedFor(t *testing.T, what string, rec *httptest.ResponseRecorder, reason, words string) {
	t.Helper()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("%s: status = %d, want 400; body = %s", what, rec.Code, rec.Body)
	}
	got := decode[refusal](t, rec)
	if got.Details["reason"] != reason {
		t.Errorf("%s: reason = %q, want %q", what, got.Details["reason"], reason)
	}
	if !strings.Contains(got.Error, words) || !strings.Contains(got.Error, "update") {
		t.Errorf("%s: error = %q, want it to say %q and to update", what, got.Error, words)
	}
}

func TestTransferVersion2RelaysTheEncapsulationKeyAndTheCiphertext(t *testing.T) {
	s := newTransferTestServer(t)
	sender := s.openV2(t)

	receiver := s.claimV2(t, sender.Nameplate)
	if receiver.TransferID != sender.TransferID || receiver.Offer != b64(offerShare) {
		t.Fatalf("claimed = %+v", receiver)
	}
	if receiver.Version != 2 || receiver.EK != b64(encapsulationKey) {
		t.Errorf("claim returned version %d and ek %.12s…, want 2 and the sender's key", receiver.Version, receiver.EK)
	}
	id := sender.TransferID

	expectStatus(t, "answer", s.answerV2(t, id, receiver.ReceiverToken, answerShare, answerCiphertext, answerTag), http.StatusNoContent)
	answered := decode[map[string]string](t, s.awaitAnswer(t, id, sender.SenderToken))
	want := map[string]string{"share": b64(answerShare), "ct": b64(answerCiphertext), "confirmation": b64(answerTag)}
	if !maps.Equal(answered, want) {
		t.Errorf("answer = %v, want the receiver's share, ciphertext and tag", answered)
	}

	expectStatus(t, "deliver", s.deliver(t, id, sender.SenderToken, sealedLink), http.StatusNoContent)
	if got := field(t, s.awaitDelivery(t, id, receiver.ReceiverToken), "sealed"); !bytes.Equal(got, sealedLink) {
		t.Errorf("delivery = %q", got)
	}
}

// A sender of version 1 is told to update, and nothing is opened for it.
func TestTransferIsNotOpenedForAnOlderSender(t *testing.T) {
	s := newTransferTestServer(t)
	for name, extra := range map[string]map[string]any{
		"no version":             {},
		"version 1 by name":      {"version": 1},
		"version 1 with a key":   {"version": 1, "ek": b64(encapsulationKey)},
		"no version, with a key": {"ek": b64(encapsulationKey)},
	} {
		body := map[string]any{"transfer_id": newTransferID(t), "offer": b64(offerShare)}
		maps.Copy(body, extra)
		rec := s.do(t, http.MethodPost, "/api/v1/transfers", "", body)
		expectRefusedFor(t, name, rec, "client_too_old", "this version of secretli is too old")
	}
	if len(s.repo.transfers) != 0 {
		t.Errorf("the refused requests opened %d transfers", len(s.repo.transfers))
	}
}

func TestTransferOfferCarriesAnEncapsulationKeyExactlyInVersion2(t *testing.T) {
	s := newTransferTestServer(t)
	create := func(body map[string]any) *httptest.ResponseRecorder {
		body["transfer_id"], body["offer"] = newTransferID(t), b64(offerShare)
		return s.do(t, http.MethodPost, "/api/v1/transfers", "", body)
	}

	for name, tc := range map[string]struct {
		body map[string]any
		want int
	}{
		"version 2 with its key":    {map[string]any{"version": 2, "ek": b64(encapsulationKey)}, http.StatusCreated},
		"version 2 without a key":   {map[string]any{"version": 2}, http.StatusBadRequest},
		"version 2, key one short":  {map[string]any{"version": 2, "ek": b64(encapsulationKey[1:])}, http.StatusBadRequest},
		"version 2, key one long":   {map[string]any{"version": 2, "ek": b64(append(bytes.Clone(encapsulationKey), 0))}, http.StatusBadRequest},
		"version 2, a share as key": {map[string]any{"version": 2, "ek": b64(offerShare)}, http.StatusBadRequest},
		"version 2, padded base64":  {map[string]any{"version": 2, "ek": b64(encapsulationKey) + "="}, http.StatusBadRequest},
		"version 0":                 {map[string]any{"version": 0}, http.StatusBadRequest},
		"version 3":                 {map[string]any{"version": 3, "ek": b64(encapsulationKey)}, http.StatusBadRequest},
	} {
		expectStatus(t, name, create(tc.body), tc.want)
	}
}

// The receiver that is behind is told to update, and the code still works
// once it has: the refused claim took nothing. It is told so before the
// nameplate is looked at, so it learns nothing about one.
func TestTransferClaimByAnOlderReceiverIsRefusedAndNotSpent(t *testing.T) {
	s := newTransferTestServer(t)
	sender := s.openV2(t)

	for _, version := range []int{0, 1} {
		refused := s.claimAs(t, sender.Nameplate, version)
		expectRefusedFor(t, fmt.Sprintf("claim as version %d", version), refused, "client_too_old", "this version of secretli is too old")
	}
	if stored := s.repo.transfers[sender.TransferID]; stored.Claimed() {
		t.Fatal("the refused claims took the transfer")
	}

	receiver := s.claimV2(t, sender.Nameplate)
	if receiver.TransferID != sender.TransferID {
		t.Errorf("claimed %q after the refusals, want %q", receiver.TransferID, sender.TransferID)
	}

	for what, nameplate := range map[string]int{"a taken nameplate": sender.Nameplate, "a free one": sender.Nameplate + 1} {
		for _, version := range []int{0, 1} {
			refused := s.claimAs(t, nameplate, version)
			expectRefusedFor(t, fmt.Sprintf("claim of %s as version %d", what, version), refused, "client_too_old", "this version of secretli is too old")
		}
	}
}

// A version 1 transfer from before the relay stopped opening them: a
// receiver learns that the sender is behind, and the transfer is not spent.
func TestTransferClaimOfAnOlderSendersTransferIsRefusedAndNotSpent(t *testing.T) {
	s := newTransferTestServer(t)
	sender, _ := s.leftoverV1(t, false)

	refused := s.claimAs(t, sender.Nameplate, 2)
	expectRefusedFor(t, "claim as version 2", refused, "peer_too_old", "the other device runs an outdated secretli")
	if stored := s.repo.transfers[sender.TransferID]; stored.Claimed() {
		t.Fatal("the refused claim took the transfer")
	}
}

func TestTransferClaimChecksTheVersionItNames(t *testing.T) {
	s := newTransferTestServer(t)
	sender := s.openV2(t)

	for _, version := range []int{-1, 3} {
		rec := s.claimAs(t, sender.Nameplate, version)
		expectStatus(t, fmt.Sprintf("claim as version %d", version), rec, http.StatusBadRequest)
		if reason := decode[refusal](t, rec).Details["reason"]; reason != "" {
			t.Errorf("claim as version %d: reason %q, want none: nobody can update to it", version, reason)
		}
	}

	// A transfer that is taken is taken.
	s.claimV2(t, sender.Nameplate)
	expectStatus(t, "second claim", s.claimAs(t, sender.Nameplate, 2), http.StatusConflict)
}

func TestTransferAnswerCarriesACiphertextExactlyInVersion2(t *testing.T) {
	s := newTransferTestServer(t)
	sender := s.openV2(t)
	receiver := s.claimV2(t, sender.Nameplate)
	id, token := sender.TransferID, receiver.ReceiverToken

	// An answer as version 1 has it, which a receiver that fell back would send.
	withoutCiphertext := s.do(t, http.MethodPost, legPath(id, "answer"), token,
		map[string]string{"share": b64(answerShare), "confirmation": b64(answerTag)})
	expectStatus(t, "no ciphertext", withoutCiphertext, http.StatusBadRequest)
	expectStatus(t, "one short", s.answerV2(t, id, token, answerShare, answerCiphertext[1:], answerTag), http.StatusBadRequest)
	expectStatus(t, "one long", s.answerV2(t, id, token, answerShare, append(bytes.Clone(answerCiphertext), 0), answerTag), http.StatusBadRequest)
	expectStatus(t, "an encapsulation key instead", s.answerV2(t, id, token, answerShare, encapsulationKey, answerTag), http.StatusBadRequest)
	if stored := s.repo.transfers[id]; stored.Answered() {
		t.Fatal("a refused answer was stored")
	}

	expectStatus(t, "answer", s.answerV2(t, id, token, answerShare, answerCiphertext, answerTag), http.StatusNoContent)
	expectStatus(t, "the same answer again", s.answerV2(t, id, token, answerShare, answerCiphertext, answerTag), http.StatusNoContent)
	other := filled(domain.TransferCiphertextBytes, 'x')
	expectStatus(t, "another ciphertext", s.answerV2(t, id, token, answerShare, other, answerTag), http.StatusConflict)

	// A version 1 transfer, claimed before the relay stopped opening them,
	// runs to its end: it has no place for a ciphertext, and its answer is
	// handed on as it always was.
	old, oldReceiver := s.leftoverV1(t, true)
	withCiphertext := s.answerV2(t, old.TransferID, oldReceiver, answerShare, answerCiphertext, answerTag)
	expectStatus(t, "a ciphertext in version 1", withCiphertext, http.StatusBadRequest)
	oldAnswer := s.do(t, http.MethodPost, legPath(old.TransferID, "answer"), oldReceiver,
		map[string]string{"share": b64(answerShare), "confirmation": b64(answerTag)})
	expectStatus(t, "answer in version 1", oldAnswer, http.StatusNoContent)
	answered := s.awaitAnswer(t, old.TransferID, old.SenderToken)
	if got, want := keys(t, answered), []string{"confirmation", "share"}; !slices.Equal(got, want) {
		t.Errorf("the version 1 answer came as %v, want %v", got, want)
	}
}

// The whole application reads requests with its own JSON rules, which the
// handler tests above bypass. What a version is taken from depends on them.
func TestTransferVersionAsTheApplicationReadsIt(t *testing.T) {
	app := newTestApp(t, config.Config{RateLimitMultiplier: 100})
	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		app.echo.ServeHTTP(rec, req)
		return rec
	}
	create := func(rest string) *httptest.ResponseRecorder {
		return post("/api/v1/transfers", fmt.Sprintf(`{"transfer_id":%q,"offer":%q%s}`, newTransferID(t), b64(offerShare), rest))
	}
	ek := fmt.Sprintf(`,"ek":%q`, b64(encapsulationKey))

	for name, tc := range map[string]struct {
		rest string
		want int
	}{
		"no version":                {``, http.StatusBadRequest},
		"version null":              {`,"version":null`, http.StatusBadRequest},
		"a member nobody knows":     {`,"version":2,"future":true` + ek, http.StatusCreated},
		"version 2":                 {`,"version":2` + ek, http.StatusCreated},
		"version as a string":       {`,"version":"2"` + ek, http.StatusBadRequest},
		"version with a fraction":   {`,"version":2.5` + ek, http.StatusBadRequest},
		"version named twice":       {`,"version":1,"version":2` + ek, http.StatusBadRequest},
		"version 2, key not a text": {`,"version":2,"ek":7`, http.StatusBadRequest},
	} {
		expectStatus(t, name, create(tc.rest), tc.want)
	}

	// A claim without a version is told to update, in these words.
	opened := decode[openedTransfer](t, create(`,"version":2`+ek))
	refused := post("/api/v1/transfers/claim", fmt.Sprintf(`{"nameplate":%d}`, opened.Nameplate))
	expectRefusedFor(t, "claim without a version", refused, "client_too_old", "too old")
	if got, want := strings.TrimSpace(refused.Body.String()),
		`{"error":"this version of secretli is too old to hand over links with a code: update it, then try again","details":{"reason":"client_too_old"}}`; got != want {
		t.Errorf("refusal = %s\nwant      %s", got, want)
	}
	claimed := post("/api/v1/transfers/claim", fmt.Sprintf(`{"nameplate":%d,"version":2}`, opened.Nameplate))
	expectStatus(t, "claim as version 2", claimed, http.StatusOK)
	if got := decode[claimedV2](t, claimed); got.Version != 2 || got.EK != b64(encapsulationKey) {
		t.Errorf("claim returned version %d and ek %.12s…", got.Version, got.EK)
	}

	expectRefusedFor(t, "open without a version", create(``), "client_too_old", "too old")
}
