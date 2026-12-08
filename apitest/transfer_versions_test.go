package apitest

import (
	"maps"
	"net/http"
	"testing"
)

// The relay speaks version 2 of handing a link over with a code, whose
// offer carries an encapsulation key and whose answer a ciphertext. A client
// of version 1 names no version, or version 1: it is told to update, and
// nothing is opened or claimed for it. (A version 1 transfer the relay
// opened before it stopped doing so is the handler tests' to check: from
// outside, there is no way to make one any more.)

const (
	encapsulationKeyBytes = 1184
	ciphertextBytes       = 1088
)

// claimedTransferV2 is what a version 2 receiver gets for its claim.
type claimedTransferV2 struct {
	TransferID    string `json:"transfer_id"`
	ReceiverToken string `json:"receiver_token"`
	Offer         string `json:"offer"`
	Version       int    `json:"version"`
	EK            string `json:"ek"`
}

// refused is the body of a 400: the words, and for a claim across versions
// which side has to update.
type refused struct {
	Error   string         `json:"error"`
	Details map[string]any `json:"details"`
}

// openTransferV2 opens a version 2 transfer: its offer carries the sender's
// encapsulation key next to the share.
func (a api) openTransferV2() (id, offer, ek string, opened openedTransfer) {
	a.t.Helper()
	id, offer, ek = b64(randomBytes(a.t, 32)), b64(randomBytes(a.t, 32)), b64(randomBytes(a.t, encapsulationKeyBytes))
	a.post("/api/v1/transfers", nil, map[string]any{"transfer_id": id, "offer": offer, "version": 2, "ek": ek}).
		expect(a.t, "open a version 2 transfer", http.StatusCreated, &opened)
	if opened.Nameplate < 1 || opened.Nameplate > 999 || opened.SenderToken == "" {
		a.t.Fatalf("opened = %+v", opened)
	}
	return id, offer, ek, opened
}

// endTransfer closes a transfer, which frees its nameplate. Closing one
// that has ended changes nothing.
func (a api) endTransfer(id, senderToken string) {
	a.t.Helper()
	if r := a.do(http.MethodDelete, "/api/v1/transfers/"+id, bearer(senderToken), nil); r.status != http.StatusNoContent {
		a.t.Errorf("close the transfer: status %d; body %s", r.status, r.body)
	}
}

func claim(nameplate int) map[string]int { return claimAs(nameplate, 2) }

func claimAs(nameplate, version int) map[string]int {
	return map[string]int{"nameplate": nameplate, "version": version}
}

// refusedFor checks that a request got a 400 with words for the person
// reading them and the given reason, or none when reason is empty.
func (r reply) refusedFor(t *testing.T, what, reason string) {
	t.Helper()
	var body refused
	r.expect(t, what, http.StatusBadRequest, &body)
	got, _ := body.Details["reason"].(string)
	if body.Error == "" || got != reason {
		t.Errorf("%s: refused with %s, want words and the reason %q", what, r.body, reason)
	}
}

func TestAVersion2TransferRelaysTheKeyAndTheCiphertext(t *testing.T) {
	a := serverInTurn(t)
	id, offer, ek, opened := a.openTransferV2()
	defer a.endTransfer(id, opened.SenderToken)

	// The claim names the version, and hands over the sender's key with its
	// share.
	var claimed claimedTransferV2
	a.post("/api/v1/transfers/claim", nil, claimAs(opened.Nameplate, 2)).expect(t, "claim", http.StatusOK, &claimed)
	if claimed.TransferID != id || claimed.ReceiverToken == "" || claimed.Version != 2 {
		t.Fatalf("claimed transfer %q as version %d, with a token of %d characters", claimed.TransferID, claimed.Version, len(claimed.ReceiverToken))
	}
	if claimed.Offer != offer || claimed.EK != ek {
		t.Fatal("the offer or the encapsulation key came back changed")
	}

	// The answer carries the receiver's ciphertext and is written once, the
	// ciphertext included.
	answer := map[string]string{
		"share":        b64(randomBytes(t, 32)),
		"ct":           b64(randomBytes(t, ciphertextBytes)),
		"confirmation": b64(randomBytes(t, 32)),
	}
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, answer).expect(t, "answer", http.StatusNoContent, nil)
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, answer).expect(t, "the same answer again", http.StatusNoContent, nil)
	otherCiphertext := maps.Clone(answer)
	otherCiphertext["ct"] = b64(randomBytes(t, ciphertextBytes))
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, otherCiphertext).
		expect(t, "the same answer with another ciphertext", http.StatusConflict, nil)

	var got map[string]string
	a.leg(http.MethodGet, id, "answer", opened.SenderToken, nil).expect(t, "sender reads the answer", http.StatusOK, &got)
	if !maps.Equal(got, answer) {
		t.Error("the answer came back changed, or with other members than share, ct and confirmation")
	}

	// The delivery is the same in both versions.
	sealed := b64(randomBytes(t, 552))
	a.leg(http.MethodPost, id, "delivery", opened.SenderToken, map[string]string{"sealed": sealed}).
		expect(t, "delivery", http.StatusNoContent, nil)
	var delivery map[string]string
	a.leg(http.MethodGet, id, "delivery", claimed.ReceiverToken, nil).expect(t, "receiver reads the delivery", http.StatusOK, &delivery)
	if delivery["sealed"] != sealed {
		t.Error("the delivery came back changed")
	}
}

func TestAnEncapsulationKeyAndACiphertextBelongToVersion2AtTheirSizes(t *testing.T) {
	a := serverInTurn(t)
	key := b64(randomBytes(t, encapsulationKeyBytes))

	// None of these opens a transfer.
	for what, extra := range map[string]map[string]any{
		"version 2 without a key":             {"version": 2},
		"version 2 with a key one byte short": {"version": 2, "ek": b64(randomBytes(t, encapsulationKeyBytes-1))},
		"version 2 with a key one byte long":  {"version": 2, "ek": b64(randomBytes(t, encapsulationKeyBytes+1))},
		"version 2 with a padded key":         {"version": 2, "ek": key + "="},
		"version 0":                           {"version": 0},
		"version 3":                           {"version": 3, "ek": key},
		"a version written as a string":       {"version": "2", "ek": key},
		"version two and a half":              {"version": 2.5, "ek": key},
	} {
		offer := map[string]any{"transfer_id": b64(randomBytes(t, 32)), "offer": b64(randomBytes(t, 32))}
		maps.Copy(offer, extra)
		a.post("/api/v1/transfers", nil, offer).refusedFor(t, "open "+what, "")
	}
	// Nor do these, from a client that is behind and is told so.
	for what, extra := range map[string]map[string]any{
		"without a version":     {},
		"version 1":             {"version": 1},
		"version 1 with a key":  {"version": 1, "ek": key},
		"no version with a key": {"ek": key},
	} {
		offer := map[string]any{"transfer_id": b64(randomBytes(t, 32)), "offer": b64(randomBytes(t, 32))}
		maps.Copy(offer, extra)
		a.post("/api/v1/transfers", nil, offer).refusedFor(t, "open "+what, "client_too_old")
	}

	// A version 2 answer needs its ciphertext. A refused answer is not the
	// one answer the transfer takes.
	id, _, _, opened := a.openTransferV2()
	defer a.endTransfer(id, opened.SenderToken)
	var claimed claimedTransferV2
	a.post("/api/v1/transfers/claim", nil, claimAs(opened.Nameplate, 2)).expect(t, "claim", http.StatusOK, &claimed)
	answer := map[string]string{"share": b64(randomBytes(t, 32)), "confirmation": b64(randomBytes(t, 32))}
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, answer).refusedFor(t, "a version 2 answer without a ciphertext", "")
	answer["ct"] = b64(randomBytes(t, ciphertextBytes-1))
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, answer).refusedFor(t, "a ciphertext one byte short", "")
	answer["ct"] = b64(randomBytes(t, encapsulationKeyBytes))
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, answer).refusedFor(t, "a key where the ciphertext belongs", "")
	answer["ct"] = b64(randomBytes(t, ciphertextBytes))
	a.leg(http.MethodPost, id, "answer", claimed.ReceiverToken, answer).expect(t, "the whole answer", http.StatusNoContent, nil)

}

func TestAnOlderReceiverIsToldToUpdateAndTheClaimIsNotSpent(t *testing.T) {
	a := serverInTurn(t)

	// A receiver that is behind: one from before versions names none, a
	// later one names its own. It is the one to update, and the same code
	// works once it has.
	id, _, _, opened := a.openTransferV2()
	defer a.endTransfer(id, opened.SenderToken)
	a.post("/api/v1/transfers/claim", nil, map[string]int{"nameplate": opened.Nameplate}).
		refusedFor(t, "a claim that names no version, for a version 2 transfer", "client_too_old")
	a.post("/api/v1/transfers/claim", nil, claimAs(opened.Nameplate, 1)).
		refusedFor(t, "a version 1 claim for a version 2 transfer", "client_too_old")
	var claimed claimedTransferV2
	a.post("/api/v1/transfers/claim", nil, claimAs(opened.Nameplate, 2)).
		expect(t, "the version 2 claim after two refused ones", http.StatusOK, &claimed)
	if claimed.TransferID != id {
		t.Errorf("claimed %q, want %q", claimed.TransferID, id)
	}

	// The claim of an older receiver is refused before the nameplate is
	// looked at: for a taken one it hears the same as for a free one.
	a.post("/api/v1/transfers/claim", nil, map[string]int{"nameplate": opened.Nameplate}).
		refusedFor(t, "a claim that names no version, for a taken transfer", "client_too_old")

	// A version nobody speaks is refused for what it is, whatever the
	// nameplate holds.
	a.post("/api/v1/transfers/claim", nil, claimAs(opened.Nameplate, 3)).refusedFor(t, "a version 3 claim", "")
	a.post("/api/v1/transfers/claim", nil, claimAs(opened.Nameplate, 0)).refusedFor(t, "a version 0 claim", "")
}
