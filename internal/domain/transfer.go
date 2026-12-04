package domain

import "time"

const (
	TransferSideSender   = "sender"
	TransferSideReceiver = "receiver"

	// Close reasons. The delivery closes a transfer as done and the server
	// marks it expired; a side may report cancelled or mismatch.
	TransferCloseDone      = "done"
	TransferCloseCancelled = "cancelled"
	TransferCloseMismatch  = "mismatch"
	TransferCloseExpired   = "expired"

	// Versions of the hand-over, which the sender names when it opens a
	// transfer; a request that names none speaks version 1. Version 1 is a
	// PAKE alone. Version 2 adds an ML-KEM-768 encapsulation: its offer
	// carries the sender's encapsulation key and its answer the receiver's
	// ciphertext. The two do not interoperate, so a transfer goes only to a
	// receiver of its own version.
	TransferVersion1 = 1
	TransferVersion2 = 2

	// Exact sizes of the relayed values, fixed by the client protocol
	// (section 11 of the specification in secretli/format): ristretto255
	// shares, an HMAC-SHA512 tag truncated to 32 bytes, a link padded to 512
	// bytes and sealed with XChaCha20-Poly1305 (24-byte nonce, 16-byte tag),
	// and in version 2 an ML-KEM-768 encapsulation key and ciphertext.
	TransferShareBytes            = 32
	TransferConfirmationBytes     = 32
	TransferDeliveryBytes         = 552
	TransferEncapsulationKeyBytes = 1184
	TransferCiphertextBytes       = 1088
)

// Transfer is the relay mailbox of one short-code hand-over, in three legs:
// the sender's offer, the receiver's answer and the sender's delivery. The
// server keeps only token hashes, public key-exchange values and ciphertext.
type Transfer struct {
	// TransferID is chosen by the sender: it is also the PAKE session id.
	TransferID        string
	Nameplate         int
	SenderTokenHash   string
	ReceiverTokenHash string
	// Version is the hand-over's: TransferVersion1 or TransferVersion2.
	Version int
	// Offer is the sender's PAKE share, and OfferEK its ML-KEM encapsulation
	// key, which only a version 2 transfer has.
	Offer   []byte
	OfferEK []byte
	// AnswerShare and AnswerConfirmation are the receiver's PAKE share and
	// the tag proving it used the same code, and AnswerCT its ML-KEM
	// ciphertext, which only a version 2 transfer has. Written together.
	AnswerShare        []byte
	AnswerCT           []byte
	AnswerConfirmation []byte
	// Delivery is the sealed link; storing it closes the transfer as done.
	Delivery    []byte
	CloseReason string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	ClosedAt    *time.Time
}

// Claimed reports whether a receiver joined.
func (t *Transfer) Claimed() bool {
	return t.ReceiverTokenHash != ""
}

// Answered reports whether the receiver's answer is stored.
func (t *Transfer) Answered() bool {
	return t.AnswerShare != nil
}

// Delivered reports whether the sealed link is stored.
func (t *Transfer) Delivered() bool {
	return t.Delivery != nil
}

// Ended reports whether the transfer was closed or ran out.
func (t *Transfer) Ended(now time.Time) bool {
	return t.ClosedAt != nil || !now.Before(t.ExpiresAt)
}

// ValidTransferVersion reports whether version is one the relay carries.
func ValidTransferVersion(version int) bool {
	return version == TransferVersion1 || version == TransferVersion2
}

// ValidTransferCloseReason reports whether a side may close with reason.
func ValidTransferCloseReason(reason string) bool {
	return reason == TransferCloseCancelled || reason == TransferCloseMismatch
}
