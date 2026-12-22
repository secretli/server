package errors

// Code tells a client what went wrong, in every error answer's "code". Codes
// are part of the API and stay as they are; the message next to them is for
// people and may change. openapi.yaml lists them all.
type Code string

const (
	// The general ones, one for each kind of answer.
	CodeBadRequest       Code = "bad_request"
	CodeForbidden        Code = "forbidden"
	CodeNotFound         Code = "not_found"
	CodeMethodNotAllowed Code = "method_not_allowed"
	CodeConflict         Code = "conflict"
	CodeGone             Code = "gone"
	CodeBodyTooLarge     Code = "body_too_large"
	CodeUnavailable      Code = "unavailable"
	CodeInternal         Code = "internal"

	// Limits and load. The answer carries Retry-After.
	CodeRateLimited        Code = "rate_limited"
	CodeUploadBudgetSpent  Code = "upload_budget_spent"
	CodeTooManyParts       Code = "too_many_parts"
	CodeServerBusy         Code = "server_busy"
	CodeStorageFull        Code = "storage_full"
	CodeStorageUnavailable Code = "storage_unavailable"

	// Secrets.
	CodeSecretNotFound     Code = "secret_not_found"
	CodeWrongMetadataToken Code = "wrong_metadata_token"
	CodeWrongBlobToken     Code = "wrong_blob_token"
	CodeWrongDeletionToken Code = "wrong_deletion_token" //nolint:gosec // a code, not a credential
	CodeSessionTokenTaken  Code = "session_token_taken"
	CodeSessionEnded       Code = "session_ended"
	CodeFileTooLarge       Code = "file_too_large"
	CodePublicIDTaken      Code = "public_id_taken"
	CodeUploadNotFound     Code = "upload_not_found"
	CodeWrongUploadToken   Code = "wrong_upload_token"
	CodeUploadOver         Code = "upload_over"
	CodePartDiffers        Code = "part_differs"
	CodePartsRejected      Code = "parts_rejected"

	// Short-code transfers.
	CodeTransferNotFound   Code = "transfer_not_found"
	CodeWrongTransferToken Code = "wrong_transfer_token"
	CodeTransferClaimed    Code = "transfer_claimed"
	CodeTransferIDTaken    Code = "transfer_id_taken"
	CodeTransferWritten    Code = "transfer_already_written"
	CodeTransferNotReady   Code = "transfer_not_ready"
	CodeTransferEnded      Code = "transfer_ended"
	CodeTooManyTransfers   Code = "too_many_transfers"
	CodeClientTooOld       Code = "client_too_old"
)

// WithCode gives the error a code of its own instead of its type's.
func (e *Error) WithCode(code Code) *Error {
	e.Code = code
	return e
}

// code is the error's own code or its type's.
func (e *Error) code() Code {
	if e.Code != "" {
		return e.Code
	}
	switch e.Type {
	case BadRequest, NotFound, Conflict, Forbidden, Gone, Unavailable:
		return Code(e.Type)
	default:
		return CodeInternal
	}
}
