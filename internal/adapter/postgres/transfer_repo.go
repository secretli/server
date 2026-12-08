package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/secretli/server/internal/adapter/postgres/dbsqlc"
	"github.com/secretli/server/internal/domain"
)

// transferPrimaryKey is the constraint a reused transfer id violates.
const transferPrimaryKey = "code_transfers_pkey"

func (r *SecretRepo) CreateTransfer(ctx context.Context, t *domain.Transfer, maxNameplate int, now time.Time) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin create transfer tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	qtx := r.q.WithTx(tx)

	if err := qtx.LockTransferNameplates(ctx); err != nil {
		return fmt.Errorf("lock transfer nameplates: %w", err)
	}
	if err := qtx.CloseExpiredActiveTransfers(ctx, timestamptz(now)); err != nil {
		return fmt.Errorf("close expired transfers: %w", err)
	}
	nameplate, err := qtx.NextFreeNameplate(ctx, int32(maxNameplate)) //nolint:gosec // small constant chosen by the caller
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrConflict
	}
	if err != nil {
		return fmt.Errorf("find free nameplate: %w", err)
	}
	err = qtx.CreateTransfer(ctx, dbsqlc.CreateTransferParams{
		TransferID:      t.TransferID,
		Nameplate:       nameplate,
		SenderTokenHash: t.SenderTokenHash,
		Offer:           t.Offer,
		OfferEk:         t.OfferEK,
		CreatedAt:       timestamptz(t.CreatedAt),
		ExpiresAt:       timestamptz(t.ExpiresAt),
	})
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); ok && pgErr.ConstraintName == transferPrimaryKey {
		return domain.ErrDuplicate
	}
	if err != nil {
		return fmt.Errorf("insert transfer: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit create transfer: %w", err)
	}
	t.Nameplate = int(nameplate)
	return nil
}

func (r *SecretRepo) ClaimTransfer(ctx context.Context, nameplate int, receiverTokenHash string, now time.Time) (*domain.Transfer, error) {
	row, err := r.q.ClaimTransfer(ctx, dbsqlc.ClaimTransferParams{
		ReceiverTokenHash: text(receiverTokenHash),
		Nameplate:         int32(nameplate), //nolint:gosec // validated range
		NowAt:             timestamptz(now),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, r.whyNotClaimed(ctx, nameplate, now)
	}
	if err != nil {
		return nil, fmt.Errorf("claim transfer: %w", err)
	}
	return transferFromRow(transferRow(row)), nil
}

// whyNotClaimed tells apart the claims that took nothing: the transfer
// under the nameplate was claimed before, or is not there. It writes
// nothing.
func (r *SecretRepo) whyNotClaimed(ctx context.Context, nameplate int, now time.Time) error {
	claimed, err := r.q.ActiveTransferOnNameplate(ctx, dbsqlc.ActiveTransferOnNameplateParams{
		Nameplate: int32(nameplate), //nolint:gosec // validated range
		NowAt:     timestamptz(now),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return domain.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("check transfer under nameplate: %w", err)
	}
	if claimed {
		return domain.ErrConflict
	}
	// Free: it was opened after the claim looked, under a nameplate that had
	// just come free. To that claim it was not there.
	return domain.ErrNotFound
}

func (r *SecretRepo) GetTransfer(ctx context.Context, transferID string) (*domain.Transfer, error) {
	row, err := r.q.GetTransfer(ctx, transferID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("query transfer: %w", err)
	}
	return transferFromRow(row), nil
}

func (r *SecretRepo) AnswerTransfer(ctx context.Context, transferID string, share, ciphertext, confirmation []byte, now time.Time) (bool, error) {
	n, err := r.q.AnswerTransfer(ctx, dbsqlc.AnswerTransferParams{
		AnswerShare:        share,
		AnswerCt:           ciphertext,
		AnswerConfirmation: confirmation,
		TransferID:         transferID,
		NowAt:              timestamptz(now),
	})
	if err != nil {
		return false, fmt.Errorf("answer transfer: %w", err)
	}
	return n == 1, nil
}

func (r *SecretRepo) DeliverTransfer(ctx context.Context, transferID string, delivery []byte, now time.Time) (bool, error) {
	n, err := r.q.DeliverTransfer(ctx, dbsqlc.DeliverTransferParams{
		Delivery:   delivery,
		NowAt:      timestamptz(now),
		TransferID: transferID,
	})
	if err != nil {
		return false, fmt.Errorf("deliver transfer: %w", err)
	}
	return n == 1, nil
}

func (r *SecretRepo) CloseTransfer(ctx context.Context, transferID, reason string, now time.Time) error {
	n, err := r.q.CloseTransfer(ctx, dbsqlc.CloseTransferParams{
		CloseReason: text(reason),
		NowAt:       timestamptz(now),
		TransferID:  transferID,
	})
	if err != nil {
		return fmt.Errorf("close transfer: %w", err)
	}
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *SecretRepo) DeleteEndedTransfers(ctx context.Context, endedBefore time.Time) (int64, error) {
	n, err := r.q.DeleteEndedTransfers(ctx, timestamptz(endedBefore))
	if err != nil {
		return 0, fmt.Errorf("delete ended transfers: %w", err)
	}
	return n, nil
}

// transferRow is a transfer as the claim and the read by id return it: the
// same columns, in the same order, for both.
type transferRow = dbsqlc.GetTransferRow

func transferFromRow(row transferRow) *domain.Transfer {
	return &domain.Transfer{
		TransferID:         row.TransferID,
		Nameplate:          int(row.Nameplate),
		SenderTokenHash:    row.SenderTokenHash,
		ReceiverTokenHash:  row.ReceiverTokenHash.String,
		Offer:              row.Offer,
		OfferEK:            row.OfferEk,
		AnswerShare:        row.AnswerShare,
		AnswerCT:           row.AnswerCt,
		AnswerConfirmation: row.AnswerConfirmation,
		Delivery:           row.Delivery,
		CloseReason:        row.CloseReason.String,
		CreatedAt:          row.CreatedAt.Time,
		ExpiresAt:          row.ExpiresAt.Time,
		ClosedAt:           pointerFromTimestamp(row.ClosedAt),
	}
}
