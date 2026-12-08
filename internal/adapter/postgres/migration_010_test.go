package postgres_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	pgadapter "github.com/secretli/server/internal/adapter/postgres"
	"github.com/secretli/server/internal/domain"
)

// What a server from before migration 010 sends about transfers: its
// statements, verbatim from its generated code (dbsqlc/code_transfers.sql.go
// at schema version 9). None names the version column, which 010 drops.
var v9Statements = map[string]string{
	"v9_active": `-- name: ActiveTransferOnNameplate :one
SELECT (receiver_token_hash IS NOT NULL)::BOOLEAN AS claimed
FROM code_transfers
WHERE nameplate = $1
  AND closed_at IS NULL
  AND expires_at > $2
`,
	"v9_answer": `-- name: AnswerTransfer :execrows
UPDATE code_transfers
SET answer_share        = $1,
    answer_ct           = $2,
    answer_confirmation = $3
WHERE transfer_id = $4
  AND answer_share IS NULL
  AND receiver_token_hash IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > $5
`,
	"v9_claim": `-- name: ClaimTransfer :one
UPDATE code_transfers
SET receiver_token_hash = $1
WHERE nameplate = $2
  AND receiver_token_hash IS NULL
  AND closed_at IS NULL
  AND expires_at > $3
RETURNING transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, offer_ek,
       answer_share, answer_ct, answer_confirmation, delivery, close_reason,
       created_at, expires_at, closed_at
`,
	"v9_close_expired": `-- name: CloseExpiredActiveTransfers :exec
UPDATE code_transfers
SET close_reason = 'expired',
    closed_at    = $1
WHERE closed_at IS NULL
  AND expires_at <= $1
`,
	"v9_close": `-- name: CloseTransfer :execrows
UPDATE code_transfers
SET close_reason = $1,
    closed_at    = $2
WHERE transfer_id = $3
  AND closed_at IS NULL
`,
	"v9_create": `-- name: CreateTransfer :exec
INSERT INTO code_transfers (
    transfer_id,
    nameplate,
    sender_token_hash,
    offer,
    offer_ek,
    created_at,
    expires_at
)
VALUES (
    $1, $2, $3, $4, $5, $6, $7
)
`,
	"v9_delete_ended": `-- name: DeleteEndedTransfers :execrows
DELETE FROM code_transfers
WHERE expires_at < $1
   OR closed_at < $1
`,
	"v9_deliver": `-- name: DeliverTransfer :execrows
UPDATE code_transfers
SET delivery     = $1,
    close_reason = 'done',
    closed_at    = $2
WHERE transfer_id = $3
  AND answer_share IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > $2
`,
	"v9_get": `-- name: GetTransfer :one
SELECT transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, offer_ek,
       answer_share, answer_ct, answer_confirmation, delivery, close_reason,
       created_at, expires_at, closed_at
FROM code_transfers
WHERE transfer_id = $1
`,
	"v9_lock": `-- name: LockTransferNameplates :exec
SELECT pg_advisory_xact_lock(7302101)
`,
	"v9_next_nameplate": `-- name: NextFreeNameplate :one
SELECT n::INTEGER AS nameplate
FROM generate_series(1, $1::INTEGER) AS n
WHERE NOT EXISTS (
    SELECT 1
    FROM code_transfers t
    WHERE t.nameplate = n
      AND t.closed_at IS NULL
)
ORDER BY random()
LIMIT 1
`,
}

// v9Transfer is a transfer as such a server reads it: fourteen columns.
type v9Transfer struct {
	TransferID         string
	Nameplate          int32
	SenderTokenHash    string
	ReceiverTokenHash  *string
	Offer              []byte
	OfferEK            []byte
	AnswerShare        []byte
	AnswerCT           []byte
	AnswerConfirmation []byte
	Delivery           []byte
	CloseReason        *string
	CreatedAt          time.Time
	ExpiresAt          time.Time
	ClosedAt           *time.Time
}

// v9Server is a server from before migration 010, as far as transfers go,
// with its statements prepared on a connection of its own.
type v9Server struct {
	t    *testing.T
	conn *pgx.Conn
}

func newV9Server(t *testing.T, connString string) v9Server {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, connString)
	if err != nil {
		t.Fatalf("connect as the older server: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	for name, sql := range v9Statements {
		if _, err := conn.Prepare(ctx, name, sql); err != nil {
			t.Fatalf("prepare %s: %v", name, err)
		}
	}
	return v9Server{t: t, conn: conn}
}

func (s v9Server) exec(statement string, rows int64, args ...any) {
	s.t.Helper()
	tag, err := s.conn.Exec(context.Background(), statement, args...)
	if err != nil {
		s.t.Fatalf("%s: %v", statement, err)
	}
	if tag.RowsAffected() != rows {
		s.t.Fatalf("%s: changed %d rows, want %d", statement, tag.RowsAffected(), rows)
	}
}

func (s v9Server) read(statement string, args ...any) v9Transfer {
	s.t.Helper()
	var tr v9Transfer
	err := s.conn.QueryRow(context.Background(), statement, args...).Scan(
		&tr.TransferID, &tr.Nameplate, &tr.SenderTokenHash, &tr.ReceiverTokenHash,
		&tr.Offer, &tr.OfferEK, &tr.AnswerShare, &tr.AnswerCT, &tr.AnswerConfirmation,
		&tr.Delivery, &tr.CloseReason, &tr.CreatedAt, &tr.ExpiresAt, &tr.ClosedAt,
	)
	if err != nil {
		s.t.Fatalf("%s: %v", statement, err)
	}
	return tr
}

func (s v9Server) open(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	s.exec("v9_create", 1, id, nameplate, "sender-hash", testOffer, testEncapsulationKey, now, now.Add(10*time.Minute))
}

func (s v9Server) claim(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	claimed := s.read("v9_claim", "receiver-hash", nameplate, now)
	if claimed.TransferID != id || !bytes.Equal(claimed.OfferEK, testEncapsulationKey) {
		s.t.Fatalf("claimed %q with a key of %d bytes, want %q and its key", claimed.TransferID, len(claimed.OfferEK), id)
	}
}

func (s v9Server) answer(id string, now time.Time) {
	s.t.Helper()
	s.exec("v9_answer", 1, testAnswerShare, testCiphertext, testConfirmation, id, now)
	if got := s.read("v9_get", id); !bytes.Equal(got.AnswerCT, testCiphertext) || !bytes.Equal(got.AnswerShare, testAnswerShare) {
		s.t.Fatalf("%s: the answer read back as %d and %d bytes", id, len(got.AnswerShare), len(got.AnswerCT))
	}
}

func (s v9Server) deliver(id string, now time.Time) {
	s.t.Helper()
	s.exec("v9_deliver", 1, testDelivery, now, id)
	if got := s.read("v9_get", id); !bytes.Equal(got.Delivery, testDelivery) || got.CloseReason == nil || *got.CloseReason != "done" {
		s.t.Fatalf("%s: delivery of %d bytes, closed as %v; want it delivered and done", id, len(got.Delivery), got.CloseReason)
	}
}

func (s v9Server) handOver(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	s.open(id, nameplate, now)
	s.claim(id, nameplate, now)
	s.answer(id, now)
	s.deliver(id, now)
}

// housekeeping runs the statements around the legs: the lock and the search
// for a free nameplate, the look a claim that took nothing takes, and the
// cleanup. Nothing is old enough to be closed or deleted by them.
func (s v9Server) housekeeping(claimedNameplate int32, now time.Time) int32 {
	s.t.Helper()
	ctx := context.Background()
	s.exec("v9_lock", 1)
	s.exec("v9_close_expired", 0, now)
	var free int32
	if err := s.conn.QueryRow(ctx, "v9_next_nameplate", int32(999)).Scan(&free); err != nil || free < 1 || free > 999 {
		s.t.Fatalf("next free nameplate = %d, %v", free, err)
	}
	var claimed bool
	if err := s.conn.QueryRow(ctx, "v9_active", claimedNameplate, now).Scan(&claimed); err != nil || !claimed {
		s.t.Fatalf("transfer under %d: claimed %v, %v; want a claimed one", claimedNameplate, claimed, err)
	}
	s.exec("v9_delete_ended", 0, now.Add(-time.Hour))
	return free
}

// TestMigration_010LeavesAServerFromBeforeItRunning drops the column under a
// server of schema version 9, the way a rollout does, and rolls it back
// under it too. That server names no version, so nothing it does may fail,
// and the newer server works next to it.
func TestMigration_010LeavesAServerFromBeforeItRunning(t *testing.T) {
	conn, migrator := migrationDatabase(t)
	ctx := context.Background()
	if err := migrator.MigrateTo(ctx, 9); err != nil {
		t.Fatalf("migrate to 9: %v", err)
	}
	older := newV9Server(t, conn.Config().ConnString())
	now := time.Now()

	older.handOver("done-before", 1, now)
	older.open("claimed-before", 2, now)
	older.claim("claimed-before", 2, now)
	older.open("opened-before", 3, now)
	older.housekeeping(2, now)

	if err := migrator.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var columns int
	err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'code_transfers' AND column_name = 'version'`).Scan(&columns)
	if err != nil || columns != 0 {
		t.Fatalf("version columns after the migration: %d, %v; want none", columns, err)
	}

	// The older server finishes what it had and takes new transfers.
	older.answer("claimed-before", now)
	older.deliver("claimed-before", now)
	older.claim("opened-before", 3, now)
	older.answer("opened-before", now)
	older.handOver("all-after", 4, now)
	older.open("closed-after", 5, now)
	older.claim("closed-after", 5, now)
	older.housekeeping(5, now)
	older.exec("v9_close", 1, "cancelled", now, "closed-after")

	// The newer server next to it: each claims what the other opened.
	pool, err := pgxpool.New(ctx, conn.Config().ConnString())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	newer := pgadapter.NewSecretRepo(pool)
	older.open("opened-by-older", 6, now)
	opened := &domain.Transfer{
		TransferID: "opened-by-newer", SenderTokenHash: "sender-hash", Offer: testOffer, OfferEK: testEncapsulationKey,
		CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute),
	}
	if err := newer.CreateTransfer(ctx, opened, 999, now); err != nil {
		t.Fatalf("the newer server opens: %v", err)
	}
	older.claim("opened-by-newer", int32(opened.Nameplate), now)
	if ok, err := newer.AnswerTransfer(ctx, "opened-by-newer", testAnswerShare, testCiphertext, testConfirmation, now); err != nil || !ok {
		t.Fatalf("the newer server answers: %v, %v", ok, err)
	}
	older.deliver("opened-by-newer", now)
	claimed, err := newer.ClaimTransfer(ctx, 6, "receiver-hash", now)
	if err != nil || claimed.TransferID != "opened-by-older" || !bytes.Equal(claimed.OfferEK, testEncapsulationKey) {
		t.Fatalf("the newer server claims what the older opened: %+v, %v", claimed, err)
	}

	// Rolling back brings the column back with 2 in every row, under the
	// same server.
	if err := migrator.MigrateTo(ctx, 9); err != nil {
		t.Fatalf("migrate down to 9: %v", err)
	}
	var transfers, notVersion2 int
	err = conn.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE version <> 2) FROM code_transfers`).Scan(&transfers, &notVersion2)
	if err != nil || transfers != 7 || notVersion2 != 0 {
		t.Errorf("after rolling back: %d transfers, %d of them not version 2, %v; want 7 and 0", transfers, notVersion2, err)
	}
	older.answer("opened-by-older", now)
	free := older.housekeeping(6, now)
	older.handOver("after-rollback", free, now)
}
