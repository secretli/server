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

// What a server from before migration 009 sends about transfers: its
// statements, verbatim from its generated code (dbsqlc/code_transfers.sql.go
// at schema version 8). It names the version: it writes 2, claims only where
// the version is 2, and reads the column back.
var v8Statements = map[string]string{
	"v8_active": `-- name: ActiveTransferOnNameplate :one
SELECT (receiver_token_hash IS NOT NULL)::BOOLEAN AS claimed,
       version
FROM code_transfers
WHERE nameplate = $1
  AND closed_at IS NULL
  AND expires_at > $2
`,
	"v8_answer": `-- name: AnswerTransfer :execrows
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
	"v8_claim": `-- name: ClaimTransfer :one
UPDATE code_transfers
SET receiver_token_hash = $1
WHERE nameplate = $2
  AND version = $3
  AND receiver_token_hash IS NULL
  AND closed_at IS NULL
  AND expires_at > $4
RETURNING transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, answer_share, answer_confirmation, delivery, close_reason, created_at, expires_at, closed_at, version, offer_ek, answer_ct
`,
	"v8_close_expired": `-- name: CloseExpiredActiveTransfers :exec
UPDATE code_transfers
SET close_reason = 'expired',
    closed_at    = $1
WHERE closed_at IS NULL
  AND expires_at <= $1
`,
	"v8_close": `-- name: CloseTransfer :execrows
UPDATE code_transfers
SET close_reason = $1,
    closed_at    = $2
WHERE transfer_id = $3
  AND closed_at IS NULL
`,
	"v8_create": `-- name: CreateTransfer :exec
INSERT INTO code_transfers (
    transfer_id,
    nameplate,
    sender_token_hash,
    version,
    offer,
    offer_ek,
    created_at,
    expires_at
)
VALUES (
    $1, $2, $3, $4, $5, $6, $7, $8
)
`,
	"v8_delete_ended": `-- name: DeleteEndedTransfers :execrows
DELETE FROM code_transfers
WHERE expires_at < $1
   OR closed_at < $1
`,
	"v8_deliver": `-- name: DeliverTransfer :execrows
UPDATE code_transfers
SET delivery     = $1,
    close_reason = 'done',
    closed_at    = $2
WHERE transfer_id = $3
  AND answer_share IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > $2
`,
	"v8_get": `-- name: GetTransfer :one
SELECT transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, answer_share, answer_confirmation, delivery, close_reason, created_at, expires_at, closed_at, version, offer_ek, answer_ct
FROM code_transfers
WHERE transfer_id = $1
`,
	"v8_lock": `-- name: LockTransferNameplates :exec
SELECT pg_advisory_xact_lock(7302101)
`,
	"v8_next_nameplate": `-- name: NextFreeNameplate :one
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

// v8Transfer is a transfer as such a server reads it: fifteen columns.
type v8Transfer struct {
	TransferID         string
	Nameplate          int32
	SenderTokenHash    string
	ReceiverTokenHash  *string
	Offer              []byte
	AnswerShare        []byte
	AnswerConfirmation []byte
	Delivery           []byte
	CloseReason        *string
	CreatedAt          time.Time
	ExpiresAt          time.Time
	ClosedAt           *time.Time
	Version            int16
	OfferEK            []byte
	AnswerCT           []byte
}

// v8Server is a server from before migration 009, as far as transfers go,
// with its statements prepared on a connection of its own.
type v8Server struct {
	t    *testing.T
	conn *pgx.Conn
}

func newV8Server(t *testing.T, connString string) v8Server {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, connString)
	if err != nil {
		t.Fatalf("connect as the older server: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	for name, sql := range v8Statements {
		if _, err := conn.Prepare(ctx, name, sql); err != nil {
			t.Fatalf("prepare %s: %v", name, err)
		}
	}
	return v8Server{t: t, conn: conn}
}

func (s v8Server) exec(statement string, rows int64, args ...any) {
	s.t.Helper()
	tag, err := s.conn.Exec(context.Background(), statement, args...)
	if err != nil {
		s.t.Fatalf("%s: %v", statement, err)
	}
	if tag.RowsAffected() != rows {
		s.t.Fatalf("%s: changed %d rows, want %d", statement, tag.RowsAffected(), rows)
	}
}

func (s v8Server) read(statement string, args ...any) v8Transfer {
	s.t.Helper()
	var tr v8Transfer
	err := s.conn.QueryRow(context.Background(), statement, args...).Scan(
		&tr.TransferID, &tr.Nameplate, &tr.SenderTokenHash, &tr.ReceiverTokenHash,
		&tr.Offer, &tr.AnswerShare, &tr.AnswerConfirmation, &tr.Delivery,
		&tr.CloseReason, &tr.CreatedAt, &tr.ExpiresAt, &tr.ClosedAt,
		&tr.Version, &tr.OfferEK, &tr.AnswerCT,
	)
	if err != nil {
		s.t.Fatalf("%s: %v", statement, err)
	}
	return tr
}

func (s v8Server) open(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	s.exec("v8_create", 1, id, nameplate, "sender-hash", int16(2), testOffer, testEncapsulationKey, now, now.Add(10*time.Minute))
}

func (s v8Server) claim(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	claimed := s.read("v8_claim", "receiver-hash", nameplate, int16(2), now)
	if claimed.TransferID != id || claimed.Version != 2 || !bytes.Equal(claimed.OfferEK, testEncapsulationKey) {
		s.t.Fatalf("claimed %q of version %d with a key of %d bytes, want %q, 2 and its key", claimed.TransferID, claimed.Version, len(claimed.OfferEK), id)
	}
}

func (s v8Server) answer(id string, now time.Time) {
	s.t.Helper()
	s.exec("v8_answer", 1, testAnswerShare, testCiphertext, testConfirmation, id, now)
	if got := s.read("v8_get", id); !bytes.Equal(got.AnswerCT, testCiphertext) || !bytes.Equal(got.AnswerShare, testAnswerShare) {
		s.t.Fatalf("%s: the answer read back as %d and %d bytes", id, len(got.AnswerShare), len(got.AnswerCT))
	}
}

func (s v8Server) deliver(id string, now time.Time) {
	s.t.Helper()
	s.exec("v8_deliver", 1, testDelivery, now, id)
	if got := s.read("v8_get", id); !bytes.Equal(got.Delivery, testDelivery) || got.CloseReason == nil || *got.CloseReason != "done" {
		s.t.Fatalf("%s: delivery of %d bytes, closed as %v; want it delivered and done", id, len(got.Delivery), got.CloseReason)
	}
}

func (s v8Server) handOver(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	s.open(id, nameplate, now)
	s.claim(id, nameplate, now)
	s.answer(id, now)
	s.deliver(id, now)
}

// housekeeping runs the statements around the legs: the lock and the search
// for a free nameplate, the look a claim that took nothing takes, and the
// cleanup. Nothing is old enough to be closed or deleted by them.
func (s v8Server) housekeeping(claimedNameplate int32, now time.Time) {
	s.t.Helper()
	ctx := context.Background()
	s.exec("v8_lock", 1)
	s.exec("v8_close_expired", 0, now)
	var free int32
	if err := s.conn.QueryRow(ctx, "v8_next_nameplate", int32(999)).Scan(&free); err != nil || free < 1 || free > 999 {
		s.t.Fatalf("next free nameplate = %d, %v", free, err)
	}
	var claimed bool
	var version int16
	if err := s.conn.QueryRow(ctx, "v8_active", claimedNameplate, now).Scan(&claimed, &version); err != nil || !claimed || version != 2 {
		s.t.Fatalf("transfer under %d: claimed %v, version %d, %v; want a claimed one of version 2", claimedNameplate, claimed, version, err)
	}
	s.exec("v8_delete_ended", 0, now.Add(-time.Hour))
}

// TestMigration_009LeavesAServerFromBeforeItRunning migrates under a server
// of schema version 8 the way a rollout does: that server goes on serving
// next to the newer one, which no longer names the version. Each finishes
// and claims what the other opened.
func TestMigration_009LeavesAServerFromBeforeItRunning(t *testing.T) {
	conn, migrator := migrationDatabase(t)
	ctx := context.Background()
	if err := migrator.MigrateTo(ctx, 8); err != nil {
		t.Fatalf("migrate to 8: %v", err)
	}
	older := newV8Server(t, conn.Config().ConnString())
	now := time.Now()

	older.handOver("done-before", 1, now)
	older.open("claimed-before", 2, now)
	older.claim("claimed-before", 2, now)
	older.open("opened-before", 3, now)
	older.housekeeping(2, now)
	// A version 1 transfer as the relay opened them before server#61.
	_, err := conn.Exec(ctx, `INSERT INTO code_transfers (transfer_id, nameplate, sender_token_hash, offer, created_at, expires_at)
		VALUES ('version-1', 4, 'sender-hash', $1, $2, $3)`, testOffer, now, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("insert a version 1 transfer: %v", err)
	}

	if err := migrator.MigrateTo(ctx, 9); err != nil {
		t.Fatalf("migrate to 9: %v", err)
	}

	var versionOne int
	if err := conn.QueryRow(ctx, "SELECT count(*) FROM code_transfers WHERE transfer_id = 'version-1'").Scan(&versionOne); err != nil || versionOne != 0 {
		t.Errorf("the version 1 transfer after the migration: %d rows, %v; want it gone", versionOne, err)
	}

	// The older server finishes what it had and takes new transfers.
	older.answer("claimed-before", now)
	older.deliver("claimed-before", now)
	older.claim("opened-before", 3, now)
	older.answer("opened-before", now)
	older.handOver("all-after", 5, now)
	older.open("closed-after", 6, now)
	older.claim("closed-after", 6, now)
	older.housekeeping(6, now)
	older.exec("v8_close", 1, "cancelled", now, "closed-after")

	// The newer server, which names no version, works next to it: the older
	// one claims what the newer opened, and the other way round.
	pool, err := pgxpool.New(ctx, conn.Config().ConnString())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	newer := pgadapter.NewSecretRepo(pool)

	// Opened before the newer server draws a nameplate, so that its draw
	// cannot take 7.
	older.open("opened-by-older", 7, now)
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

	claimed, err := newer.ClaimTransfer(ctx, 7, "receiver-hash", now)
	if err != nil || claimed.TransferID != "opened-by-older" || !bytes.Equal(claimed.OfferEK, testEncapsulationKey) {
		t.Fatalf("the newer server claims what the older opened: %+v, %v", claimed, err)
	}
	older.answer("opened-by-older", now)
	if got, err := newer.GetTransfer(ctx, "opened-by-older"); err != nil || !bytes.Equal(got.AnswerCT, testCiphertext) {
		t.Fatalf("the newer server reads the answer: %v", err)
	}

	// Rolling back keeps every transfer: each meets the rules of 008.
	if err := migrator.MigrateTo(ctx, 8); err != nil {
		t.Fatalf("migrate down to 8: %v", err)
	}
	var transfers, notVersion2 int
	err = conn.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE version <> 2 OR offer_ek IS NULL) FROM code_transfers`).Scan(&transfers, &notVersion2)
	if err != nil || transfers != 7 || notVersion2 != 0 {
		t.Errorf("after rolling back: %d transfers, %d of them not version 2, %v; want 7 and 0", transfers, notVersion2, err)
	}
	var free int32
	if err := older.conn.QueryRow(ctx, "v8_next_nameplate", int32(999)).Scan(&free); err != nil {
		t.Fatalf("next free nameplate after rolling back: %v", err)
	}
	older.open("after-rollback", free, now)
}
