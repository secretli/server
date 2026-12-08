package postgres_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// What a server from before migration 008 sends about transfers: its
// statements, verbatim from its generated code (dbsqlc/code_transfers.sql.go
// at schema version 7). sqlc writes a * out when it generates, so the reads
// name their twelve columns.
const (
	v7AnswerTransfer = `-- name: AnswerTransfer :execrows
UPDATE code_transfers
SET answer_share        = $1,
    answer_confirmation = $2
WHERE transfer_id = $3
  AND answer_share IS NULL
  AND receiver_token_hash IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > $4
`
	v7ClaimTransfer = `-- name: ClaimTransfer :one
UPDATE code_transfers
SET receiver_token_hash = $1
WHERE nameplate = $2
  AND receiver_token_hash IS NULL
  AND closed_at IS NULL
  AND expires_at > $3
RETURNING transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, answer_share, answer_confirmation, delivery, close_reason, created_at, expires_at, closed_at
`
	v7ClaimedTransferExists = `-- name: ClaimedTransferExists :one
SELECT EXISTS (
    SELECT 1
    FROM code_transfers
    WHERE nameplate = $1
      AND receiver_token_hash IS NOT NULL
      AND closed_at IS NULL
      AND expires_at > $2
)
`
	v7CloseExpiredActiveTransfers = `-- name: CloseExpiredActiveTransfers :exec
UPDATE code_transfers
SET close_reason = 'expired',
    closed_at    = $1
WHERE closed_at IS NULL
  AND expires_at <= $1
`
	v7CloseTransfer = `-- name: CloseTransfer :execrows
UPDATE code_transfers
SET close_reason = $1,
    closed_at    = $2
WHERE transfer_id = $3
  AND closed_at IS NULL
`
	v7CreateTransfer = `-- name: CreateTransfer :exec
INSERT INTO code_transfers (
    transfer_id,
    nameplate,
    sender_token_hash,
    offer,
    created_at,
    expires_at
)
VALUES (
    $1, $2, $3, $4, $5, $6
)
`
	v7DeleteEndedTransfers = `-- name: DeleteEndedTransfers :execrows
DELETE FROM code_transfers
WHERE expires_at < $1
   OR closed_at < $1
`
	v7DeliverTransfer = `-- name: DeliverTransfer :execrows
UPDATE code_transfers
SET delivery     = $1,
    close_reason = 'done',
    closed_at    = $2
WHERE transfer_id = $3
  AND answer_share IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > $2
`
	v7GetTransfer = `-- name: GetTransfer :one
SELECT transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, answer_share, answer_confirmation, delivery, close_reason, created_at, expires_at, closed_at
FROM code_transfers
WHERE transfer_id = $1
`
	v7LockTransferNameplates = `-- name: LockTransferNameplates :exec
SELECT pg_advisory_xact_lock(7302101)
`
	v7NextFreeNameplate = `-- name: NextFreeNameplate :one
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
`
)

// v7Statements are those statements under the names they are prepared as,
// and v7Star the control: the read by id as it would be with a * sent as it
// is written in the query file.
var v7Statements = map[string]string{
	"v7_answer":         v7AnswerTransfer,
	"v7_claim":          v7ClaimTransfer,
	"v7_claimed_exists": v7ClaimedTransferExists,
	"v7_close_expired":  v7CloseExpiredActiveTransfers,
	"v7_close":          v7CloseTransfer,
	"v7_create":         v7CreateTransfer,
	"v7_delete_ended":   v7DeleteEndedTransfers,
	"v7_deliver":        v7DeliverTransfer,
	"v7_get":            v7GetTransfer,
	"v7_lock":           v7LockTransferNameplates,
	"v7_next_nameplate": v7NextFreeNameplate,
	"v7_star":           v7Star,
}

const v7Star = `SELECT * FROM code_transfers WHERE transfer_id = $1`

// v7Transfer is a transfer as such a server reads it: twelve columns.
type v7Transfer struct {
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
}

// v7Server is a server from before migration 008, as far as transfers go: a
// connection of its own with its statements prepared on it, as they are on
// the connections of a pool that has been serving for a while.
type v7Server struct {
	t    *testing.T
	conn *pgx.Conn
}

func newV7Server(t *testing.T, connString string) v7Server {
	t.Helper()
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, connString)
	if err != nil {
		t.Fatalf("connect as the older server: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	for name, sql := range v7Statements {
		if _, err := conn.Prepare(ctx, name, sql); err != nil {
			t.Fatalf("prepare %s: %v", name, err)
		}
	}
	return v7Server{t: t, conn: conn}
}

// exec runs a prepared statement that must change the given number of rows.
func (s v7Server) exec(statement string, rows int64, args ...any) {
	s.t.Helper()
	tag, err := s.conn.Exec(context.Background(), statement, args...)
	if err != nil {
		s.t.Fatalf("%s: %v", statement, err)
	}
	if tag.RowsAffected() != rows {
		s.t.Fatalf("%s: changed %d rows, want %d", statement, tag.RowsAffected(), rows)
	}
}

// read runs a prepared statement that returns one transfer.
func (s v7Server) read(statement string, args ...any) v7Transfer {
	s.t.Helper()
	var tr v7Transfer
	err := s.conn.QueryRow(context.Background(), statement, args...).Scan(
		&tr.TransferID, &tr.Nameplate, &tr.SenderTokenHash, &tr.ReceiverTokenHash,
		&tr.Offer, &tr.AnswerShare, &tr.AnswerConfirmation, &tr.Delivery,
		&tr.CloseReason, &tr.CreatedAt, &tr.ExpiresAt, &tr.ClosedAt,
	)
	if err != nil {
		s.t.Fatalf("%s: %v", statement, err)
	}
	return tr
}

func (s v7Server) open(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	s.exec("v7_create", 1, id, nameplate, "sender-hash", testOffer, now, now.Add(10*time.Minute))
}

func (s v7Server) claim(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	claimed := s.read("v7_claim", "receiver-hash", nameplate, now)
	if claimed.TransferID != id || !bytes.Equal(claimed.Offer, testOffer) {
		s.t.Fatalf("claimed %q with an offer of %d bytes, want %q and its offer", claimed.TransferID, len(claimed.Offer), id)
	}
}

func (s v7Server) get(id string) v7Transfer {
	s.t.Helper()
	return s.read("v7_get", id)
}

func (s v7Server) answer(id string, now time.Time) {
	s.t.Helper()
	s.exec("v7_answer", 1, testAnswerShare, testConfirmation, id, now)
	if got := s.get(id); !bytes.Equal(got.AnswerShare, testAnswerShare) || !bytes.Equal(got.AnswerConfirmation, testConfirmation) {
		s.t.Fatalf("%s: the answer read back as %d and %d bytes", id, len(got.AnswerShare), len(got.AnswerConfirmation))
	}
}

func (s v7Server) deliver(id string, now time.Time) {
	s.t.Helper()
	s.exec("v7_deliver", 1, testDelivery, now, id)
	if got := s.get(id); !bytes.Equal(got.Delivery, testDelivery) || got.CloseReason == nil || *got.CloseReason != "done" {
		s.t.Fatalf("%s: delivery of %d bytes, closed as %v; want it delivered and done", id, len(got.Delivery), got.CloseReason)
	}
}

// handOver runs a whole transfer: open, claim, answer, deliver.
func (s v7Server) handOver(id string, nameplate int32, now time.Time) {
	s.t.Helper()
	s.open(id, nameplate, now)
	s.claim(id, nameplate, now)
	s.answer(id, now)
	s.deliver(id, now)
}

// housekeeping runs the statements around the legs: the lock and the search
// for a free nameplate that opening takes, the look a refused claim takes,
// and the cleanup. Nothing is old enough to be closed or deleted by them.
func (s v7Server) housekeeping(claimedNameplate int32, now time.Time) {
	s.t.Helper()
	ctx := context.Background()
	s.exec("v7_lock", 1)
	s.exec("v7_close_expired", 0, now)
	var free int32
	if err := s.conn.QueryRow(ctx, "v7_next_nameplate", int32(999)).Scan(&free); err != nil || free < 1 || free > 999 {
		s.t.Fatalf("next free nameplate = %d, %v", free, err)
	}
	var claimed bool
	if err := s.conn.QueryRow(ctx, "v7_claimed_exists", claimedNameplate, now).Scan(&claimed); err != nil || !claimed {
		s.t.Fatalf("claimed transfer under %d = %v, %v; want one", claimedNameplate, claimed, err)
	}
	s.exec("v7_delete_ended", 0, now.Add(-time.Hour))
}

// TestMigration_008LeavesAServerFromBeforeItRunning migrates under a server
// of schema version 7 the way a rollout does: that server goes on serving,
// on connections that hold its statements prepared, while a newer one has
// added the columns. Nothing it does may fail, and what it writes must be
// version 1 transfers.
func TestMigration_008LeavesAServerFromBeforeItRunning(t *testing.T) {
	conn, migrator := migrationDatabase(t)
	ctx := context.Background()
	if err := migrator.MigrateTo(ctx, 7); err != nil {
		t.Fatalf("migrate to 7: %v", err)
	}
	older := newV7Server(t, conn.Config().ConnString())
	now := time.Now()

	// Every statement once before the migration, and transfers left in each
	// state a rollout can find them in: done, claimed, and only opened.
	older.handOver("done-before", 1, now)
	older.open("claimed-before", 2, now)
	older.claim("claimed-before", 2, now)
	older.open("opened-before", 3, now)
	older.housekeeping(2, now)
	older.exec("v7_star", 1, "done-before")

	// The newer server migrates on a connection of its own, to 8: what came
	// after was for a rollout from 8.
	if err := migrator.MigrateTo(ctx, 8); err != nil {
		t.Fatalf("migrate to 8: %v", err)
	}

	// The older one finishes what it had and takes new transfers.
	older.answer("claimed-before", now)
	older.deliver("claimed-before", now)
	older.claim("opened-before", 3, now)
	older.answer("opened-before", now)
	older.handOver("all-after", 4, now)
	older.open("closed-after", 5, now)
	older.claim("closed-after", 5, now)
	older.housekeeping(5, now)
	older.exec("v7_close", 1, "cancelled", now, "closed-after")

	var transfers, notVersion1 int
	err := conn.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE version <> 1 OR offer_ek IS NOT NULL OR answer_ct IS NOT NULL)
		FROM code_transfers`).Scan(&transfers, &notVersion1)
	if err != nil {
		t.Fatalf("count transfers: %v", err)
	}
	if transfers != 5 || notVersion1 != 0 {
		t.Errorf("%d transfers, %d of them not plain version 1; want 5 and 0", transfers, notVersion1)
	}

	// What the older server cannot do is answer a version 2 transfer: its
	// answer has no ciphertext, and the table refuses the half of one rather
	// than keep it. No rollout gets there, as clients of version 2 come only
	// after every server speaks it.
	_, err = conn.Exec(ctx, `INSERT INTO code_transfers (transfer_id, nameplate, sender_token_hash, receiver_token_hash,
			version, offer, offer_ek, created_at, expires_at)
		VALUES ('version-2', 6, 'sender-hash', 'receiver-hash', 2, $1, $2, $3, $4)`,
		testOffer, testEncapsulationKey, now, now.Add(10*time.Minute))
	if err != nil {
		t.Fatalf("insert a version 2 transfer: %v", err)
	}
	_, err = older.conn.Exec(ctx, "v7_answer", testAnswerShare, testConfirmation, "version-2", now)
	assertViolates(t, err, "code_transfers_answer_ct_in_version_2", "the older server's answer to a version 2 transfer")

	// The control: prepared with a * instead, the same read no longer runs.
	// That its statements name their columns is what keeps the older server
	// going, and this is what the test would look like if they did not.
	_, err = older.conn.Exec(ctx, "v7_star", "done-before")
	assertPgError(t, err, "0A000", "a read prepared with * after the migration")

	// Rolling back takes the columns away again, under the same server, and
	// the version 2 transfer with them: without the column the older server
	// would read it as one of version 1.
	if err := migrator.MigrateTo(ctx, 7); err != nil {
		t.Fatalf("migrate down to 7: %v", err)
	}
	var left []string
	rows, err := conn.Query(ctx, "SELECT transfer_id FROM code_transfers ORDER BY transfer_id")
	if err == nil {
		left, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if want := []string{"all-after", "claimed-before", "closed-after", "done-before", "opened-before"}; err != nil || !slices.Equal(left, want) {
		t.Errorf("after rolling back the transfers are %v, %v; want %v", left, err, want)
	}
	var columns int
	err = conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'code_transfers' AND column_name IN ('version', 'offer_ek', 'answer_ct')`).Scan(&columns)
	if err != nil {
		t.Fatalf("query columns: %v", err)
	}
	if columns != 0 {
		t.Errorf("rolling back left %d of the three columns in place", columns)
	}
	if got := older.get("all-after"); got.TransferID != "all-after" || !bytes.Equal(got.Delivery, testDelivery) {
		t.Errorf("after rolling back the older server reads %q with a delivery of %d bytes", got.TransferID, len(got.Delivery))
	}
}
