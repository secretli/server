-- name: LockTransferNameplates :exec
-- Serializes nameplate allocation across replicas for one transaction, so
-- concurrent creates never race for the same number.
SELECT pg_advisory_xact_lock(7302101);

-- name: CloseExpiredActiveTransfers :exec
-- Frees the nameplates of transfers that ran out before cleanup got to them.
UPDATE code_transfers
SET close_reason = 'expired',
    closed_at    = sqlc.arg(now_at)
WHERE closed_at IS NULL
  AND expires_at <= sqlc.arg(now_at);

-- name: NextFreeNameplate :one
-- A free nameplate at random, not the smallest: a claim needs no proof of
-- the code, so with predictable numbers anyone could claim a transfer the
-- moment it opens, before its receiver does.
SELECT n::INTEGER AS nameplate
FROM generate_series(1, sqlc.arg(max_nameplate)::INTEGER) AS n
WHERE NOT EXISTS (
    SELECT 1
    FROM code_transfers t
    WHERE t.nameplate = n
      AND t.closed_at IS NULL
)
ORDER BY random()
LIMIT 1;

-- name: CreateTransfer :exec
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
);

-- name: ClaimTransfer :one
-- Hands the transfer under a nameplate to a receiver of its version. One of
-- another version is left alone: its claim stays free for a receiver that
-- speaks it.
UPDATE code_transfers
SET receiver_token_hash = sqlc.arg(receiver_token_hash)
WHERE nameplate = sqlc.arg(nameplate)
  AND version = sqlc.arg(version)
  AND receiver_token_hash IS NULL
  AND closed_at IS NULL
  AND expires_at > sqlc.arg(now_at)
RETURNING *;

-- name: ActiveTransferOnNameplate :one
-- What a claim that took nothing ran into, if anything: at most one
-- transfer is active under a nameplate.
SELECT (receiver_token_hash IS NOT NULL)::BOOLEAN AS claimed,
       version
FROM code_transfers
WHERE nameplate = sqlc.arg(nameplate)
  AND closed_at IS NULL
  AND expires_at > sqlc.arg(now_at);

-- name: GetTransfer :one
SELECT *
FROM code_transfers
WHERE transfer_id = $1;

-- name: AnswerTransfer :execrows
-- Writes the receiver's answer once, while the transfer is active.
UPDATE code_transfers
SET answer_share        = sqlc.arg(answer_share),
    answer_ct           = sqlc.arg(answer_ct),
    answer_confirmation = sqlc.arg(answer_confirmation)
WHERE transfer_id = sqlc.arg(transfer_id)
  AND answer_share IS NULL
  AND receiver_token_hash IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > sqlc.arg(now_at);

-- name: DeliverTransfer :execrows
-- Writes the sealed link once, after the answer, and closes the transfer.
UPDATE code_transfers
SET delivery     = sqlc.arg(delivery),
    close_reason = 'done',
    closed_at    = sqlc.arg(now_at)
WHERE transfer_id = sqlc.arg(transfer_id)
  AND answer_share IS NOT NULL
  AND closed_at IS NULL
  AND expires_at > sqlc.arg(now_at);

-- name: CloseTransfer :execrows
UPDATE code_transfers
SET close_reason = sqlc.arg(close_reason),
    closed_at    = sqlc.arg(now_at)
WHERE transfer_id = sqlc.arg(transfer_id)
  AND closed_at IS NULL;

-- name: DeleteEndedTransfers :execrows
DELETE FROM code_transfers
WHERE expires_at < sqlc.arg(ended_before)
   OR closed_at < sqlc.arg(ended_before);
