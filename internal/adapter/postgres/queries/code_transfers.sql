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

-- name: CreateTransfer :execrows
-- No row if the transfer id is taken: as with public ids, an error would
-- write it to Postgres' log.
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
ON CONFLICT (transfer_id) DO NOTHING;

-- name: ClaimTransfer :one
-- Hands the transfer under a nameplate to its receiver. The columns are
-- named, not *: sqlc writes a * out with every column there is, and a
-- server still running while a migration drops one would then fail.
UPDATE code_transfers
SET receiver_token_hash = sqlc.arg(receiver_token_hash)
WHERE nameplate = sqlc.arg(nameplate)
  AND receiver_token_hash IS NULL
  AND closed_at IS NULL
  AND expires_at > sqlc.arg(now_at)
RETURNING transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, offer_ek,
       answer_share, answer_ct, answer_confirmation, delivery, close_reason,
       created_at, expires_at, closed_at;

-- name: ActiveTransferOnNameplate :one
-- What a claim that took nothing ran into, if anything: at most one
-- transfer is active under a nameplate.
SELECT (receiver_token_hash IS NOT NULL)::BOOLEAN AS claimed
FROM code_transfers
WHERE nameplate = sqlc.arg(nameplate)
  AND closed_at IS NULL
  AND expires_at > sqlc.arg(now_at);

-- name: GetTransfer :one
-- Named columns, as in ClaimTransfer.
SELECT transfer_id, nameplate, sender_token_hash, receiver_token_hash, offer, offer_ek,
       answer_share, answer_ct, answer_confirmation, delivery, close_reason,
       created_at, expires_at, closed_at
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
