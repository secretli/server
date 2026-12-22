-- name: CreateRetrievalSession :execrows
-- A session's token may come from the client. One that is taken, by another
-- secret's session or by one that has ended, opens nothing.
INSERT INTO retrieval_sessions (
    session_token_hash,
    public_id,
    expires_at
)
VALUES (
    $1, $2, $3
)
ON CONFLICT (session_token_hash) DO NOTHING;

-- name: UseRetrievalSession :one
-- The secret a valid session may read, live or closing, until it expires,
-- and the session's new end: reading keeps it open, never past the secret's
-- expiry. Whatever dooms an object deletes its secret in the same
-- transaction, and the secret's sessions with it, so deleting a secret ends
-- running downloads.
UPDATE retrieval_sessions AS rs
SET expires_at = LEAST(sqlc.arg(open_until)::timestamptz, s.expires_at)
FROM secrets AS s
WHERE rs.session_token_hash = sqlc.arg(session_token_hash)
  AND rs.public_id = sqlc.arg(public_id)
  AND rs.expires_at > sqlc.arg(now_at)
  AND s.public_id = rs.public_id
  AND s.expires_at > sqlc.arg(now_at)
RETURNING sqlc.embed(s), rs.expires_at AS session_expires_at;

-- name: DeleteExpiredRetrievalSessions :execrows
DELETE FROM retrieval_sessions
WHERE expires_at < sqlc.arg(now_at);
