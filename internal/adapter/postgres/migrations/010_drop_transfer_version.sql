-- The version column goes.
--
-- Every transfer is of version 2 of the hand-over since migration 009, and
-- the server since then neither writes nor reads the column: its statements
-- name their columns, so they do not change when it goes. The clients still
-- name the version in their requests, which the server checks there.
ALTER TABLE code_transfers
    DROP CONSTRAINT code_transfers_version_2,
    DROP COLUMN version;

---- create above / drop below ----
-- The column of migration 009 again, which every transfer meets.
ALTER TABLE code_transfers
    ADD COLUMN version SMALLINT NOT NULL DEFAULT 2,
    ADD CONSTRAINT code_transfers_version_2
        CHECK (version = 2);
