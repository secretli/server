-- Every transfer is of version 2 of the hand-over.
--
-- Since secretli/server#61 the relay opens and claims transfers of version 2
-- alone, and those of version 1 it opened before have long ended. So a
-- transfer always has its encapsulation key, and an answer its ciphertext,
-- and the version says nothing any more.
--
-- The column goes in two steps, because a rollout runs the server from
-- before this migration next to the one after it, on connections with their
-- statements prepared. That server names the version: it writes 2 and
-- claims only where it is 2. So the column stays here, with 2 as its default
-- for the newer server, which no longer names it; migration 010 drops it
-- once no running server does. The rules below hold for what the older
-- server writes, too.
DELETE FROM code_transfers WHERE version <> 2;
ALTER TABLE code_transfers
    DROP CONSTRAINT code_transfers_known_version,
    DROP CONSTRAINT code_transfers_offer_ek_in_version_2,
    DROP CONSTRAINT code_transfers_answer_ct_in_version_2,
    ALTER COLUMN version SET DEFAULT 2,
    ALTER COLUMN offer_ek SET NOT NULL,
    ADD CONSTRAINT code_transfers_version_2
        CHECK (version = 2),
    -- The receiver's ciphertext is written with its share and tag.
    ADD CONSTRAINT code_transfers_answer_ct_with_answer
        CHECK ((answer_ct IS NOT NULL) = (answer_share IS NOT NULL));

---- create above / drop below ----
-- The rules of migration 008 again, which every version 2 transfer meets.
ALTER TABLE code_transfers
    DROP CONSTRAINT IF EXISTS code_transfers_answer_ct_with_answer,
    DROP CONSTRAINT IF EXISTS code_transfers_version_2,
    ALTER COLUMN offer_ek DROP NOT NULL,
    ALTER COLUMN version SET DEFAULT 1,
    ADD CONSTRAINT code_transfers_known_version
        CHECK (version IN (1, 2)),
    ADD CONSTRAINT code_transfers_offer_ek_in_version_2
        CHECK ((version = 2) = (offer_ek IS NOT NULL)),
    ADD CONSTRAINT code_transfers_answer_ct_in_version_2
        CHECK ((answer_ct IS NOT NULL) = (version = 2 AND answer_share IS NOT NULL));
