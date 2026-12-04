-- A transfer says which version of the hand-over its two sides speak.
--
-- Version 2 of handing a link over with a code adds an ML-KEM-768
-- encapsulation to the key exchange (section 11 of the format's
-- specification, in secretli/format): the sender's offer carries an
-- encapsulation key next to its share, and the receiver's answer a
-- ciphertext. Both are public values, as the shares are. The two versions
-- do not interoperate, so the relay notes which one a transfer is and hands
-- it only to a receiver that speaks the same.
--
-- The default makes version 1 of the transfers there are, and of those a
-- server from before this migration opens while both run during a rollout.
-- Such a server names none of the new columns: its offers come without a
-- key and its answers without a ciphertext, as version 1 has them.
ALTER TABLE code_transfers
    ADD COLUMN version   SMALLINT NOT NULL DEFAULT 1,
    -- The sender's encapsulation key, stored with its share.
    ADD COLUMN offer_ek  BYTEA,
    -- The receiver's ciphertext, written with its share and tag.
    ADD COLUMN answer_ct BYTEA,
    ADD CONSTRAINT code_transfers_known_version
        CHECK (version IN (1, 2)),
    ADD CONSTRAINT code_transfers_offer_ek_in_version_2
        CHECK ((version = 2) = (offer_ek IS NOT NULL)),
    ADD CONSTRAINT code_transfers_answer_ct_in_version_2
        CHECK ((answer_ct IS NOT NULL) = (version = 2 AND answer_share IS NOT NULL));

---- create above / drop below ----
-- Without the column every transfer is one of version 1, and a version 2
-- transfer must not become that: it cannot go on without its key and its
-- ciphertext, so those under way end here. The constraints go with their
-- columns.
DELETE FROM code_transfers WHERE version = 2;
ALTER TABLE code_transfers
    DROP COLUMN IF EXISTS answer_ct,
    DROP COLUMN IF EXISTS offer_ek,
    DROP COLUMN IF EXISTS version;
