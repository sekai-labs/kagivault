-- Per-account Argon2id salt stored on primary credential records.
ALTER TABLE credentials
    ADD COLUMN kdf_salt BYTEA NOT NULL DEFAULT '\x00000000000000000000000000000000' CHECK (octet_length(kdf_salt) = 16);
