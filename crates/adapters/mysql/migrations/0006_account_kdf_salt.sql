-- Per-account Argon2id salt stored on primary credential records.
ALTER TABLE credentials
    ADD COLUMN kdf_salt BINARY(16) NOT NULL DEFAULT (0x00000000000000000000000000000000);
