-- Per-account Argon2id salt stored on primary credential records.
ALTER TABLE credentials
    ADD COLUMN kdf_salt BLOB NOT NULL DEFAULT X'00000000000000000000000000000000' CHECK (length(kdf_salt) = 16);
