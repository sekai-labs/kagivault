# OPAQUE server setup: backup and restore

The OPAQUE server setup authenticates every OPAQUE registration and login
transcript. It must persist across restarts and must never be committed,
stored in the database, logged, or copied into an image.

## Create the setup

Set `KAGIVAULT_OPAQUE_SETUP_FILE` to a path outside the repository and database
storage, then run the explicit init command once:

```sh
kagivault-server init-opaque-setup
# or override the configured path:
kagivault-server init-opaque-setup /run/secrets/kagivault_opaque_setup
```

The command creates the file with `0600` permissions and refuses to overwrite
an existing setup. The server never generates a setup during startup: it
refuses to start if `KAGIVAULT_OPAQUE_SETUP_FILE` is missing, unreadable,
readable by group or other users, empty, oversized, or not a valid serialized
setup.

Docker Compose mounts `./secrets/opaque_setup.bin` (override with
`KAGIVAULT_OPAQUE_SETUP_HOST_FILE`) at `/run/secrets/kagivault_opaque_setup`
with UID/GID `10001` and mode `0400`. The `secrets/` directory is ignored by
git.

## Backup

1. Back up the setup file together with the database backup. Both are required
   to authenticate registered accounts: a database backup without the matching
   setup cannot verify existing OPAQUE credentials.
2. Encrypt the backup at rest and restrict access to operators who already hold
   deployment secrets. The file contains secret key material.
3. Keep at least two copies in separate failure domains, and record the file's
   SHA-256 checksum outside the backup (not the contents).
4. Verify a restore into a staging deployment before relying on a backup.

## Restore

1. Stop the server.
2. Restore the database from the matching backup.
3. Write the backed-up setup file to a protected path with owner-only
   permissions (`0600` on the host, or `0400` when mounted read-only for the
   server UID):

   ```sh
   install -m 0600 /path/to/backup/kagivault_opaque_setup /run/secrets/kagivault_opaque_setup
   ```

4. Point `KAGIVAULT_OPAQUE_SETUP_FILE` at the restored file and start the
   server. Startup fails closed if the file is missing, too permissive, or
   invalid.
5. Verify login with a test account.

## Affected accounts

Before this change the server generated a new OPAQUE setup on every boot and
discarded the previous one. Accounts registered under that behavior cannot
complete OPAQUE login from their existing credential record even after a
restart. Their rows and credential records are left untouched; they are not
deleted automatically. Operators must re-enroll those accounts through the
normal recovery or invitation flow after deploying the persisted setup.
