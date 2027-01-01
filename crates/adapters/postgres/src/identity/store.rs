//! PostgreSQL adapter for `IdentityUnitOfWorkFactory` and `IdentityUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::pagination::{ListQuery, Page, PageSpec, ValueKind};
use kagivault_application::{IdentityUnitOfWork, IdentityUnitOfWorkFactory, StoreError};
use kagivault_domain::{
    Account, AccountId, AccountPublicKeys, CredentialId, CredentialRecord, Device, DeviceId,
    DomainEvent, Email, EmergencyAccessGrant, EmergencyAccessId, Invitation, InvitationId,
    MachineIdentity, MachineIdentityId, OpaqueRecord, OrganizationId, RecoveryEnrollment,
    RecoveryId, Seconds, SecretDigest, Session, SessionId, TwoFactorEnrollment, TwoFactorId,
};
use sqlx::{Postgres, Row as _, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use super::mappers::*;
use crate::paging::{TenantBind, in_page_order, page_ids, page_uuid, rows_for_keys};
use crate::{
    PgStore, digest_from, map_error, opt_timestamp_value, timestamp_from, timestamp_value,
};

#[async_trait]
impl IdentityUnitOfWorkFactory for PgStore {
    async fn begin(&self) -> Result<Box<dyn IdentityUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(PgUnitOfWork { tx }))
    }
}

struct PgUnitOfWork {
    tx: Transaction<'static, Postgres>,
}

#[async_trait]
impl IdentityUnitOfWork for PgUnitOfWork {
    async fn get_account(&mut self, id: AccountId) -> Result<Option<Account>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, email, pending_email, email_verified_at, display_name, status,
                      created_at, deletion_requested_at, deleted_at
               FROM accounts WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => account_from_parts(
                row.id,
                row.email,
                row.pending_email,
                row.email_verified_at,
                row.display_name,
                row.status,
                row.created_at,
                row.deletion_requested_at,
                row.deleted_at,
            )
            .map(Some),
            None => Ok(None),
        }
    }

    async fn find_account_by_email(&mut self, email: &str) -> Result<Option<Account>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, email, pending_email, email_verified_at, display_name, status,
                      created_at, deletion_requested_at, deleted_at
               FROM accounts WHERE email = $1"#,
            email
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => account_from_parts(
                row.id,
                row.email,
                row.pending_email,
                row.email_verified_at,
                row.display_name,
                row.status,
                row.created_at,
                row.deletion_requested_at,
                row.deleted_at,
            )
            .map(Some),
            None => Ok(None),
        }
    }

    async fn put_account(&mut self, account: &Account) -> Result<(), StoreError> {
        let id = account.id().as_uuid();
        let email = account.email().as_str();
        let pending_email = account.pending_email().map(Email::as_str);
        let email_verified_at = opt_timestamp_value(account.email_verified_at())?;
        let display_name = account.display_name().as_str();
        let status = account_status_code(account.status());
        let created_at = timestamp_value(account.created_at())?;
        let deletion_requested_at = opt_timestamp_value(account.deletion_requested_at())?;
        let deleted_at = opt_timestamp_value(account.deleted_at())?;

        let result = sqlx::query!(
            r#"UPDATE accounts
               SET email = $1, pending_email = $2, email_verified_at = $3, display_name = $4,
                   status = $5, deletion_requested_at = $6, deleted_at = $7
               WHERE id = $8"#,
            email,
            pending_email,
            email_verified_at,
            display_name,
            status,
            deletion_requested_at,
            deleted_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO accounts
                   (id, email, pending_email, email_verified_at, display_name, status,
                    created_at, deletion_requested_at, deleted_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
                id,
                email,
                pending_email,
                email_verified_at,
                display_name,
                status,
                created_at,
                deletion_requested_at,
                deleted_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_session(&mut self, id: SessionId) -> Result<Option<Session>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, device_id, state, issued_at, last_seen_at,
                      idle_expires_at, absolute_expires_at, idle_ttl,
                      token_digest, step_up_at, rotated_from
               FROM sessions WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => session_from_parts(
                row.id,
                row.account_id,
                row.device_id,
                row.state,
                row.issued_at,
                row.last_seen_at,
                row.idle_expires_at,
                row.absolute_expires_at,
                row.idle_ttl,
                row.token_digest,
                row.step_up_at,
                row.rotated_from,
            )
            .map(Some),
            None => Ok(None),
        }
    }

    async fn find_session_by_token_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<Session>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, device_id, state, issued_at, last_seen_at,
                      idle_expires_at, absolute_expires_at, idle_ttl,
                      token_digest, step_up_at, rotated_from
               FROM sessions WHERE token_digest = $1"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => session_from_parts(
                row.id,
                row.account_id,
                row.device_id,
                row.state,
                row.issued_at,
                row.last_seen_at,
                row.idle_expires_at,
                row.absolute_expires_at,
                row.idle_ttl,
                row.token_digest,
                row.step_up_at,
                row.rotated_from,
            )
            .map(Some),
            None => Ok(None),
        }
    }

    async fn list_sessions_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<Session>, StoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, account_id, device_id, state, issued_at, last_seen_at,
                      idle_expires_at, absolute_expires_at, idle_ttl,
                      token_digest, step_up_at, rotated_from
               FROM sessions WHERE account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|row| {
                session_from_parts(
                    row.id,
                    row.account_id,
                    row.device_id,
                    row.state,
                    row.issued_at,
                    row.last_seen_at,
                    row.idle_expires_at,
                    row.absolute_expires_at,
                    row.idle_ttl,
                    row.token_digest,
                    row.step_up_at,
                    row.rotated_from,
                )
            })
            .collect()
    }

    async fn list_sessions_by_account_page(
        &mut self,
        account_id: AccountId,
        query: &ListQuery,
    ) -> Result<Page<Session>, StoreError> {
        let spec = PageSpec {
            search: &[],
            sorts: &[
                (
                    "issued_at",
                    "issued_at",
                    "(EXTRACT(EPOCH FROM issued_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "last_seen_at",
                    "last_seen_at",
                    "(EXTRACT(EPOCH FROM last_seen_at))::bigint",
                    ValueKind::Timestamp,
                ),
                ("state", "LOWER(state)", "LOWER(state)", ValueKind::Text),
            ],
            default_sort: "issued_at",
            default_desc: true,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "sessions",
            "account_id = $1",
            &[TenantBind::Uuid(account_id.as_uuid())],
            spec,
            query,
        )
        .await?;
        let keys = ids
            .iter()
            .map(|id| page_uuid(id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows_for_keys(
            &mut self.tx,
            "sessions",
            "id, account_id, device_id, state, issued_at, last_seen_at, idle_expires_at, \
             absolute_expires_at, idle_ttl, token_digest, step_up_at, rotated_from",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let owner: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let device: Uuid = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let state: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let issued: OffsetDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let last_seen: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let idle_expires: OffsetDateTime = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let absolute_expires: OffsetDateTime =
                row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let idle_ttl: i64 = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            let token_digest: Option<Vec<u8>> = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
            let step_up: Option<OffsetDateTime> =
                row.try_get(10).map_err(|_| StoreError::Corrupt)?;
            let rotated_from: Option<Uuid> = row.try_get(11).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                session_from_parts(
                    id,
                    owner,
                    device,
                    state,
                    issued,
                    last_seen,
                    idle_expires,
                    absolute_expires,
                    idle_ttl,
                    token_digest,
                    step_up,
                    rotated_from,
                )?,
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_session(&mut self, session: &Session) -> Result<(), StoreError> {
        let id = session.id().as_uuid();
        let account_id = session.account_id().as_uuid();
        let device_id = session.device_id().as_uuid();
        let state = session_state_code(session.state());
        let issued_at = timestamp_value(session.issued_at())?;
        let last_seen_at = timestamp_value(session.last_seen_at())?;
        let idle_expires_at = timestamp_value(session.idle_expires_at())?;
        let absolute_expires_at = timestamp_value(session.absolute_expires_at())?;
        let idle_ttl =
            i64::try_from(session.idle_ttl().as_secs()).map_err(|_| StoreError::Corrupt)?;
        let token_digest = session.token_digest().map(|d| d.as_bytes().to_vec());
        let step_up_at = opt_timestamp_value(session.step_up_at())?;
        let rotated_from = session.rotated_from().map(SessionId::as_uuid);

        let result = sqlx::query!(
            r#"UPDATE sessions
               SET account_id = $1, device_id = $2, state = $3, issued_at = $4, last_seen_at = $5,
                   idle_expires_at = $6, absolute_expires_at = $7, idle_ttl = $8,
                   token_digest = $9, step_up_at = $10, rotated_from = $11
               WHERE id = $12"#,
            account_id,
            device_id,
            state,
            issued_at,
            last_seen_at,
            idle_expires_at,
            absolute_expires_at,
            idle_ttl,
            token_digest,
            step_up_at,
            rotated_from,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO sessions
                   (id, account_id, device_id, state, issued_at, last_seen_at,
                    idle_expires_at, absolute_expires_at, idle_ttl,
                    token_digest, step_up_at, rotated_from)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"#,
                id,
                account_id,
                device_id,
                state,
                issued_at,
                last_seen_at,
                idle_expires_at,
                absolute_expires_at,
                idle_ttl,
                token_digest,
                step_up_at,
                rotated_from
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_device(&mut self, id: DeviceId) -> Result<Option<Device>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, name, kind, first_seen_at, last_seen_at, revoked_at, client_version
               FROM devices WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => device_from_parts(
                row.id,
                row.account_id,
                row.name,
                row.kind,
                row.first_seen_at,
                row.last_seen_at,
                row.revoked_at,
                row.client_version,
            )
            .map(Some),
            None => Ok(None),
        }
    }

    async fn put_device(&mut self, device: &Device) -> Result<(), StoreError> {
        let id = device.id().as_uuid();
        let account_id = device.account_id().as_uuid();
        let name = device.name().as_str();
        let kind = device_kind_code(device.kind());
        let first_seen_at = timestamp_value(device.first_seen_at())?;
        let last_seen_at = timestamp_value(device.last_seen_at())?;
        let revoked_at = opt_timestamp_value(device.revoked_at())?;
        let client_version = device.client_version();

        let result = sqlx::query!(
            r#"UPDATE devices
               SET account_id = $1, name = $2, kind = $3, first_seen_at = $4, last_seen_at = $5,
                   revoked_at = $6, client_version = $7
               WHERE id = $8"#,
            account_id,
            name,
            kind,
            first_seen_at,
            last_seen_at,
            revoked_at,
            client_version,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO devices
                   (id, account_id, name, kind, first_seen_at, last_seen_at, revoked_at, client_version)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
                id,
                account_id,
                name,
                kind,
                first_seen_at,
                last_seen_at,
                revoked_at,
                client_version
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn delete_device(&mut self, id: DeviceId) -> Result<(), StoreError> {
        sqlx::query!(r#"DELETE FROM devices WHERE id = $1"#, id.as_uuid())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        Ok(())
    }

    async fn get_credential_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, password_file, kdf_salt, version, updated_at, failed_attempts, locked_until
               FROM credentials WHERE account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => {
                let id = CredentialId::from_uuid(row.id);
                let acct = AccountId::from_uuid(row.account_id);
                let file = OpaqueRecord::new(row.password_file).map_err(|_| StoreError::Corrupt)?;
                let salt: [u8; 16] = row.kdf_salt.try_into().map_err(|_| StoreError::Corrupt)?;
                let version = u32::try_from(row.version).map_err(|_| StoreError::Corrupt)?;
                let failed = u32::try_from(row.failed_attempts).map_err(|_| StoreError::Corrupt)?;
                CredentialRecord::restore(
                    id,
                    acct,
                    file,
                    version,
                    timestamp_from(row.updated_at),
                    failed,
                    row.locked_until.map(timestamp_from),
                )
                .map(|c| c.with_kdf_salt(salt))
                .map_err(|_| StoreError::Corrupt)
                .map(Some)
            }
            None => Ok(None),
        }
    }

    async fn put_credential(&mut self, cred: &CredentialRecord) -> Result<(), StoreError> {
        let id = cred.id().as_uuid();
        let acct = cred.account_id().as_uuid();
        let file = cred.password_file().as_bytes();
        let salt = cred.kdf_salt();
        let salt = salt.as_slice();
        let version = i32::try_from(cred.version()).map_err(|_| StoreError::Corrupt)?;
        let updated_at = timestamp_value(cred.updated_at())?;
        let failed = i32::try_from(cred.failed_attempts()).map_err(|_| StoreError::Corrupt)?;
        let locked_until = opt_timestamp_value(cred.locked_until())?;

        let result = sqlx::query!(
            r#"UPDATE credentials
               SET id = $1, password_file = $2, kdf_salt = $3, version = $4, updated_at = $5,
                   failed_attempts = $6, locked_until = $7
               WHERE account_id = $8"#,
            id,
            file,
            salt,
            version,
            updated_at,
            failed,
            locked_until,
            acct
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO credentials
                   (account_id, id, password_file, kdf_salt, version, updated_at, failed_attempts, locked_until)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
                acct,
                id,
                file,
                salt,
                version,
                updated_at,
                failed,
                locked_until
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_recovery_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<RecoveryEnrollment>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, recovery_file, generation, enrolled_at, invalidated_at, used_at
               FROM recovery_enrollments WHERE account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => {
                let id = RecoveryId::from_uuid(row.id);
                let acct = AccountId::from_uuid(row.account_id);
                let file = OpaqueRecord::new(row.recovery_file).map_err(|_| StoreError::Corrupt)?;
                let generation = u32::try_from(row.generation).map_err(|_| StoreError::Corrupt)?;
                RecoveryEnrollment::restore(
                    id,
                    acct,
                    file,
                    generation,
                    timestamp_from(row.enrolled_at),
                    row.invalidated_at.map(timestamp_from),
                    row.used_at.map(timestamp_from),
                )
                .map_err(|_| StoreError::Corrupt)
                .map(Some)
            }
            None => Ok(None),
        }
    }

    async fn put_recovery(&mut self, recovery: &RecoveryEnrollment) -> Result<(), StoreError> {
        let id = recovery.id().as_uuid();
        let acct = recovery.account_id().as_uuid();
        let file = recovery.recovery_file().as_bytes();
        let generation = i32::try_from(recovery.generation()).map_err(|_| StoreError::Corrupt)?;
        let enrolled_at = timestamp_value(recovery.enrolled_at())?;
        let invalidated_at = opt_timestamp_value(recovery.invalidated_at())?;
        let used_at = opt_timestamp_value(recovery.used_at())?;

        let result = sqlx::query!(
            r#"UPDATE recovery_enrollments
               SET id = $1, recovery_file = $2, generation = $3, enrolled_at = $4,
                   invalidated_at = $5, used_at = $6
               WHERE account_id = $7"#,
            id,
            file,
            generation,
            enrolled_at,
            invalidated_at,
            used_at,
            acct
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO recovery_enrollments
                   (account_id, id, recovery_file, generation, enrolled_at, invalidated_at, used_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
                acct,
                id,
                file,
                generation,
                enrolled_at,
                invalidated_at,
                used_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn list_two_factors(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<TwoFactorEnrollment>, StoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, account_id, method, confirmed_at, encrypted_material,
                      material_digest, key_version, removed_at
               FROM two_factor_enrollments WHERE account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|row| {
                let id = row.id.map(TwoFactorId::from_uuid);
                let acct = AccountId::from_uuid(row.account_id);
                let method = two_factor_method_from(&row.method)?;
                let material = row
                    .encrypted_material
                    .map(|b| OpaqueRecord::new(b).map_err(|_| StoreError::Corrupt))
                    .transpose()?;
                let digest = row
                    .material_digest
                    .as_deref()
                    .map(digest_from)
                    .transpose()?;
                let key_version =
                    u32::try_from(row.key_version).map_err(|_| StoreError::Corrupt)?;
                Ok(TwoFactorEnrollment::restore(
                    id,
                    acct,
                    method,
                    row.confirmed_at.map(timestamp_from),
                    material,
                    digest,
                    key_version,
                    row.removed_at.map(timestamp_from),
                ))
            })
            .collect()
    }

    async fn put_two_factor(&mut self, factor: &TwoFactorEnrollment) -> Result<(), StoreError> {
        let acct = factor.account_id().as_uuid();
        let method = two_factor_method_code(factor.method());
        let id = factor.id().map(TwoFactorId::as_uuid);
        let confirmed_at = opt_timestamp_value(factor.confirmed_at())?;
        let material = factor.encrypted_material().map(|m| m.as_bytes().to_vec());
        let digest = factor.material_digest().map(|d| d.as_bytes().to_vec());
        let key_version = i32::try_from(factor.key_version()).map_err(|_| StoreError::Corrupt)?;
        let removed_at = opt_timestamp_value(factor.removed_at())?;

        let result = sqlx::query!(
            r#"UPDATE two_factor_enrollments
               SET id = $1, confirmed_at = $2, encrypted_material = $3, material_digest = $4,
                   key_version = $5, removed_at = $6
               WHERE account_id = $7 AND method = $8"#,
            id,
            confirmed_at,
            material,
            digest,
            key_version,
            removed_at,
            acct,
            method
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO two_factor_enrollments
                   (account_id, method, id, confirmed_at, encrypted_material,
                    material_digest, key_version, removed_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
                acct,
                method,
                id,
                confirmed_at,
                material,
                digest,
                key_version,
                removed_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn find_invitation_by_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<Invitation>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, email, token_digest, created_at, expires_at, accepted_at, accepted_by, revoked_at
               FROM invitations WHERE token_digest = $1"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            invitation_from_parts(
                r.id,
                r.email,
                &r.token_digest,
                r.created_at,
                r.expires_at,
                r.accepted_at,
                r.accepted_by,
                r.revoked_at,
            )
        })
        .transpose()
    }

    async fn get_invitation(&mut self, id: InvitationId) -> Result<Option<Invitation>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, email, token_digest, created_at, expires_at, accepted_at, accepted_by, revoked_at
               FROM invitations WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            invitation_from_parts(
                r.id,
                r.email,
                &r.token_digest,
                r.created_at,
                r.expires_at,
                r.accepted_at,
                r.accepted_by,
                r.revoked_at,
            )
        })
        .transpose()
    }

    async fn put_invitation(&mut self, inv: &Invitation) -> Result<(), StoreError> {
        let id = inv.id().as_uuid();
        let email = inv.email().as_str();
        let digest = inv.token_digest();
        let digest = digest.as_bytes().as_slice();
        let created_at = timestamp_value(inv.created_at())?;
        let expires_at = timestamp_value(inv.expires_at())?;
        let accepted_at = opt_timestamp_value(inv.accepted_at())?;
        let accepted_by = inv.accepted_by().map(AccountId::as_uuid);
        let revoked_at = opt_timestamp_value(inv.revoked_at())?;

        let result = sqlx::query!(
            r#"UPDATE invitations
               SET email = $1, token_digest = $2, created_at = $3, expires_at = $4,
                   accepted_at = $5, accepted_by = $6, revoked_at = $7
               WHERE id = $8"#,
            email,
            digest,
            created_at,
            expires_at,
            accepted_at,
            accepted_by,
            revoked_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO invitations
                   (id, email, token_digest, created_at, expires_at, accepted_at, accepted_by, revoked_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
                id,
                email,
                digest,
                created_at,
                expires_at,
                accepted_at,
                accepted_by,
                revoked_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_emergency_access(
        &mut self,
        id: EmergencyAccessId,
    ) -> Result<Option<EmergencyAccessGrant>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, grantor_id, grantee_id, wait_period_secs, state,
                      initiated_at, release_at, approved_at, created_at
               FROM emergency_access_grants WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            let state = ea_state_from(&r.state, r.initiated_at, r.release_at, r.approved_at)?;
            EmergencyAccessGrant::restore(
                EmergencyAccessId::from_uuid(r.id),
                AccountId::from_uuid(r.grantor_id),
                AccountId::from_uuid(r.grantee_id),
                Seconds::from_secs(
                    u64::try_from(r.wait_period_secs).map_err(|_| StoreError::Corrupt)?,
                ),
                state,
                timestamp_from(r.created_at),
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn put_emergency_access(
        &mut self,
        grant: &EmergencyAccessGrant,
    ) -> Result<(), StoreError> {
        let id = grant.id().as_uuid();
        let grantor = grant.grantor_id().as_uuid();
        let grantee = grant.grantee_id().as_uuid();
        let wait_secs =
            i64::try_from(grant.wait_period().as_secs()).map_err(|_| StoreError::Corrupt)?;
        let (state_code, init_at, rel_at, app_at) = ea_state_parts(grant.state())?;
        let created_at = timestamp_value(grant.created_at())?;

        let result = sqlx::query!(
            r#"UPDATE emergency_access_grants
               SET grantor_id = $1, grantee_id = $2, wait_period_secs = $3, state = $4,
                   initiated_at = $5, release_at = $6, approved_at = $7
               WHERE id = $8"#,
            grantor,
            grantee,
            wait_secs,
            state_code,
            init_at,
            rel_at,
            app_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO emergency_access_grants
                   (id, grantor_id, grantee_id, wait_period_secs, state,
                    initiated_at, release_at, approved_at, created_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
                id,
                grantor,
                grantee,
                wait_secs,
                state_code,
                init_at,
                rel_at,
                app_at,
                created_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_machine_identity(
        &mut self,
        id: MachineIdentityId,
    ) -> Result<Option<MachineIdentity>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, token_digest, token_expires_at,
                      scopes, last_used_at, revoked_at
               FROM machine_identities WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let uuid = id.as_uuid();
        let mut machine = row
            .map(|r| {
                machine_from_parts(
                    r.id,
                    r.organization_id,
                    r.name,
                    r.token_digest.as_deref(),
                    r.token_expires_at,
                    &r.scopes,
                    r.last_used_at,
                    r.revoked_at,
                )
            })
            .transpose()?;
        if let Some(m) = machine.as_mut() {
            let keys = sqlx::query(
                "SELECT agreement_public_key, signing_public_key FROM machine_identities WHERE id = $1",
            )
            .bind(uuid)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_error)?;
            if let Some(row) = keys {
                let a: Option<Vec<u8>> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
                let s: Option<Vec<u8>> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
                let a = a
                    .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                    .transpose()?;
                let s = s
                    .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                    .transpose()?;
                m.restore_public_keys(a, s);
            }
        }
        Ok(machine)
    }

    async fn find_machine_by_token_digest(
        &mut self,
        digest: SecretDigest,
    ) -> Result<Option<MachineIdentity>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, token_digest, token_expires_at,
                      scopes, last_used_at, revoked_at
               FROM machine_identities WHERE token_digest = $1"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut machine = row
            .map(|r| {
                machine_from_parts(
                    r.id,
                    r.organization_id,
                    r.name,
                    r.token_digest.as_deref(),
                    r.token_expires_at,
                    &r.scopes,
                    r.last_used_at,
                    r.revoked_at,
                )
            })
            .transpose()?;
        if let Some(m) = machine.as_mut() {
            let id = m.id().as_uuid();
            let keys = sqlx::query(
                "SELECT agreement_public_key, signing_public_key FROM machine_identities WHERE id = $1",
            )
            .bind(id)
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_error)?;
            if let Some(row) = keys {
                let a: Option<Vec<u8>> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
                let s: Option<Vec<u8>> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
                let a = a
                    .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                    .transpose()?;
                let s = s
                    .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                    .transpose()?;
                m.restore_public_keys(a, s);
            }
        }
        Ok(machine)
    }

    async fn put_machine_identity(&mut self, machine: &MachineIdentity) -> Result<(), StoreError> {
        let id = machine.id().as_uuid();
        let org = machine.organization_id().as_uuid();
        let name = machine.name().as_str();
        let token_digest = machine.token().map(|t| t.digest().as_bytes().to_vec());
        let token_expires_at = opt_timestamp_value(machine.token().map(|t| t.expires_at()))?;
        let scopes = encode_scopes(machine.scopes());
        let last_used_at = opt_timestamp_value(machine.last_used_at())?;
        let revoked_at = opt_timestamp_value(machine.revoked_at())?;

        let result = sqlx::query!(
            r#"UPDATE machine_identities
               SET organization_id = $1, name = $2, token_digest = $3, token_expires_at = $4,
                   scopes = $5, last_used_at = $6, revoked_at = $7
               WHERE id = $8"#,
            org,
            name,
            token_digest,
            token_expires_at,
            scopes,
            last_used_at,
            revoked_at,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;

        if result.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO machine_identities
                   (id, organization_id, name, token_digest, token_expires_at,
                    scopes, last_used_at, revoked_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
                id,
                org,
                name,
                token_digest,
                token_expires_at,
                scopes,
                last_used_at,
                revoked_at
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        let agreement = machine.agreement_public_key().map(|k| k.to_vec());
        let signing = machine.signing_public_key().map(|k| k.to_vec());
        sqlx::query(
            "UPDATE machine_identities SET agreement_public_key = $1, signing_public_key = $2 WHERE id = $3",
        )
        .bind(agreement)
        .bind(signing)
        .bind(id)
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn list_machine_identities(
        &mut self,
        organization_id: OrganizationId,
    ) -> Result<Vec<MachineIdentity>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT id, organization_id, name, token_digest, token_expires_at,
                      scopes, last_used_at, revoked_at, agreement_public_key, signing_public_key
               FROM machine_identities WHERE organization_id = $1"#,
        )
        .bind(organization_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org_id: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let token_digest: Option<Vec<u8>> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let token_expires_at: Option<OffsetDateTime> =
                row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let scopes: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let last_used_at: Option<OffsetDateTime> =
                row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let revoked_at: Option<OffsetDateTime> =
                row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let agreement: Option<Vec<u8>> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            let signing: Option<Vec<u8>> = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
            let mut machine = machine_from_parts(
                id,
                org_id,
                name,
                token_digest.as_deref(),
                token_expires_at,
                &scopes,
                last_used_at,
                revoked_at,
            )?;
            let agreement = agreement
                .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                .transpose()?;
            let signing = signing
                .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                .transpose()?;
            machine.restore_public_keys(agreement, signing);
            out.push(machine);
        }
        Ok(out)
    }

    async fn list_machine_identities_page(
        &mut self,
        organization_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<MachineIdentity>, StoreError> {
        let spec = PageSpec {
            search: &[],
            sorts: &[
                ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
                ("id", "id", "id::text", ValueKind::Uuid),
            ],
            default_sort: "name",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "machine_identities",
            "organization_id = $1",
            &[TenantBind::Uuid(organization_id.as_uuid())],
            spec,
            query,
        )
        .await?;
        let keys = ids
            .iter()
            .map(|id| page_uuid(id))
            .collect::<Result<Vec<_>, _>>()?;
        let rows = rows_for_keys(
            &mut self.tx,
            "machine_identities",
            "id, organization_id, name, token_digest, token_expires_at, scopes, last_used_at, \
             revoked_at, agreement_public_key, signing_public_key",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let token_digest: Option<Vec<u8>> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let token_expires: Option<OffsetDateTime> =
                row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let scopes: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let last_used: Option<OffsetDateTime> =
                row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let revoked: Option<OffsetDateTime> =
                row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let agreement: Option<Vec<u8>> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            let signing: Option<Vec<u8>> = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
            let mut machine = machine_from_parts(
                id,
                org,
                name,
                token_digest.as_deref(),
                token_expires,
                &scopes,
                last_used,
                revoked,
            )?;
            let agreement = agreement
                .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                .transpose()?;
            let signing = signing
                .map(|b| <[u8; 32]>::try_from(b.as_slice()).map_err(|_| StoreError::Corrupt))
                .transpose()?;
            machine.restore_public_keys(agreement, signing);
            hydrated.push((id, machine));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn get_account_keys(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<AccountPublicKeys>, StoreError> {
        let row = sqlx::query(
            "SELECT account_id, agreement_public_key, signing_public_key, bundle_signature, created_at FROM account_keys WHERE account_id = $1",
        )
        .bind(account_id.as_uuid())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|row| {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let a: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let s: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let sig: Vec<u8> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            Ok(AccountPublicKeys {
                account_id: AccountId::from_uuid(id),
                agreement_public_key: a.try_into().map_err(|_| StoreError::Corrupt)?,
                signing_public_key: s.try_into().map_err(|_| StoreError::Corrupt)?,
                bundle_signature: sig.try_into().map_err(|_| StoreError::Corrupt)?,
                created_at: timestamp_from(created),
            })
        })
        .transpose()
    }

    async fn put_account_keys(&mut self, keys: &AccountPublicKeys) -> Result<(), StoreError> {
        let created = timestamp_value(keys.created_at)?;
        sqlx::query(
            r#"INSERT INTO account_keys (account_id, agreement_public_key, signing_public_key, bundle_signature, created_at)
               VALUES ($1, $2, $3, $4, $5)
               ON CONFLICT (account_id) DO UPDATE SET
                 agreement_public_key = EXCLUDED.agreement_public_key,
                 signing_public_key = EXCLUDED.signing_public_key,
                 bundle_signature = EXCLUDED.bundle_signature"#,
        )
        .bind(keys.account_id.as_uuid())
        .bind(keys.agreement_public_key.to_vec())
        .bind(keys.signing_public_key.to_vec())
        .bind(keys.bundle_signature.to_vec())
        .bind(created)
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn record_event(&mut self, event: &DomainEvent) -> Result<(), StoreError> {
        let (kind, account_id, summary, now) = event_parts(event);
        let acct_uuid = account_id.map(AccountId::as_uuid);
        let occurred_at = timestamp_value(now)?;
        sqlx::query!(
            r#"INSERT INTO identity_events (event_kind, account_id, payload_summary, occurred_at)
               VALUES ($1, $2, $3, $4)"#,
            kind,
            acct_uuid,
            summary,
            occurred_at
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}
