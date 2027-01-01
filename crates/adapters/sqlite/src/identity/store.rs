//! SQLITE adapter for `IdentityUnitOfWorkFactory` and `IdentityUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::pagination::{
    Dialect, ListQuery, Page, PageSpec, ValueKind, finish_rows,
};
use kagivault_application::{IdentityUnitOfWork, IdentityUnitOfWorkFactory, StoreError};
use kagivault_domain::{
    Account, AccountId, AccountPublicKeys, CredentialId, CredentialRecord, Device, DeviceId,
    DomainEvent, Email, EmergencyAccessGrant, EmergencyAccessId, Invitation, InvitationId,
    MachineIdentity, MachineIdentityId, OpaqueRecord, OrganizationId, RecoveryEnrollment,
    RecoveryId, Seconds, SecretDigest, Session, SessionId, TwoFactorEnrollment, TwoFactorId,
};
use sqlx::{Row as _, Sqlite, Transaction};

use super::mappers::*;
use crate::paging::{
    fetch_page_rows, fetch_rows_in, order_by_key, page_ids, page_sql, tenant_uuid, uuid_keys,
};
use crate::{SqliteStore, digest_from, map_error, timestamp_parse, timestamp_text, uuid_from};

const SESSIONS_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        (
            "issued_at",
            "issued_at",
            "unixepoch(issued_at)",
            ValueKind::Timestamp,
        ),
        (
            "last_seen_at",
            "last_seen_at",
            "unixepoch(last_seen_at)",
            ValueKind::Timestamp,
        ),
        ("state", "LOWER(state)", "LOWER(state)", ValueKind::Text),
    ],
    default_sort: "issued_at",
    default_desc: true,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

const MACHINES_PAGE: PageSpec<'static> = PageSpec {
    search: &[],
    sorts: &[
        ("name", "LOWER(name)", "LOWER(name)", ValueKind::Text),
        ("id", "id", "LOWER(HEX(id))", ValueKind::Uuid),
    ],
    default_sort: "name",
    default_desc: false,
    id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
};

#[async_trait]
impl IdentityUnitOfWorkFactory for SqliteStore {
    async fn begin(&self) -> Result<Box<dyn IdentityUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(SqliteUnitOfWork { tx }))
    }
}

struct SqliteUnitOfWork {
    tx: Transaction<'static, Sqlite>,
}

#[async_trait]
impl IdentityUnitOfWork for SqliteUnitOfWork {
    async fn get_account(&mut self, id: AccountId) -> Result<Option<Account>, StoreError> {
        let id = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, email, pending_email, email_verified_at, display_name, status,
                      created_at, deletion_requested_at, deleted_at
               FROM accounts WHERE id = ?"#,
            id.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => account_from_parts(
                &row.id,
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
               FROM accounts WHERE email = ?"#,
            email
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => account_from_parts(
                &row.id,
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
        let id = id.as_bytes().as_slice();
        let email = account.email().as_str();
        let pending_email = account.pending_email().map(Email::as_str);
        let email_verified_at = timestamp_text(account.email_verified_at())?;
        let display_name = account.display_name().as_str();
        let status = account_status_code(account.status());
        let created_at = timestamp_text(Some(account.created_at()))?.ok_or(StoreError::Corrupt)?;
        let deletion_requested_at = timestamp_text(account.deletion_requested_at())?;
        let deleted_at = timestamp_text(account.deleted_at())?;

        let result = sqlx::query!(
            r#"UPDATE accounts
               SET email = ?, pending_email = ?, email_verified_at = ?, display_name = ?,
                   status = ?, deletion_requested_at = ?, deleted_at = ?
               WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        let id = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, account_id, device_id, state, issued_at, last_seen_at,
                      idle_expires_at, absolute_expires_at, idle_ttl,
                      token_digest, step_up_at, rotated_from
               FROM sessions WHERE id = ?"#,
            id.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => session_from_parts(
                &row.id,
                &row.account_id,
                &row.device_id,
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
        let digest_bytes = digest.as_bytes().as_slice();
        let row = sqlx::query!(
            r#"SELECT id, account_id, device_id, state, issued_at, last_seen_at,
                      idle_expires_at, absolute_expires_at, idle_ttl,
                      token_digest, step_up_at, rotated_from
               FROM sessions WHERE token_digest = ?"#,
            digest_bytes
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => session_from_parts(
                &row.id,
                &row.account_id,
                &row.device_id,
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
        let account_uuid = account_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, account_id, device_id, state, issued_at, last_seen_at,
                      idle_expires_at, absolute_expires_at, idle_ttl,
                      token_digest, step_up_at, rotated_from
               FROM sessions WHERE account_id = ?"#,
            account_uuid.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|row| {
                session_from_parts(
                    &row.id,
                    &row.account_id,
                    &row.device_id,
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
        let plan = SESSIONS_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM sessions WHERE account_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(account_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, account_id, device_id, state, issued_at, last_seen_at, \
             idle_expires_at, absolute_expires_at, idle_ttl, token_digest, step_up_at, rotated_from",
            "sessions",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let session = session_from_row(row)?;
            hydrated.push((session.id().as_uuid(), session));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_session(&mut self, session: &Session) -> Result<(), StoreError> {
        let id = session.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let account_id = session.account_id().as_uuid();
        let account_id = account_id.as_bytes().as_slice();
        let device_id = session.device_id().as_uuid();
        let device_id = device_id.as_bytes().as_slice();
        let state = session_state_code(session.state());
        let issued_at = timestamp_text(Some(session.issued_at()))?.ok_or(StoreError::Corrupt)?;
        let last_seen_at =
            timestamp_text(Some(session.last_seen_at()))?.ok_or(StoreError::Corrupt)?;
        let idle_expires_at =
            timestamp_text(Some(session.idle_expires_at()))?.ok_or(StoreError::Corrupt)?;
        let absolute_expires_at =
            timestamp_text(Some(session.absolute_expires_at()))?.ok_or(StoreError::Corrupt)?;
        let idle_ttl =
            i64::try_from(session.idle_ttl().as_secs()).map_err(|_| StoreError::Corrupt)?;
        let token_digest = session.token_digest().map(|d| d.as_bytes().to_vec());
        let step_up_at = timestamp_text(session.step_up_at())?;
        let rotated_from = session
            .rotated_from()
            .map(|s| s.as_uuid().as_bytes().to_vec());

        let result = sqlx::query!(
            r#"UPDATE sessions
               SET account_id = ?, device_id = ?, state = ?, issued_at = ?, last_seen_at = ?,
                   idle_expires_at = ?, absolute_expires_at = ?, idle_ttl = ?,
                   token_digest = ?, step_up_at = ?, rotated_from = ?
               WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        let id = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, account_id, name, kind, first_seen_at, last_seen_at, revoked_at, client_version
               FROM devices WHERE id = ?"#,
            id.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => device_from_parts(
                &row.id,
                &row.account_id,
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
        let id = id.as_bytes().as_slice();
        let account_id = device.account_id().as_uuid();
        let account_id = account_id.as_bytes().as_slice();
        let name = device.name().as_str();
        let kind = device_kind_code(device.kind());
        let first_seen_at =
            timestamp_text(Some(device.first_seen_at()))?.ok_or(StoreError::Corrupt)?;
        let last_seen_at =
            timestamp_text(Some(device.last_seen_at()))?.ok_or(StoreError::Corrupt)?;
        let revoked_at = timestamp_text(device.revoked_at())?;
        let client_version = device.client_version();

        let result = sqlx::query!(
            r#"UPDATE devices
               SET account_id = ?, name = ?, kind = ?, first_seen_at = ?, last_seen_at = ?,
                   revoked_at = ?, client_version = ?
               WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        let id = id.as_uuid();
        sqlx::query!(
            r#"DELETE FROM devices WHERE id = ?"#,
            id.as_bytes().as_slice()
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn get_credential_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<CredentialRecord>, StoreError> {
        let account_uuid = account_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, account_id, password_file, kdf_salt, version, updated_at, failed_attempts, locked_until
               FROM credentials WHERE account_id = ?"#,
            account_uuid.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => {
                let id = CredentialId::from_uuid(uuid_from(&row.id)?);
                let acct = AccountId::from_uuid(uuid_from(&row.account_id)?);
                let file = OpaqueRecord::new(row.password_file).map_err(|_| StoreError::Corrupt)?;
                let salt: [u8; 16] = row.kdf_salt.try_into().map_err(|_| StoreError::Corrupt)?;
                let version = u32::try_from(row.version).map_err(|_| StoreError::Corrupt)?;
                let updated_at =
                    timestamp_parse(Some(&row.updated_at))?.ok_or(StoreError::Corrupt)?;
                let failed = u32::try_from(row.failed_attempts).map_err(|_| StoreError::Corrupt)?;
                let locked_until = timestamp_parse(row.locked_until.as_deref())?;
                CredentialRecord::restore(id, acct, file, version, updated_at, failed, locked_until)
                    .map(|c| c.with_kdf_salt(salt))
                    .map_err(|_| StoreError::Corrupt)
                    .map(Some)
            }
            None => Ok(None),
        }
    }

    async fn put_credential(&mut self, cred: &CredentialRecord) -> Result<(), StoreError> {
        let id = cred.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let acct = cred.account_id().as_uuid();
        let acct = acct.as_bytes().as_slice();
        let file = cred.password_file().as_bytes();
        let salt = cred.kdf_salt();
        let salt = salt.as_slice();
        let version = i64::from(cred.version());
        let updated_at = timestamp_text(Some(cred.updated_at()))?.ok_or(StoreError::Corrupt)?;
        let failed = i64::from(cred.failed_attempts());
        let locked_until = timestamp_text(cred.locked_until())?;

        let result = sqlx::query!(
            r#"UPDATE credentials
               SET id = ?, password_file = ?, kdf_salt = ?, version = ?, updated_at = ?, failed_attempts = ?, locked_until = ?
               WHERE account_id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        let account_uuid = account_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, account_id, recovery_file, generation, enrolled_at, invalidated_at, used_at
               FROM recovery_enrollments WHERE account_id = ?"#,
            account_uuid.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        match row {
            Some(row) => {
                let id = RecoveryId::from_uuid(uuid_from(&row.id)?);
                let acct = AccountId::from_uuid(uuid_from(&row.account_id)?);
                let file = OpaqueRecord::new(row.recovery_file).map_err(|_| StoreError::Corrupt)?;
                let generation = u32::try_from(row.generation).map_err(|_| StoreError::Corrupt)?;
                let enrolled_at =
                    timestamp_parse(Some(&row.enrolled_at))?.ok_or(StoreError::Corrupt)?;
                let invalidated_at = timestamp_parse(row.invalidated_at.as_deref())?;
                let used_at = timestamp_parse(row.used_at.as_deref())?;
                RecoveryEnrollment::restore(
                    id,
                    acct,
                    file,
                    generation,
                    enrolled_at,
                    invalidated_at,
                    used_at,
                )
                .map_err(|_| StoreError::Corrupt)
                .map(Some)
            }
            None => Ok(None),
        }
    }

    async fn put_recovery(&mut self, recovery: &RecoveryEnrollment) -> Result<(), StoreError> {
        let id = recovery.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let acct = recovery.account_id().as_uuid();
        let acct = acct.as_bytes().as_slice();
        let file = recovery.recovery_file().as_bytes();
        let generation = i64::from(recovery.generation());
        let enrolled_at =
            timestamp_text(Some(recovery.enrolled_at()))?.ok_or(StoreError::Corrupt)?;
        let invalidated_at = timestamp_text(recovery.invalidated_at())?;
        let used_at = timestamp_text(recovery.used_at())?;

        let result = sqlx::query!(
            r#"UPDATE recovery_enrollments
               SET id = ?, recovery_file = ?, generation = ?, enrolled_at = ?, invalidated_at = ?, used_at = ?
               WHERE account_id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?)"#,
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
        let acct_uuid = account_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, account_id, method, confirmed_at, encrypted_material,
                      material_digest, key_version, removed_at
               FROM two_factor_enrollments WHERE account_id = ?"#,
            acct_uuid.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|row| {
                let id = row
                    .id
                    .as_deref()
                    .map(uuid_from)
                    .transpose()?
                    .map(TwoFactorId::from_uuid);
                let acct = AccountId::from_uuid(uuid_from(&row.account_id)?);
                let method = two_factor_method_from(&row.method)?;
                let confirmed_at = timestamp_parse(row.confirmed_at.as_deref())?;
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
                let removed_at = timestamp_parse(row.removed_at.as_deref())?;
                Ok(TwoFactorEnrollment::restore(
                    id,
                    acct,
                    method,
                    confirmed_at,
                    material,
                    digest,
                    key_version,
                    removed_at,
                ))
            })
            .collect()
    }

    async fn put_two_factor(&mut self, factor: &TwoFactorEnrollment) -> Result<(), StoreError> {
        let acct = factor.account_id().as_uuid();
        let acct = acct.as_bytes().as_slice();
        let method = two_factor_method_code(factor.method());
        let id = factor.id().map(|i| i.as_uuid().as_bytes().to_vec());
        let confirmed_at = timestamp_text(factor.confirmed_at())?;
        let material = factor.encrypted_material().map(|m| m.as_bytes().to_vec());
        let digest = factor.material_digest().map(|d| d.as_bytes().to_vec());
        let key_version = i64::from(factor.key_version());
        let removed_at = timestamp_text(factor.removed_at())?;

        let result = sqlx::query!(
            r#"UPDATE two_factor_enrollments
               SET id = ?, confirmed_at = ?, encrypted_material = ?, material_digest = ?,
                   key_version = ?, removed_at = ?
               WHERE account_id = ? AND method = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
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
               FROM invitations WHERE token_digest = ?"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            invitation_from_parts(
                &r.id,
                r.email,
                &r.token_digest,
                r.created_at,
                r.expires_at,
                r.accepted_at,
                r.accepted_by.as_deref(),
                r.revoked_at,
            )
        })
        .transpose()
    }

    async fn get_invitation(&mut self, id: InvitationId) -> Result<Option<Invitation>, StoreError> {
        let uuid = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, email, token_digest, created_at, expires_at, accepted_at, accepted_by, revoked_at
               FROM invitations WHERE id = ?"#,
            uuid.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            invitation_from_parts(
                &r.id,
                r.email,
                &r.token_digest,
                r.created_at,
                r.expires_at,
                r.accepted_at,
                r.accepted_by.as_deref(),
                r.revoked_at,
            )
        })
        .transpose()
    }

    async fn put_invitation(&mut self, inv: &Invitation) -> Result<(), StoreError> {
        let id = inv.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let email = inv.email().as_str();
        let digest = inv.token_digest();
        let digest = digest.as_bytes().as_slice();
        let created_at = timestamp_text(Some(inv.created_at()))?.ok_or(StoreError::Corrupt)?;
        let expires_at = timestamp_text(Some(inv.expires_at()))?.ok_or(StoreError::Corrupt)?;
        let accepted_at = timestamp_text(inv.accepted_at())?;
        let accepted_by = inv.accepted_by().map(|a| a.as_uuid().as_bytes().to_vec());
        let revoked_at = timestamp_text(inv.revoked_at())?;

        let result = sqlx::query!(
            r#"UPDATE invitations
               SET email = ?, token_digest = ?, created_at = ?, expires_at = ?,
                   accepted_at = ?, accepted_by = ?, revoked_at = ?
               WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        let uuid = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, grantor_id, grantee_id, wait_period_secs, state,
                      initiated_at, release_at, approved_at, created_at
               FROM emergency_access_grants WHERE id = ?"#,
            uuid.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            let state = ea_state_from(
                &r.state,
                r.initiated_at.as_deref(),
                r.release_at.as_deref(),
                r.approved_at.as_deref(),
            )?;
            EmergencyAccessGrant::restore(
                EmergencyAccessId::from_uuid(uuid_from(&r.id)?),
                AccountId::from_uuid(uuid_from(&r.grantor_id)?),
                AccountId::from_uuid(uuid_from(&r.grantee_id)?),
                Seconds::from_secs(
                    u64::try_from(r.wait_period_secs).map_err(|_| StoreError::Corrupt)?,
                ),
                state,
                timestamp_parse(Some(&r.created_at))?.ok_or(StoreError::Corrupt)?,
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
        let id = id.as_bytes().as_slice();
        let grantor = grant.grantor_id().as_uuid();
        let grantor = grantor.as_bytes().as_slice();
        let grantee = grant.grantee_id().as_uuid();
        let grantee = grantee.as_bytes().as_slice();
        let wait_secs =
            i64::try_from(grant.wait_period().as_secs()).map_err(|_| StoreError::Corrupt)?;
        let (state_code, init_at, rel_at, app_at) = ea_state_parts(grant.state())?;
        let created_at = timestamp_text(Some(grant.created_at()))?.ok_or(StoreError::Corrupt)?;

        let result = sqlx::query!(
            r#"UPDATE emergency_access_grants
               SET grantor_id = ?, grantee_id = ?, wait_period_secs = ?, state = ?,
                   initiated_at = ?, release_at = ?, approved_at = ?
               WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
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
        let uuid = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, name, token_digest, token_expires_at,
                      scopes, last_used_at, revoked_at
               FROM machine_identities WHERE id = ?"#,
            uuid.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut machine = row
            .map(|r| {
                machine_from_parts(
                    &r.id,
                    &r.organization_id,
                    r.name,
                    r.token_digest.as_deref(),
                    r.token_expires_at.as_deref(),
                    &r.scopes,
                    r.last_used_at.as_deref(),
                    r.revoked_at.as_deref(),
                )
            })
            .transpose()?;
        if let Some(m) = machine.as_mut() {
            let keys = sqlx::query(
                "SELECT agreement_public_key, signing_public_key FROM machine_identities WHERE id = ?",
            )
            .bind(uuid.as_bytes().as_slice())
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
               FROM machine_identities WHERE token_digest = ?"#,
            digest.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut machine = row
            .map(|r| {
                machine_from_parts(
                    &r.id,
                    &r.organization_id,
                    r.name,
                    r.token_digest.as_deref(),
                    r.token_expires_at.as_deref(),
                    &r.scopes,
                    r.last_used_at.as_deref(),
                    r.revoked_at.as_deref(),
                )
            })
            .transpose()?;
        if let Some(m) = machine.as_mut() {
            let uuid = m.id().as_uuid();
            let keys = sqlx::query(
                "SELECT agreement_public_key, signing_public_key FROM machine_identities WHERE id = ?",
            )
            .bind(uuid.as_bytes().as_slice())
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
        let id = id.as_bytes().as_slice();
        let org = machine.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let name = machine.name().as_str();
        let token_digest = machine.token().map(|t| t.digest().as_bytes().to_vec());
        let token_expires_at = timestamp_text(machine.token().map(|t| t.expires_at()))?;
        let scopes = encode_scopes(machine.scopes());
        let last_used_at = timestamp_text(machine.last_used_at())?;
        let revoked_at = timestamp_text(machine.revoked_at())?;

        let result = sqlx::query!(
            r#"UPDATE machine_identities
               SET organization_id = ?, name = ?, token_digest = ?, token_expires_at = ?,
                   scopes = ?, last_used_at = ?, revoked_at = ?
               WHERE id = ?"#,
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
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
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
            "UPDATE machine_identities SET agreement_public_key = ?, signing_public_key = ? WHERE id = ?",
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
        let org = organization_id.as_uuid();
        let rows = sqlx::query(
            r#"SELECT id, organization_id, name, token_digest, token_expires_at,
                      scopes, last_used_at, revoked_at, agreement_public_key, signing_public_key
               FROM machine_identities WHERE organization_id = ?"#,
        )
        .bind(org.as_bytes().as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(machine_from_row(row)?);
        }
        Ok(out)
    }

    async fn list_machine_identities_page(
        &mut self,
        organization_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<MachineIdentity>, StoreError> {
        let plan = MACHINES_PAGE.build(Dialect::Sqlite, query, 1)?;
        let tail = format!(
            "FROM machine_identities WHERE organization_id = ?{}{}",
            plan.where_clause, plan.order_limit
        );
        let sql = page_sql(&plan.id_select, &plan.sort_select, &tail);
        let mut binds = vec![tenant_uuid(organization_id.as_uuid())];
        binds.extend(plan.binds);
        let rows = fetch_page_rows(&mut self.tx, &sql, binds).await?;
        let (ids, next_cursor) = finish_rows(rows, query.limit);
        let ids = page_ids(&ids)?;
        let rows = fetch_rows_in(
            &mut self.tx,
            "id, organization_id, name, token_digest, token_expires_at, \
             scopes, last_used_at, revoked_at, agreement_public_key, signing_public_key",
            "machine_identities",
            "id",
            "",
            uuid_keys(&ids),
            Vec::new(),
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let machine = machine_from_row(row)?;
            hydrated.push((machine.id().as_uuid(), machine));
        }
        let items = order_by_key(&ids, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn get_account_keys(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<AccountPublicKeys>, StoreError> {
        let acct = account_id.as_uuid();
        let row = sqlx::query(
            "SELECT account_id, agreement_public_key, signing_public_key, bundle_signature, created_at FROM account_keys WHERE account_id = ?",
        )
        .bind(acct.as_bytes().as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|row| {
            let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let a: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let s: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let sig: Vec<u8> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let created: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            Ok(AccountPublicKeys {
                account_id: AccountId::from_uuid(uuid_from(&id)?),
                agreement_public_key: a.try_into().map_err(|_| StoreError::Corrupt)?,
                signing_public_key: s.try_into().map_err(|_| StoreError::Corrupt)?,
                bundle_signature: sig.try_into().map_err(|_| StoreError::Corrupt)?,
                created_at: timestamp_parse(Some(&created))?.ok_or(StoreError::Corrupt)?,
            })
        })
        .transpose()
    }

    async fn put_account_keys(&mut self, keys: &AccountPublicKeys) -> Result<(), StoreError> {
        let acct = keys.account_id.as_uuid();
        let created = timestamp_text(Some(keys.created_at))?.ok_or(StoreError::Corrupt)?;
        let exists = sqlx::query("SELECT 1 FROM account_keys WHERE account_id = ?")
            .bind(acct.as_bytes().as_slice())
            .fetch_optional(&mut *self.tx)
            .await
            .map_err(map_error)?
            .is_some();
        if exists {
            sqlx::query(
                "UPDATE account_keys SET agreement_public_key = ?, signing_public_key = ?, bundle_signature = ? WHERE account_id = ?",
            )
            .bind(keys.agreement_public_key.as_slice())
            .bind(keys.signing_public_key.as_slice())
            .bind(keys.bundle_signature.as_slice())
            .bind(acct.as_bytes().as_slice())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        } else {
            sqlx::query(
                "INSERT INTO account_keys (account_id, agreement_public_key, signing_public_key, bundle_signature, created_at) VALUES (?, ?, ?, ?, ?)",
            )
            .bind(acct.as_bytes().as_slice())
            .bind(keys.agreement_public_key.as_slice())
            .bind(keys.signing_public_key.as_slice())
            .bind(keys.bundle_signature.as_slice())
            .bind(created)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn record_event(&mut self, event: &DomainEvent) -> Result<(), StoreError> {
        let (kind, account_id, summary, now) = event_parts(event);
        let acct_bytes = account_id.map(|a| a.as_uuid().as_bytes().to_vec());
        let occurred_at = timestamp_text(Some(now))?.ok_or(StoreError::Corrupt)?;
        sqlx::query!(
            r#"INSERT INTO identity_events (event_kind, account_id, payload_summary, occurred_at)
               VALUES (?, ?, ?, ?)"#,
            kind,
            acct_bytes,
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

fn session_from_row(row: sqlx::sqlite::SqliteRow) -> Result<Session, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let account: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let device: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let state: String = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let issued_at: String = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let last_seen_at: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let idle_expires_at: String = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let absolute_expires_at: String = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let idle_ttl: i64 = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let token_digest: Option<Vec<u8>> = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
    let step_up_at: Option<String> = row.try_get(10).map_err(|_| StoreError::Corrupt)?;
    let rotated_from: Option<Vec<u8>> = row.try_get(11).map_err(|_| StoreError::Corrupt)?;
    session_from_parts(
        &id,
        &account,
        &device,
        state,
        issued_at,
        last_seen_at,
        idle_expires_at,
        absolute_expires_at,
        idle_ttl,
        token_digest,
        step_up_at,
        rotated_from,
    )
}

fn machine_from_row(row: sqlx::sqlite::SqliteRow) -> Result<MachineIdentity, StoreError> {
    let id: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let name: String = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let token_digest: Option<Vec<u8>> = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let token_expires_at: Option<String> = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let scopes: String = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    let last_used_at: Option<String> = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
    let revoked_at: Option<String> = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
    let agreement: Option<Vec<u8>> = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
    let signing: Option<Vec<u8>> = row.try_get(9).map_err(|_| StoreError::Corrupt)?;
    let mut machine = machine_from_parts(
        &id,
        &org,
        name,
        token_digest.as_deref(),
        token_expires_at.as_deref(),
        &scopes,
        last_used_at.as_deref(),
        revoked_at.as_deref(),
    )?;
    let agreement = agreement
        .map(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    let signing = signing
        .map(|bytes| <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| StoreError::Corrupt))
        .transpose()?;
    machine.restore_public_keys(agreement, signing);
    Ok(machine)
}
