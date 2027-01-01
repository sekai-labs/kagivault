//! MySQL adapter for `VaultUnitOfWorkFactory` and `VaultUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{
    ListQuery, Page, PageSpec, SearchCol, SqlValue, ValueKind,
};
use kagivault_application::ports::{VaultUnitOfWork, VaultUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, Attachment, AttachmentId, AuditEvent, Collection, CollectionAccessGrant,
    CollectionId, ItemId, ItemScope, ItemState, KeyGrant, KeyGrantId, OpaqueRecord, OrganizationId,
    OutboxJob, PersonalVault, RekeyRequest, RekeyRequestId, RekeyState, TravelModeState, VaultId,
    VaultItem,
};
use sqlx::{MySql, Row as _, Transaction};
use time::PrimitiveDateTime;

use crate::{
    MySqlStore, map_error, opt_timestamp_value, paging::KeyKind, paging::NO_SEARCH,
    paging::fetch_in, paging::fetch_page, paging::hydrate_page, timestamp_from, timestamp_value,
    uuid_from,
};

const COLLECTION_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    (
        "current_key_version",
        "current_key_version",
        "current_key_version",
        ValueKind::Int,
    ),
];

const KEY_GRANT_SEARCH: &[SearchCol] = &[SearchCol {
    expr: "LOWER(HEX(recipient_account_id))",
    hex_uuid: true,
}];

const KEY_GRANT_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "created_at",
        "created_at",
        "CAST(UNIX_TIMESTAMP(created_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    ("key_version", "key_version", "key_version", ValueKind::Int),
];

const COLLECTION_ACCESS_SORTS: &[(&str, &str, &str, ValueKind)] = &[
    (
        "granted_at",
        "granted_at",
        "CAST(UNIX_TIMESTAMP(granted_at) AS SIGNED)",
        ValueKind::Timestamp,
    ),
    (
        "account_id",
        "account_id",
        "LOWER(HEX(account_id))",
        ValueKind::Uuid,
    ),
];

impl MySqlStore {
    /// Deletes all Vault rows. Used by the repository contract suite.
    pub async fn clear_vault(&self) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await.map_err(map_error)?;
        sqlx::query!("DELETE FROM travel_mode_states")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM attachments")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM vault_items")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM rekey_requests")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query("DELETE FROM collection_access")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM key_grants")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM collections")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        sqlx::query!("DELETE FROM personal_vaults")
            .execute(&mut *tx)
            .await
            .map_err(map_error)?;
        tx.commit().await.map_err(map_error)
    }
}

#[async_trait]
impl VaultUnitOfWorkFactory for MySqlStore {
    async fn begin(&self) -> Result<Box<dyn VaultUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(MySqlVaultUow { tx }))
    }
}

struct MySqlVaultUow {
    tx: Transaction<'static, MySql>,
}

#[async_trait]
impl VaultUnitOfWork for MySqlVaultUow {
    async fn get_personal_vault(
        &mut self,
        id: VaultId,
    ) -> Result<Option<PersonalVault>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, account_id, wrapped_vault_key, key_version, travel_safe, created_at
               FROM personal_vaults WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(PersonalVault::create(
                VaultId::from_uuid(uuid_from(&r.id)?),
                AccountId::from_uuid(uuid_from(&r.account_id)?),
                OpaqueRecord::new(r.wrapped_vault_key).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.key_version).map_err(|_| StoreError::Corrupt)?,
                r.travel_safe != 0,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn get_personal_vault_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<PersonalVault>, StoreError> {
        let u = account_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, account_id, wrapped_vault_key, key_version, travel_safe, created_at
               FROM personal_vaults WHERE account_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(PersonalVault::create(
                VaultId::from_uuid(uuid_from(&r.id)?),
                AccountId::from_uuid(uuid_from(&r.account_id)?),
                OpaqueRecord::new(r.wrapped_vault_key).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.key_version).map_err(|_| StoreError::Corrupt)?,
                r.travel_safe != 0,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_personal_vault(&mut self, vault: &PersonalVault) -> Result<(), StoreError> {
        let id = vault.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let acct = vault.account_id().as_uuid();
        let acct = acct.as_bytes().as_slice();
        let key = vault.wrapped_vault_key().as_bytes();
        let kv = i32::try_from(vault.key_version()).map_err(|_| StoreError::Corrupt)?;
        let ts = i8::from(vault.is_travel_safe());
        let created = timestamp_value(vault.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE personal_vaults SET wrapped_vault_key = ?, key_version = ?, travel_safe = ? WHERE id = ?"#,
            key,
            kv,
            ts,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO personal_vaults (id, account_id, wrapped_vault_key, key_version, travel_safe, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)"#,
                id,
                acct,
                key,
                kv,
                ts,
                created
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_collection(&mut self, id: CollectionId) -> Result<Option<Collection>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, encrypted_metadata, current_key_version, travel_safe, created_at
               FROM collections WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Collection::restore(
                CollectionId::from_uuid(uuid_from(&r.id)?),
                OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                OpaqueRecord::new(r.encrypted_metadata).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.current_key_version).map_err(|_| StoreError::Corrupt)?,
                r.travel_safe != 0,
                timestamp_from(r.created_at),
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .transpose()
    }

    async fn list_collections_by_org(
        &mut self,
        org_id: OrganizationId,
    ) -> Result<Vec<Collection>, StoreError> {
        let u = org_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, encrypted_metadata, current_key_version, travel_safe, created_at
               FROM collections WHERE organization_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Collection::restore(
                    CollectionId::from_uuid(uuid_from(&r.id)?),
                    OrganizationId::from_uuid(uuid_from(&r.organization_id)?),
                    OpaqueRecord::new(r.encrypted_metadata).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(r.current_key_version).map_err(|_| StoreError::Corrupt)?,
                    r.travel_safe != 0,
                    timestamp_from(r.created_at),
                )
                .map_err(|_| StoreError::Corrupt)
            })
            .collect()
    }

    async fn list_collections_by_org_page(
        &mut self,
        org_id: OrganizationId,
        query: &ListQuery,
    ) -> Result<Page<Collection>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: COLLECTION_SORTS,
            default_sort: "created_at",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let org = org_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM collections WHERE organization_id = ?",
            &[SqlValue::Uuid(org.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, encrypted_metadata, current_key_version, travel_safe, \
             created_at, LOWER(HEX(id)) AS page_key FROM collections WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| collection_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn put_collection(&mut self, col: &Collection) -> Result<(), StoreError> {
        let id = col.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let org = col.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let meta = col.encrypted_metadata().as_bytes();
        let kv = i32::try_from(col.current_key_version()).map_err(|_| StoreError::Corrupt)?;
        let ts = i8::from(col.is_travel_safe());
        let created = timestamp_value(col.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE collections SET encrypted_metadata = ?, current_key_version = ?, travel_safe = ? WHERE id = ?"#,
            meta,
            kv,
            ts,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO collections (id, organization_id, encrypted_metadata, current_key_version, travel_safe, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)"#,
                id,
                org,
                meta,
                kv,
                ts,
                created
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_key_grant(&mut self, id: KeyGrantId) -> Result<Option<KeyGrant>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                      key_version, payload, signature, created_at, revoked_at
               FROM key_grants WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            grant_from_parts(
                &r.id,
                &r.organization_id,
                &r.collection_id,
                &r.recipient_account_id,
                &r.grantor_account_id,
                r.key_version,
                r.payload,
                &r.signature,
                r.created_at,
                r.revoked_at,
            )
        })
        .transpose()
    }

    async fn list_grants_for_collection(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Vec<KeyGrant>, StoreError> {
        let u = collection_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                      key_version, payload, signature, created_at, revoked_at
               FROM key_grants WHERE collection_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                grant_from_parts(
                    &r.id,
                    &r.organization_id,
                    &r.collection_id,
                    &r.recipient_account_id,
                    &r.grantor_account_id,
                    r.key_version,
                    r.payload,
                    &r.signature,
                    r.created_at,
                    r.revoked_at,
                )
            })
            .collect()
    }

    async fn list_grants_for_collection_page(
        &mut self,
        collection_id: CollectionId,
        query: &ListQuery,
    ) -> Result<Page<KeyGrant>, StoreError> {
        let spec = PageSpec {
            search: KEY_GRANT_SEARCH,
            sorts: KEY_GRANT_SORTS,
            default_sort: "created_at",
            default_desc: false,
            id: ("id", "LOWER(HEX(id))", ValueKind::Uuid),
        };
        let collection = collection_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM key_grants WHERE collection_id = ?",
            &[SqlValue::Uuid(collection.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id, \
             key_version, payload, signature, created_at, revoked_at, LOWER(HEX(id)) AS page_key \
             FROM key_grants WHERE id IN",
            &[],
        )
        .await?;
        let items = hydrate_page(&ids, rows, |row| key_grant_from_row(&row))?;
        Ok(Page { items, next_cursor })
    }

    async fn list_grants_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<KeyGrant>, StoreError> {
        let u = account_id.as_uuid();
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                      key_version, payload, signature, created_at, revoked_at
               FROM key_grants WHERE recipient_account_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                grant_from_parts(
                    &r.id,
                    &r.organization_id,
                    &r.collection_id,
                    &r.recipient_account_id,
                    &r.grantor_account_id,
                    r.key_version,
                    r.payload,
                    &r.signature,
                    r.created_at,
                    r.revoked_at,
                )
            })
            .collect()
    }

    async fn put_key_grant(&mut self, grant: &KeyGrant) -> Result<(), StoreError> {
        let id = grant.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let org = grant.organization_id().as_uuid();
        let org = org.as_bytes().as_slice();
        let col = grant.collection_id().as_uuid();
        let col = col.as_bytes().as_slice();
        let rec = grant.recipient_account_id().as_uuid();
        let rec = rec.as_bytes().as_slice();
        let gtr = grant.grantor_account_id().as_uuid();
        let gtr = gtr.as_bytes().as_slice();
        let kv = i32::try_from(grant.key_version()).map_err(|_| StoreError::Corrupt)?;
        let payload = grant.payload().as_bytes();
        let sig = grant.signature().as_slice();
        let created = timestamp_value(grant.created_at())?;
        let revoked = opt_timestamp_value(grant.revoked_at())?;

        let res = sqlx::query!(
            r#"UPDATE key_grants SET revoked_at = ? WHERE id = ?"#,
            revoked,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO key_grants
                   (id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                    key_version, payload, signature, created_at, revoked_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                id,
                org,
                col,
                rec,
                gtr,
                kv,
                payload,
                sig,
                created,
                revoked
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_active_rekey(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Option<RekeyRequest>, StoreError> {
        let u = collection_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, collection_id, old_version, new_version, state, created_at, completed_at
               FROM rekey_requests WHERE collection_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(RekeyRequest::restore(
                RekeyRequestId::from_uuid(uuid_from(&r.id)?),
                CollectionId::from_uuid(uuid_from(&r.collection_id)?),
                u32::try_from(r.old_version).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.new_version).map_err(|_| StoreError::Corrupt)?,
                rekey_state_from(&r.state)?,
                timestamp_from(r.created_at),
                r.completed_at.map(timestamp_from),
            ))
        })
        .transpose()
    }

    async fn put_rekey_request(&mut self, req: &RekeyRequest) -> Result<(), StoreError> {
        let col = req.collection_id().as_uuid();
        let col = col.as_bytes().as_slice();
        let id = req.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let old_v = i32::try_from(req.old_version()).map_err(|_| StoreError::Corrupt)?;
        let new_v = i32::try_from(req.new_version()).map_err(|_| StoreError::Corrupt)?;
        let state = req.state().as_str();
        let created = timestamp_value(req.created_at())?;
        let completed = opt_timestamp_value(req.completed_at())?;

        let res = sqlx::query!(
            r#"UPDATE rekey_requests SET id = ?, old_version = ?, new_version = ?, state = ?, completed_at = ?
               WHERE collection_id = ?"#,
            id,
            old_v,
            new_v,
            state,
            completed,
            col
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO rekey_requests (collection_id, id, old_version, new_version, state, created_at, completed_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)"#,
                col,
                id,
                old_v,
                new_v,
                state,
                created,
                completed
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_item(&mut self, id: ItemId) -> Result<Option<VaultItem>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, scope_kind, scope_id, envelope, wrapped_item_key, key_version, revision, state, updated_at
               FROM vault_items WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            item_from_parts(
                &r.id,
                &r.scope_kind,
                &r.scope_id,
                r.envelope,
                r.wrapped_item_key,
                r.key_version,
                r.revision,
                &r.state,
                r.updated_at,
            )
        })
        .transpose()
    }

    async fn list_items_for_scope(
        &mut self,
        scope: ItemScope,
    ) -> Result<Vec<VaultItem>, StoreError> {
        let (kind, scope_uuid) = match scope {
            ItemScope::Personal(v) => ("personal", v.as_uuid()),
            ItemScope::Collection(c) => ("collection", c.as_uuid()),
        };
        let rows = sqlx::query!(
            r#"SELECT id, scope_kind, scope_id, envelope, wrapped_item_key, key_version, revision, state, updated_at
               FROM vault_items WHERE scope_kind = ? AND scope_id = ?"#,
            kind,
            scope_uuid.as_bytes().as_slice()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                item_from_parts(
                    &r.id,
                    &r.scope_kind,
                    &r.scope_id,
                    r.envelope,
                    r.wrapped_item_key,
                    r.key_version,
                    r.revision,
                    &r.state,
                    r.updated_at,
                )
            })
            .collect()
    }

    async fn put_item(&mut self, item: &VaultItem) -> Result<(), StoreError> {
        let id = item.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let (sk, su) = match item.scope() {
            ItemScope::Personal(v) => ("personal", v.as_uuid()),
            ItemScope::Collection(c) => ("collection", c.as_uuid()),
        };
        let sid = su.as_bytes().as_slice();
        let env = item.envelope().as_bytes();
        let key = item.wrapped_item_key().as_bytes();
        let kv = i32::try_from(item.key_version()).map_err(|_| StoreError::Corrupt)?;
        let rev = i64::try_from(item.revision()).map_err(|_| StoreError::Corrupt)?;
        let st = item.state().as_str();
        let upd = timestamp_value(item.updated_at())?;

        let res = sqlx::query!(
            r#"UPDATE vault_items SET envelope = ?, wrapped_item_key = ?, key_version = ?, revision = ?, state = ?, updated_at = ?
               WHERE id = ?"#,
            env,
            key,
            kv,
            rev,
            st,
            upd,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO vault_items (id, scope_kind, scope_id, envelope, wrapped_item_key, key_version, revision, state, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
                id,
                sk,
                sid,
                env,
                key,
                kv,
                rev,
                st,
                upd
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_attachment(&mut self, id: AttachmentId) -> Result<Option<Attachment>, StoreError> {
        let u = id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT id, item_id, blob_key, total_bytes, chunk_count, received_chunks, finalized, created_at
               FROM attachments WHERE id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Attachment::restore(
                AttachmentId::from_uuid(uuid_from(&r.id)?),
                ItemId::from_uuid(uuid_from(&r.item_id)?),
                r.blob_key,
                u64::try_from(r.total_bytes).map_err(|_| StoreError::Corrupt)?,
                u64::try_from(r.chunk_count).map_err(|_| StoreError::Corrupt)?,
                u64::try_from(r.received_chunks).map_err(|_| StoreError::Corrupt)?,
                r.finalized != 0,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_attachment(&mut self, att: &Attachment) -> Result<(), StoreError> {
        let id = att.id().as_uuid();
        let id = id.as_bytes().as_slice();
        let item_id = att.item_id().as_uuid();
        let item_id = item_id.as_bytes().as_slice();
        let key = att.blob_key();
        let total = i64::try_from(att.total_bytes()).map_err(|_| StoreError::Corrupt)?;
        let count = i64::try_from(att.chunk_count()).map_err(|_| StoreError::Corrupt)?;
        let rec = i64::try_from(att.received_chunks()).map_err(|_| StoreError::Corrupt)?;
        let fin = i8::from(att.is_finalized());
        let created = timestamp_value(att.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE attachments SET received_chunks = ?, finalized = ? WHERE id = ?"#,
            rec,
            fin,
            id
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO attachments (id, item_id, blob_key, total_bytes, chunk_count, received_chunks, finalized, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
                id,
                item_id,
                key,
                total,
                count,
                rec,
                fin,
                created
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn get_travel_mode(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<TravelModeState>, StoreError> {
        let u = account_id.as_uuid();
        let row = sqlx::query!(
            r#"SELECT account_id, enabled, client_purge_acknowledged_at, updated_at
               FROM travel_mode_states WHERE account_id = ?"#,
            u.as_bytes().as_slice()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(TravelModeState {
                account_id: AccountId::from_uuid(uuid_from(&r.account_id)?),
                enabled: r.enabled != 0,
                client_purge_acknowledged_at: r.client_purge_acknowledged_at.map(timestamp_from),
                updated_at: timestamp_from(r.updated_at),
            })
        })
        .transpose()
    }

    async fn put_travel_mode(&mut self, state: &TravelModeState) -> Result<(), StoreError> {
        let acct = state.account_id.as_uuid();
        let acct = acct.as_bytes().as_slice();
        let en = i8::from(state.enabled);
        let ack = opt_timestamp_value(state.client_purge_acknowledged_at)?;
        let upd = timestamp_value(state.updated_at)?;

        let res = sqlx::query!(
            r#"UPDATE travel_mode_states SET enabled = ?, client_purge_acknowledged_at = ?, updated_at = ?
               WHERE account_id = ?"#,
            en,
            ack,
            upd,
            acct
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        if res.rows_affected() == 0 {
            sqlx::query!(
                r#"INSERT INTO travel_mode_states (account_id, enabled, client_purge_acknowledged_at, updated_at)
                   VALUES (?, ?, ?, ?)"#,
                acct,
                en,
                ack,
                upd
            )
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn append_audit(&mut self, event: &AuditEvent) -> Result<(), StoreError> {
        let id = event.id().as_uuid();
        let org = event
            .organization_id()
            .map(|o| o.as_uuid().as_bytes().to_vec());
        let actor = event
            .actor_account_id()
            .map(|a| a.as_uuid().as_bytes().to_vec());
        let subj = event.subject_id();
        let action = event.action();
        let outcome = event.outcome().as_str();
        let meta = event.metadata();
        let occurred = timestamp_value(event.occurred_at())?;
        sqlx::query!(
            r#"INSERT INTO audit_events (id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)"#,
            id.as_bytes().as_slice(),
            org,
            actor,
            subj,
            action,
            outcome,
            meta,
            occurred
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn enqueue_outbox(&mut self, job: &OutboxJob) -> Result<(), StoreError> {
        let id = job.id().as_uuid();
        let topic = job.topic();
        let key = job.idempotency_key();
        let payload = job.payload();
        let state = job.state().as_str();
        let attempts = i32::try_from(job.attempts()).map_err(|_| StoreError::Corrupt)?;
        let max_attempts = i32::try_from(job.max_attempts()).map_err(|_| StoreError::Corrupt)?;
        let avail = timestamp_value(job.available_at())?;
        let created = timestamp_value(job.created_at())?;
        sqlx::query!(
            r#"INSERT INTO outbox_jobs (id, topic, idempotency_key, payload, state, attempts, max_attempts, available_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"#,
            id.as_bytes().as_slice(),
            topic,
            key,
            payload,
            state,
            attempts,
            max_attempts,
            avail,
            created
        )
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn get_collection_access(
        &mut self,
        collection_id: CollectionId,
        account_id: AccountId,
    ) -> Result<Option<CollectionAccessGrant>, StoreError> {
        let col = collection_id.as_uuid();
        let acct = account_id.as_uuid();
        let row = sqlx::query(
            r#"SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at
               FROM collection_access WHERE collection_id = ? AND account_id = ?"#,
        )
        .bind(col.as_bytes().as_slice())
        .bind(acct.as_bytes().as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(collection_access_from_row).transpose()
    }

    async fn put_collection_access(
        &mut self,
        grant: &CollectionAccessGrant,
    ) -> Result<(), StoreError> {
        let org = grant.organization_id.as_uuid();
        let col = grant.collection_id.as_uuid();
        let acct = grant.account_id.as_uuid();
        let can_write = i8::from(grant.can_write);
        let granted = timestamp_value(grant.granted_at)?;
        let revoked = opt_timestamp_value(grant.revoked_at)?;
        let exists = sqlx::query(
            "SELECT 1 FROM collection_access WHERE collection_id = ? AND account_id = ?",
        )
        .bind(col.as_bytes().as_slice())
        .bind(acct.as_bytes().as_slice())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?
        .is_some();
        if exists {
            sqlx::query(
                "UPDATE collection_access SET organization_id = ?, can_write = ?, granted_at = ?, revoked_at = ? WHERE collection_id = ? AND account_id = ?",
            )
            .bind(org.as_bytes().as_slice())
            .bind(can_write)
            .bind(granted)
            .bind(revoked)
            .bind(col.as_bytes().as_slice())
            .bind(acct.as_bytes().as_slice())
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        } else {
            sqlx::query(
                "INSERT INTO collection_access (organization_id, collection_id, account_id, can_write, granted_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(org.as_bytes().as_slice())
            .bind(col.as_bytes().as_slice())
            .bind(acct.as_bytes().as_slice())
            .bind(can_write)
            .bind(granted)
            .bind(revoked)
            .execute(&mut *self.tx)
            .await
            .map_err(map_error)?;
        }
        Ok(())
    }

    async fn list_collection_access_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        let acct = account_id.as_uuid();
        let rows = sqlx::query(
            r#"SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at
               FROM collection_access WHERE account_id = ?"#,
        )
        .bind(acct.as_bytes().as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(collection_access_from_row).collect()
    }

    async fn list_collection_access_for_collection(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        let col = collection_id.as_uuid();
        let rows = sqlx::query(
            r#"SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at
               FROM collection_access WHERE collection_id = ?"#,
        )
        .bind(col.as_bytes().as_slice())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(collection_access_from_row).collect()
    }

    async fn list_collection_access_for_collection_page(
        &mut self,
        collection_id: CollectionId,
        query: &ListQuery,
    ) -> Result<Page<CollectionAccessGrant>, StoreError> {
        let spec = PageSpec {
            search: NO_SEARCH,
            sorts: COLLECTION_ACCESS_SORTS,
            default_sort: "granted_at",
            default_desc: false,
            id: ("account_id", "LOWER(HEX(account_id))", ValueKind::Uuid),
        };
        let collection = collection_id.as_uuid();
        let (ids, next_cursor) = fetch_page(
            &mut self.tx,
            query,
            &spec,
            "FROM collection_access WHERE collection_id = ?",
            &[SqlValue::Uuid(collection.to_string())],
        )
        .await?;
        let rows = fetch_in(
            &mut self.tx,
            &ids,
            KeyKind::Uuid,
            "SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at, \
             LOWER(HEX(account_id)) AS page_key FROM collection_access \
             WHERE collection_id = ? AND account_id IN",
            &[SqlValue::Uuid(collection.to_string())],
        )
        .await?;
        let items = hydrate_page(&ids, rows, collection_access_from_row)?;
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn collection_from_row(row: &sqlx::mysql::MySqlRow) -> Result<Collection, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let meta: Vec<u8> = row
        .try_get("encrypted_metadata")
        .map_err(|_| StoreError::Corrupt)?;
    let key_version: i32 = row
        .try_get("current_key_version")
        .map_err(|_| StoreError::Corrupt)?;
    let travel_safe: i8 = row
        .try_get("travel_safe")
        .map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    Collection::restore(
        CollectionId::from_uuid(uuid_from(&id)?),
        OrganizationId::from_uuid(uuid_from(&org)?),
        OpaqueRecord::new(meta).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(key_version).map_err(|_| StoreError::Corrupt)?,
        travel_safe != 0,
        timestamp_from(created),
    )
    .map_err(|_| StoreError::Corrupt)
}

fn key_grant_from_row(row: &sqlx::mysql::MySqlRow) -> Result<KeyGrant, StoreError> {
    let id: Vec<u8> = row.try_get("id").map_err(|_| StoreError::Corrupt)?;
    let org: Vec<u8> = row
        .try_get("organization_id")
        .map_err(|_| StoreError::Corrupt)?;
    let col: Vec<u8> = row
        .try_get("collection_id")
        .map_err(|_| StoreError::Corrupt)?;
    let rec: Vec<u8> = row
        .try_get("recipient_account_id")
        .map_err(|_| StoreError::Corrupt)?;
    let gtr: Vec<u8> = row
        .try_get("grantor_account_id")
        .map_err(|_| StoreError::Corrupt)?;
    let key_version: i32 = row
        .try_get("key_version")
        .map_err(|_| StoreError::Corrupt)?;
    let payload: Vec<u8> = row.try_get("payload").map_err(|_| StoreError::Corrupt)?;
    let signature: Vec<u8> = row.try_get("signature").map_err(|_| StoreError::Corrupt)?;
    let created: PrimitiveDateTime = row.try_get("created_at").map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<PrimitiveDateTime> =
        row.try_get("revoked_at").map_err(|_| StoreError::Corrupt)?;
    grant_from_parts(
        &id,
        &org,
        &col,
        &rec,
        &gtr,
        key_version,
        payload,
        &signature,
        created,
        revoked,
    )
}

fn collection_access_from_row(
    row: sqlx::mysql::MySqlRow,
) -> Result<CollectionAccessGrant, StoreError> {
    let org: Vec<u8> = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let col: Vec<u8> = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let acct: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let can_write: i8 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let granted: PrimitiveDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<PrimitiveDateTime> = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    Ok(CollectionAccessGrant {
        organization_id: OrganizationId::from_uuid(uuid_from(&org)?),
        collection_id: CollectionId::from_uuid(uuid_from(&col)?),
        account_id: AccountId::from_uuid(uuid_from(&acct)?),
        can_write: can_write != 0,
        granted_at: timestamp_from(granted),
        revoked_at: revoked.map(timestamp_from),
    })
}

#[allow(clippy::too_many_arguments)]
fn grant_from_parts(
    id: &[u8],
    org: &[u8],
    col: &[u8],
    rec: &[u8],
    gtr: &[u8],
    kv: i32,
    payload: Vec<u8>,
    sig: &[u8],
    created: PrimitiveDateTime,
    revoked: Option<PrimitiveDateTime>,
) -> Result<KeyGrant, StoreError> {
    let signature: [u8; 64] = sig.try_into().map_err(|_| StoreError::Corrupt)?;
    KeyGrant::restore(
        KeyGrantId::from_uuid(uuid_from(id)?),
        OrganizationId::from_uuid(uuid_from(org)?),
        CollectionId::from_uuid(uuid_from(col)?),
        AccountId::from_uuid(uuid_from(rec)?),
        AccountId::from_uuid(uuid_from(gtr)?),
        u32::try_from(kv).map_err(|_| StoreError::Corrupt)?,
        OpaqueRecord::new(payload).map_err(|_| StoreError::Corrupt)?,
        signature,
        timestamp_from(created),
        revoked.map(timestamp_from),
    )
    .map_err(|_| StoreError::Corrupt)
}

#[allow(clippy::too_many_arguments)]
fn item_from_parts(
    id: &[u8],
    scope_kind: &str,
    scope_id: &[u8],
    envelope: Vec<u8>,
    wrapped_key: Vec<u8>,
    kv: i32,
    rev: i64,
    state: &str,
    updated_at: PrimitiveDateTime,
) -> Result<VaultItem, StoreError> {
    let su = uuid_from(scope_id)?;
    let scope = match scope_kind {
        "personal" => ItemScope::Personal(VaultId::from_uuid(su)),
        "collection" => ItemScope::Collection(CollectionId::from_uuid(su)),
        _ => return Err(StoreError::Corrupt),
    };
    let item_state = match state {
        "active" => ItemState::Active,
        "trashed" => ItemState::Trashed,
        "archived" => ItemState::Archived,
        "purged" => ItemState::Purged,
        _ => return Err(StoreError::Corrupt),
    };
    VaultItem::restore(
        ItemId::from_uuid(uuid_from(id)?),
        scope,
        OpaqueRecord::new(envelope).map_err(|_| StoreError::Corrupt)?,
        OpaqueRecord::new(wrapped_key).map_err(|_| StoreError::Corrupt)?,
        u32::try_from(kv).map_err(|_| StoreError::Corrupt)?,
        u64::try_from(rev).map_err(|_| StoreError::Corrupt)?,
        item_state,
        timestamp_from(updated_at),
    )
    .map_err(|_| StoreError::Corrupt)
}

fn rekey_state_from(code: &str) -> Result<RekeyState, StoreError> {
    match code {
        "pending" => Ok(RekeyState::Pending),
        "write_freeze" => Ok(RekeyState::WriteFreeze),
        "completed" => Ok(RekeyState::Completed),
        "blocked" => Ok(RekeyState::Blocked),
        _ => Err(StoreError::Corrupt),
    }
}
