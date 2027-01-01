//! PostgreSQL adapter for `VaultUnitOfWorkFactory` and `VaultUnitOfWork`.

use async_trait::async_trait;
use kagivault_application::StoreError;
use kagivault_application::pagination::{ListQuery, Page, PageSpec, SearchCol, ValueKind};
use kagivault_application::ports::{VaultUnitOfWork, VaultUnitOfWorkFactory};
use kagivault_domain::{
    AccountId, Attachment, AttachmentId, AuditEvent, Collection, CollectionAccessGrant,
    CollectionId, ItemId, ItemScope, ItemState, KeyGrant, KeyGrantId, OpaqueRecord, OrganizationId,
    OutboxJob, PersonalVault, RekeyRequest, RekeyRequestId, RekeyState, TravelModeState, VaultId,
    VaultItem,
};
use sqlx::{Postgres, Row as _, Transaction};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::paging::{TenantBind, in_page_order, page_ids, page_uuid, rows_for_keys};
use crate::{PgStore, map_error, opt_timestamp_value, timestamp_from, timestamp_value};

impl PgStore {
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
impl VaultUnitOfWorkFactory for PgStore {
    async fn begin(&self) -> Result<Box<dyn VaultUnitOfWork>, StoreError> {
        let tx = self.pool.begin().await.map_err(map_error)?;
        Ok(Box::new(PostgresVaultUow { tx }))
    }
}

struct PostgresVaultUow {
    tx: Transaction<'static, Postgres>,
}

#[async_trait]
impl VaultUnitOfWork for PostgresVaultUow {
    async fn get_personal_vault(
        &mut self,
        id: VaultId,
    ) -> Result<Option<PersonalVault>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, wrapped_vault_key, key_version, travel_safe, created_at
               FROM personal_vaults WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(PersonalVault::create(
                VaultId::from_uuid(r.id),
                AccountId::from_uuid(r.account_id),
                OpaqueRecord::new(r.wrapped_vault_key).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.key_version).map_err(|_| StoreError::Corrupt)?,
                r.travel_safe,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn get_personal_vault_by_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Option<PersonalVault>, StoreError> {
        let row = sqlx::query!(
            r#"SELECT id, account_id, wrapped_vault_key, key_version, travel_safe, created_at
               FROM personal_vaults WHERE account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(PersonalVault::create(
                VaultId::from_uuid(r.id),
                AccountId::from_uuid(r.account_id),
                OpaqueRecord::new(r.wrapped_vault_key).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.key_version).map_err(|_| StoreError::Corrupt)?,
                r.travel_safe,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_personal_vault(&mut self, vault: &PersonalVault) -> Result<(), StoreError> {
        let id = vault.id().as_uuid();
        let acct = vault.account_id().as_uuid();
        let key = vault.wrapped_vault_key().as_bytes();
        let kv = i32::try_from(vault.key_version()).map_err(|_| StoreError::Corrupt)?;
        let ts = vault.is_travel_safe();
        let created = timestamp_value(vault.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE personal_vaults SET wrapped_vault_key = $1, key_version = $2, travel_safe = $3 WHERE id = $4"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, encrypted_metadata, current_key_version, travel_safe, created_at
               FROM collections WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Collection::restore(
                CollectionId::from_uuid(r.id),
                OrganizationId::from_uuid(r.organization_id),
                OpaqueRecord::new(r.encrypted_metadata).map_err(|_| StoreError::Corrupt)?,
                u32::try_from(r.current_key_version).map_err(|_| StoreError::Corrupt)?,
                r.travel_safe,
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
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, encrypted_metadata, current_key_version, travel_safe, created_at
               FROM collections WHERE organization_id = $1"#,
            org_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                Collection::restore(
                    CollectionId::from_uuid(r.id),
                    OrganizationId::from_uuid(r.organization_id),
                    OpaqueRecord::new(r.encrypted_metadata).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(r.current_key_version).map_err(|_| StoreError::Corrupt)?,
                    r.travel_safe,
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
            search: &[],
            sorts: &[
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "current_key_version",
                    "current_key_version",
                    "current_key_version",
                    ValueKind::Int,
                ),
            ],
            default_sort: "created_at",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "collections",
            "organization_id = $1",
            &[TenantBind::Uuid(org_id.as_uuid())],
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
            "collections",
            "id, organization_id, encrypted_metadata, current_key_version, travel_safe, created_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let metadata: Vec<u8> = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let key_version: i32 = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let travel_safe: bool = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                Collection::restore(
                    CollectionId::from_uuid(id),
                    OrganizationId::from_uuid(org),
                    OpaqueRecord::new(metadata).map_err(|_| StoreError::Corrupt)?,
                    u32::try_from(key_version).map_err(|_| StoreError::Corrupt)?,
                    travel_safe,
                    timestamp_from(created),
                )
                .map_err(|_| StoreError::Corrupt)?,
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn put_collection(&mut self, col: &Collection) -> Result<(), StoreError> {
        let id = col.id().as_uuid();
        let org = col.organization_id().as_uuid();
        let meta = col.encrypted_metadata().as_bytes();
        let kv = i32::try_from(col.current_key_version()).map_err(|_| StoreError::Corrupt)?;
        let ts = col.is_travel_safe();
        let created = timestamp_value(col.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE collections SET encrypted_metadata = $1, current_key_version = $2, travel_safe = $3 WHERE id = $4"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                      key_version, payload, signature, created_at, revoked_at
               FROM key_grants WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            grant_from_parts(
                r.id,
                r.organization_id,
                r.collection_id,
                r.recipient_account_id,
                r.grantor_account_id,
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
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                      key_version, payload, signature, created_at, revoked_at
               FROM key_grants WHERE collection_id = $1"#,
            collection_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                grant_from_parts(
                    r.id,
                    r.organization_id,
                    r.collection_id,
                    r.recipient_account_id,
                    r.grantor_account_id,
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
            search: &[SearchCol {
                expr: "REPLACE(recipient_account_id::text, '-', '')",
                hex_uuid: true,
            }],
            sorts: &[
                (
                    "created_at",
                    "created_at",
                    "(EXTRACT(EPOCH FROM created_at))::bigint",
                    ValueKind::Timestamp,
                ),
                ("key_version", "key_version", "key_version", ValueKind::Int),
            ],
            default_sort: "created_at",
            default_desc: false,
            id: ("id", "id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "key_grants",
            "collection_id = $1",
            &[TenantBind::Uuid(collection_id.as_uuid())],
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
            "key_grants",
            "id, organization_id, collection_id, recipient_account_id, grantor_account_id, \
             key_version, payload, signature, created_at, revoked_at",
            "id",
            None,
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let id: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
            let org: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
            let collection: Uuid = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            let recipient: Uuid = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
            let grantor: Uuid = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
            let key_version: i32 = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
            let payload: Vec<u8> = row.try_get(6).map_err(|_| StoreError::Corrupt)?;
            let signature: Vec<u8> = row.try_get(7).map_err(|_| StoreError::Corrupt)?;
            let created: OffsetDateTime = row.try_get(8).map_err(|_| StoreError::Corrupt)?;
            let revoked: Option<OffsetDateTime> =
                row.try_get(9).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((
                id,
                grant_from_parts(
                    id,
                    org,
                    collection,
                    recipient,
                    grantor,
                    key_version,
                    payload,
                    &signature,
                    created,
                    revoked,
                )?,
            ));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn list_grants_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<KeyGrant>, StoreError> {
        let rows = sqlx::query!(
            r#"SELECT id, organization_id, collection_id, recipient_account_id, grantor_account_id,
                      key_version, payload, signature, created_at, revoked_at
               FROM key_grants WHERE recipient_account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                grant_from_parts(
                    r.id,
                    r.organization_id,
                    r.collection_id,
                    r.recipient_account_id,
                    r.grantor_account_id,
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
        let org = grant.organization_id().as_uuid();
        let col = grant.collection_id().as_uuid();
        let rec = grant.recipient_account_id().as_uuid();
        let gtr = grant.grantor_account_id().as_uuid();
        let kv = i32::try_from(grant.key_version()).map_err(|_| StoreError::Corrupt)?;
        let payload = grant.payload().as_bytes();
        let sig = grant.signature().as_slice();
        let created = timestamp_value(grant.created_at())?;
        let revoked = opt_timestamp_value(grant.revoked_at())?;

        let res = sqlx::query!(
            r#"UPDATE key_grants SET revoked_at = $1 WHERE id = $2"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, collection_id, old_version, new_version, state, created_at, completed_at
               FROM rekey_requests WHERE collection_id = $1"#,
            collection_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(RekeyRequest::restore(
                RekeyRequestId::from_uuid(r.id),
                CollectionId::from_uuid(r.collection_id),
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
        let id = req.id().as_uuid();
        let old_v = i32::try_from(req.old_version()).map_err(|_| StoreError::Corrupt)?;
        let new_v = i32::try_from(req.new_version()).map_err(|_| StoreError::Corrupt)?;
        let state = req.state().as_str();
        let created = timestamp_value(req.created_at())?;
        let completed = opt_timestamp_value(req.completed_at())?;

        let res = sqlx::query!(
            r#"UPDATE rekey_requests SET id = $1, old_version = $2, new_version = $3, state = $4, completed_at = $5
               WHERE collection_id = $6"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6, $7)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, scope_kind, scope_id, envelope, wrapped_item_key, key_version, revision, state, updated_at
               FROM vault_items WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            item_from_parts(
                r.id,
                &r.scope_kind,
                r.scope_id,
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
               FROM vault_items WHERE scope_kind = $1 AND scope_id = $2"#,
            kind,
            scope_uuid
        )
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter()
            .map(|r| {
                item_from_parts(
                    r.id,
                    &r.scope_kind,
                    r.scope_id,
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
        let (sk, sid) = match item.scope() {
            ItemScope::Personal(v) => ("personal", v.as_uuid()),
            ItemScope::Collection(c) => ("collection", c.as_uuid()),
        };
        let env = item.envelope().as_bytes();
        let key = item.wrapped_item_key().as_bytes();
        let kv = i32::try_from(item.key_version()).map_err(|_| StoreError::Corrupt)?;
        let rev = i64::try_from(item.revision()).map_err(|_| StoreError::Corrupt)?;
        let st = item.state().as_str();
        let upd = timestamp_value(item.updated_at())?;

        let res = sqlx::query!(
            r#"UPDATE vault_items SET envelope = $1, wrapped_item_key = $2, key_version = $3, revision = $4, state = $5, updated_at = $6
               WHERE id = $7"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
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
        let row = sqlx::query!(
            r#"SELECT id, item_id, blob_key, total_bytes, chunk_count, received_chunks, finalized, created_at
               FROM attachments WHERE id = $1"#,
            id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(Attachment::restore(
                AttachmentId::from_uuid(r.id),
                ItemId::from_uuid(r.item_id),
                r.blob_key,
                u64::try_from(r.total_bytes).map_err(|_| StoreError::Corrupt)?,
                u64::try_from(r.chunk_count).map_err(|_| StoreError::Corrupt)?,
                u64::try_from(r.received_chunks).map_err(|_| StoreError::Corrupt)?,
                r.finalized,
                timestamp_from(r.created_at),
            ))
        })
        .transpose()
    }

    async fn put_attachment(&mut self, att: &Attachment) -> Result<(), StoreError> {
        let id = att.id().as_uuid();
        let item_id = att.item_id().as_uuid();
        let key = att.blob_key();
        let total = i64::try_from(att.total_bytes()).map_err(|_| StoreError::Corrupt)?;
        let count = i64::try_from(att.chunk_count()).map_err(|_| StoreError::Corrupt)?;
        let rec = i64::try_from(att.received_chunks()).map_err(|_| StoreError::Corrupt)?;
        let fin = att.is_finalized();
        let created = timestamp_value(att.created_at())?;

        let res = sqlx::query!(
            r#"UPDATE attachments SET received_chunks = $1, finalized = $2 WHERE id = $3"#,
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
                   VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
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
        let row = sqlx::query!(
            r#"SELECT account_id, enabled, client_purge_acknowledged_at, updated_at
               FROM travel_mode_states WHERE account_id = $1"#,
            account_id.as_uuid()
        )
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(|r| {
            Ok(TravelModeState {
                account_id: AccountId::from_uuid(r.account_id),
                enabled: r.enabled,
                client_purge_acknowledged_at: r.client_purge_acknowledged_at.map(timestamp_from),
                updated_at: timestamp_from(r.updated_at),
            })
        })
        .transpose()
    }

    async fn put_travel_mode(&mut self, state: &TravelModeState) -> Result<(), StoreError> {
        let acct = state.account_id.as_uuid();
        let en = state.enabled;
        let ack = opt_timestamp_value(state.client_purge_acknowledged_at)?;
        let upd = timestamp_value(state.updated_at)?;

        let res = sqlx::query!(
            r#"UPDATE travel_mode_states SET enabled = $1, client_purge_acknowledged_at = $2, updated_at = $3
               WHERE account_id = $4"#,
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
                   VALUES ($1, $2, $3, $4)"#,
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
        let org = event.organization_id().map(|o| o.as_uuid());
        let actor = event.actor_account_id().map(|a| a.as_uuid());
        let subj = event.subject_id();
        let action = event.action();
        let outcome = event.outcome().as_str();
        let meta = event.metadata();
        let occurred = timestamp_value(event.occurred_at())?;
        sqlx::query!(
            r#"INSERT INTO audit_events (id, organization_id, actor_account_id, subject_id, action, outcome, metadata, occurred_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"#,
            id,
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
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"#,
            id,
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
        let row = sqlx::query(
            r#"SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at
               FROM collection_access WHERE collection_id = $1 AND account_id = $2"#,
        )
        .bind(collection_id.as_uuid())
        .bind(account_id.as_uuid())
        .fetch_optional(&mut *self.tx)
        .await
        .map_err(map_error)?;
        row.map(collection_access_from_row).transpose()
    }

    async fn put_collection_access(
        &mut self,
        grant: &CollectionAccessGrant,
    ) -> Result<(), StoreError> {
        let granted = timestamp_value(grant.granted_at)?;
        let revoked = opt_timestamp_value(grant.revoked_at)?;
        sqlx::query(
            r#"INSERT INTO collection_access (organization_id, collection_id, account_id, can_write, granted_at, revoked_at)
               VALUES ($1, $2, $3, $4, $5, $6)
               ON CONFLICT (collection_id, account_id) DO UPDATE SET
                 organization_id = EXCLUDED.organization_id,
                 can_write = EXCLUDED.can_write,
                 granted_at = EXCLUDED.granted_at,
                 revoked_at = EXCLUDED.revoked_at"#,
        )
        .bind(grant.organization_id.as_uuid())
        .bind(grant.collection_id.as_uuid())
        .bind(grant.account_id.as_uuid())
        .bind(grant.can_write)
        .bind(granted)
        .bind(revoked)
        .execute(&mut *self.tx)
        .await
        .map_err(map_error)?;
        Ok(())
    }

    async fn list_collection_access_for_account(
        &mut self,
        account_id: AccountId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at
               FROM collection_access WHERE account_id = $1"#,
        )
        .bind(account_id.as_uuid())
        .fetch_all(&mut *self.tx)
        .await
        .map_err(map_error)?;
        rows.into_iter().map(collection_access_from_row).collect()
    }

    async fn list_collection_access_for_collection(
        &mut self,
        collection_id: CollectionId,
    ) -> Result<Vec<CollectionAccessGrant>, StoreError> {
        let rows = sqlx::query(
            r#"SELECT organization_id, collection_id, account_id, can_write, granted_at, revoked_at
               FROM collection_access WHERE collection_id = $1"#,
        )
        .bind(collection_id.as_uuid())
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
            search: &[],
            sorts: &[
                (
                    "granted_at",
                    "granted_at",
                    "(EXTRACT(EPOCH FROM granted_at))::bigint",
                    ValueKind::Timestamp,
                ),
                (
                    "account_id",
                    "account_id",
                    "account_id::text",
                    ValueKind::Uuid,
                ),
            ],
            default_sort: "granted_at",
            default_desc: false,
            id: ("account_id", "account_id::text", ValueKind::Uuid),
        };
        let (ids, next_cursor) = page_ids(
            &mut self.tx,
            "collection_access",
            "collection_id = $1",
            &[TenantBind::Uuid(collection_id.as_uuid())],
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
            "collection_access",
            "organization_id, collection_id, account_id, can_write, granted_at, revoked_at",
            "account_id",
            Some((
                "collection_id = $2",
                TenantBind::Uuid(collection_id.as_uuid()),
            )),
            &keys,
        )
        .await?;
        let mut hydrated = Vec::with_capacity(rows.len());
        for row in rows {
            let account: Uuid = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
            hydrated.push((account, collection_access_from_row(row)?));
        }
        let items = in_page_order(&keys, hydrated);
        Ok(Page { items, next_cursor })
    }

    async fn commit(self: Box<Self>) -> Result<(), StoreError> {
        let this = *self;
        this.tx.commit().await.map_err(map_error)
    }
}

fn collection_access_from_row(
    row: sqlx::postgres::PgRow,
) -> Result<CollectionAccessGrant, StoreError> {
    let org: Uuid = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
    let col: Uuid = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
    let acct: Uuid = row.try_get(2).map_err(|_| StoreError::Corrupt)?;
    let can_write: bool = row.try_get(3).map_err(|_| StoreError::Corrupt)?;
    let granted: OffsetDateTime = row.try_get(4).map_err(|_| StoreError::Corrupt)?;
    let revoked: Option<OffsetDateTime> = row.try_get(5).map_err(|_| StoreError::Corrupt)?;
    Ok(CollectionAccessGrant {
        organization_id: OrganizationId::from_uuid(org),
        collection_id: CollectionId::from_uuid(col),
        account_id: AccountId::from_uuid(acct),
        can_write,
        granted_at: timestamp_from(granted),
        revoked_at: revoked.map(timestamp_from),
    })
}

#[allow(clippy::too_many_arguments)]
fn grant_from_parts(
    id: Uuid,
    org: Uuid,
    col: Uuid,
    rec: Uuid,
    gtr: Uuid,
    kv: i32,
    payload: Vec<u8>,
    sig: &[u8],
    created: OffsetDateTime,
    revoked: Option<OffsetDateTime>,
) -> Result<KeyGrant, StoreError> {
    let signature: [u8; 64] = sig.try_into().map_err(|_| StoreError::Corrupt)?;
    KeyGrant::restore(
        KeyGrantId::from_uuid(id),
        OrganizationId::from_uuid(org),
        CollectionId::from_uuid(col),
        AccountId::from_uuid(rec),
        AccountId::from_uuid(gtr),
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
    id: Uuid,
    scope_kind: &str,
    scope_id: Uuid,
    envelope: Vec<u8>,
    wrapped_key: Vec<u8>,
    kv: i32,
    rev: i64,
    state: &str,
    updated_at: OffsetDateTime,
) -> Result<VaultItem, StoreError> {
    let scope = match scope_kind {
        "personal" => ItemScope::Personal(VaultId::from_uuid(scope_id)),
        "collection" => ItemScope::Collection(CollectionId::from_uuid(scope_id)),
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
        ItemId::from_uuid(id),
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
