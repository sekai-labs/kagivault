//! Shared keyset-pagination plumbing for the PostgreSQL adapter.
//!
//! Page queries are rendered by [`PageSpec`] and executed as runtime `sqlx`
//! queries so the adapter never needs offline metadata for them.

use kagivault_application::StoreError;
use kagivault_application::pagination::{Dialect, ListQuery, PageSpec, SqlValue, finish_rows};
use sqlx::postgres::{PgHasArrayType, PgRow};
use sqlx::{Encode, Postgres, Row as _, Transaction, Type};
use std::collections::HashMap;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::map_error;

/// A caller-supplied predicate bind placed before the plan's own binds.
pub(crate) enum TenantBind {
    /// Native UUID tenant/filter value.
    Uuid(Uuid),
    /// TIMESTAMPTZ filter value.
    Timestamp(OffsetDateTime),
}

/// Runs a page query for `table` scoped by `tenant_where` and returns the page
/// ids together with the cursor for the following page.
pub(crate) async fn page_ids(
    tx: &mut Transaction<'static, Postgres>,
    table: &str,
    tenant_where: &str,
    tenant: &[TenantBind],
    spec: PageSpec<'_>,
    query: &ListQuery,
) -> Result<(Vec<String>, Option<String>), StoreError> {
    let plan = spec.build(Dialect::Postgres, query, tenant.len())?;
    let sql = format!(
        "SELECT {} AS page_id, {} AS page_sort FROM {} WHERE {}{}{}",
        plan.id_select, plan.sort_select, table, tenant_where, plan.where_clause, plan.order_limit
    );
    let mut request = sqlx::query::<Postgres>(sqlx::AssertSqlSafe(sql));
    for bind in tenant {
        request = match bind {
            TenantBind::Uuid(id) => request.bind(*id),
            TenantBind::Timestamp(ts) => request.bind(*ts),
        };
    }
    for value in plan.binds {
        request = match value {
            SqlValue::Text(text) => request.bind(text),
            SqlValue::Int(number) => request.bind(number),
            SqlValue::Timestamp(secs) => request
                .bind(OffsetDateTime::from_unix_timestamp(secs).map_err(|_| StoreError::Corrupt)?),
            SqlValue::Uuid(text) => {
                request.bind(Uuid::parse_str(&text).map_err(|_| StoreError::Corrupt)?)
            }
        };
    }
    let rows = request.fetch_all(&mut **tx).await.map_err(map_error)?;
    let mut page = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("page_id").map_err(|_| StoreError::Corrupt)?;
        let sort: String = row.try_get("page_sort").map_err(|_| StoreError::Corrupt)?;
        page.push((id, sort));
    }
    Ok(finish_rows(page, query.limit))
}

/// Parses a UUID read back from a page row.
pub(crate) fn page_uuid(raw: &str) -> Result<Uuid, StoreError> {
    Uuid::parse_str(raw).map_err(|_| StoreError::Corrupt)
}

/// Hydrates a whole page with a single query: selects `columns` from `table`
/// for every value in `keys` matched against `key_column`.
///
/// `filter` is an optional extra predicate bound as `$2`, so callers keep
/// tenant scoping while still issuing one round trip.
pub(crate) async fn rows_for_keys<K>(
    tx: &mut Transaction<'static, Postgres>,
    table: &str,
    columns: &str,
    key_column: &str,
    filter: Option<(&str, TenantBind)>,
    keys: &[K],
) -> Result<Vec<PgRow>, StoreError>
where
    K: for<'q> Encode<'q, Postgres> + Type<Postgres> + PgHasArrayType + Send + Sync,
{
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let mut sql = format!("SELECT {columns} FROM {table} WHERE {key_column} = ANY($1)");
    if let Some((predicate, _)) = &filter {
        sql.push_str(" AND ");
        sql.push_str(predicate);
    }
    let mut request = sqlx::query::<Postgres>(sqlx::AssertSqlSafe(sql)).bind(keys);
    if let Some((_, bind)) = filter {
        request = match bind {
            TenantBind::Uuid(id) => request.bind(id),
            TenantBind::Timestamp(ts) => request.bind(ts),
        };
    }
    request.fetch_all(&mut **tx).await.map_err(map_error)
}

/// Restores page order for rows hydrated by key, dropping keys with no row.
pub(crate) fn in_page_order<K, V>(keys: &[K], rows: Vec<(K, V)>) -> Vec<V>
where
    K: Eq + std::hash::Hash,
{
    let mut by_key: HashMap<K, V> = rows.into_iter().collect();
    let mut out = Vec::with_capacity(by_key.len());
    for key in keys {
        if let Some(value) = by_key.remove(key) {
            out.push(value);
        }
    }
    out
}
