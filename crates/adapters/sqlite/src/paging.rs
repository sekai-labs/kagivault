//! Shared helpers for keyset-paginated list queries.

use std::collections::HashMap;
use std::hash::Hash;

use kagivault_application::StoreError;
use kagivault_application::pagination::SqlValue;
use kagivault_domain::Timestamp;
use sqlx::sqlite::{SqliteArguments, SqliteRow};
use sqlx::{Row as _, Sqlite, SqliteConnection};
use uuid::Uuid;

use crate::{map_error, timestamp_text};

/// Renders a page query: the two cursor columns followed by `tail`
/// (`FROM ... WHERE ...` plus the plan's `ORDER BY ... LIMIT ...`).
pub(crate) fn page_sql(id_select: &str, sort_select: &str, tail: &str) -> String {
    format!("SELECT {id_select} AS page_id, {sort_select} AS page_sort {tail}")
}

/// A tenant filter value for the leading `WHERE` parameters.
pub(crate) fn tenant_uuid(id: Uuid) -> SqlValue {
    SqlValue::Uuid(id.to_string())
}

/// Renders `?,?,...` for `count` bind parameters.
pub(crate) fn placeholders(count: usize) -> String {
    let mut out = String::with_capacity(count.saturating_mul(2));
    for index in 0..count {
        if index > 0 {
            out.push(',');
        }
        out.push('?');
    }
    out
}

/// Binds one planner value onto a runtime query.
fn bind_value<'q>(
    mut query: sqlx::query::Query<'q, Sqlite, SqliteArguments>,
    value: SqlValue,
) -> Result<sqlx::query::Query<'q, Sqlite, SqliteArguments>, StoreError> {
    query = match value {
        SqlValue::Text(text) => query.bind(text),
        SqlValue::Int(int) => query.bind(int),
        SqlValue::Timestamp(secs) => {
            let text =
                timestamp_text(Some(Timestamp::from_secs(secs)))?.ok_or(StoreError::Corrupt)?;
            query.bind(text)
        }
        SqlValue::Uuid(raw) => {
            let parsed = Uuid::parse_str(&raw).map_err(|_| StoreError::Corrupt)?;
            query.bind(parsed.as_bytes().to_vec())
        }
    };
    Ok(query)
}

/// Parses page ids rendered by `LOWER(HEX(id))` into UUIDs, keeping page order.
pub(crate) fn page_ids(ids: &[String]) -> Result<Vec<Uuid>, StoreError> {
    ids.iter()
        .map(|raw| Uuid::parse_str(raw).map_err(|_| StoreError::Corrupt))
        .collect()
}

/// Renders page ids as UUID binds for [`fetch_rows_in`].
pub(crate) fn uuid_keys(ids: &[Uuid]) -> Vec<SqlValue> {
    ids.iter()
        .map(|id| SqlValue::Uuid(id.to_string()))
        .collect()
}

/// Hydrates a page in one query: runs
/// `SELECT {select} FROM {table} WHERE {key} IN (?,?,...){suffix}`,
/// binding `keys` then `extra_binds` in order.
pub(crate) async fn fetch_rows_in(
    conn: &mut SqliteConnection,
    select: &str,
    table: &str,
    key: &str,
    suffix: &str,
    keys: Vec<SqlValue>,
    extra_binds: Vec<SqlValue>,
) -> Result<Vec<SqliteRow>, StoreError> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {select} FROM {table} WHERE {key} IN ({}){suffix}",
        placeholders(keys.len())
    );
    let mut query = sqlx::query::<Sqlite>(sqlx::AssertSqlSafe(sql));
    for value in keys.into_iter().chain(extra_binds) {
        query = bind_value(query, value)?;
    }
    query.fetch_all(conn).await.map_err(map_error)
}

/// Reorders hydrated rows to the page key order, dropping keys with no row.
pub(crate) fn order_by_key<K, T>(keys: &[K], hydrated: Vec<(K, T)>) -> Vec<T>
where
    K: Eq + Hash,
{
    let mut by_key: HashMap<K, T> = hydrated.into_iter().collect();
    let mut out = Vec::with_capacity(keys.len());
    for key in keys {
        if let Some(item) = by_key.remove(key) {
            out.push(item);
        }
    }
    out
}

/// Executes a rendered page query and returns `(page_id, page_sort)` text pairs.
pub(crate) async fn fetch_page_rows(
    conn: &mut SqliteConnection,
    sql: &str,
    binds: Vec<SqlValue>,
) -> Result<Vec<(String, String)>, StoreError> {
    let mut query = sqlx::query::<Sqlite>(sqlx::AssertSqlSafe(sql.to_owned()));
    for value in binds {
        query = bind_value(query, value)?;
    }
    let rows = query.fetch_all(conn).await.map_err(map_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get(0).map_err(|_| StoreError::Corrupt)?;
        let sort: String = row.try_get(1).map_err(|_| StoreError::Corrupt)?;
        out.push((id, sort));
    }
    Ok(out)
}
