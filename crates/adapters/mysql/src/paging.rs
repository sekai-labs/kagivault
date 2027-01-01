//! Keyset page execution shared by the MySQL adapter modules.

use std::collections::HashMap;

use kagivault_application::StoreError;
use kagivault_application::pagination::{
    Dialect, ListQuery, PageSpec, SearchCol, SqlValue, finish_rows,
};
use kagivault_domain::Timestamp;
use sqlx::mysql::{MySqlConnection, MySqlRow};
use sqlx::{MySql, Row as _};
use uuid::Uuid;

use crate::{map_error, timestamp_value};

/// Search specification for list queries without a searchable column.
pub(crate) const NO_SEARCH: &[SearchCol] = &[];

/// Column alias carrying the page identifier in hydration rows.
const PAGE_KEY: &str = "page_key";

/// How a page identifier is bound back into a hydration query.
#[derive(Clone, Copy)]
pub(crate) enum KeyKind {
    /// 16-byte binary UUID.
    Uuid,
    /// Plain text key.
    Text,
    /// Signed 64-bit integer key.
    Int,
}

/// Fetches the rows backing one keyset page with a single `IN (...)` query.
///
/// `select` ends right before the value list, so it must place one `?` for each
/// `prefix` bind before the `IN` keyword. Every row must alias the page
/// identifier it belongs to as `page_key`.
pub(crate) async fn fetch_in(
    conn: &mut MySqlConnection,
    ids: &[String],
    keys: KeyKind,
    select: &str,
    prefix: &[SqlValue],
) -> Result<Vec<MySqlRow>, StoreError> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let mut sql = String::with_capacity(select.len() + ids.len() * 3 + 3);
    sql.push_str(select);
    sql.push_str(" (?");
    for _ in 1..ids.len() {
        sql.push_str(", ?");
    }
    sql.push(')');
    let mut statement = sqlx::query::<MySql>(sqlx::AssertSqlSafe(sql));
    for value in prefix {
        statement = match value {
            SqlValue::Text(text) => statement.bind(text.as_str()),
            SqlValue::Int(int) => statement.bind(*int),
            SqlValue::Timestamp(secs) => {
                statement.bind(timestamp_value(Timestamp::from_secs(*secs))?)
            }
            SqlValue::Uuid(text) => statement.bind(
                Uuid::parse_str(text)
                    .map_err(|_| StoreError::Corrupt)?
                    .as_bytes()
                    .to_vec(),
            ),
        };
    }
    for id in ids {
        statement = match keys {
            KeyKind::Uuid => statement.bind(uuid_from_hex(id)?.as_bytes().to_vec()),
            KeyKind::Text => statement.bind(id.as_str()),
            KeyKind::Int => statement.bind(id.parse::<i64>().map_err(|_| StoreError::Corrupt)?),
        };
    }
    statement.fetch_all(&mut *conn).await.map_err(map_error)
}

/// Rebuilds a page from batched rows, keeping the requested identifier order
/// and skipping identifiers whose row no longer exists.
pub(crate) fn hydrate_page<T, F>(
    ids: &[String],
    rows: Vec<MySqlRow>,
    mut map: F,
) -> Result<Vec<T>, StoreError>
where
    F: FnMut(MySqlRow) -> Result<T, StoreError>,
{
    let mut found = HashMap::with_capacity(rows.len());
    for row in rows {
        let key: String = row.try_get(PAGE_KEY).map_err(|_| StoreError::Corrupt)?;
        found.insert(key, map(row)?);
    }
    let mut items = Vec::with_capacity(ids.len().min(found.len()));
    for id in ids {
        if let Some(item) = found.remove(id) {
            items.push(item);
        }
    }
    Ok(items)
}

/// Parses a `LOWER(HEX(id))` page identifier back into a UUID.
pub(crate) fn uuid_from_hex(text: &str) -> Result<Uuid, StoreError> {
    Uuid::parse_str(text).map_err(|_| StoreError::Corrupt)
}

/// Fetches one keyset page of identifiers plus the cursor for the next page.
///
/// `from` holds the full `FROM ... WHERE ...` clause and `tenant` the binds it
/// references, in order. The returned ids follow the requested sort order.
pub(crate) async fn fetch_page(
    conn: &mut MySqlConnection,
    query: &ListQuery,
    spec: &PageSpec<'_>,
    from: &str,
    tenant: &[SqlValue],
) -> Result<(Vec<String>, Option<String>), StoreError> {
    let plan = spec.build(Dialect::MySql, query, tenant.len())?;
    let sql = format!(
        "SELECT {} AS page_id, {} AS page_sort {from}{}{}",
        plan.id_select, plan.sort_select, plan.where_clause, plan.order_limit
    );
    let mut statement = sqlx::query::<MySql>(sqlx::AssertSqlSafe(sql));
    for value in tenant.iter().chain(plan.binds.iter()) {
        statement = match value {
            SqlValue::Text(text) => statement.bind(text.as_str()),
            SqlValue::Int(int) => statement.bind(*int),
            SqlValue::Timestamp(secs) => {
                statement.bind(timestamp_value(Timestamp::from_secs(*secs))?)
            }
            SqlValue::Uuid(text) => statement.bind(
                Uuid::parse_str(text)
                    .map_err(|_| StoreError::Corrupt)?
                    .as_bytes()
                    .to_vec(),
            ),
        };
    }
    let rows: Vec<MySqlRow> = statement.fetch_all(&mut *conn).await.map_err(map_error)?;
    let mut page = Vec::with_capacity(rows.len());
    for row in rows {
        let id: String = row.try_get("page_id").map_err(|_| StoreError::Corrupt)?;
        let sort: String = row.try_get("page_sort").map_err(|_| StoreError::Corrupt)?;
        page.push((id, sort));
    }
    Ok(finish_rows(page, query.limit))
}
