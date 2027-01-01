//! Keyset pagination, search, and sorting primitives shared by adapters.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use uuid::Uuid;

use crate::ports::StoreError;

/// Default page size when the caller omits `limit`.
pub const DEFAULT_LIMIT: u32 = 25;
/// Largest page size a caller may request.
pub const MAX_LIMIT: u32 = 100;

/// Sort direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortDir {
    /// Smallest value first.
    Asc,
    /// Largest value first.
    Desc,
}

/// Decoded opaque cursor: the last row's sort value and tie-breaker id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorParts {
    /// Sort column value of the last row.
    pub value: String,
    /// Tie-breaker id of the last row.
    pub id: String,
}

/// Normalized list request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListQuery {
    /// Maximum rows to return (1..=MAX_LIMIT).
    pub limit: u32,
    /// Pages strictly after this cursor.
    pub cursor: Option<CursorParts>,
    /// Case-insensitive search term.
    pub search: Option<String>,
    /// Sort key; adapter spec decides the default.
    pub sort: Option<String>,
    /// Explicit direction; adapter spec decides the default.
    pub dir: Option<SortDir>,
}

impl Default for ListQuery {
    fn default() -> Self {
        Self {
            limit: DEFAULT_LIMIT,
            cursor: None,
            search: None,
            sort: None,
            dir: None,
        }
    }
}

impl ListQuery {
    /// Builds a query from raw request parameters.
    pub fn from_params(
        limit: Option<u32>,
        cursor: Option<&str>,
        search: Option<&str>,
        sort: Option<&str>,
        order: Option<&str>,
    ) -> Result<Self, StoreError> {
        let limit = limit.unwrap_or(DEFAULT_LIMIT).clamp(1, MAX_LIMIT);
        let cursor = cursor
            .filter(|c| !c.is_empty())
            .map(decode_cursor)
            .transpose()?;
        let search = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(200).collect::<String>());
        let sort = sort
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let dir = match order.map(str::trim).filter(|s| !s.is_empty()) {
            None => None,
            Some("asc") | Some("ASC") => Some(SortDir::Asc),
            Some("desc") | Some("DESC") => Some(SortDir::Desc),
            Some(_) => return Err(StoreError::InvalidInput),
        };
        Ok(Self {
            limit,
            cursor,
            search,
            sort,
            dir,
        })
    }
}

/// One page of results plus the cursor for the next page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    /// Rows in the requested order.
    pub items: Vec<T>,
    /// Cursor for the next page, absent on the last page.
    pub next_cursor: Option<String>,
}

/// Encodes a cursor token. The value is opaque to clients.
pub fn encode_cursor(value: &str, id: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{value}\u{1f}{id}"))
}

fn decode_cursor(token: &str) -> Result<CursorParts, StoreError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| StoreError::InvalidInput)?;
    let text = String::from_utf8(bytes).map_err(|_| StoreError::InvalidInput)?;
    let (value, id) = text.split_once('\u{1f}').ok_or(StoreError::InvalidInput)?;
    Ok(CursorParts {
        value: value.to_owned(),
        id: id.to_owned(),
    })
}

/// SQL dialect differences used when rendering the page query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dialect {
    /// SQLite uses `?` placeholders.
    Sqlite,
    /// Postgres uses `$N` placeholders.
    Postgres,
    /// MySQL uses `?` placeholders.
    MySql,
}

impl Dialect {
    /// Placeholder for the `index`-th bind (1-based).
    #[must_use]
    pub fn placeholder(self, index: usize) -> String {
        match self {
            Self::Postgres => format!("${index}"),
            Self::Sqlite | Self::MySql => String::from("?"),
        }
    }

    /// Renders `expr` as text for cursor readback.
    #[must_use]
    pub fn cast_text(self, expr: &str) -> String {
        match self {
            Self::Postgres | Self::Sqlite => format!("CAST(({expr}) AS TEXT)"),
            Self::MySql => format!("CAST(({expr}) AS CHAR)"),
        }
    }
}

/// Value type of a sort or tie-breaker column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueKind {
    /// Case-insensitive text.
    Text,
    /// Integer.
    Int,
    /// Unix-epoch timestamp (seconds).
    Timestamp,
    /// UUID rendered as text (lowercase hex in SQL).
    Uuid,
}

/// Bind value produced by the page planner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SqlValue {
    /// Text bind.
    Text(String),
    /// Integer bind.
    Int(i64),
    /// Timestamp bind (Unix seconds).
    Timestamp(i64),
    /// UUID bind.
    Uuid(String),
}

/// One searchable column.
#[derive(Clone, Copy, Debug)]
pub struct SearchCol {
    /// SQL expression evaluating to text (should already be lower-cased or LOWER()-wrapped).
    pub expr: &'static str,
    /// Whether the column is a UUID stored as hex/binary.
    pub hex_uuid: bool,
}

/// One sortable column plus its tie-breaker id.
#[derive(Clone, Copy, Debug)]
pub struct SortCol {
    /// SQL expression to order by (raw column, preserving index use).
    pub order_expr: &'static str,
    /// SQL expression returning the cursor value as text/int (epoch for timestamps).
    pub cursor_expr: &'static str,
    /// Value kind for cursor parsing.
    pub kind: ValueKind,
}

/// Static description of a list query.
#[derive(Clone, Copy, Debug)]
pub struct PageSpec<'a> {
    /// Searchable columns.
    pub search: &'a [SearchCol],
    /// Sortable keys; `key` is matched case-insensitively against `sort`.
    pub sorts: &'a [(&'static str, &'static str, &'static str, ValueKind)],
    /// Sort key used when the request omits `sort`.
    pub default_sort: &'static str,
    /// Direction used when the request omits `order`.
    pub default_desc: bool,
    /// Tie-breaker id column (order expression, cursor expression, kind).
    pub id: (&'static str, &'static str, ValueKind),
}

/// Rendered SQL fragments and binds for one page query.
#[derive(Clone, Debug)]
pub struct PagePlan {
    /// SQL expression for the sort cursor value.
    pub sort_select: String,
    /// SQL expression for the tie-breaker id.
    pub id_select: String,
    /// Extra ` AND (...)` predicates (search and cursor).
    pub where_clause: String,
    /// ` ORDER BY ... LIMIT ...` tail.
    pub order_limit: String,
    /// Binds to append after the caller's own filters.
    pub binds: Vec<SqlValue>,
}

impl PageSpec<'_> {
    /// Builds the page plan for `query`. `tenant_params` is the number of
    /// binds the caller already placed in the WHERE clause.
    pub fn build(
        &self,
        dialect: Dialect,
        query: &ListQuery,
        tenant_params: usize,
    ) -> Result<PagePlan, StoreError> {
        let mut next_index = tenant_params + 1;
        let mut next_ph = || {
            let ph = dialect.placeholder(next_index);
            next_index += 1;
            ph
        };
        let mut binds = Vec::new();
        let mut where_parts: Vec<String> = Vec::new();

        if let Some(term) = &query.search {
            let lowered = term.to_lowercase();
            let hex_term: String = lowered.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let like = |needle: &str, binds: &mut Vec<SqlValue>, ph: String| {
                let escaped = needle
                    .replace('!', "!!")
                    .replace('%', "!%")
                    .replace('_', "!_");
                binds.push(SqlValue::Text(format!("%{escaped}%")));
                ph
            };
            let mut ors = Vec::new();
            for col in self.search {
                let needle = if col.hex_uuid {
                    if hex_term.is_empty() {
                        continue;
                    }
                    hex_term.as_str()
                } else {
                    lowered.as_str()
                };
                let ph = next_ph();
                let ph = like(needle, &mut binds, ph);
                ors.push(format!("LOWER({}) LIKE {ph} ESCAPE '!'", col.expr));
            }
            if !ors.is_empty() {
                where_parts.push(format!("({})", ors.join(" OR ")));
            }
        }

        let wanted = query.sort.as_deref().unwrap_or(self.default_sort);
        let (_, order_expr, cursor_expr, kind) = self
            .sorts
            .iter()
            .find(|(key, ..)| key.eq_ignore_ascii_case(wanted))
            .copied()
            .ok_or(StoreError::InvalidInput)?;
        let desc = match query.dir {
            Some(SortDir::Desc) => true,
            Some(SortDir::Asc) => false,
            None => self.default_desc,
        };
        let op = if desc { "<" } else { ">" };
        let dir_sql = if desc { "DESC" } else { "ASC" };
        let id_order = self.id.0;
        let id_cursor = self.id.1;
        let id_kind = self.id.2;

        if let Some(cursor) = &query.cursor {
            let (sort_val, id_val) = (
                parse_cursor_value(kind, &cursor.value)?,
                parse_cursor_value(id_kind, &cursor.id)?,
            );
            if order_expr == id_order {
                let ph = next_ph();
                binds.push(sort_val);
                where_parts.push(format!("({id_order} {op} {ph})"));
            } else {
                let ph1 = next_ph();
                binds.push(sort_val.clone());
                let ph2 = next_ph();
                binds.push(sort_val);
                let ph3 = next_ph();
                binds.push(id_val);
                where_parts.push(format!(
                    "({order_expr} {op} {ph1} OR ({order_expr} = {ph2} AND {id_order} {op} {ph3}))"
                ));
            }
        }

        let where_clause = if where_parts.is_empty() {
            String::new()
        } else {
            format!(" AND {}", where_parts.join(" AND "))
        };
        let limit_ph = next_ph();
        binds.push(SqlValue::Int(i64::from(query.limit) + 1));
        let order_limit =
            format!(" ORDER BY {order_expr} {dir_sql}, {id_order} {dir_sql} LIMIT {limit_ph}");
        let sort_select = dialect.cast_text(cursor_expr);
        let id_select = dialect.cast_text(id_cursor);
        Ok(PagePlan {
            sort_select,
            id_select,
            where_clause,
            order_limit,
            binds,
        })
    }
}

fn parse_cursor_value(kind: ValueKind, raw: &str) -> Result<SqlValue, StoreError> {
    match kind {
        ValueKind::Text => Ok(SqlValue::Text(raw.to_owned())),
        ValueKind::Int => raw
            .parse::<i64>()
            .map(SqlValue::Int)
            .map_err(|_| StoreError::InvalidInput),
        ValueKind::Timestamp => raw
            .parse::<i64>()
            .map(SqlValue::Timestamp)
            .map_err(|_| StoreError::InvalidInput),
        ValueKind::Uuid => {
            let parsed = Uuid::parse_str(raw).map_err(|_| StoreError::InvalidInput)?;
            Ok(SqlValue::Uuid(parsed.to_string()))
        }
    }
}

/// Extracts the first `limit` rows (each `(id, sort)`) and computes the next
/// cursor when an extra row proved there is another page.
pub fn finish_rows(rows: Vec<(String, String)>, limit: u32) -> (Vec<String>, Option<String>) {
    let keep = (limit as usize).min(rows.len());
    let has_more = rows.len() > keep;
    let next_cursor = if has_more {
        rows.get(keep - 1).map(|(id, sort)| encode_cursor(sort, id))
    } else {
        None
    };
    let ids = rows.into_iter().take(keep).map(|(id, _)| id).collect();
    (ids, next_cursor)
}

/// Compares two key values for in-memory backends.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyValue {
    /// Text value.
    Text(String),
    /// Integer value.
    Int(i64),
    /// Timestamp value in Unix seconds.
    Timestamp(i64),
    /// UUID value (canonical text).
    Uuid(String),
}

impl KeyValue {
    fn parse_like(&self, raw: &str) -> Result<Self, StoreError> {
        match self {
            Self::Text(_) => Ok(Self::Text(raw.to_owned())),
            Self::Int(_) => raw
                .parse::<i64>()
                .map(Self::Int)
                .map_err(|_| StoreError::InvalidInput),
            Self::Timestamp(_) => raw
                .parse::<i64>()
                .map(Self::Timestamp)
                .map_err(|_| StoreError::InvalidInput),
            Self::Uuid(_) => Uuid::parse_str(raw)
                .map(|u| Self::Uuid(u.to_string()))
                .map_err(|_| StoreError::InvalidInput),
        }
    }
}

/// In-memory fallback used by testing stores and adapters that do not override
/// a paginated list method.
pub fn page_in_memory<T>(
    items: Vec<T>,
    query: &ListQuery,
    default_sort: &str,
    default_desc: bool,
    search_text: impl Fn(&T) -> String,
    sort_key: impl Fn(&T, &str) -> Option<(KeyValue, String)>,
) -> Result<Page<T>, StoreError> {
    let mut rows: Vec<(T, KeyValue, String)> = Vec::new();
    let wanted = query.sort.as_deref().unwrap_or(default_sort);
    let needle = query.search.as_ref().map(|s| s.to_lowercase());
    for item in items {
        if let Some(needle) = &needle
            && !search_text(&item).to_lowercase().contains(needle)
        {
            continue;
        }
        let (value, id) = sort_key(&item, wanted).ok_or(StoreError::InvalidInput)?;
        rows.push((item, value, id));
    }
    let desc = match query.dir {
        Some(SortDir::Desc) => true,
        Some(SortDir::Asc) => false,
        None => default_desc,
    };
    rows.sort_by(|a, b| {
        let ord = (&a.1, &a.2).cmp(&(&b.1, &b.2));
        if desc { ord.reverse() } else { ord }
    });
    if let Some(cursor) = &query.cursor {
        let sample = rows
            .first()
            .map(|r| r.1.clone())
            .unwrap_or_else(|| match wanted {
                "name" | "email" | "role" | "status" | "kind" | "action" | "outcome" => {
                    KeyValue::Text(String::new())
                }
                _ => KeyValue::Int(0),
            });
        let cursor_value = sample.parse_like(&cursor.value)?;
        let cursor_id = cursor.id.clone();
        rows.retain(|(_, value, id)| {
            let ord = (value, id).cmp(&(&cursor_value, &cursor_id));
            if desc { ord.is_lt() } else { ord.is_gt() }
        });
    }
    let keep = query.limit as usize;
    let has_more = rows.len() > keep;
    let next_cursor = if has_more {
        rows.get(keep - 1)
            .map(|(_, value, id)| encode_cursor(&format_key(value), id))
    } else {
        None
    };
    let items = rows.into_iter().take(keep).map(|(item, ..)| item).collect();
    Ok(Page { items, next_cursor })
}

/// Renders a key value as the text stored in cursors.
#[must_use]
pub fn format_key(value: &KeyValue) -> String {
    match value {
        KeyValue::Text(s) | KeyValue::Uuid(s) => s.clone(),
        KeyValue::Int(n) | KeyValue::Timestamp(n) => n.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip() {
        let token = encode_cursor("abc", "123");
        assert_eq!(
            decode_cursor(&token).unwrap(),
            CursorParts {
                value: "abc".into(),
                id: "123".into()
            }
        );
    }

    #[test]
    fn rejects_bad_cursor_and_order() {
        assert!(ListQuery::from_params(None, Some("!!!"), None, None, None).is_err());
        assert!(ListQuery::from_params(None, None, None, None, Some("sideways")).is_err());
        let q = ListQuery::from_params(Some(0), None, None, None, None).unwrap();
        assert_eq!(q.limit, 1);
        let q = ListQuery::from_params(Some(9999), None, None, None, None).unwrap();
        assert_eq!(q.limit, MAX_LIMIT);
    }
}
