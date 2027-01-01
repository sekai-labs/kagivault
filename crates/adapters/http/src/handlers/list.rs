//! Shared query parameters for paginated list endpoints.

use axum::response::Response;
use kagivault_application::ApplicationError;
use kagivault_application::pagination::ListQuery;
use serde::Deserialize;

use crate::AppState;
use crate::auth::map_app_err;

/// Common list parameters accepted by every paginated GET endpoint.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListParams {
    /// Page size (1..=100, default 25). Parsed from text so flattened
    /// query structs deserialize the same way as direct ones.
    pub limit: Option<String>,
    /// Opaque cursor returned as `nextCursor` by the previous page.
    pub cursor: Option<String>,
    /// Case-insensitive search term.
    pub q: Option<String>,
    /// Sort key; endpoint-specific.
    pub sort: Option<String>,
    /// Sort direction: `asc` or `desc`.
    pub order: Option<String>,
}

impl ListParams {
    /// Converts raw parameters into a validated [`ListQuery`].
    pub(crate) fn into_query(self) -> Result<ListQuery, kagivault_application::StoreError> {
        let limit = match self.limit.as_deref() {
            None | Some("") => None,
            Some(raw) => Some(
                raw.parse::<u32>()
                    .map_err(|_| kagivault_application::StoreError::InvalidInput)?,
            ),
        };
        ListQuery::from_params(
            limit,
            self.cursor.as_deref(),
            self.q.as_deref(),
            self.sort.as_deref(),
            self.order.as_deref(),
        )
    }
}

/// Converts request parameters, mapping validation failures to a 400 response.
pub(crate) fn list_query(state: &AppState, params: ListParams) -> Result<ListQuery, Response> {
    params
        .into_query()
        .map_err(|e| map_app_err(state, ApplicationError::Store(e)))
}
