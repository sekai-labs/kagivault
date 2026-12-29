//! JSON extractor that maps malformed bodies and missing headers onto the
//! stable `{ "error": { "code", "correlationId" } }` envelope.

use axum::Json;
use axum::extract::{FromRequest, Request};
use axum::response::Response;
use kagivault_protocol::ErrorCode;
use serde::de::DeserializeOwned;

use crate::AppState;
use crate::auth::api_error;

pub(crate) struct ApiJson<T>(pub(crate) T);

impl<T> FromRequest<AppState> for ApiJson<T>
where
    T: DeserializeOwned,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &AppState) -> Result<Self, Self::Rejection> {
        match Json::<T>::from_request(req, state).await {
            Ok(Json(value)) => Ok(Self(value)),
            Err(_) => Err(api_error(
                axum::http::StatusCode::BAD_REQUEST,
                ErrorCode::InvalidRequest,
                state.ids.next_uuid(),
            )),
        }
    }
}
