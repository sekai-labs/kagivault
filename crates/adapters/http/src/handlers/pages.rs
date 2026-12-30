//! Askama-rendered non-secret HTML pages under `/app/*`.

use askama::Template;
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use kagivault_application::ApplicationError;
use kagivault_domain::SessionState;

use crate::AppState;
use crate::auth::{authenticate_request, map_app_err};

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate<'a> {
    public_origin: &'a str,
    invite_only: bool,
    active_nav: &'static str,
    user_email: &'static str,
    user_initial: &'static str,
    preview: bool,
}

#[derive(Template)]
#[template(path = "account.html")]
struct AccountTemplate {
    email: String,
    status: String,
    session_count: usize,
    active_nav: &'static str,
    user_email: String,
    user_initial: String,
    preview: bool,
}

#[derive(Template)]
#[template(path = "design.html")]
struct DesignTemplate {
    active_nav: &'static str,
    user_email: &'static str,
    user_initial: &'static str,
    preview: bool,
}

pub(crate) async fn get_login_page(State(state): State<AppState>) -> Html<String> {
    let tpl = LoginTemplate {
        public_origin: &state.public_origin,
        invite_only: state.invite_only,
        active_nav: "vault",
        user_email: "",
        user_initial: "",
        preview: false,
    };
    Html(
        tpl.render()
            .unwrap_or_else(|_| String::from("render error")),
    )
}

fn embedded_asset(content_type: &'static str, body: &'static str) -> Response {
    (StatusCode::OK, [(CONTENT_TYPE, content_type)], body).into_response()
}

pub(crate) async fn get_app_js() -> Response {
    embedded_asset(
        "application/javascript; charset=utf-8",
        include_str!("../../assets/app.js"),
    )
}

pub(crate) async fn get_app_css() -> Response {
    embedded_asset(
        "text/css; charset=utf-8",
        include_str!("../../assets/app.css"),
    )
}

pub(crate) async fn get_theme_js() -> Response {
    embedded_asset(
        "application/javascript; charset=utf-8",
        include_str!("../../assets/theme.js"),
    )
}

pub(crate) async fn get_ui_js() -> Response {
    embedded_asset(
        "application/javascript; charset=utf-8",
        include_str!("../../assets/ui.js"),
    )
}

pub(crate) async fn get_htmx_js() -> Response {
    embedded_asset(
        "application/javascript; charset=utf-8",
        include_str!("../../assets/htmx.min.js"),
    )
}

pub(crate) async fn get_design_page() -> Html<String> {
    let tpl = DesignTemplate {
        active_nav: "design",
        user_email: "alex.morgan@acme.example",
        user_initial: "A",
        preview: true,
    };
    Html(
        tpl.render()
            .unwrap_or_else(|_| String::from("render error")),
    )
}

pub(crate) async fn get_wasm_js() -> Response {
    serve_wasm_asset(
        "kagivault_web_wasm.js",
        "application/javascript; charset=utf-8",
    )
    .await
}

pub(crate) async fn get_wasm_bin() -> Response {
    serve_wasm_asset("kagivault_web_wasm_bg.wasm", "application/wasm").await
}

async fn serve_wasm_asset(filename: &str, content_type: &'static str) -> Response {
    let dir = std::env::var("KAGIVAULT_WEB_ASSETS_DIR")
        .unwrap_or_else(|_| String::from("/usr/local/share/kagivault/assets"));
    let path = std::path::Path::new(&dir).join(filename);
    match std::fs::read(&path) {
        Ok(bytes) => (StatusCode::OK, [(CONTENT_TYPE, content_type)], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(crate) async fn get_account_page(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Html<String>, Response> {
    let auth = authenticate_request(&state, &headers, false)
        .await
        .map_err(|resp| {
            if resp.status() == StatusCode::UNAUTHORIZED {
                Redirect::to("/app/vault").into_response()
            } else {
                resp
            }
        })?;
    let mut uow = state
        .uow_factory
        .begin()
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let account = uow
        .get_account(auth.session.account_id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?
        .ok_or_else(|| map_app_err(&state, ApplicationError::NotFound))?;
    let sessions = uow
        .list_sessions_by_account(account.id())
        .await
        .map_err(|e| map_app_err(&state, ApplicationError::Store(e)))?;
    let active_count = sessions
        .iter()
        .filter(|s| s.state() == SessionState::Active)
        .count();
    let email = account.email().as_str().to_owned();
    let handle = email.split('@').next().unwrap_or("").to_owned();
    let initial = handle
        .chars()
        .next()
        .map(|ch| ch.to_uppercase().to_string())
        .unwrap_or_default();
    let tpl = AccountTemplate {
        email,
        status: account.status().as_str().to_owned(),
        session_count: active_count,
        active_nav: "account",
        user_email: handle,
        user_initial: initial,
        preview: false,
    };
    Ok(Html(
        tpl.render()
            .unwrap_or_else(|_| String::from("render error")),
    ))
}
