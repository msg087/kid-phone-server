//! The Settings tab - a static card list linking out to the existing
//! Backups/Software updates/Security log/Account pages, mirroring the
//! admin-console pattern from the user's Board Game Tracker app. No DB
//! queries of its own, just navigation.

use askama::Template;
use axum::Form;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect};
use std::collections::HashMap;

use crate::AppState;
use crate::models::ProvisioningSettings;

#[derive(Template)]
#[template(path = "settings_hub.html")]
struct SettingsHubTemplate {
    title: String,
}

pub async fn settings_hub() -> impl IntoResponse {
    Html(
        SettingsHubTemplate {
            title: "Settings".to_string(),
        }
        .render()
        .unwrap(),
    )
}

#[derive(Template)]
#[template(path = "provisioning_settings.html")]
struct ProvisioningSettingsTemplate {
    title: String,
    settings: ProvisioningSettings,
}

/// Single server_url/tailscale_auth_key pair, embedded verbatim into every device's QR
/// provisioning payload (`handlers::provisioning`) and read by the launcher's own in-app QR
/// scanner for devices where Android's native zero-touch flow doesn't run (e.g. GrapheneOS) -
/// see that handler's own doc comment for why these are global rather than per-device.
pub async fn provisioning_settings_form(State(state): State<AppState>) -> impl IntoResponse {
    let settings = sqlx::query_as::<_, ProvisioningSettings>(
        "SELECT * FROM provisioning_settings WHERE id = 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();

    Html(
        ProvisioningSettingsTemplate {
            title: "Provisioning".to_string(),
            settings,
        }
        .render()
        .unwrap(),
    )
}

pub async fn update_provisioning_settings(
    State(state): State<AppState>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let server_url = form.get("server_url").map(|s| s.trim()).unwrap_or("");
    let apk_url = form.get("launcher_apk_url").map(|s| s.trim()).unwrap_or("");
    if !apk_url.is_empty() && !super::provisioning::https_url(apk_url) {
        return (
            StatusCode::BAD_REQUEST,
            "Launcher APK URL must be HTTPS with no embedded credentials or fragment.",
        )
            .into_response();
    }
    let pin = form
        .get("launcher_cert_sha256")
        .map(|s| s.trim().replace(':', "").to_ascii_lowercase())
        .unwrap_or_default();
    if !pin.is_empty() && (pin.len() != 64 || !pin.bytes().all(|c| c.is_ascii_hexdigit())) {
        return (
            StatusCode::BAD_REQUEST,
            "Use the release certificate SHA-256: 64 hexadecimal digits.",
        )
            .into_response();
    }
    let tailscale_auth_key = form
        .get("tailscale_auth_key")
        .map(|s| s.trim())
        .unwrap_or("");

    let result = sqlx::query(
        "UPDATE provisioning_settings SET server_url = ?, tailscale_auth_key = ?, \
         launcher_cert_sha256 = ?, launcher_apk_url = ?, \
         updated_at = datetime('now') WHERE id = 1",
    )
    .bind(server_url)
    .bind(tailscale_auth_key)
    .bind(pin)
    .bind(apk_url)
    .execute(&state.db)
    .await;
    if result.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    Redirect::to("/settings/provisioning").into_response()
}
