use askama::Template;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::{Extension, Json};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::security::{self, StoreDevice};

const GRANT_MINUTES: i64 = 15;
const MAX_SHORT_CODE_ATTEMPTS_PER_GRANT: i64 = 5;
const MAX_SHORT_CODE_ATTEMPTS_PER_SOURCE: i64 = 10;
const MAX_SHORT_CODE_ATTEMPTS_GLOBAL: i64 = 100;

#[derive(sqlx::FromRow)]
struct StoreRow {
    id: i64,
    name: String,
    state: String,
    last_contact_at: Option<String>,
}

struct StoreDeviceRow {
    id: i64,
    name: String,
    state: String,
    last_contact: String,
    can_revoke: bool,
}
struct BootstrapReleaseRow {
    release_id: String,
    label: String,
}
struct AssignmentRow {
    id: i64,
    name: String,
    assigned: bool,
}

#[derive(Template)]
#[template(path = "store_device_apps.html")]
struct StoreDeviceAppsTemplate {
    title: String,
    device_id: i64,
    device_name: String,
    apps: Vec<AssignmentRow>,
}

struct Setup {
    name: String,
    url: String,
    code: String,
    qr_svg: String,
}

#[derive(Template)]
#[template(path = "store_devices.html")]
struct StoreDevicesTemplate {
    title: String,
    devices: Vec<StoreDeviceRow>,
    setup: Option<Setup>,
    bootstrap_releases: Vec<BootstrapReleaseRow>,
    bootstrap_release_id: Option<String>,
}

#[derive(Template)]
#[template(path = "store_setup.html")]
struct StoreSetupTemplate {
    title: String,
    device_name: String,
    bootstrap_available: bool,
}

#[derive(Serialize)]
struct SetupInfo {
    device_name: String,
    expires_at: String,
}

async fn page(state: &AppState, setup: Option<Setup>) -> Response {
    let rows = sqlx::query_as::<_, StoreRow>(
        "SELECT id, name, state, last_contact_at FROM store_devices ORDER BY name",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let configured = bootstrap_identity();
    let bootstrap_releases = match configured {
        Some((package, signer)) => sqlx::query_as::<_, (String, String, i64, Option<String>)>(
            "SELECT r.release_id, a.name, r.version_code, r.version_name FROM tracked_app_releases r \
             JOIN tracked_apps a ON a.id = r.tracked_app_id \
             WHERE a.enabled = 1 AND r.package_name = ? AND lower(r.signer_sha256) = ? \
             AND json_array_length(r.files_json) = 1 ORDER BY a.name, r.version_code DESC",
        ).bind(package).bind(signer).fetch_all(&state.db).await.unwrap_or_default()
            .into_iter().map(|(release_id, name, version_code, version_name)| BootstrapReleaseRow {
                label: format!("{name} {} ({version_code})", version_name.unwrap_or_default()),
                release_id,
            }).collect(),
        None => vec![],
    };
    let bootstrap_release_id = sqlx::query_scalar("SELECT bootstrap_release_id FROM store_settings WHERE id=1")
        .fetch_optional(&state.db).await.ok().flatten().flatten();
    Html(
        StoreDevicesTemplate {
            title: "Store devices".into(),
            devices: rows
                .into_iter()
                .map(|d| StoreDeviceRow {
                    id: d.id,
                    name: d.name,
                    can_revoke: d.state != "revoked",
                    state: d.state,
                    last_contact: d.last_contact_at.unwrap_or_default(),
                })
                .collect(),
            setup,
            bootstrap_releases,
            bootstrap_release_id,
        }
        .render()
        .unwrap_or_else(|_| "Could not render store devices".into()),
    )
    .into_response()
}

fn bootstrap_identity() -> Option<(String, String)> {
    let package = std::env::var("STORE_ANDROID_PACKAGE").ok()?.trim().to_owned();
    let signer = std::env::var("STORE_ANDROID_SIGNER_SHA256").ok()?
        .chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
    ( !package.is_empty() && signer.len() == 64).then_some((package, signer))
}

#[derive(Deserialize)]
pub struct BootstrapReleaseForm { release_id: String }

pub async fn save_bootstrap_release(
    State(state): State<AppState>,
    axum::Form(form): axum::Form<BootstrapReleaseForm>,
) -> Response {
    let Some((package, signer)) = bootstrap_identity() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "configure Store Android package and signer first").into_response();
    };
    let valid: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tracked_app_releases r JOIN tracked_apps a ON a.id=r.tracked_app_id \
         WHERE r.release_id=? AND a.enabled=1 AND r.package_name=? AND lower(r.signer_sha256)=? \
         AND json_array_length(r.files_json)=1)",
    ).bind(&form.release_id).bind(package).bind(signer).fetch_one(&state.db).await.unwrap_or(false);
    if !valid { return (StatusCode::BAD_REQUEST, "select a verified single-file release matching the configured Store app").into_response(); }
    if sqlx::query("UPDATE store_settings SET bootstrap_release_id=?, updated_at=datetime('now') WHERE id=1")
        .bind(form.release_id).execute(&state.db).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    axum::response::Redirect::to("/store/devices").into_response()
}

pub async fn list(State(state): State<AppState>) -> Response {
    page(&state, None).await
}

#[derive(Deserialize)]
pub struct CreateStoreDevice {
    name: String,
}

pub async fn create(
    State(state): State<AppState>,
    axum::Form(form): axum::Form<CreateStoreDevice>,
) -> Response {
    if !state.canonical_origin.starts_with("https://") || bootstrap_identity().is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "configure the HTTPS canonical origin and Store Android identity before issuing setup links",
        )
            .into_response();
    }
    let name = form.name.trim();
    if name.is_empty() || name.len() > 100 {
        return (StatusCode::BAD_REQUEST, "name is required").into_response();
    }
    let grant = security::generate_store_grant();
    let code = security::generate_enrollment_code();
    let result: Result<(i64, String), sqlx::Error> = async {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let id: i64 = sqlx::query_scalar("INSERT INTO store_devices(name) VALUES (?) RETURNING id")
            .bind(name)
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO store_grants(device_id, grant_hash, short_code_hash, expires_at) \
             VALUES (?, ?, ?, datetime('now', ?))",
        )
        .bind(id)
        .bind(security::hash_token(&grant))
        .bind(security::hash_token(&code))
        .bind(format!("+{GRANT_MINUTES} minutes"))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((id, name.to_owned()))
    }
    .await;
    let Ok((_id, name)) = result else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let url = format!("{}/store/setup#grant={grant}", state.canonical_origin);
    let qr_svg = QrCode::new(url.as_bytes())
        .map(|code| {
            code.render()
                .min_dimensions(320, 320)
                .dark_color(svg::Color("#000"))
                .light_color(svg::Color("#fff"))
                .build()
        })
        .unwrap_or_default();
    page(
        &state,
        Some(Setup {
            name,
            url,
            code,
            qr_svg,
        }),
    )
    .await
}

pub async fn revoke(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let result: Result<(), sqlx::Error> = async {
        let mut tx = state.db.begin().await?;
        sqlx::query("UPDATE store_devices SET state = 'revoked', token_hash = NULL, revoked_at = datetime('now') WHERE id = ?")
            .bind(id).execute(&mut *tx).await?;
        sqlx::query("UPDATE store_grants SET revoked_at = datetime('now') WHERE device_id = ?")
            .bind(id).execute(&mut *tx).await?;
        tx.commit().await
    }.await;
    if result.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    axum::response::Redirect::to("/store/devices").into_response()
}

pub async fn apps(State(state): State<AppState>, Path(id): Path<i64>) -> Response {
    let device =
        sqlx::query_as::<_, (i64, String)>("SELECT id, name FROM store_devices WHERE id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some((device_id, device_name)) = device else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let apps: Vec<(i64, String, bool)> = sqlx::query_as(
        "SELECT a.id, a.name, EXISTS(SELECT 1 FROM store_device_apps x WHERE x.device_id = ? AND x.tracked_app_id = a.id) \
         FROM tracked_apps a WHERE a.enabled = 1 ORDER BY a.name",
    ).bind(device_id).fetch_all(&state.db).await.unwrap_or_default();
    Html(
        StoreDeviceAppsTemplate {
            title: format!("Store apps: {device_name}"),
            device_id,
            device_name,
            apps: apps
                .into_iter()
                .map(|(id, name, assigned)| AssignmentRow { id, name, assigned })
                .collect(),
        }
        .render()
        .unwrap_or_else(|_| "Could not render store apps".into()),
    )
    .into_response()
}

pub async fn save_apps(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    body: axum::body::Bytes,
) -> Response {
    let selected: Vec<i64> = form_urlencoded::parse(&body)
        .filter(|(key, _)| key == "app_id")
        .filter_map(|(_, value)| value.parse().ok())
        .collect();
    let result: Result<(), sqlx::Error> = async {
        let mut tx = state.db.begin().await?;
        sqlx::query("DELETE FROM store_device_apps WHERE device_id = ?").bind(id).execute(&mut *tx).await?;
        for app_id in selected {
            sqlx::query(
                "INSERT INTO store_device_apps(device_id, tracked_app_id) \
                 SELECT ?, id FROM tracked_apps WHERE id = ? AND enabled = 1",
            ).bind(id).bind(app_id).execute(&mut *tx).await?;
        }
        tx.commit().await
    }.await;
    if result.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    axum::response::Redirect::to(&format!("/store/devices/{id}/apps")).into_response()
}

pub async fn setup(State(state): State<AppState>) -> Response {
    let bootstrap_available: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM store_settings WHERE id = 1 AND bootstrap_release_id IS NOT NULL)",
    ).fetch_one(&state.db).await.unwrap_or(false);
    let mut response = Html(
        StoreSetupTemplate {
            title: "Store setup".into(),
            device_name: "your device".into(),
            bootstrap_available,
        }
        .render()
        .unwrap_or_else(|_| "Could not render setup page".into()),
    )
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // The setup script is served from this origin rather than inlined so this
    // anonymous page can use a restrictive CSP without allowing inline code.
    response.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; base-uri 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; object-src 'none'; script-src 'self'",
        ),
    );
    response.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    response
}

async fn active_grant(
    state: &AppState,
    grant: &str,
) -> Result<Option<(i64, String, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.name, g.expires_at FROM store_grants g JOIN store_devices d ON d.id = g.device_id \
         WHERE g.grant_hash = ? AND d.state = 'pending' AND g.redeemed_at IS NULL \
         AND g.revoked_at IS NULL AND g.expires_at > datetime('now')",
    )
    .bind(security::hash_token(grant))
    .fetch_optional(&state.db)
    .await
}

#[derive(Deserialize)]
pub struct GrantRequest {
    grant: String,
}

pub async fn setup_info(
    State(state): State<AppState>,
    Json(request): Json<GrantRequest>,
) -> Response {
    if request.grant.len() != 64 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match active_grant(&state, &request.grant).await {
        Ok(Some((_, device_name, expires_at))) => Json(SetupInfo {
            device_name,
            expires_at,
        })
        .into_response(),
        Ok(None) => StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn bootstrap(
    State(state): State<AppState>,
    Json(request): Json<GrantRequest>,
) -> Response {
    if active_grant(&state, &request.grant)
        .await
        .ok()
        .flatten()
        .is_none()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let release: Option<String> =
        sqlx::query_scalar("SELECT bootstrap_release_id FROM store_settings WHERE id = 1")
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .flatten();
    let Some(id) = release else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(release) = crate::releases::load(&state, &id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some((package, signer)) = bootstrap_identity() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if release.manifest.package_name != package
        || release.manifest.signer_sha256.to_lowercase() != signer
        || release.manifest.files.len() != 1
        || release.manifest.files[0].role != "base"
    {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let Some(file) = release.manifest.files.first() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !crate::releases::file_matches(file).await {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let mut response = super::device_api::send_apk(&file.path).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    #[serde(default)]
    grant: Option<String>,
    #[serde(default)]
    code: Option<String>,
}
#[derive(Serialize)]
pub struct RegisterResponse {
    device_id: i64,
    device_name: String,
    device_token: String,
}

pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<RegisterRequest>,
) -> Response {
    let source = security::client_ip(&headers, addr, &state.trusted_proxies);
    register_from_source(state, request, &source).await
}

async fn register_from_source(state: AppState, request: RegisterRequest, source: &str) -> Response {
    let is_short_code = request.grant.is_none() && request.code.is_some();
    let Some(secret) = request.grant.or(request.code) else {
        return (StatusCode::BAD_REQUEST, "grant or code is required").into_response();
    };
    if secret.len() > 256 {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let token = security::generate_device_token();
    // BEGIN IMMEDIATE serializes check-and-consume, so concurrent redemption has one winner.
    let result: Result<Option<(i64, String)>, sqlx::Error> = async {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        if is_short_code {
            sqlx::query(
                "DELETE FROM store_registration_attempts WHERE window_started_at <= datetime('now', '-15 minutes')",
            )
            .execute(&mut *tx)
            .await?;
            let source_attempts: i64 = sqlx::query_scalar(
                "SELECT COALESCE((SELECT attempts FROM store_registration_attempts WHERE source = ?), 0)",
            )
            .bind(source)
            .fetch_one(&mut *tx)
            .await?;
            let global_attempts: i64 = sqlx::query_scalar(
                "SELECT COALESCE((SELECT attempts FROM store_registration_attempts WHERE source = '*'), 0)",
            )
            .fetch_one(&mut *tx)
            .await?;
            if source_attempts >= MAX_SHORT_CODE_ATTEMPTS_PER_SOURCE
                || global_attempts >= MAX_SHORT_CODE_ATTEMPTS_GLOBAL
            {
                tx.commit().await?;
                return Ok(None);
            }
        }
        let hash = security::hash_token(&secret);
        let grant = if is_short_code {
            sqlx::query_as::<_, (i64, i64, i64, String, Option<String>, Option<String>)>(
                "SELECT id, device_id, failed_attempts, expires_at, redeemed_at, revoked_at FROM store_grants WHERE short_code_hash = ?",
            ).bind(&hash).fetch_optional(&mut *tx).await?
        } else {
            sqlx::query_as::<_, (i64, i64, i64, String, Option<String>, Option<String>)>(
                "SELECT id, device_id, failed_attempts, expires_at, redeemed_at, revoked_at FROM store_grants WHERE grant_hash = ?",
            ).bind(&hash).fetch_optional(&mut *tx).await?
        };
        let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let valid = grant.as_ref().is_some_and(|(_, _, failures, expiry, redeemed, revoked)| {
            *failures < MAX_SHORT_CODE_ATTEMPTS_PER_GRANT
                && expiry > &now
                && redeemed.is_none() && revoked.is_none()
        });
        if !valid {
            if is_short_code {
                if let Some((grant_id, _, _, _, _, _)) = grant {
                    sqlx::query("UPDATE store_grants SET failed_attempts = failed_attempts + 1 WHERE id = ?")
                        .bind(grant_id).execute(&mut *tx).await?;
                }
                for (key, limit) in [(source, MAX_SHORT_CODE_ATTEMPTS_PER_SOURCE), ("*", MAX_SHORT_CODE_ATTEMPTS_GLOBAL)] {
                    sqlx::query(
                        "INSERT INTO store_registration_attempts(source, attempts, window_started_at) VALUES (?, 1, datetime('now')) \
                         ON CONFLICT(source) DO UPDATE SET attempts = MIN(attempts + 1, ?)",
                    ).bind(key).bind(limit).execute(&mut *tx).await?;
                }
            }
            tx.commit().await?;
            return Ok(None);
        }
        let (grant_id, device_id, _, _, _, _) = grant.expect("validated above");
        let name: String = sqlx::query_scalar("SELECT name FROM store_devices WHERE id = ? AND state = 'pending'")
            .bind(device_id).fetch_optional(&mut *tx).await?.unwrap_or_default();
        if name.is_empty() { tx.commit().await?; return Ok(None) }
        sqlx::query("UPDATE store_grants SET redeemed_at = datetime('now') WHERE id = ?").bind(grant_id).execute(&mut *tx).await?;
        sqlx::query("UPDATE store_devices SET token_hash = ?, state = 'registered', registered_at = datetime('now'), last_contact_at = datetime('now') WHERE id = ?")
            .bind(security::hash_token(&token)).bind(device_id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(Some((device_id, name)))
    }.await;
    match result {
        Ok(Some((device_id, device_name))) => Json(RegisterResponse {
            device_id,
            device_name,
            device_token: token,
        })
        .into_response(),
        Ok(None) => (
            StatusCode::UNAUTHORIZED,
            "invalid or expired registration grant",
        )
            .into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Serialize)]
struct CatalogFile {
    path: String,
    size: u64,
    sha256: String,
}
#[derive(Serialize)]
struct CatalogApp {
    name: String,
    package_name: String,
    version_code: i64,
    version_name: Option<String>,
    release_id: String,
    signer_sha256: String,
    min_sdk: Option<i64>,
    native_abis: Vec<String>,
    files: Vec<CatalogFile>,
}
#[derive(Serialize)]
struct Catalog {
    device_name: String,
    apps: Vec<CatalogApp>,
}

pub async fn catalog(
    State(state): State<AppState>,
    Extension(device): Extension<StoreDevice>,
) -> Response {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT a.name, a.latest_release_id, d.name FROM store_device_apps x \
         JOIN tracked_apps a ON a.id = x.tracked_app_id JOIN store_devices d ON d.id = x.device_id \
          WHERE x.device_id = ? AND a.enabled = 1 AND a.installation_source='mdm_server' AND a.latest_release_id IS NOT NULL",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let mut apps = Vec::new();
    let device_name = rows.first().map(|r| r.2.clone()).unwrap_or(device.name);
    for (name, release_id, _) in rows {
        let Some(release) = crate::releases::load(&state, &release_id).await else {
            continue;
        };
        let m = release.manifest;
        apps.push(CatalogApp {
            name,
            package_name: m.package_name,
            version_code: m.version_code,
            version_name: m.version_name,
            release_id: m.release_id,
            signer_sha256: m.signer_sha256,
            min_sdk: m.min_sdk,
            native_abis: m.native_abis,
            files: m
                .files
                .into_iter()
                .enumerate()
                .map(|(i, f)| CatalogFile {
                    path: format!("/api/store/releases/{release_id}/files/{i}"),
                    size: f.size,
                    sha256: f.sha256,
                })
                .collect(),
        });
    }
    Json(Catalog { device_name, apps }).into_response()
}

pub async fn asset(
    State(state): State<AppState>,
    Extension(device): Extension<StoreDevice>,
    Path((release_id, index)): Path<(String, usize)>,
) -> Response {
    let allowed: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM store_device_apps x JOIN tracked_apps a ON a.id=x.tracked_app_id \
          JOIN tracked_app_releases r ON r.tracked_app_id=a.id \
          WHERE x.device_id=? AND a.enabled=1 AND a.installation_source='mdm_server' AND r.release_id=?)",
    ).bind(device.id).bind(&release_id).fetch_one(&state.db).await.unwrap_or(false);
    if !allowed {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(release) = crate::releases::load(&state, &release_id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(file) = release.manifest.files.get(index) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !crate::releases::file_matches(file).await {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    super::device_api::send_apk(&file.path).await
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SHORT_CODE_ATTEMPTS_GLOBAL, MAX_SHORT_CODE_ATTEMPTS_PER_GRANT,
        MAX_SHORT_CODE_ATTEMPTS_PER_SOURCE, RegisterRequest, register_from_source,
    };
    use axum::http::StatusCode;
    use std::str::FromStr;

    fn state(db: sqlx::SqlitePool) -> crate::AppState {
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (command_notify, _) = tokio::sync::broadcast::channel(1);
        crate::AppState {
            db,
            trusted_proxies: vec![],
            canonical_origin: "https://mdm.example".into(),
            shutdown,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
            command_notify,
        }
    }

    #[tokio::test]
    async fn redemption_is_one_shot_and_revoked_grants_fail() {
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let grant = "a".repeat(64);
        sqlx::query("INSERT INTO store_devices(name) VALUES ('TV')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO store_grants(device_id, grant_hash, short_code_hash, expires_at) \
             VALUES (1, ?, 'other', datetime('now', '+15 minutes'))",
        )
        .bind(crate::security::hash_token(&grant))
        .execute(&db)
        .await
        .unwrap();
        let app = state(db.clone());
        let first = register_from_source(
            app.clone(),
            RegisterRequest {
                grant: Some(grant.clone()),
                code: None,
            },
            "127.0.0.1",
        )
        .await;
        assert_eq!(first.status(), StatusCode::OK);
        let replay = register_from_source(
            app,
            RegisterRequest {
                grant: Some(grant),
                code: None,
            },
            "127.0.0.1",
        )
        .await;
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn manual_code_failures_are_bounded_per_grant_and_source() {
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO store_devices(name) VALUES ('TV')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO store_grants(device_id, grant_hash, short_code_hash, expires_at) \
             VALUES (1, 'grant', ?, datetime('now', '-1 minute'))",
        )
        .bind(crate::security::hash_token("12345678"))
        .execute(&db)
        .await
        .unwrap();
        let app = state(db.clone());
        for _ in 0..MAX_SHORT_CODE_ATTEMPTS_PER_GRANT {
            let response = register_from_source(
                app.clone(),
                RegisterRequest {
                    grant: None,
                    code: Some("12345678".into()),
                },
                "203.0.113.1",
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let attempts: i64 =
            sqlx::query_scalar("SELECT failed_attempts FROM store_grants WHERE id = 1")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(attempts, MAX_SHORT_CODE_ATTEMPTS_PER_GRANT);
        let source_attempts: i64 = sqlx::query_scalar(
            "SELECT attempts FROM store_registration_attempts WHERE source = '203.0.113.1'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(source_attempts, MAX_SHORT_CODE_ATTEMPTS_PER_GRANT);
    }

    #[tokio::test]
    async fn unknown_manual_codes_are_bounded_per_source_and_globally() {
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let app = state(db.clone());
        for _ in 0..=MAX_SHORT_CODE_ATTEMPTS_PER_SOURCE {
            let _ = register_from_source(
                app.clone(),
                RegisterRequest {
                    grant: None,
                    code: Some("not-a-code".into()),
                },
                "203.0.113.9",
            )
            .await;
        }
        let source_attempts: i64 = sqlx::query_scalar(
            "SELECT attempts FROM store_registration_attempts WHERE source = '203.0.113.9'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(source_attempts, MAX_SHORT_CODE_ATTEMPTS_PER_SOURCE);

        for index in 0..MAX_SHORT_CODE_ATTEMPTS_GLOBAL {
            let source = format!("198.51.100.{index}");
            let _ = register_from_source(
                app.clone(),
                RegisterRequest {
                    grant: None,
                    code: Some(format!("unknown-{index}")),
                },
                &source,
            )
            .await;
        }
        let global_attempts: i64 = sqlx::query_scalar(
            "SELECT attempts FROM store_registration_attempts WHERE source = '*'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(global_attempts, MAX_SHORT_CODE_ATTEMPTS_GLOBAL);
    }

    #[tokio::test]
    async fn concurrent_grant_redemption_has_exactly_one_winner() {
        let path = format!(
            "sqlite:///tmp/opencode/store-redemption-{}.db",
            crate::security::generate_store_grant()
        );
        let options = sqlx::sqlite::SqliteConnectOptions::from_str(&path)
            .unwrap()
            .create_if_missing(true);
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let grant = "b".repeat(64);
        sqlx::query("INSERT INTO store_devices(name) VALUES ('Concurrent TV')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO store_grants(device_id, grant_hash, short_code_hash, expires_at) \
             VALUES (1, ?, 'other', datetime('now', '+15 minutes'))",
        )
        .bind(crate::security::hash_token(&grant))
        .execute(&db)
        .await
        .unwrap();
        let state = state(db.clone());
        let (first, second) = tokio::join!(
            register_from_source(
                state.clone(),
                RegisterRequest {
                    grant: Some(grant.clone()),
                    code: None,
                },
                "127.0.0.1",
            ),
            register_from_source(
                state,
                RegisterRequest {
                    grant: Some(grant),
                    code: None,
                },
                "127.0.0.1",
            )
        );
        assert_eq!(
            [first.status(), second.status()]
                .into_iter()
                .filter(|status| *status == StatusCode::OK)
                .count(),
            1
        );
        db.close().await;
        let _ = tokio::fs::remove_file(path.trim_start_matches("sqlite://")).await;
    }
}
