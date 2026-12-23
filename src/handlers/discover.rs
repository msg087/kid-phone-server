//! Kids choose preapproved Play listings or published family releases. Discovery never grants access
//! to a private track or creates a parent approval request.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::security::AuthedDevice;

const MAX_QUERY_LENGTH: usize = 100;

#[derive(Deserialize)]
pub struct DiscoverQuery {
    #[serde(default)]
    q: String,
    #[serde(default = "default_source")]
    source: String,
    #[serde(default)]
    recent: bool,
}

fn default_source() -> String {
    "catalog".to_string()
}

#[derive(Deserialize)]
pub struct SelectRequest {
    package_name: String,
}

#[derive(Serialize)]
pub struct DiscoverApp {
    icon_url: Option<String>,
    added_at: Option<String>,
    package_name: String,
    title: String,
    developer: String,
    action: &'static str,
}

#[derive(sqlx::FromRow)]
struct CatalogApp {
    icon_url: Option<String>,
    added_at: String,
    developer: Option<String>,
    selected: bool,
    package_name: String,
    title: String,
}

pub async fn search(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Query(query): Query<DiscoverQuery>,
) -> Response {
    let q = query.q.trim();
    if q.len() > MAX_QUERY_LENGTH || q.chars().any(char::is_control) {
        return StatusCode::BAD_REQUEST.into_response();
    }

    match query.source.as_str() {
        "catalog" => catalog_search(&state, device.id, q, query.recent).await,
        // Older launchers still have Play tabs. Never return non-installable suggestions.
        "play" | "collection" => catalog_search(&state, device.id, q, false).await,
        "requests" => {
            // A decision is history, not permission to install or proof of delivery.
            // Device identity comes only from the bearer token.
            let rows = sqlx::query_as::<_, (String, String, String, String, Option<String>)>(
                "SELECT package_name, title, developer, status, play_icon_url FROM app_requests
                 WHERE device_id = ? ORDER BY (status = 'pending') DESC, id DESC LIMIT 50",
            )
            .bind(device.id)
            .fetch_all(&state.db)
            .await;
            match rows {
                Ok(rows) => Json(
                    rows.into_iter()
                        .map(
                            |(package_name, title, developer, status, icon_url)| DiscoverApp {
                                icon_url,
                                added_at: None,
                                package_name,
                                title,
                                developer,
                                action: match status.as_str() {
                                    "pending" => "asked",
                                    "approved" => "approved",
                                    _ => "denied",
                                },
                            },
                        )
                        .collect::<Vec<_>>(),
                )
                .into_response(),
                Err(e) => {
                    tracing::error!("loading device app requests: {e}");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }
        _ => StatusCode::BAD_REQUEST.into_response(),
    }
}

async fn catalog_search(state: &AppState, device_id: i64, q: &str, recent: bool) -> Response {
    let like = format!("%{}%", escape_like(q));
    let apps = sqlx::query_as::<_, CatalogApp>(
        "SELECT t.package_name, t.name AS title,
          CASE WHEN c.delivery='google_play' THEN EXISTS(
              SELECT 1 FROM app_requests a WHERE a.device_id=c.device_id AND a.package_name=t.package_name
                AND a.status='approved' AND a.installation_source='google_play')
            ELSE EXISTS(SELECT 1 FROM device_tracked_apps d WHERE d.device_id=c.device_id AND d.tracked_app_id=t.id)
          END AS selected,
          t.play_icon_url AS icon_url, t.play_developer AS developer, coalesce(t.family_added_at,t.created_at) AS added_at
         FROM tracked_apps t JOIN device_catalog_installs c ON c.id=t.id WHERE c.device_id=?
           AND (t.name LIKE ? ESCAPE '\\' OR t.package_name LIKE ? ESCAPE '\\')
         ORDER BY CASE WHEN ? THEN coalesce(t.family_added_at,t.created_at) END DESC, title COLLATE NOCASE, t.id
         LIMIT 50",
    )
    .bind(device_id)
    .bind(&like)
    .bind(&like)
    .bind(recent)
    .fetch_all(&state.db)
    .await;

    let Ok(apps) = apps else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    Json(
        apps.into_iter()
            .map(|app| DiscoverApp {
                package_name: app.package_name,
                title: app.title,
                developer: app.developer.unwrap_or_default(),
                icon_url: app.icon_url,
                added_at: Some(app.added_at),
                action: if app.selected {
                    "installing"
                } else {
                    "install"
                },
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

/// Recheck eligibility inside the assignment transaction, including stale taps.
pub async fn select(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(request): Json<SelectRequest>,
) -> Response {
    let Some(package_name) = crate::play::parse_package(&request.package_name) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if package_name != request.package_name
        || package_name.len() > 255
        || package_name == "com.kidslauncher.mdm"
    {
        return StatusCode::BAD_REQUEST.into_response();
    }

    match install(&state, device.id, &package_name).await {
        Ok(status) => status.into_response(),
        Err(error) => {
            tracing::error!("installing catalog app: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn install(
    state: &AppState,
    device_id: i64,
    package: &str,
) -> Result<StatusCode, sqlx::Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let choice = sqlx::query_as::<_, (i64, String)>(
        "SELECT id,delivery FROM device_catalog_installs WHERE device_id=? AND package_name=?",
    )
    .bind(device_id)
    .bind(package)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((id, delivery)) = choice else {
        return Ok(StatusCode::FORBIDDEN);
    };
    if delivery == "google_play" {
        if !super::google_play::valid_bookmark(package) {
            return Ok(StatusCode::FORBIDDEN);
        }
        // Repeated taps must not reset confirmed inventory or send duplicate notifications.
        let request = sqlx::query_scalar::<_, i64>(
            "INSERT INTO app_requests(device_id,package_name,title,developer,play_icon_url,status,installation_source,installation_state)
             SELECT ?,package_name,name,COALESCE(play_developer,''),play_icon_url,'approved','google_play','awaiting_google_play'
             FROM tracked_apps WHERE id=?
             ON CONFLICT(device_id,package_name) DO UPDATE SET status='approved',installation_source='google_play',
               installation_state='awaiting_google_play',title=excluded.title,developer=excluded.developer,
               play_icon_url=excluded.play_icon_url,created_at=datetime('now')
             WHERE app_requests.status='pending' OR (app_requests.status='approved' AND app_requests.installation_source!='google_play')
             RETURNING id",
        )
        .bind(device_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(request) = request {
            sqlx::query("UPDATE parent_events SET actionable_state='resolved' WHERE device_id=? AND event_id=?")
                .bind(device_id).bind(format!("request-{request}-app_request_created"))
                .execute(&mut *tx).await?;
            super::parent_events::record_request_event(
                &mut tx,
                device_id,
                request,
                "app_request_decided",
                package,
                "action_required",
            )
            .await?;
        }
    }
    crate::handlers::devices::assign_tracked_app(&mut tx, device_id, id, package).await?;
    tx.commit().await?;
    if delivery == "google_play" {
        super::inbox_socket::committed();
    }
    let _ = state.command_notify.send(device_id);
    Ok(StatusCode::NO_CONTENT)
}

fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[cfg(test)]
mod tests {
    use super::{SelectRequest, escape_like, select};
    use crate::models::Device;
    use crate::security::AuthedDevice;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::{Extension, Json};

    #[test]
    fn catalog_query_escapes_sql_like_metacharacters() {
        assert_eq!(escape_like(r"a%b_c\d"), r"a\%b\_c\\d");
    }

    #[tokio::test]
    async fn migrated_database_allows_catalog_selection_but_refuses_a_device_block() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices (id, name) VALUES (1, 'A'), (2, 'B')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_policy (device_id) VALUES (1), (2)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO tracked_apps
             (name, package_name, github_repo, latest_release_tag, latest_release_file_path)
             VALUES ('Safe app', 'com.example.safe', 'owner/repo', 'v1', '/tmp/safe.apk')",
        )
        .execute(&db)
        .await
        .unwrap();
        let app_id: i64 = sqlx::query_scalar(
            "SELECT id FROM tracked_apps WHERE package_name = 'com.example.safe'",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        // Publication and parent curation are distinct requirements for self-selection.
        sqlx::query("INSERT INTO tracked_app_releases(release_id,tracked_app_id,package_name,version_code,signer_sha256,min_sdk,native_abis_json,files_json,source_type,source_tag) VALUES('fixture',?,'com.example.safe',1,'fixture-signer',34,'[]','[]','manual','v1')")
            .bind(app_id).execute(&db).await.unwrap();
        sqlx::query("UPDATE tracked_apps SET latest_release_id='fixture',self_selection_enabled=1 WHERE id=?")
            .bind(app_id).execute(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO device_catalog_blocks (device_id, package_name) VALUES (2, 'com.example.safe')",
        )
        .execute(&db)
        .await
        .unwrap();
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (command_notify, _) = tokio::sync::broadcast::channel(1);
        let state = crate::AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: "https://mdm.example".into(),
            shutdown,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
            command_notify,
        };
        let device = |id: i64, name: &str| {
            AuthedDevice(Device {
                id,
                name: name.into(),
                enrollment_code: None,
                enrollment_code_expires_at: None,
                token_hash: None,
                enrolled_at: None,
                last_seen_at: None,
            })
        };

        let initial = super::catalog_search(&state, 1, "safe", false).await;
        let bytes = axum::body::to_bytes(initial.into_body(), 4096)
            .await
            .unwrap();
        let initial: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(initial[0]["action"], "install");
        let installed = select(
            State(state.clone()),
            Extension(device(1, "A")),
            Json(SelectRequest {
                package_name: "com.example.safe".into(),
            }),
        )
        .await;
        assert_eq!(installed.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM device_tracked_apps WHERE device_id = 1 AND tracked_app_id = ?",
            )
            .bind(app_id)
            .fetch_one(&db)
            .await
            .unwrap(),
            1
        );
        let retry = select(
            State(state.clone()),
            Extension(device(1, "A")),
            Json(SelectRequest {
                package_name: "com.example.safe".into(),
            }),
        )
        .await;
        assert_eq!(retry.status(), StatusCode::NO_CONTENT);

        let blocked = select(
            State(state.clone()),
            Extension(device(2, "B")),
            Json(SelectRequest {
                package_name: "com.example.safe".into(),
            }),
        )
        .await;
        assert_eq!(blocked.status(), StatusCode::FORBIDDEN);

        assert_eq!(
            super::install(&state, 1, "org.example.private")
                .await
                .unwrap(),
            StatusCode::FORBIDDEN
        );
        let catalog = super::catalog_search(&state, 1, "safe", true).await;
        let bytes = axum::body::to_bytes(catalog.into_body(), 4096)
            .await
            .unwrap();
        let cards: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(cards[0]["action"], "installing");
        sqlx::query("UPDATE tracked_apps SET installation_source='google_play' WHERE id=?")
            .bind(app_id)
            .execute(&db)
            .await
            .unwrap();
        assert_eq!(
            super::install(&state, 1, "com.example.safe").await.unwrap(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM app_requests")
                .fetch_one(&db)
                .await
                .unwrap(),
            0
        );
    }
}
