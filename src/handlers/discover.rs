//! Kid-facing app discovery. Catalog entries are safe, already-reviewed
//! releases; Google Play results are only requests for a parent's approval.

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::security::AuthedDevice;

const MAX_QUERY_LENGTH: usize = 100;
const MAX_PENDING_REQUESTS: i64 = 10;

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
    id: i64,
    package_name: String,
    title: String,
    eligible: bool,
    request_status: Option<String>,
}

#[derive(sqlx::FromRow)]
struct RequestStatus {
    package_name: String,
    status: String,
}

#[derive(sqlx::FromRow)]
struct CatalogMatch {
    id: i64,
    package_name: String,
    eligible: bool,
}

/// Searches either the parent's approved family catalog or Google Play.
/// `play` results never make an app installable directly: they become a
/// request, whose metadata is looked up again on POST before persistence.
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
        "play" => play_search(&state, device.id, q, q.is_empty()).await,
        "collection" => play_search(&state, device.id, q, true).await,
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
                        .map(|(package_name, title, developer, status, icon_url)| DiscoverApp {
                            icon_url, added_at: None,
                            package_name,
                            title,
                            developer,
                            action: match status.as_str() {
                                "pending" => "asked",
                                "approved" => "approved",
                                _ => "denied",
                            },
                        })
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
        "SELECT t.id, t.package_name, t.name AS title, r.id IS NOT NULL AS eligible, a.status AS request_status,
          t.play_icon_url AS icon_url, t.play_developer AS developer, coalesce(t.family_added_at,t.created_at) AS added_at
         FROM tracked_apps t LEFT JOIN child_catalog_releases r ON r.id=t.id
         LEFT JOIN app_requests a ON a.package_name=t.package_name AND a.device_id=?
         WHERE t.enabled AND NOT t.is_launcher AND t.package_name NOT IN ('', 'com.kidslauncher.mdm')
           AND (r.id IS NOT NULL OR t.family_catalog OR EXISTS
                (SELECT 1 FROM device_tracked_apps d WHERE d.tracked_app_id=t.id AND d.device_id=?))
           AND t.package_name NOT IN (SELECT package_name FROM device_self_install_blocks WHERE device_id = ?)
           AND (t.name LIKE ? ESCAPE '\\' OR t.package_name LIKE ? ESCAPE '\\')
         ORDER BY CASE WHEN ? THEN coalesce(t.family_added_at,t.created_at) END DESC, title COLLATE NOCASE, t.id
         LIMIT 50",
    )
    .bind(device_id)
    .bind(device_id)
    .bind(device_id)
    .bind(&like)
    .bind(&like)
    .bind(recent)
    .fetch_all(&state.db)
    .await;

    let Ok(apps) = apps else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let selected: Result<Vec<i64>, _> =
        sqlx::query_scalar("SELECT tracked_app_id FROM device_tracked_apps WHERE device_id = ?")
            .bind(device_id)
            .fetch_all(&state.db)
            .await;
    let Ok(selected) = selected else {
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
                action: if selected.contains(&app.id) {
                    "installing"
                } else if app.eligible {
                    "install"
                } else {
                    request_action(app.request_status.as_deref())
                },
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

async fn play_search(state: &AppState, device_id: i64, q: &str, browse: bool) -> Response {
    let listings = if browse { crate::play::browse(state, q).await } else { crate::play::search(state, q).await };
    let apps = match listings {
        Ok(apps) => apps,
        Err(error) => {
            tracing::info!("Discover Play search for device {device_id} failed: {error}");
            return (StatusCode::BAD_GATEWAY, "Google Play search failed").into_response();
        }
    };
    let statuses: Result<Vec<RequestStatus>, _> =
        sqlx::query_as("SELECT package_name, status FROM app_requests WHERE device_id = ?")
            .bind(device_id)
            .fetch_all(&state.db)
            .await;
    let blocks: Result<Vec<String>, _> = sqlx::query_scalar(
        "SELECT package_name FROM device_self_install_blocks WHERE device_id = ?",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await;
    // Keep this small catalog lookup separate from Play's untrusted search
    // cards: a matching catalog item follows its real selection state, while
    // hidden/device-only rows are never made requestable.
    let catalog: Result<Vec<CatalogMatch>, _> = sqlx::query_as(
        "SELECT t.id, t.package_name, r.id IS NOT NULL AS eligible
         FROM tracked_apps t LEFT JOIN child_catalog_releases r ON t.id = r.id
           WHERE t.self_selection_enabled OR NOT t.enabled
          ORDER BY eligible DESC, t.id",
    )
    .fetch_all(&state.db)
    .await;
    let selected: Result<Vec<i64>, _> =
        sqlx::query_scalar("SELECT tracked_app_id FROM device_tracked_apps WHERE device_id = ?")
            .bind(device_id)
            .fetch_all(&state.db)
            .await;
    let (Ok(statuses), Ok(blocks), Ok(catalog), Ok(selected)) =
        (statuses, blocks, catalog, selected)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    Json(
        apps.into_iter()
            .take(50)
            .map(|app| DiscoverApp {
                action: if blocks.contains(&app.package_name)
                    || app.package_name == "com.kidslauncher.mdm"
                {
                    "denied"
                } else if let Some(catalog) = catalog
                    .iter()
                    .find(|catalog| catalog.package_name == app.package_name)
                {
                    if catalog.eligible {
                        if selected.contains(&catalog.id) {
                            "installing"
                        } else {
                            "install"
                        }
                    } else {
                        "denied"
                    }
                } else {
                    request_action(
                        statuses
                            .iter()
                            .find(|request| request.package_name == app.package_name)
                            .map(|request| request.status.as_str()),
                    )
                },
                package_name: app.package_name,
                title: app.title,
                developer: app.developer,
                icon_url: app.icon_url,
                added_at: None,
            })
            .collect::<Vec<_>>(),
    )
    .into_response()
}

/// Selects an eligible catalog app immediately. Everything else must be
/// confirmed by a fresh server-side Play lookup and becomes a parent request.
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

    let mut metadata = None;
    loop {
        match select_or_request(&state, device.id, &package_name, metadata.as_ref()).await {
            Ok(Some(status)) => return status.into_response(),
            Err(error) => {
                tracing::error!("processing app selection: {error}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            Ok(None) => {
                // Lookup outside the transaction. Recheck the same rules before writing:
                // a parent may have published or blocked the package in the meantime.
                match crate::play::lookup(&state, &package_name).await {
                    Ok(app) => metadata = Some(app),
                    Err(_) => {
                        return (StatusCode::BAD_GATEWAY, "Google Play lookup failed")
                            .into_response();
                    }
                }
            }
        }
    }
}

/// None means Play metadata is needed; otherwise the operation is complete.
async fn select_or_request(
    state: &AppState,
    device_id: i64,
    package: &str,
    listing: Option<&crate::play::PlayApp>,
) -> Result<Option<StatusCode>, sqlx::Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    let blocked: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM device_self_install_blocks WHERE device_id = ? AND package_name = ?)")
        .bind(device_id).bind(package).fetch_one(&mut *tx).await?;
    if blocked {
        return Ok(Some(StatusCode::FORBIDDEN));
    }
    let release =
        sqlx::query_scalar("SELECT id FROM child_catalog_releases WHERE package_name = ?")
            .bind(package)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(id) = release {
        crate::handlers::devices::assign_tracked_app(&mut tx, device_id, id, package).await?;
        let source:String=sqlx::query_scalar("SELECT COALESCE(o.installation_source,t.installation_source) FROM tracked_apps t LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=? WHERE t.id=?")
            .bind(device_id).bind(id).fetch_one(&mut *tx).await?;
        if source=="google_play" {
            let request_id:i64=sqlx::query_scalar("INSERT INTO app_requests(device_id,package_name,title,developer,status,installation_source,installation_state) SELECT ?,package_name,name,COALESCE(play_developer,''),'approved','google_play','awaiting_google_play' FROM tracked_apps WHERE id=? ON CONFLICT(device_id,package_name) DO UPDATE SET status='approved',installation_source='google_play',installation_state=CASE WHEN app_requests.installation_source='google_play' THEN app_requests.installation_state ELSE 'awaiting_google_play' END RETURNING id")
                .bind(device_id).bind(id).fetch_one(&mut *tx).await?;
            super::parent_events::record_request_event(&mut tx,device_id,request_id,"app_request_decided",package,"action_required").await?;
        }
        tx.commit().await?;
        super::inbox_socket::committed();
        let _ = state.command_notify.send(device_id);
        return Ok(Some(StatusCode::NO_CONTENT));
    }
    let unavailable: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM tracked_apps WHERE package_name = ?
          AND ((self_selection_enabled AND NOT family_catalog) OR NOT enabled OR is_launcher))",
    )
    .bind(package)
    .fetch_one(&mut *tx)
    .await?;
    if unavailable {
        return Ok(Some(StatusCode::FORBIDDEN));
    }
    let existing: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM app_requests WHERE device_id = ? AND package_name = ?)",
    )
    .bind(device_id)
    .bind(package)
    .fetch_one(&mut *tx)
    .await?;
    if existing {
        return Ok(Some(StatusCode::NO_CONTENT));
    }
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM app_requests WHERE device_id = ? AND status = 'pending'",
    )
    .bind(device_id)
    .fetch_one(&mut *tx)
    .await?;
    if pending >= MAX_PENDING_REQUESTS {
        return Ok(Some(StatusCode::TOO_MANY_REQUESTS));
    }
    let catalog_title: Option<String> = sqlx::query_scalar(
        "SELECT name FROM tracked_apps WHERE package_name=? AND enabled AND family_catalog AND NOT is_launcher LIMIT 1",
    )
    .bind(package)
    .fetch_optional(&mut *tx)
    .await?;
    let (title, developer) = if let Some(title) = catalog_title.as_deref() {
        (title, "")
    } else if let Some(app) = listing {
        (app.title.as_str(), app.developer.as_str())
    } else {
        return Ok(None);
    };
    let request_id: i64 = sqlx::query_scalar(
        "INSERT INTO app_requests (device_id, package_name, title, developer, play_icon_url)
         VALUES (?, ?, ?, ?, coalesce(?,(SELECT play_icon_url FROM tracked_apps WHERE package_name=? AND family_catalog LIMIT 1))) RETURNING id",
    )
    .bind(device_id)
    .bind(package)
    .bind(title)
    .bind(developer)
    .bind(listing.and_then(|app| app.icon_url.as_deref()))
    .bind(package)
    .fetch_one(&mut *tx)
    .await?;
    crate::handlers::parent_events::record_request_event(
        &mut tx,
        device_id,
        request_id,
        "app_request_created",
        package,
        "action_required",
    )
    .await?;
    tx.commit().await?;
    super::inbox_socket::committed();
    Ok(Some(StatusCode::NO_CONTENT))
}

fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

fn request_action(status: Option<&str>) -> &'static str {
    match status {
        Some("pending") => "asked",
        Some("approved") => "installing",
        Some("denied") => "denied",
        _ => "ask",
    }
}

#[cfg(test)]
mod tests {
    use super::{SelectRequest, escape_like, request_action, select};
    use crate::models::Device;
    use crate::security::AuthedDevice;
    use axum::extract::State;
    use axum::http::StatusCode;
    use axum::{Extension, Json};

    #[test]
    fn request_actions_never_treat_unknown_states_as_approved() {
        assert_eq!(request_action(None), "ask");
        assert_eq!(request_action(Some("pending")), "asked");
        assert_eq!(request_action(Some("approved")), "installing");
        assert_eq!(request_action(Some("denied")), "denied");
        assert_eq!(request_action(Some("bogus")), "ask");
    }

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

        // A phone-only approval creates a private track. Its publisher and
        // title can be requested by a sibling, but that POST must never assign it.
        let package = "org.example.private";
        sqlx::query("INSERT INTO tracked_apps(name,package_name,github_repo,source_type,family_catalog) VALUES ('Art',?,'','play',0)")
            .bind(package).execute(&db).await.unwrap();
        let listing = crate::play::PlayApp {
            package_name: package.into(),
            title: "Art".into(),
            developer: "Studio".into(),
            version_code: 1,
            version_name: "1".into(),
            icon_url: None,
            download_size: None,
        };
        assert_eq!(
            super::select_or_request(&state, 2, package, None)
                .await
                .unwrap(),
            None
        );
        for _ in 0..2 {
            assert_eq!(
                super::select_or_request(&state, 2, package, Some(&listing))
                    .await
                    .unwrap(),
                Some(StatusCode::NO_CONTENT)
            );
        }
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT title,developer,status FROM app_requests WHERE device_id=2 AND package_name=?",
        )
        .bind(package)
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            rows,
            vec![("Art".into(), "Studio".into(), "pending".into())]
        );
        let assignments: i64 =
            sqlx::query_scalar("SELECT count(*) FROM device_tracked_apps WHERE device_id=2")
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(assignments, 0);

        sqlx::query("INSERT INTO tracked_apps(name,package_name,github_repo,family_catalog) VALUES ('Family puzzle','org.example.puzzle','',1)")
            .execute(&db).await.unwrap();
        let catalog = super::catalog_search(&state, 2, "puzzle", true).await;
        let body = axum::body::to_bytes(catalog.into_body(), 4096).await.unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(rows[0]["action"], "ask");
        assert_eq!(super::select_or_request(&state, 2, "org.example.puzzle", None).await.unwrap(), Some(StatusCode::NO_CONTENT));
        let catalog = super::catalog_search(&state, 2, "puzzle", false).await;
        let body = axum::body::to_bytes(catalog.into_body(), 4096).await.unwrap();
        let rows: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(rows[0]["action"], "asked");
        sqlx::query("INSERT INTO tracked_apps(name,package_name,github_repo,created_at,play_icon_url,play_developer) VALUES \
            ('Zebra puzzle','org.example.zebra','','2099-01-01','https://play-lh.googleusercontent.com/test','Example studio')")
            .execute(&db).await.unwrap();
        for (recent, first) in [(true, "Zebra puzzle"), (false, "Family puzzle")] {
            let response = super::catalog_search(&state, 2, "puzzle", recent).await;
            let bytes = axum::body::to_bytes(response.into_body(), 4096).await.unwrap();
            let cards: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(cards[0]["title"], first);
            if recent {
                assert_eq!(cards[0]["icon_url"], "https://play-lh.googleusercontent.com/test");
                assert_eq!(cards[0]["developer"], "Example studio");
                assert_eq!(cards[0]["added_at"], "2099-01-01");
            }
        }
        assert_eq!(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM device_tracked_apps WHERE device_id=2")
            .fetch_one(&db).await.unwrap(), 0);
    }
}
