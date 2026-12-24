//! Parent review of app requests sent by phones.
//!
//! The device-facing endpoint which creates `app_requests` is intentionally
//! elsewhere.  This module only handles the parent-facing inbox and makes a
//! decision atomically, so a double-click or retried POST cannot assign an
//! app twice or turn a later decision into a different one.

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::security::CurrentAdmin;

pub(crate) fn valid_source(value:&str)->bool {matches!(value,"google_play"|"mdm_server")}

pub(crate) async fn effective_source(db:&sqlx::SqlitePool,device_id:i64,app_id:i64)->Result<String,sqlx::Error> {
    sqlx::query_scalar("SELECT COALESCE(o.installation_source,t.installation_source) FROM tracked_apps t LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=? WHERE t.id=?")
        .bind(device_id).bind(app_id).fetch_one(db).await
}
pub(crate) async fn replacement_authorized(db:&sqlx::SqlitePool,device:i64,app:i64)->bool {
    sqlx::query_scalar("SELECT COALESCE(o.installation_source,t.installation_source)='mdm_server' AND (o.installation_source IS NOT NULL OR t.installation_source_explicit=1) FROM tracked_apps t LEFT JOIN device_installation_sources o ON o.device_id=? AND o.tracked_app_id=t.id WHERE t.id=?")
        .bind(device).bind(app).fetch_one(db).await.unwrap_or(false)
}

pub(crate) async fn reconcile_install_inventory(state:&AppState,device:i64,installed:&[crate::models::InstalledApp])->Result<(),sqlx::Error> {
    let mut tx=state.db.begin_with("BEGIN IMMEDIATE").await?;
    let requests:Vec<(i64,String,String,String)>=sqlx::query_as("SELECT id,package_name,installation_state,installation_source FROM app_requests WHERE device_id=? AND status='approved'")
        .bind(device).fetch_all(&mut *tx).await?;
    for (id,package,previous,source) in requests {
        let app=installed.iter().find(|a|a.package_name==package && a.installed);
        let status=match app {
            Some(_) if source == "mdm_server" => "installed",
            None if source == "mdm_server" => "awaiting_mdm",
            Some(a) if a.installer_package.as_deref()==Some("com.android.vending")=>"installed",
            Some(a) if a.installer_package.is_some()=>"installed_other_source",
            Some(_)=>"installed_unverified_source",
            None=>"awaiting_google_play",
        };
        if status!=previous {
            sqlx::query("UPDATE app_requests SET installation_state=? WHERE id=?").bind(status).bind(id).execute(&mut *tx).await?;
            if status=="installed" {
                crate::handlers::parent_events::record_request_event(&mut tx,device,id,"app_request_installed",&package,"resolved").await?;
                sqlx::query("UPDATE parent_events SET actionable_state='resolved' WHERE device_id=? AND event_id IN (?,?)")
                    .bind(device).bind(format!("request-{id}-app_request_created")).bind(format!("request-{id}-app_request_decided"))
                    .execute(&mut *tx).await?;
            }
        }
    }
    tx.commit().await?;
    super::inbox_socket::committed();
    Ok(())
}

#[derive(Deserialize)]
pub struct SourceForm { installation_source:String, device_id:Option<i64> }

pub async fn retry_install(State(state):State<AppState>,Path(id):Path<i64>,
    Extension(_):Extension<CurrentAdmin>)->axum::response::Response {
    let request:Option<(i64,String)>=sqlx::query_as("SELECT r.device_id,r.package_name FROM app_requests r JOIN device_policy p ON p.device_id=r.device_id WHERE r.id=? AND r.status='approved' AND r.installation_source='google_play' AND p.policy_state='active' AND (p.app_access_mode='unrestricted' OR EXISTS(SELECT 1 FROM json_each(p.allowlist_json) WHERE value=r.package_name)) AND NOT EXISTS(SELECT 1 FROM device_catalog_blocks b WHERE b.device_id=r.device_id AND b.package_name=r.package_name) AND NOT EXISTS(SELECT 1 FROM device_pending_uninstalls u WHERE u.device_id=r.device_id AND u.package_name=r.package_name)")
        .bind(id).fetch_optional(&state.db).await.ok().flatten();
    let Some((device,package))=request else {return (StatusCode::CONFLICT,"This app must remain approved for Google Play installation.").into_response()};
    let _=state.command_notify.send(device);
    Redirect::to(&format!("https://play.google.com/store/apps/details?id={package}")).into_response()
}

/// Preferences never uninstall, reinstall, or change approval. Device overrides
/// apply only to that device; inherit removes an override without changing the app default.
pub async fn save_source(State(state):State<AppState>,Path(id):Path<i64>,
    Extension(_):Extension<CurrentAdmin>,Form(form):Form<SourceForm>)->axum::response::Response {
    if !valid_source(&form.installation_source) && !(form.device_id.is_some() && form.installation_source=="inherit") {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut tx=match state.db.begin_with("BEGIN IMMEDIATE").await {Ok(tx)=>tx,Err(_)=>return StatusCode::INTERNAL_SERVER_ERROR.into_response()};
    let app:Option<(String,bool)>=sqlx::query_as("SELECT package_name,is_launcher FROM tracked_apps WHERE id=?")
        .bind(id).fetch_optional(&mut *tx).await.ok().flatten();
    let Some((package,launcher))=app else {return StatusCode::NOT_FOUND.into_response()};
    if launcher || package==crate::handlers::device_api::PRODUCTION_LAUNCHER_PACKAGE ||
        (form.installation_source=="google_play" && !crate::permissions::is_valid_package_name(&package)) {
        return (StatusCode::BAD_REQUEST,"A real third-party package is required.").into_response();
    }
    let result=if let Some(device)=form.device_id {
        if form.installation_source=="inherit" {
            sqlx::query("DELETE FROM device_installation_sources WHERE device_id=? AND tracked_app_id=?")
                .bind(device).bind(id).execute(&mut *tx).await
        } else {
            sqlx::query("INSERT INTO device_installation_sources(device_id,tracked_app_id,installation_source) VALUES(?,?,?) ON CONFLICT(device_id,tracked_app_id) DO UPDATE SET installation_source=excluded.installation_source")
                .bind(device).bind(id).bind(&form.installation_source).execute(&mut *tx).await
        }
    } else {
        sqlx::query("UPDATE tracked_apps SET installation_source=?,installation_source_explicit=1 WHERE id=?").bind(&form.installation_source).bind(id).execute(&mut *tx).await
    };
    if result.is_err() {return StatusCode::INTERNAL_SERVER_ERROR.into_response()}
    let devices:Vec<i64>=if let Some(device)=form.device_id {vec![device]} else {
        sqlx::query_scalar("SELECT device_id FROM device_tracked_apps WHERE tracked_app_id=?").bind(id).fetch_all(&mut *tx).await.unwrap_or_default()
    };
    for device in &devices {
        let source:String=sqlx::query_scalar("SELECT COALESCE(o.installation_source,t.installation_source) FROM tracked_apps t LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=? WHERE t.id=?")
            .bind(device).bind(id).fetch_one(&mut *tx).await.unwrap_or("mdm_server".into());
        if sqlx::query("UPDATE app_requests SET installation_source=?,installation_state=? WHERE device_id=? AND package_name=? AND status='approved'")
            .bind(&source).bind(if source=="google_play" {"awaiting_google_play"} else {"awaiting_mdm"})
            .bind(device).bind(&package).execute(&mut *tx).await.is_err() {return StatusCode::INTERNAL_SERVER_ERROR.into_response()}
        if sqlx::query("UPDATE device_policy SET policy_revision=policy_revision+1,updated_at=CURRENT_TIMESTAMP WHERE device_id=?")
            .bind(device).execute(&mut *tx).await.is_err() {return StatusCode::INTERNAL_SERVER_ERROR.into_response()}
    }
    if tx.commit().await.is_err() {return StatusCode::INTERNAL_SERVER_ERROR.into_response()}
    for device in devices {let _=state.command_notify.send(device);}
    if form.installation_source=="mdm_server" {crate::handlers::tracked_apps::start_check(&state,id);}
    Redirect::to(&form.device_id.map(|device|format!("/devices/{device}")).unwrap_or_else(||format!("/apps/tracked/{id}"))).into_response()
}

#[derive(sqlx::FromRow)]
pub(super) struct AppRequestRow {
    pub id: i64,
    pub device_name: String,
    pub title: String,
    pub developer: String,
    pub icon_url: Option<String>,
    pub package_name: String,
    pub installation_source: String,
    pub status: String,
    pub installation_state: String,
    pub track_id: Option<i64>,
    pub release_status: String,
    pub created_at: String,
}

pub(super) async fn request_cards(db:&sqlx::SqlitePool,pending_only:bool)->Result<Vec<AppRequestRow>,sqlx::Error> {
    request_cards_for(db, pending_only, None).await
}

pub(super) async fn request_cards_for(db:&sqlx::SqlitePool,pending_only:bool, target:Option<(i64,i64)>)->Result<Vec<AppRequestRow>,sqlx::Error> {
    sqlx::query_as::<_, AppRequestRow>(
        "SELECT r.id,d.name AS device_name,r.title,r.developer,COALESCE(r.play_icon_url,track.play_icon_url) AS icon_url,r.package_name,r.status,r.installation_state,r.created_at,
        track.id AS track_id,
        CASE WHEN track.id IS NULL THEN 'Not in the library'
             WHEN NOT track.enabled THEN 'Paused in the library'
             WHEN assignment.device_id IS NULL THEN 'No longer assigned'
             WHEN track.latest_release_id IS NOT NULL THEN 'Waiting for device'
             WHEN track.pending_release_tag IS NOT NULL AND track.pending_publish_after IS NULL THEN 'Review required'
             WHEN track.pending_release_tag IS NOT NULL THEN 'Release pending'
             WHEN COALESCE(track.last_check_error,'') != '' THEN 'Download check failed'
             ELSE 'Waiting for a verified release' END AS release_status,
        CASE WHEN r.status='pending' THEN COALESCE((SELECT COALESCE(o.installation_source,t.installation_source) FROM tracked_apps t
        LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=r.device_id
        WHERE t.package_name=r.package_name ORDER BY t.id LIMIT 1),'mdm_server') ELSE r.installation_source END AS installation_source
        FROM app_requests r JOIN devices d ON d.id=r.device_id
        LEFT JOIN tracked_apps track ON track.id=(SELECT MIN(id) FROM tracked_apps WHERE package_name=r.package_name)
        LEFT JOIN device_tracked_apps assignment ON assignment.device_id=r.device_id AND assignment.tracked_app_id=track.id
        WHERE (r.id IN (SELECT id FROM actionable_app_requests) OR (?=0 AND r.status='approved'))
          AND (? IS NULL OR (r.id=? AND r.device_id=?))
        ORDER BY r.created_at DESC,r.id DESC LIMIT 100"
    ).bind(pending_only).bind(target.map(|t|t.0)).bind(target.map(|t|t.0)).bind(target.map(|t|t.1)).fetch_all(db).await
}
#[derive(Template)]
#[template(path = "app_requests.html")]
struct AppRequestsTemplate {
    title: String,
    requests: Vec<AppRequestRow>,
}

/// The parent inbox. Only pending requests are actionable; completed requests
/// are deliberately kept out of the UI rather than inviting a second decision.
pub async fn inbox(State(state): State<AppState>) -> axum::response::Response {
    let requests = match request_cards(&state.db,false).await {
        Ok(requests) => requests,
        Err(error) => {
            tracing::error!("loading app request inbox: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load app requests.",
            )
                .into_response();
        }
    };

    Html(
        AppRequestsTemplate {
            title: "App requests".to_string(),
            requests,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

#[derive(Deserialize)]
pub struct DecideForm {
    decision: String,
    #[serde(default)]
    installation_source: Option<String>,
    #[serde(default)]
    source_scope: Option<String>,
}

enum Decision {
    ApproveForPhone,
    ApproveForFamily,
    Deny,
}

impl Decision {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "approve" => Some(Self::ApproveForPhone),
            "family" => Some(Self::ApproveForFamily),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(sqlx::FromRow)]
struct PendingRequest {
    id: i64,
    device_id: i64,
    package_name: String,
    title: String,
}

#[derive(sqlx::FromRow)]
struct MatchingApp {
    id: i64,
    package_name: String,
    enabled: bool,
    family_catalog: bool,
    self_selection_enabled: bool,
}

fn approval_conflict(app: &MatchingApp) -> Option<&'static str> {
    if app.package_name == crate::handlers::device_api::PRODUCTION_LAUNCHER_PACKAGE {
        Some("The system launcher cannot be approved through an app request.")
    } else if !app.enabled {
        Some("This app is disabled in the catalog and cannot be approved.")
    } else {
        None
    }
}

/// Decides one pending request. The immediate transaction and final conditional
/// status update make a retried decision idempotent without partially assigning
/// an app.
pub async fn decide(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<DecideForm>,
) -> axum::response::Response {
    let Some(decision) = Decision::parse(&form.decision) else {
        return (StatusCode::BAD_REQUEST, "Unknown app request decision.").into_response();
    };
    if form.installation_source.as_deref().is_some_and(|s| !valid_source(s)) ||
        form.source_scope.as_deref().is_some_and(|s| !matches!(s,"device"|"app")) {
        return (StatusCode::BAD_REQUEST,"Invalid installation method.").into_response();
    }

    // SQLite's deferred transactions can both read "no tracked app" before
    // either writes it. Taking the write lock up front serializes approvals
    // for the same package as well as retried clicks.
    let Ok(tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not start the app request decision.",
        )
            .into_response();
    };
    apply_decision(state, tx, id, form, decision).await
}

#[derive(Deserialize)]
pub struct ListingApproval {
    package_name: String,
    device_id: i64,
    name: String,
    installation_source: Option<String>,
    tracked_app_id: Option<i64>,
}

#[derive(sqlx::FromRow)]
pub(super) struct InstallTarget {
    pub id: i64,
    pub name: String,
    pub play: bool,
    pub installed: bool,
    pub restricted: bool,
}

pub(super) struct InstallOptions {
    pub package: String,
    pub title: String,
    pub track: Option<i64>,
    pub mdm: bool,
    pub targets: Vec<InstallTarget>,
}

pub(super) async fn install_options(
    db: &sqlx::SqlitePool, package: &str, title: &str,
) -> Result<Option<InstallOptions>, sqlx::Error> {
    if !super::google_play::valid_bookmark(package) { return Ok(None); }
    let mut conn = db.acquire().await?;
    let rows = sqlx::query_as::<_, (i64,bool,bool)>(
        "SELECT id, enabled AND NOT is_launcher, source_type='play' OR latest_release_id IS NOT NULL
         FROM tracked_apps WHERE package_name=? LIMIT 2",
    ).bind(package).fetch_all(&mut *conn).await?;
    let (track, mdm) = match rows.as_slice() {
        [] => (None, true),
        [(id, true, ready)] => (Some(*id), *ready),
        _ => return Ok(None),
    };
    Ok(Some(InstallOptions {
        package: package.into(), title: title.into(), track, mdm,
        targets: install_targets(&mut conn, package, None).await?,
    }))
}

// Read the same eligibility information for rendering and again under the approval lock.
pub(super) async fn install_targets(
    conn: &mut sqlx::SqliteConnection, package: &str, device: Option<i64>,
) -> Result<Vec<InstallTarget>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id,d.name,p.google_play_compatibility AS play,
            EXISTS(SELECT 1 FROM json_each((SELECT installed_apps_json FROM device_status
                WHERE device_id=d.id AND installed_apps_json IS NOT NULL
                ORDER BY reported_at DESC,id DESC LIMIT 1)) i
                WHERE json_extract(i.value,'$.package_name')=?
                AND COALESCE(json_extract(i.value,'$.installed'),1)) AS installed,
            (EXISTS(SELECT 1 FROM device_catalog_blocks WHERE device_id=d.id AND package_name=?)
             OR EXISTS(SELECT 1 FROM device_pending_uninstalls WHERE device_id=d.id AND package_name=?)
             OR EXISTS(SELECT 1 FROM app_requests WHERE device_id=d.id AND package_name=? AND status='denied')) AS restricted
         FROM devices d JOIN device_policy p ON p.device_id=d.id
         WHERE d.enrolled_at IS NOT NULL AND p.policy_state='active' AND (? IS NULL OR d.id=?)
         ORDER BY d.name COLLATE NOCASE,d.id",
    ).bind(package).bind(package).bind(package).bind(package).bind(device).bind(device)
        .fetch_all(conn).await
}

/// A parent may initiate the same private approval as a child request. The temporary
/// pending row and decision commit together; no synthetic child notification is sent.
pub async fn approve_listing(
    State(state): State<AppState>, Extension(admin): Extension<CurrentAdmin>,
    Form(listing): Form<ListingApproval>,
) -> axum::response::Response {
    let package = &listing.package_name;
    let name = listing.name.trim();
    let method = listing.installation_source.as_deref().unwrap_or("google_play");
    if !valid_source(method) || !super::google_play::valid_bookmark(package) ||
        name.is_empty() || name.chars().count() > 255 || name.chars().any(char::is_control) {
        return (StatusCode::BAD_REQUEST, "Choose a valid Google Play app.").into_response();
    }
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let target = match install_targets(&mut tx, package, Some(listing.device_id)).await {
        Ok(mut rows) => rows.pop(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if !target.is_some_and(|t| !t.restricted && !t.installed && (method != "google_play" || t.play)) {
        return (StatusCode::CONFLICT, "Check device access, existing installation and Google Play compatibility.").into_response();
    }
    let eligible = sqlx::query_scalar::<_, bool>(
        "SELECT count(*) <= 1 AND count(*) FILTER (WHERE is_launcher OR NOT enabled
             OR (?='mdm_server' AND source_type!='play' AND latest_release_id IS NULL))=0
             AND (? IS NULL OR max(id)=?)
         FROM tracked_apps WHERE package_name=?",
    ).bind(method).bind(listing.tracked_app_id).bind(listing.tracked_app_id).bind(package).fetch_one(&mut *tx).await;
    if !matches!(eligible, Ok(true)) {
        return (StatusCode::CONFLICT, "Check the device’s Google Play settings and the app’s library status.").into_response();
    }
    let row = sqlx::query_as::<_, (i64, String, String)>(
        "INSERT INTO app_requests(device_id,package_name,title,developer) VALUES(?,?,?,'')
         ON CONFLICT(device_id,package_name) DO UPDATE SET title=app_requests.title
         RETURNING id,status,installation_source",
    ).bind(listing.device_id).bind(package).bind(name).fetch_one(&mut *tx).await;
    let Ok((id, status, source)) = row else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
    if status == "approved" && source == method {
        drop(tx);
        if method == "mdm_server" {
            let _ = state.command_notify.send(listing.device_id);
            return Redirect::to("/apps/requests").into_response();
        }
        return retry_install(State(state), Path(id), Extension(admin)).await;
    }
    let id = if status == "approved" && listing.tracked_app_id.is_some() {
        // An explicit change of delivery method starts a new notification cycle.
        let replaced: Result<i64,sqlx::Error> = async {
            sqlx::query("UPDATE parent_events SET actionable_state='resolved' WHERE device_id=? AND event_id IN (?,?)")
                .bind(listing.device_id).bind(format!("request-{id}-app_request_created"))
                .bind(format!("request-{id}-app_request_decided")).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM app_requests WHERE id=?").bind(id).execute(&mut *tx).await?;
            sqlx::query_scalar("INSERT INTO app_requests(device_id,package_name,title,developer) VALUES(?,?,?,'') RETURNING id")
                .bind(listing.device_id).bind(package).bind(name).fetch_one(&mut *tx).await
        }.await;
        let Ok(new_id) = replaced else { return StatusCode::INTERNAL_SERVER_ERROR.into_response() };
        new_id
    } else if status == "pending" {
        id
    } else {
        return (StatusCode::CONFLICT, "This app already has a decision. Manage its access from the device’s Apps tab.").into_response();
    };
    apply_decision(state, tx, id, DecideForm {
        decision: "approve".into(), installation_source: Some(method.into()), source_scope: None,
    }, Decision::ApproveForPhone).await
}

async fn apply_decision(
    state: AppState, mut tx: sqlx::Transaction<'_, sqlx::Sqlite>, id: i64,
    form: DecideForm, decision: Decision,
) -> axum::response::Response {
    let request = match sqlx::query_as::<_, PendingRequest>(
        "SELECT id, device_id, package_name, title FROM app_requests
         WHERE id = ? AND status = 'pending'",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(request)) => request,
        // A retry after a completed decision is intentionally a no-op.
        Ok(None) => return Redirect::to("/apps/requests").into_response(),
        Err(error) => {
            tracing::error!("loading app request {id}: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load the app request.",
            )
                .into_response();
        }
    };

    let mut should_nudge = false;
    let mut start_check = None;
    let mut installation_source = "mdm_server".to_string();
    if !matches!(decision, Decision::Deny) {
        let family_catalog = matches!(decision, Decision::ApproveForFamily);
        let existing = match sqlx::query_as::<_, MatchingApp>(
            "SELECT id, package_name, enabled, family_catalog, self_selection_enabled FROM tracked_apps \
              WHERE package_name = ? ORDER BY id LIMIT 1",
        )
        .bind(&request.package_name)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(value) => value,
            Err(error) => {
                tracing::error!("finding catalog app for request {id}: {error}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not find the requested app.",
                )
                    .into_response();
            }
        };

        let app = if let Some(app) = existing {
            if let Some(message) = approval_conflict(&app) {
                // No status or assignment write has happened yet, so this
                // remains pending for a parent to resolve.
                return (StatusCode::CONFLICT, message).into_response();
            }
            // This is the sole explicit parent-curated self-selection grant.
            // Catalog presence alone is inventory/publishing metadata, never a
            // child's permission. Never change `enabled`: disabled remains an
            // intentional parent safety choice.
            if family_catalog
                && (!app.family_catalog || !app.self_selection_enabled)
                && sqlx::query(
                    "UPDATE tracked_apps
                     SET family_catalog = 1, self_selection_enabled = 1 WHERE id = ?",
                )
                .bind(app.id)
                .execute(&mut *tx)
                .await
                .is_err()
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not add the app to the family catalog.",
                )
                    .into_response();
            }
            app
        } else {
            let name = if request.title.trim().is_empty() {
                request.package_name.clone()
            } else {
                request.title.trim().to_string()
            };
            let Ok(app) = sqlx::query_as::<_, MatchingApp>(
                "INSERT INTO tracked_apps \
                  (name, package_name, source_type, github_repo, hold_days, family_catalog,
                   self_selection_enabled) \
                  VALUES (?, ?, 'play', '', 0, ?, ?) \
                   RETURNING id, package_name, enabled, family_catalog, self_selection_enabled",
            )
            .bind(name)
            .bind(&request.package_name)
            .bind(family_catalog)
            .bind(family_catalog)
            .fetch_one(&mut *tx)
            .await
            else {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not create the requested app.",
                )
                    .into_response();
            };
            start_check = Some(app.id);
            app
        };
        installation_source = match form.installation_source.clone() {
            Some(source) => source,
            None => sqlx::query_scalar("SELECT COALESCE(o.installation_source,t.installation_source) FROM tracked_apps t LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=? WHERE t.id=?")
                .bind(request.device_id).bind(app.id).fetch_one(&mut *tx).await.unwrap_or("mdm_server".into()),
        };
        let preference = if form.source_scope.as_deref()==Some("app") {
            sqlx::query("UPDATE tracked_apps SET installation_source=?,installation_source_explicit=1 WHERE id=?")
                .bind(&installation_source).bind(app.id).execute(&mut *tx).await
        } else {
            sqlx::query("INSERT INTO device_installation_sources(device_id,tracked_app_id,installation_source) VALUES(?,?,?) ON CONFLICT(device_id,tracked_app_id) DO UPDATE SET installation_source=excluded.installation_source")
                .bind(request.device_id).bind(app.id).bind(&installation_source).execute(&mut *tx).await
        };
        if preference.is_err() {return StatusCode::INTERNAL_SERVER_ERROR.into_response();}
        if form.source_scope.as_deref()==Some("app") && sqlx::query("DELETE FROM device_installation_sources WHERE device_id=? AND tracked_app_id=?")
            .bind(request.device_id).bind(app.id).execute(&mut *tx).await.is_err() {return StatusCode::INTERNAL_SERVER_ERROR.into_response();}
        if installation_source == "google_play" {
            start_check = None;
        } else if start_check.is_none() {
            // Shared request-only listings already have a track, but no APK.
            // Queue acquisition after commit so the check sees this assignment.
            let needs_apk = sqlx::query_scalar::<_, bool>(
                "SELECT source_type='play' AND latest_release_id IS NULL
                 AND pending_release_tag IS NULL FROM tracked_apps WHERE id=?",
            ).bind(app.id).fetch_one(&mut *tx).await;
            match needs_apk {
                Ok(true) => start_check = Some(app.id),
                Ok(false) => {}
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }

        // The canonical production launcher is hidden/system-managed and is
        // already delivered to every device. A mutable catalog flag must not
        // make unrelated apps non-selectable.
        if app.package_name != crate::handlers::device_api::PRODUCTION_LAUNCHER_PACKAGE {
            // A request never lets a child undo a parent block. An explicit
            // parent approval does, and also cancels the matching uninstall
            // which the block may have queued. Keep these beside assignment
            // in the transaction so a retry cannot leave a half-approved app.
            if sqlx::query(
                "DELETE FROM device_catalog_blocks WHERE device_id = ? AND package_name = ?",
            )
            .bind(request.device_id)
            .bind(&app.package_name)
            .execute(&mut *tx)
            .await
            .is_err()
                || sqlx::query(
                    "DELETE FROM device_pending_uninstalls WHERE device_id = ? AND package_name = ?",
                )
                .bind(request.device_id)
                .bind(&app.package_name)
                .execute(&mut *tx)
                .await
                .is_err()
                || crate::handlers::devices::assign_tracked_app(
                    &mut *tx,
                    request.device_id,
                    app.id,
                    &app.package_name,
                )
                .await
                .is_err()
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not approve the app for this phone.",
                )
                    .into_response();
            }
            should_nudge = true;
        }
    }

    let status = if matches!(decision, Decision::Deny) {
        "denied"
    } else {
        "approved"
    };
    let Ok(result) =
        sqlx::query("UPDATE app_requests SET status = ?, installation_source=?, installation_state=? WHERE id = ? AND status = 'pending'")
            .bind(status)
            .bind(&installation_source)
            .bind(if status=="denied" {"not_requested"} else if installation_source=="google_play" {"awaiting_google_play"} else {"awaiting_mdm"})
            .bind(id)
            .execute(&mut *tx)
            .await
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the app request decision.",
        )
            .into_response();
    };
    if result.rows_affected() != 1 {
        return Redirect::to("/apps/requests").into_response();
    }
    if let Err(error) = crate::handlers::parent_events::record_request_event(
        &mut tx,
        request.device_id,
        request.id,
        "app_request_decided",
        &request.package_name,
        if installation_source=="google_play" && status=="approved" {"action_required"} else {"resolved"},
    )
    .await
    {
        tracing::error!("recording app request decision event {id}: {error}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the app request decision.",
        )
            .into_response();
    }

    if tx.commit().await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the app request decision.",
        )
            .into_response();
    }
    super::inbox_socket::committed();
    if should_nudge {
        let _ = state.command_notify.send(request.device_id);
    }
    if let Some(app_id) = start_check {
        crate::handlers::tracked_apps::start_check(&state, app_id);
    }
    if status=="approved" && installation_source=="google_play" {
        Redirect::to(&format!("https://play.google.com/store/apps/details?id={}",request.package_name)).into_response()
    } else {
        Redirect::to("/apps/requests").into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, MatchingApp, approval_conflict};

    #[tokio::test]
    async fn play_approval_needs_no_apk_and_inventory_alone_confirms_installation() {
        use super::*;
        let db=sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO admin_users(id,username,password_hash) VALUES(1,'parent','hash')")
            .execute(&db).await.unwrap();
        let admin=sqlx::query_as::<_,crate::models::AdminUser>("SELECT * FROM admin_users WHERE id=1").fetch_one(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet'),(2,'Other')").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_policy(device_id,policy_state,app_access_mode,allowlist_json) VALUES(1,'active','allowlist','[]'),(2,'active','allowlist','[]')")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO app_requests(id,device_id,package_name,title,developer) VALUES(1,1,'com.lego.supermario','LEGO','LEGO')")
            .execute(&db).await.unwrap();
        let state=AppState {db:db.clone(),trusted_proxies:vec![],canonical_origin:"https://test.invalid".into(),
            shutdown:tokio::sync::watch::channel(false).0,command_notify:tokio::sync::broadcast::channel(4).0,
            dns_compiled:crate::dns_engine::empty_compiled_blocklist()};
        let response=decide(State(state.clone()),Path(1),Extension(CurrentAdmin(admin.clone())),
            Form(DecideForm{decision:"approve".into(),installation_source:Some("google_play".into()),source_scope:None})).await;
        assert_eq!(response.status(),StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[axum::http::header::LOCATION],"https://play.google.com/store/apps/details?id=com.lego.supermario");
        let (status,install):(String,String)=sqlx::query_as("SELECT status,installation_state FROM app_requests WHERE id=1").fetch_one(&db).await.unwrap();
        assert_eq!((status,install),("approved".into(),"awaiting_google_play".into()));
        let (app,no_release):(i64,bool)=sqlx::query_as("SELECT id,latest_release_id IS NULL FROM tracked_apps WHERE package_name='com.lego.supermario'").fetch_one(&db).await.unwrap();
        assert!(no_release);
        assert_eq!(effective_source(&db,1,app).await.unwrap(),"google_play");
        assert_eq!(effective_source(&db,2,app).await.unwrap(),"mdm_server");
        assert!(!replacement_authorized(&db,1,app).await);
        let approved:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM device_policy,json_each(allowlist_json) WHERE device_id=1 AND value='com.lego.supermario')").fetch_one(&db).await.unwrap();
        assert!(approved);
        let retry=retry_install(State(state.clone()),Path(1),Extension(CurrentAdmin(admin.clone()))).await;
        assert_eq!(retry.status(),StatusCode::SEE_OTHER);
        let mut inventory:Vec<crate::models::InstalledApp>=serde_json::from_str(r#"[{"package_name":"com.lego.supermario","label":"LEGO","installer_package":"com.kidslauncher.mdm"}]"#).unwrap();
        reconcile_install_inventory(&state,1,&inventory).await.unwrap();
        let state_value:String=sqlx::query_scalar("SELECT installation_state FROM app_requests WHERE id=1").fetch_one(&db).await.unwrap();
        assert_eq!(state_value,"installed_other_source");
        inventory[0].installer_package=Some("com.android.vending".into());
        // A hidden game's package-qualified diagnostic must not break the whole heartbeat.
        let device = sqlx::query_as("SELECT * FROM devices WHERE id=1").fetch_one(&db).await.unwrap();
        let control = "package_access:com.iz.coloring.games.kids.drawing.color.book.painting.learning.baby.toddlers";
        let report = serde_json::from_value(serde_json::json!({
            "lock_reason":"NONE", "kiosk_engaged":true, "installed_apps":inventory,
            "control_failures":[{"control":control,"reason":"suspension readback unavailable"}]
        })).unwrap();
        let response = crate::handlers::device_api::status(
            State(state.clone()), Extension(crate::security::AuthedDevice(device)), axum::Json(report)
        ).await.into_response();
        assert_eq!(response.status(),StatusCode::NO_CONTENT);
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT json_extract(control_failures_json,'$[0].control') FROM device_compliance WHERE device_id=1").fetch_one(&db).await.unwrap(),control);
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT installation_state FROM app_requests WHERE id=1").fetch_one(&db).await.unwrap(),"installed");
        sqlx::query("INSERT INTO device_catalog_blocks(device_id,package_name) VALUES(1,'com.lego.supermario')").execute(&db).await.unwrap();
        assert_eq!(retry_install(State(state.clone()),Path(1),Extension(CurrentAdmin(admin))).await.status(),StatusCode::CONFLICT);
        assert_eq!(effective_source(&db,1,app).await.unwrap(),"google_play");
    }

    #[test]
    fn only_known_decisions_are_accepted() {
        assert!(matches!(
            Decision::parse("approve"),
            Some(Decision::ApproveForPhone)
        ));
        assert!(matches!(
            Decision::parse("family"),
            Some(Decision::ApproveForFamily)
        ));
        assert!(matches!(Decision::parse("deny"), Some(Decision::Deny)));
        assert!(Decision::parse("approved").is_none());
    }

    #[test]
    fn disabled_and_production_launcher_entries_refuse_approval() {
        let private_app = MatchingApp {
            id: 1,
            package_name: "example.private".to_string(),
            enabled: true,
            family_catalog: false,
            self_selection_enabled: false,
        };
        assert!(approval_conflict(&private_app).is_none());

        let disabled = MatchingApp {
            enabled: false,
            ..private_app
        };
        assert_eq!(
            approval_conflict(&disabled),
            Some("This app is disabled in the catalog and cannot be approved.")
        );

        let launcher = MatchingApp {
            package_name: crate::handlers::device_api::PRODUCTION_LAUNCHER_PACKAGE.to_string(),
            enabled: true,
            ..disabled
        };
        assert_eq!(
            approval_conflict(&launcher),
            Some("The system launcher cannot be approved through an app request.")
        );
    }
}
