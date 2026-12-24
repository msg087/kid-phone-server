//! Admin pages for Google Play as an app source: Settings → Google Play (sign the server in with a
//! spare Google account - from a phone, or by pasting a sign-in code), and Apps → "Add from Google
//! Play" (look an app up by link or package name, then add it to the catalog). See src/play.rs.

use askama::Template;
use axum::extract::{Query, State};
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form, Json, http::{HeaderMap, StatusCode}};
use serde::Deserialize;

use crate::AppState;
use crate::models::now_epoch_ms;
use crate::play::{self, PlayApp, SIGNIN_WINDOW_MINUTES};
use crate::security::{self, CurrentAdmin};

#[derive(Template)]
#[template(path = "google_play_settings.html")]
struct GooglePlaySettingsTemplate {
    title: String,
    signed_in: bool,
    email: String,
    signed_in_at: String,
    last_ok_at: String,
    last_error: String,
    window_open: bool,
    window_email: String,
    window_minutes_left: i64,
    window_length: i64,
    message: String,
    error: String,
}

async fn render_settings(state: &AppState, message: String, error: String) -> Html<String> {
    let settings = play::settings(state).await;
    let now_ms = now_epoch_ms();
    let window_open = settings.signin_window_open(now_ms);
    let window_minutes_left = settings
        .signin_window_until_ms
        .map(|until| ((until - now_ms).max(0) + 59_999) / 60_000)
        .unwrap_or(0);
    Html(
        GooglePlaySettingsTemplate {
            title: "Google Play".to_string(),
            signed_in: settings.signed_in(),
            email: settings.email.clone().unwrap_or_default(),
            signed_in_at: settings.signed_in_at.clone().unwrap_or_default(),
            last_ok_at: settings.last_ok_at.clone().unwrap_or_default(),
            last_error: settings.last_error.clone().unwrap_or_default(),
            window_open,
            window_email: settings.signin_email.clone().unwrap_or_default(),
            window_minutes_left,
            window_length: SIGNIN_WINDOW_MINUTES,
            message,
            error,
        }
        .render()
        .unwrap(),
    )
}

pub async fn show_settings(State(state): State<AppState>) -> impl IntoResponse {
    render_settings(&state, String::new(), String::new()).await
}

#[derive(Deserialize)]
pub struct EmailForm {
    email: String,
}

/// Opens the "Sign in using a phone" window: for the next few minutes, a device may send the
/// server a sign-in code from the launcher's "Sign in to Google Play" screen
/// (`device_api::play_signin`). Nothing else ever lets a device change the server's account.
pub async fn start_phone_signin(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<EmailForm>,
) -> impl IntoResponse {
    let email = form.email.trim();
    if email.is_empty() || !email.contains('@') {
        return render_settings(
            &state,
            String::new(),
            "Type the spare Google account's email address first.".to_string(),
        )
        .await
        .into_response();
    }
    if sqlx::query(
        "UPDATE play_settings SET signin_window_until_ms = ?, signin_email = ? WHERE id = 1",
    )
    .bind(now_epoch_ms() + SIGNIN_WINDOW_MINUTES * 60_000)
    .bind(email)
    .execute(&state.db)
    .await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let native = headers.get(axum::http::header::USER_AGENT).and_then(|v|v.to_str().ok())
        .is_some_and(|v|v.split_ascii_whitespace().any(|part|part=="KidsMDMParentAndroid"));
    Redirect::to(if native { "/settings/google-play?native-signin=1" } else { "/settings/google-play" }).into_response()
}

/// Shared by enrolled-device and parent-session sign-in. No admin session is
/// ever accepted by the device API, and no device bearer authenticates this route.
pub(super) async fn complete_phone_signin(state: &AppState, token: &str) -> crate::models::PlaySigninResponse {
    use crate::models::PlaySigninResponse;
    let settings = play::settings(state).await;
    let Some(email) = settings.signin_email.clone().filter(|_| settings.signin_window_open(now_epoch_ms())) else {
        return PlaySigninResponse { ok:false, message:"The sign-in window is closed. Open Settings → Google Play and choose “Sign in using a phone” again.".into() };
    };
    if token.trim().is_empty() || token.len()>16_384 {
        return PlaySigninResponse {ok:false,message:"Invalid Google sign-in code. Please start again.".into()};
    }
    match play::sign_in(state,&email,token).await {
        Ok(())=>PlaySigninResponse {ok:true,message:format!("Signed in to Google Play as {email}.")},
        Err(message)=>PlaySigninResponse {ok:false,message},
    }
}

pub async fn parent_phone_signin(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    Json(request): Json<crate::models::PlaySigninRequest>,
) -> impl IntoResponse {
    let result=complete_phone_signin(&state,&request.oauth_token).await;
    if result.ok {
        security::record_security_event(&state.db,"google_play_signed_in",Some(&admin.username),None,Some("From Android parent app")).await;
    }
    ([(axum::http::header::CACHE_CONTROL,"no-store")],Json(result))
}
pub async fn cancel_phone_signin(State(state): State<AppState>) -> impl IntoResponse {
    sqlx::query(
        "UPDATE play_settings SET signin_window_until_ms = NULL, signin_email = NULL WHERE id = 1",
    )
    .execute(&state.db)
    .await
    .ok();
    Redirect::to("/settings/google-play")
}

#[derive(Deserialize)]
pub struct ManualSigninForm {
    email: String,
    oauth_token: String,
}

/// The fallback when signing in from a phone isn't possible: the parent copies the `oauth_token`
/// cookie from Google's sign-in page in their own browser (instructions on the page).
pub async fn manual_signin(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    Form(form): Form<ManualSigninForm>,
) -> impl IntoResponse {
    match play::sign_in(&state, &form.email, &form.oauth_token).await {
        Ok(()) => {
            security::record_security_event(
                &state.db,
                "google_play_signed_in",
                Some(&admin.username),
                None,
                Some(&format!("{} (manual code)", form.email.trim())),
            )
            .await;
            render_settings(&state, "Signed in.".to_string(), String::new()).await
        }
        Err(e) => render_settings(&state, String::new(), e).await,
    }
}

pub async fn test_connection(State(state): State<AppState>) -> impl IntoResponse {
    match play::test(&state).await {
        Ok(()) => {
            render_settings(&state, "Google Play is working.".to_string(), String::new()).await
        }
        Err(e) => render_settings(&state, String::new(), e).await,
    }
}

pub async fn test_remote(State(state): State<AppState>) -> impl IntoResponse {
    match play::remote::probe(&state).await {
        Ok(message) => render_settings(&state, message, String::new()).await,
        Err(error) => render_settings(&state, String::new(), error).await,
    }
}

pub async fn sign_out(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    play::sign_out(&state).await;
    security::record_security_event(
        &state.db,
        "google_play_signed_out",
        Some(&admin.username),
        None,
        None,
    )
    .await;
    Redirect::to("/settings/google-play")
}

#[derive(Template)]
#[template(path = "play_app_add.html")]
struct PlayAppAddTemplate {
    title: String,
    signed_in: bool,
    query: String,
    found: Option<PlayApp>,
    results: Vec<play::SearchApp>,
    topics: &'static [(&'static str, &'static str, &'static str)],
    heading: String,
    collection: String,
    load_live: bool,
    devices: Vec<(i64, String)>,
    store_devices: Vec<(i64, String)>,
    /// Human-readable download size, e.g. "48 MB" - empty if Play didn't say.
    size_label: String,
    /// Catalog id and visibility if this package is already being tracked.
    existing: Option<(i64, bool)>,
    error: String,
}

#[derive(Deserialize)]
pub struct LookupQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    collection: String,
    #[serde(default)]
    live: bool,
}

/// Render editorial shelves immediately, then enhance with the connected account's live listings.
pub async fn add_form(
    State(state): State<AppState>,
    Query(query): Query<LookupQuery>,
) -> impl IntoResponse {
    let signed_in = play::settings(&state).await.signed_in();
    let mut template = PlayAppAddTemplate {
        title: "Family app store".to_string(),
        signed_in,
        query: query.q.trim().to_string(),
        found: None,
        results: Vec::new(),
        topics: play::STORE_TOPICS,
        collection: query.collection.clone(),
        load_live: signed_in && query.q.trim().is_empty() && !query.live && query.collection != "recent",
        heading: if query.q.trim().is_empty() {
            play::STORE_TOPICS.iter().find(|(id, _, _)| *id == query.collection)
                .map(|(_, label, _)| *label).unwrap_or("Featured apps").to_owned()
        } else { format!("Results for “{}”", query.q.trim()) },
        devices: Vec::new(),
        store_devices: Vec::new(),
        size_label: String::new(),
        existing: None,
        error: String::new(),
    };
    if query.collection == "recent" && template.query.is_empty() {
        template.heading = "Recently added to your family catalog".into();
        let rows: Result<Vec<(String, String, Option<String>, Option<String>)>, _> = sqlx::query_as(
            "SELECT package_name,name,play_developer,play_icon_url FROM tracked_apps WHERE family_catalog AND enabled AND NOT is_launcher AND package_name!='' ORDER BY coalesce(family_added_at,created_at) DESC,id DESC LIMIT 30",
        ).fetch_all(&state.db).await;
        match rows {
            Ok(rows) => {
                template.results = rows.into_iter().map(|(package_name,title,developer,icon_url)| play::SearchApp {
                    package_name, title, developer: developer.unwrap_or_default(), icon_url, badge: "▦", description: "",
                }).collect();
                if template.results.is_empty() { template.error = "Your family catalog is empty. Explore Featured to find your first app.".into(); }
            }
            Err(_) => template.error = "The family catalog could not be loaded.".into(),
        }
    } else if template.query.is_empty() || !signed_in {
        template.results = play::parent_picks(&query.collection, &template.query);
        if signed_in && query.live {
            match play::browse(&state, &query.collection).await {
                Ok(mut listings) if !listings.is_empty() => {
                    for listing in &mut listings {
                        if let Some(pick) = template.results.iter().find(|p| p.package_name == listing.package_name) {
                            listing.description = pick.description;
                            listing.badge = pick.badge;
                        }
                    }
                    template.results = listings;
                }
                _ => template.error = "Live Play listings are unavailable for this collection. Showing family picks; availability is checked when added.".into(),
            }
        }
        if template.results.is_empty() {
            template.error = "No matching family picks. Try another interest or collection.".into();
        }
    } else {
        match play::parse_package(&template.query) {
            None if template.query.len() > 200 => template.error = "Use a shorter search.".into(),
            None => {
                let response = play::search(&state, &template.query).await;
                match response {
                    Ok(results) if results.is_empty() => template.error = "No apps available here. Try another collection.".into(),
                    Ok(results) => template.results = results,
                    Err(error) => template.error = error,
                }
            }
            Some(package) => {
                template.existing = sqlx::query_as(
                    "SELECT id, family_catalog FROM tracked_apps WHERE package_name = ? LIMIT 1",
                )
                .bind(&package)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();
                match play::lookup(&state, &package).await {
                    Ok(app) => {
                        template.size_label = app
                            .download_size
                            .map(|b| format!("{} MB", (b + 999_999) / 1_000_000))
                            .unwrap_or_default();
                        template.found = Some(app);
                    }
                    Err(e) => template.error = e,
                }
            }
        }
    }
    if signed_in {
        template.devices = sqlx::query_as("SELECT d.id,d.name FROM devices d JOIN device_policy p ON p.device_id=d.id ORDER BY d.name")
            .fetch_all(&state.db).await.unwrap_or_default();
        template.store_devices = sqlx::query_as("SELECT id,name FROM store_devices WHERE state!='revoked' ORDER BY name")
            .fetch_all(&state.db).await.unwrap_or_default();
    }
    Html(template.render().unwrap())
}

#[derive(Deserialize)]
pub struct AddPlayAppForm {
    package_name: String,
    name: String,
    listing_source: Option<String>,
}

#[derive(Deserialize)]
pub struct SharedListing {
    package: Option<String>,
}

#[derive(Template)]
#[template(path = "saved_play_apps.html")]
struct SavedAppsTemplate {
    title: &'static str,
    preview: Option<(String, String)>,
    preview_icon: Option<String>,
    preview_source: Option<String>,
    apps: Vec<SavedListing>,
    devices: Vec<(i64, String)>,
    install: Option<super::app_requests::InstallOptions>,
    store_devices: Vec<(i64, String)>,
}

#[derive(sqlx::FromRow)]
struct SavedListing {
    icon_url: Option<String>,
    package_name: String,
    title: String,
    track: Option<i64>,
    download_status: String,
}

pub(super) fn valid_bookmark(package: &str) -> bool {
    package.len() <= 255 && play::parse_package(package).as_deref() == Some(package)
        && !matches!(package, "com.android.settings" | "com.kidslauncher.mdm" |
            "com.android.vending" | "com.google.android.gms" | "com.google.android.gsf" |
            "com.google.android.apps.work.clouddpc")
}

/// A family listing does not assign the app. Existing tracks keep their delivery policy.
pub async fn list_for_install(
    State(state): State<AppState>, Form(app): Form<AddPlayAppForm>,
) -> Result<Redirect, (StatusCode, &'static str)> {
    let package = app.package_name;
    let title = app.name.trim();
    if !valid_bookmark(&package) || title.is_empty() || title.chars().count() > 120
        || title.chars().any(char::is_control)
    {
        return Err((StatusCode::BAD_REQUEST, "Check the Play listing and app name."));
    }
    let source = app.listing_source.as_deref().unwrap_or("mdm_server");
    if !super::app_requests::valid_source(source) {
        return Err((StatusCode::BAD_REQUEST, "Choose Google Play or MDM server."));
    }
    let db_error = |_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not list this app.");
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    let matches = sqlx::query_as::<_, (i64, bool, bool, String, String)>(
        "SELECT id,enabled,is_launcher,installation_source,source_type
         FROM tracked_apps WHERE package_name=? LIMIT 2",
    ).bind(&package).fetch_all(&mut *tx).await.map_err(db_error)?;
    let id: i64 = match matches.as_slice() {
        [] => sqlx::query_scalar(
            "INSERT INTO tracked_apps(name,package_name,github_repo,source_type,hold_days,
               family_catalog,self_selection_enabled,defer_acquisition,installation_source)
             VALUES (?,?,'','play',0,1,1,0,?) RETURNING id",
        ).bind(title).bind(&package).bind(source).fetch_one(&mut *tx).await.map_err(db_error)?,
        [(id, true, false, current, kind)] if kind == "play" => {
            if app.listing_source.is_some() && current != source {
                return Err((StatusCode::CONFLICT, "Delivery changed. Refresh the listing and check the installation method."));
            }
            sqlx::query(
                "UPDATE tracked_apps SET family_catalog=1,self_selection_enabled=1,defer_acquisition=0 WHERE id=?",
            ).bind(id).execute(&mut *tx).await.map_err(db_error)?;
            *id
        }
        _ => return Err((StatusCode::CONFLICT,
            "Check this app in the library. Its current source or permissions prevent listing.")),
    };
    let needs_check = sqlx::query_scalar::<_,bool>("SELECT installation_source='mdm_server' AND latest_release_id IS NULL AND pending_release_tag IS NULL FROM tracked_apps WHERE id=?")
        .bind(id).fetch_one(&mut *tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    if needs_check { super::tracked_apps::start_check(&state, id); }
    Ok(Redirect::to(&format!("/apps/tracked/{id}")))
}

#[derive(Deserialize)]
pub struct BulkVisibility { action:String, ids:Vec<i64> }

pub async fn bulk_visibility(
    State(state):State<AppState>, axum::Json(form):axum::Json<BulkVisibility>,
) -> Result<StatusCode,StatusCode> {
    let list=match form.action.as_str() {"list"=>true,"hide"=>false,_=>return Err(StatusCode::BAD_REQUEST)};
    if form.ids.is_empty() || form.ids.len()>512 {return Err(StatusCode::BAD_REQUEST)}
    let failure=|_|StatusCode::INTERNAL_SERVER_ERROR;
    let mut tx=state.db.begin_with("BEGIN IMMEDIATE").await.map_err(failure)?;
    let mut checks=Vec::new();
    for id in form.ids {
        let (package,needs_check)=sqlx::query_as::<_,(String,bool)>(
            "UPDATE tracked_apps SET family_catalog=?,self_selection_enabled=?,
             defer_acquisition=CASE WHEN ? THEN 0 ELSE defer_acquisition END
             WHERE id=? AND source_type='play' AND NOT is_launcher AND (enabled OR NOT ?)
             AND (SELECT count(*) FROM tracked_apps t WHERE t.package_name=tracked_apps.package_name)=1
             RETURNING package_name,installation_source='mdm_server' AND latest_release_id IS NULL AND pending_release_tag IS NULL")
            .bind(list).bind(list).bind(list).bind(id).bind(list).fetch_optional(&mut *tx).await.map_err(failure)?
            .ok_or(StatusCode::CONFLICT)?;
        if !valid_bookmark(&package) {return Err(StatusCode::CONFLICT)}
        if list && needs_check {checks.push(id)}
    }
    tx.commit().await.map_err(failure)?;
    for id in checks {super::tracked_apps::start_check(&state,id);}
    Ok(StatusCode::NO_CONTENT)
}

pub async fn unlist(
    State(state): State<AppState>, axum::extract::Path(id): axum::extract::Path<i64>,
) -> Result<Redirect, StatusCode> {
    let result = sqlx::query(
        "UPDATE tracked_apps SET family_catalog=0,self_selection_enabled=0 WHERE id=? AND source_type='play'
         AND NOT is_launcher",
    ).bind(id).execute(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if result.rows_affected() != 1 { return Err(StatusCode::CONFLICT); }
    Ok(Redirect::to(&format!("/apps/tracked/{id}")))
}

pub async fn saved_apps(
    State(state): State<AppState>, Query(shared): Query<SharedListing>,
) -> Result<impl IntoResponse, StatusCode> {
    let apps: Vec<SavedListing> = sqlx::query_as(
        "SELECT s.package_name,COALESCE(t.name,s.title) AS title,t.id AS track,t.play_icon_url AS icon_url, CASE \
         WHEN t.id IS NULL THEN 'Saved only' WHEN NOT t.enabled THEN 'Tracking disabled' \
         WHEN t.installation_source='google_play' THEN 'Google Play' \
         WHEN t.last_check_error IS NOT NULL AND t.last_check_error != '' THEN 'Download check failed' \
         WHEN t.pending_release_tag IS NOT NULL THEN 'Downloaded · pending release' \
         WHEN t.latest_release_tag IS NOT NULL THEN 'Published' ELSE 'No server release' END AS download_status \
         FROM saved_play_apps s LEFT JOIN tracked_apps t ON t.id=(SELECT min(id) FROM tracked_apps WHERE package_name=s.package_name) \
         ORDER BY s.saved_at DESC,s.title,s.package_name",
    ).fetch_all(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut preview_icon = None;
    let mut preview_source = None;
    let preview = if let Some(package) = shared.package {
        if !valid_bookmark(&package) { return Err(StatusCode::BAD_REQUEST); }
        let tracked = sqlx::query_as::<_, (String, Option<String>, String)>(
            "SELECT name,play_icon_url,installation_source FROM tracked_apps WHERE package_name=? ORDER BY id LIMIT 1",
        ).bind(&package).fetch_optional(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let known = tracked.map(|(name, icon, source)| {
            preview_icon = icon;
            preview_source = Some(source);
            name
        }).or_else(|| apps.iter().find(|app| app.package_name == package).map(|app| app.title.clone()))
            .or_else(|| play::parent_picks("", "").into_iter().find(|a| a.package_name == package).map(|a| a.title));
        let title = match known {
            Some(title) => title,
            None => tokio::time::timeout(std::time::Duration::from_secs(4), play::lookup(&state, &package))
                .await.ok().and_then(Result::ok).map(|app| app.title)
                .filter(|s| !s.trim().is_empty()).unwrap_or_else(|| package.clone()),
        };
        Some((package, title.chars().take(120).collect::<String>()))
    } else { None };
    let devices = sqlx::query_as("SELECT d.id,d.name FROM devices d JOIN device_policy p ON p.device_id=d.id ORDER BY d.name")
        .fetch_all(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let store_devices = sqlx::query_as("SELECT id,name FROM store_devices WHERE state!='revoked' ORDER BY name")
        .fetch_all(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let install = match &preview {
        Some((package, title)) => super::app_requests::install_options(&state.db, package, title)
            .await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        None => None,
    };
    SavedAppsTemplate { title: "Saved apps", preview, preview_icon, preview_source, apps, devices, install, store_devices }
        .render().map(Html).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub async fn save_bookmark(
    State(state): State<AppState>, Form(app): Form<AddPlayAppForm>,
) -> Result<Redirect, StatusCode> {
    let title = app.name.trim();
    if !valid_bookmark(&app.package_name) || title.is_empty() || title.chars().count() > 120 {
        return Err(StatusCode::BAD_REQUEST);
    }
    sqlx::query("INSERT INTO saved_play_apps(package_name,title) VALUES (?,?) \
                 ON CONFLICT(package_name) DO UPDATE SET title=excluded.title")
        .bind(app.package_name).bind(title).execute(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Redirect::to("/apps/saved"))
}

#[derive(Deserialize)]
pub struct RemoveBookmark { package_name: String }

/// An Android share queues acquisition, not a device assignment. Keep an existing
/// track's source, signing history, visibility, and permissions intact.
pub async fn receive_share(
    State(state): State<AppState>, Form(app): Form<RemoveBookmark>,
) -> Result<StatusCode, (StatusCode, &'static str)> {
    let package = app.package_name;
    if !valid_bookmark(&package) {
        return Err((StatusCode::BAD_REQUEST, "Not a supported Play listing."));
    }
    if !play::settings(&state).await.signed_in() {
        return Err((StatusCode::CONFLICT, "Connect Google Play in the parent settings first."));
    }
    let id = save_shared_track(&state.db, &package).await?;
    crate::handlers::tracked_apps::start_check(&state, id);
    Ok(StatusCode::ACCEPTED)
}

async fn save_shared_track(db: &sqlx::SqlitePool, package: &str) -> Result<i64, (StatusCode, &'static str)> {
    let db_error = |_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not queue the download.");
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    let existing: Option<(i64, String, String, bool, bool)> = sqlx::query_as(
        "SELECT id,name,source_type,enabled,is_launcher FROM tracked_apps WHERE package_name=? ORDER BY id LIMIT 1",
    ).bind(package).fetch_optional(&mut *tx).await.map_err(db_error)?;
    let (id, title) = match existing {
        Some((id, name, source, true, false)) if source == "play" => (id, name),
        Some(_) => return Err((StatusCode::CONFLICT, "This package already has a different or disabled source.")),
        None => {
            let title = play::parent_picks("", "").into_iter().find(|a| a.package_name == package)
                .map(|a| a.title).unwrap_or_else(|| package.to_owned());
            let id = sqlx::query_scalar("INSERT INTO tracked_apps(name,package_name,github_repo,source_type,hold_days,family_catalog,self_selection_enabled) \
                VALUES (?,?, '','play',0,0,0) RETURNING id")
                .bind(&title).bind(package).fetch_one(&mut *tx).await.map_err(db_error)?;
            (id, title)
        }
    };
    sqlx::query("INSERT INTO saved_play_apps(package_name,title) VALUES (?,?) ON CONFLICT(package_name) DO NOTHING")
        .bind(package).bind(title).execute(&mut *tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    Ok(id)
}

pub async fn remove_bookmark(
    State(state): State<AppState>, Form(app): Form<RemoveBookmark>,
) -> Result<Redirect, StatusCode> {
    sqlx::query("DELETE FROM saved_play_apps WHERE package_name=?").bind(app.package_name)
        .execute(&state.db).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Redirect::to("/apps/saved"))
}

/// Adds a Play app to the catalog and starts its first download in the background - the page it
/// redirects to shows progress via "Last checked" / any error. Pushing it to a device is the
/// usual per-device "Apps" checkbox, which also allows it.
pub async fn add_app(
    State(state): State<AppState>,
    Form(form): Form<AddPlayAppForm>,
) -> impl IntoResponse {
    let Some(package) = play::parse_package(&form.package_name) else {
        return Redirect::to("/apps/play/new").into_response();
    };
    let name = match form.name.trim() {
        "" => package.clone(),
        n => n.to_string(),
    };
    match save_catalog_selection(&state.db, &[(package, name)], None).await {
        Ok(rows) => {
            let (id, created) = rows[0];
            if created {
                crate::handlers::tracked_apps::start_check(&state, id);
            }
            Redirect::to(&format!("/apps/tracked/{id}")).into_response()
        }
        Err(error) => {
            tracing::error!("adding family Play app: {error}");
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save this catalog app.",
            )
                .into_response()
        }
    }
}

pub async fn add_selected(
    State(state): State<AppState>,
    Form(fields): Form<Vec<(String, String)>>,
) -> impl IntoResponse {
    use axum::http::StatusCode;
    let mut target = None;
    let mut apps = Vec::new();
    for (key, value) in fields {
        if key == "device" {
            if value.is_empty() { continue; }
            let Some((kind, key)) = value.split_once(':') else { return StatusCode::BAD_REQUEST.into_response() };
            let Ok(id) = key.parse::<i64>() else { return StatusCode::BAD_REQUEST.into_response() };
            target = Some(match kind {
                "managed" => Destination::Managed(id),
                "store" => Destination::Store(id),
                _ => return StatusCode::BAD_REQUEST.into_response(),
            });
        } else if let Some(package) = key.strip_prefix("app:") {
            if !valid_bookmark(package)
                || value.trim().is_empty() || value.len() > 512 || apps.len() >= 30
            {
                return (StatusCode::BAD_REQUEST, "Invalid app selection").into_response();
            }
            apps.push((package.to_owned(), value.trim().to_owned()));
        }
    }
    if apps.is_empty() {
        return (StatusCode::BAD_REQUEST, "Select at least one app").into_response();
    }
    match save_catalog_selection(&state.db, &apps, target).await {
        Ok(rows) => {
            for (id, created) in rows {
                if created { crate::handlers::tracked_apps::start_check(&state, id); }
            }
            match target {
                Some(Destination::Managed(id)) => {
                    let _ = state.command_notify.send(id);
                    Redirect::to(&format!("/devices/{id}")).into_response()
                }
                Some(Destination::Store(id)) => Redirect::to(&format!("/store/devices/{id}/apps")).into_response(),
                None => Redirect::to("/apps").into_response(),
            }
        }
        Err(error) => {
            tracing::error!(%error, "saving catalog selection");
            (StatusCode::CONFLICT, "Selection could not be applied. Refresh and try again.").into_response()
        }
    }
}

#[derive(Clone, Copy)]
enum Destination { Managed(i64), Store(i64) }

async fn save_catalog_selection(
    db: &sqlx::SqlitePool,
    apps: &[(String, String)],
    device: Option<Destination>,
) -> Result<Vec<(i64, bool)>, sqlx::Error> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let mut rows = Vec::new();
    for (package, name) in apps {
        let (id, created) = add_family_play_app(&mut tx, package, name).await?;
        match device {
            Some(Destination::Managed(device)) =>
                crate::handlers::devices::save_app_selection(&mut tx, device, true, Some(id), package, false).await?,
            Some(Destination::Store(device)) => {
                let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM store_devices WHERE id=? AND state!='revoked')")
                    .bind(device).fetch_one(&mut *tx).await?;
                if !exists { return Err(sqlx::Error::RowNotFound); }
                sqlx::query("INSERT OR IGNORE INTO store_device_apps(device_id, tracked_app_id) VALUES (?,?)")
                    .bind(device).bind(id).execute(&mut *tx).await?;
            }
            None => {}
        }
        rows.push((id, created));
    }
    if let Some(Destination::Managed(id)) = device {
        let update = sqlx::query("UPDATE device_policy SET policy_state='active', policy_revision=policy_revision+1, updated_at=datetime('now') WHERE device_id=?")
            .bind(id).execute(&mut *tx).await?;
        if update.rows_affected() != 1 { return Err(sqlx::Error::RowNotFound); }
    }
    tx.commit().await?;
    Ok(rows)
}

async fn add_family_play_app(
    tx: &mut sqlx::SqliteConnection,
    package: &str,
    name: &str,
) -> Result<(i64, bool), sqlx::Error> {
    // Serialize with request approvals so a simultaneous phone-only approval cannot
    // create another track with the same identity and conflicting catalog visibility.
    if let Some((id, family)) = sqlx::query_as::<_, (i64, bool)>(
        "SELECT id, family_catalog FROM tracked_apps WHERE package_name = ? ORDER BY id LIMIT 1",
    )
    .bind(package)
    .fetch_optional(&mut *tx)
    .await?
    {
        if !family {
            sqlx::query("UPDATE tracked_apps SET family_catalog = 1 WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        // An explicit server download supersedes a previous listing-only share.
        let resumed = sqlx::query("UPDATE tracked_apps SET defer_acquisition=0 WHERE id=? AND enabled AND defer_acquisition=1")
            .bind(id).execute(&mut *tx).await?;
        return Ok((id, resumed.rows_affected() == 1));
    }
    let id = sqlx::query_scalar(
        "INSERT INTO tracked_apps (name, package_name, source_type, github_repo, hold_days) \
         VALUES (?, ?, 'play', '', 0) RETURNING id",
    )
    .bind(name)
    .bind(package)
    .fetch_one(&mut *tx)
    .await?;
    Ok((id, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn repeated_phone_shares_prepare_one_private_track_without_assignments() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let pkg = "org.khanacademy.android";
        let id = save_shared_track(&db, pkg).await.unwrap();
        assert_eq!(save_shared_track(&db, pkg).await.unwrap(), id);
        let flags: (i64, i64, i64) = sqlx::query_as("SELECT enabled,family_catalog,self_selection_enabled FROM tracked_apps WHERE id=? AND source_type='play'")
            .bind(id).fetch_one(&db).await.unwrap();
        assert_eq!(flags, (1, 0, 0));
        for (table, expected) in [("saved_play_apps", 1), ("store_device_apps", 0), ("device_tracked_apps", 0)] {
            assert_eq!(sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}")).fetch_one(&db).await.unwrap(), expected);
        }
        sqlx::query("UPDATE tracked_apps SET enabled=0 WHERE id=?").bind(id).execute(&db).await.unwrap();
        assert_eq!(save_shared_track(&db, pkg).await.unwrap_err().0, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn browse_selection_is_atomic_and_scoped_to_the_chosen_destination() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet')").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_policy(device_id) VALUES(1)").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO store_devices(id,name) VALUES(1,'TV')").execute(&db).await.unwrap();
        let picks = [("com.test.one".into(), "One".into()), ("com.test.two".into(), "Two".into())];
        assert!(save_catalog_selection(&db, &picks, Some(Destination::Store(99))).await.is_err());
        let count = |sql: &'static str| sqlx::query_scalar::<_, i64>(sql).fetch_one(&db);
        assert_eq!(count("SELECT count(*) FROM tracked_apps WHERE package_name LIKE 'com.test.%'").await.unwrap(), 0);
        save_catalog_selection(&db, &picks, Some(Destination::Store(1))).await.unwrap();
        assert_eq!(count("SELECT count(*) FROM store_device_apps").await.unwrap(), 2);
        assert_eq!(count("SELECT count(*) FROM device_tracked_apps").await.unwrap(), 0);
        save_catalog_selection(&db, &picks, Some(Destination::Managed(1))).await.unwrap();
        let retried = save_catalog_selection(&db, &picks, Some(Destination::Managed(1))).await.unwrap();
        assert!(retried.iter().all(|(_, created)| !created));
        assert_eq!(count("SELECT count(*) FROM device_tracked_apps").await.unwrap(), 2);
        assert_eq!(count("SELECT count(*) FROM tracked_apps WHERE self_selection_enabled").await.unwrap(), 0);
    }
}
