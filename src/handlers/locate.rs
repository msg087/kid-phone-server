//! Find My Device admin UI: a device picker + map (see `templates/device_locate.html`,
//! Leaflet against public OSM tiles) plus Ring/Lock/Wipe. Commands are queued
//! into `device_commands` and picked up by the device on its next regular
//! policy fetch (see `handlers::device_api::policy`) - no push mechanism,
//! same 2-minute-polling tradeoff as the rest of this project.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Json, Redirect};
use axum::{Extension, Form};
use std::collections::HashMap;
use std::time::Duration;

use crate::AppState;
use crate::models::{Device, DeviceCommand, DeviceLocation};
use crate::security::{self, CurrentAdmin};

#[derive(Template)]
#[template(path = "device_locate.html")]
struct LocateTemplate {
    title: String,
    devices: Vec<Device>,
    selected: Option<Device>,
    /// Same id as `selected.id`, but as a plain `i64` (0 = none selected) so
    /// the dropdown's `<option>` loop can compare without nested `if let`.
    selected_id: i64,
    commands: Vec<DeviceCommand>,
    wipe_error: Option<String>,
    wipe_generation: Option<String>,
}

async fn render_locate_page(
    state: &AppState,
    selected_id: Option<i64>,
    wipe_error: Option<String>,
) -> Html<String> {
    let devices = sqlx::query_as::<_, Device>("SELECT * FROM devices ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let selected = selected_id.and_then(|id| devices.iter().find(|d| d.id == id).cloned());

    let commands = if let Some(ref dev) = selected {
        sqlx::query_as::<_, DeviceCommand>(
            "SELECT * FROM device_commands WHERE device_id = ? \
             ORDER BY requested_at DESC LIMIT 20",
        )
        .bind(dev.id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let selected_id = selected.as_ref().map(|d| d.id).unwrap_or(0);
    let wipe_generation = sqlx::query_scalar::<_, String>(
        "SELECT d.enrollment_generation FROM devices d JOIN device_capabilities c ON c.device_id=d.id WHERE d.id=? AND d.enrollment_generation!='' AND c.online_wipe_v1=1",
    ).bind(selected_id).fetch_optional(&state.db).await.ok().flatten();

    Html(
        LocateTemplate {
            title: "Find My Device".to_string(),
            devices,
            selected,
            selected_id,
            commands,
            wipe_error,
            wipe_generation,
        }
        .render()
        .unwrap(),
    )
}

pub async fn show_locate(
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let selected_id = params.get("device").and_then(|s| s.parse::<i64>().ok());
    render_locate_page(&state, selected_id, None).await
}

pub async fn locations_json(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let locations = sqlx::query_as::<_, DeviceLocation>(
        "SELECT * FROM device_locations WHERE device_id = ? ORDER BY captured_at ASC",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    Json(locations)
}

/// Queues one durable command. Only a newer ring supersedes an older ring;
/// independent work (lock/stop-ring/etc.) is never deleted. Wipe is intentionally
/// rejected here until integration supplies fresh parent-auth proof.
async fn queue_command(state: &AppState, device_id: i64, command: &str) -> Result<(), sqlx::Error> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
    if command.starts_with("volume:") {
        sqlx::query("UPDATE device_commands SET state='superseded' WHERE device_id=? AND command LIKE 'volume:%' AND state IN ('pending','delivered')")
            .bind(device_id).execute(&mut *tx).await?;
    }
    if command == "ring" {
        sqlx::query("UPDATE device_commands SET state = 'superseded', outcome_detail = 'superseded by newer ring' WHERE device_id = ? AND command = 'ring' AND state IN ('pending', 'delivered', 'accepted')")
            .bind(device_id).execute(&mut *tx).await?;
    }
    let inserted = sqlx::query("INSERT INTO device_commands(device_id, command, command_uuid, enrollment_generation, expires_at, state) SELECT ?, ?, lower(hex(randomblob(16))), enrollment_generation, datetime('now', '+10 minutes'), 'pending' FROM devices WHERE id = ?")
        .bind(device_id).bind(command).bind(device_id).execute(&mut *tx).await?;
    if inserted.rows_affected() == 0 {
        return Err(sqlx::Error::RowNotFound);
    }
    tx.commit().await?;
    let _ = state.command_notify.send(device_id);
    Ok(())
}

async fn queue_safe_command(
    state: &AppState,
    device_id: i64,
    command: &str,
) -> Result<(), axum::response::Response> {
    if let Err(error) = queue_command(state, device_id, command).await {
        if matches!(error, sqlx::Error::RowNotFound) {
            return Err(axum::http::StatusCode::NOT_FOUND.into_response());
        }
        tracing::error!(device_id, command, "could not persist command: {error}");
        return Err((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Command was not queued",
        )
            .into_response());
    }
    Ok(())
}

#[derive(serde::Deserialize)]
pub struct VolumeLevel {
    percent: u8,
}

pub async fn set_volume(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(level): Form<VolumeLevel>,
) -> axum::response::Response {
    if level.percent > 100 {
        return axum::http::StatusCode::BAD_REQUEST.into_response();
    }
    if let Err(response) =
        queue_safe_command(&state, id, &format!("volume:{}", level.percent)).await
    {
        return response;
    }
    Redirect::to(&format!("/devices/{id}#volume")).into_response()
}

#[derive(serde::Deserialize)]
pub struct VolumeLimits {
    speaker_max: u8,
    wired_max: u8,
    bluetooth_max: u8,
}

pub async fn volume_limits(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(limits): Form<VolumeLimits>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    if [limits.speaker_max, limits.wired_max, limits.bluetooth_max]
        .into_iter()
        .any(|v| v > 100)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    match sqlx::query("UPDATE device_policy SET speaker_max=?,wired_max=?,bluetooth_max=?,policy_revision=policy_revision+1,updated_at=datetime('now') WHERE device_id=?")
        .bind(limits.speaker_max).bind(limits.wired_max).bind(limits.bluetooth_max).bind(id).execute(&state.db).await {
        Ok(r) if r.rows_affected() == 1 => {
            let _ = state.command_notify.send(id);
            Redirect::to(&format!("/devices/{id}#volume")).into_response()
        }
        Ok(_) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn ring(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    if let Err(response) = queue_safe_command(&state, id, "ring").await {
        return response;
    }
    security::record_security_event(
        &state.db,
        "device_command_queued",
        Some(&admin.username),
        None,
        Some("ring"),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}")).into_response()
}

pub async fn stop_ring(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    if let Err(response) = queue_safe_command(&state, id, "stop_ring").await {
        return response;
    }
    security::record_security_event(
        &state.db,
        "device_command_queued",
        Some(&admin.username),
        None,
        Some("stop_ring"),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}")).into_response()
}

pub async fn lock(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    if let Err(response) = queue_safe_command(&state, id, "lock").await {
        return response;
    }
    security::record_security_event(
        &state.db,
        "device_command_queued",
        Some(&admin.username),
        None,
        Some("lock"),
    )
    .await;
    Redirect::to(&format!("/devices/locate?device={id}")).into_response()
}

/// Bind fresh password + TOTP proof to the named enrollment and consume the TOTP
/// step in the same transaction that creates the short-lived authorization.
pub async fn wipe(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    Form(form): Form<HashMap<String, String>>,
) -> impl IntoResponse {
    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some(device) = device else {
        return Redirect::to("/devices/locate").into_response();
    };

    let confirm = form.get("confirm_name").map(|s| s.trim()).unwrap_or("");
    if confirm != device.name {
        return render_locate_page(
            &state,
            Some(id),
            Some("That didn't match the device name - nothing was wiped.".to_string()),
        )
        .await
        .into_response();
    }

    let Some(secret) = admin.totp_secret.as_deref().filter(|_| admin.totp_enabled) else {
        return axum::http::StatusCode::FORBIDDEN.into_response();
    };
    if security::is_account_locked(&state.db, admin.id).await {
        return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let now = chrono::Utc::now().timestamp();
    let code = security::totp_for_secret(secret, &admin.username).generate(now as u64);
    let password_ok = form
        .get("password")
        .is_some_and(|p| security::verify_password(p, &admin.password_hash));
    if !password_ok || form.get("code").map(|s| s.trim()) != Some(code.as_str()) {
        security::record_failed_login(&state.db, admin.id).await;
        return render_locate_page(
            &state,
            Some(id),
            Some("Password or authenticator code was incorrect. Nothing was queued.".into()),
        )
        .await
        .into_response();
    }
    let generation = form.get("generation").map(String::as_str).unwrap_or("");
    let result: Result<bool, sqlx::Error> = async {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let step = now / 30;
        let proof = sqlx::query("UPDATE admin_users SET last_totp_step=? WHERE id=? AND auth_version=? AND totp_enabled=1 AND password_hash=? AND totp_secret=? AND (locked_until IS NULL OR locked_until<=datetime('now')) AND (last_totp_step IS NULL OR last_totp_step<?) AND unixepoch()/30=?")
            .bind(step).bind(admin.id).bind(admin.auth_version).bind(&admin.password_hash).bind(secret).bind(step).bind(step).execute(&mut *tx).await?;
        if proof.rows_affected()!=1 { return Ok(false); }
        let queued = sqlx::query("INSERT INTO device_commands(device_id,command,command_uuid,enrollment_generation,expires_at,state,wipe_admin_id) SELECT d.id,'wipe',lower(hex(randomblob(16))),d.enrollment_generation,datetime('now','+2 minutes'),'pending',? FROM devices d JOIN device_capabilities c ON c.device_id=d.id WHERE d.id=? AND d.name=? AND d.enrollment_generation=? AND d.enrollment_generation!='' AND c.online_wipe_v1=1")
            .bind(admin.id).bind(id).bind(confirm).bind(generation).execute(&mut *tx).await?;
        if queued.rows_affected()!=1 {return Ok(false);}
        tx.commit().await?;
        Ok(true)
    }.await;
    match result {
        Ok(true) => {
            let _ = state.command_notify.send(id);
            Redirect::to(&format!("/devices/locate?device={id}")).into_response()
        }
        Ok(false) => render_locate_page(&state, Some(id), Some("Nothing queued. Refresh the device page and enter a new, unused authenticator code.".into())).await.into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Redeeming the authorization is single-use. A lost response must not trigger an offline retry.
pub async fn claim_wipe(
    State(state): State<AppState>,
    Extension(security::AuthedDevice(device)): Extension<security::AuthedDevice>,
    Path(uuid): Path<String>,
    Json(generation): Json<String>,
) -> impl IntoResponse {
    let result = sqlx::query_scalar::<_, i64>("UPDATE device_commands SET state='accepted', accepted_at=datetime('now'), delivered_at=datetime('now') WHERE command_uuid=? AND device_id=? AND command='wipe' AND wipe_admin_id IS NOT NULL AND state='pending' AND enrollment_generation=? AND enrollment_generation=(SELECT enrollment_generation FROM devices WHERE id=? AND token_hash=?) AND expires_at>datetime('now') RETURNING unixepoch(expires_at)-unixepoch()")
        .bind(uuid).bind(device.id).bind(generation).bind(device.id).bind(device.token_hash).fetch_optional(&state.db).await;
    match result {
        Ok(Some(seconds)) => Json(seconds).into_response(),
        Ok(None) => axum::http::StatusCode::FORBIDDEN.into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Keeps the location trail bounded - same shape as the other scheduled
/// background loops in this project (`handlers::backups::run_scheduled_backups`,
/// `handlers::tracked_apps::run_scheduled_tracked_app_sync`).
pub async fn run_location_pruning(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(60 * 60 * 24));
    loop {
        interval.tick().await;
        sqlx::query("DELETE FROM device_locations WHERE received_at < datetime('now', '-30 days')")
            .execute(&state.db)
            .await
            .ok();
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn volume_limits_and_commands_are_independent_and_per_device() {
        use super::*;
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO devices(id,name,enrollment_generation) VALUES (1,'A','a'),(2,'B','b')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO device_policy(device_id) VALUES (1),(2)")
            .execute(&db)
            .await
            .unwrap();
        let state = AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: "https://example.test".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            command_notify: tokio::sync::broadcast::channel(1).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
        };
        for (max, expected) in [(101, 400), (70, 303)] {
            let limits = VolumeLimits {
                speaker_max: max,
                wired_max: 20,
                bluetooth_max: 0,
            };
            assert_eq!(
                volume_limits(State(state.clone()), Path(1), Form(limits))
                    .await
                    .status()
                    .as_u16(),
                expected
            );
        }
        let limits: Vec<(i64, i64, i64)> = sqlx::query_as(
            "SELECT speaker_max,wired_max,bluetooth_max FROM device_policy ORDER BY device_id",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(limits, vec![(70, 20, 0), (100, 100, 100)]);
        for (device, cmd) in [
            (1, "volume:90"),
            (2, "volume:50"),
            (1, "lock"),
            (1, "volume:30"),
        ] {
            queue_command(&state, device, cmd).await.unwrap();
        }
        let active: Vec<(String,String)> = sqlx::query_as("SELECT enrollment_generation,command FROM device_commands WHERE state='pending' ORDER BY id")
            .fetch_all(&db).await.unwrap();
        assert_eq!(
            active,
            vec![
                ("b".into(), "volume:50".into()),
                ("a".into(), "lock".into()),
                ("a".into(), "volume:30".into())
            ]
        );
    }

    #[tokio::test]
    async fn wipe_needs_both_factors_and_a_single_live_enrollment_claim() {
        use super::*;
        use crate::models::AdminUser;
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let secret = security::generate_totp_secret_base32();
        sqlx::query("INSERT INTO admin_users(username,password_hash,totp_enabled,totp_secret) VALUES('parent',?,1,?)")
            .bind(security::hash_password("fixture password")).bind(&secret).execute(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(name,token_hash,enrollment_generation) VALUES('tablet','fixture','gen')")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_capabilities(device_id,online_wipe_v1) VALUES(1,1)")
            .execute(&db)
            .await
            .unwrap();
        let state = AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: "https://example.test".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            command_notify: tokio::sync::broadcast::channel(1).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
        };
        let admin: AdminUser = sqlx::query_as("SELECT * FROM admin_users")
            .fetch_one(&db)
            .await
            .unwrap();
        let code = security::totp_for_secret(&secret, "parent")
            .generate_current()
            .unwrap();
        for (password, otp, expected_count) in [
            ("wrong", &code[..], 0),
            ("fixture password", "invalid", 0),
            ("fixture password", &code[..], 1),
            ("fixture password", &code[..], 1),
        ] {
            let form = HashMap::from([
                ("password".into(), password.into()),
                ("code".into(), otp.into()),
                ("generation".into(), "gen".into()),
                ("confirm_name".into(), "tablet".into()),
            ]);
            let _ = wipe(
                State(state.clone()),
                Path(1),
                Extension(CurrentAdmin(admin.clone())),
                Form(form),
            )
            .await;
            let n: i64 = sqlx::query_scalar("SELECT count(*) FROM device_commands")
                .fetch_one(&db)
                .await
                .unwrap();
            assert_eq!(n, expected_count);
        }
        let device: Device = sqlx::query_as("SELECT * FROM devices")
            .fetch_one(&db)
            .await
            .unwrap();
        let uuid: String = sqlx::query_scalar("SELECT command_uuid FROM device_commands")
            .fetch_one(&db)
            .await
            .unwrap();
        for (generation, status) in [("old", 403), ("gen", 200), ("gen", 403)] {
            let res = claim_wipe(
                State(state.clone()),
                Extension(security::AuthedDevice(device.clone())),
                Path(uuid.clone()),
                Json(generation.into()),
            )
            .await
            .into_response();
            assert_eq!(res.status().as_u16(), status);
        }
    }
    use super::queue_command;

    #[tokio::test]
    async fn newer_ring_does_not_erase_lock_work() {
        let db = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO devices(name, enrollment_generation) VALUES ('fixture', 'enroll-a')",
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
        queue_command(&state, 1, "lock").await.unwrap();
        queue_command(&state, 1, "ring").await.unwrap();
        queue_command(&state, 1, "ring").await.unwrap();

        let rows: Vec<(String, String, Option<String>)> =
            sqlx::query_as("SELECT command, state, command_uuid FROM device_commands ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(rows[0].0, "lock");
        assert_eq!(rows[0].1, "pending");
        assert_eq!(rows[1].1, "superseded");
        assert_eq!(rows[2].1, "pending");
        assert!(rows.iter().all(|(_, _, uuid)| uuid.is_some()));
    }
}
