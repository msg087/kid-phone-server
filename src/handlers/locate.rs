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

    Html(
        LocateTemplate {
            title: "Find My Device".to_string(),
            devices,
            selected,
            selected_id,
            commands,
            wipe_error,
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
    if command == "ring" {
        sqlx::query("UPDATE device_commands SET state = 'superseded', outcome_detail = 'superseded by newer ring' WHERE device_id = ? AND command = 'ring' AND state IN ('pending', 'delivered', 'accepted')")
            .bind(device_id).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO device_commands(device_id, command, command_uuid, enrollment_generation, expires_at, state) SELECT ?, ?, lower(hex(randomblob(16))), enrollment_generation, datetime('now', '+10 minutes'), 'pending' FROM devices WHERE id = ?")
        .bind(device_id).bind(command).bind(device_id).execute(&mut *tx).await?;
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
        tracing::error!(device_id, command, "could not persist command: {error}");
        return Err((
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Command was not queued",
        )
            .into_response());
    }
    Ok(())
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

/// Gated the same way backup restore/delete already are in this project
/// (`templates/backups.html`) - the admin must type the device's exact name
/// before this actually queues anything. Wipe is irreversible and the device
/// can never acknowledge it (it's gone), so this confirmation is the only
/// safety net there is.
pub async fn wipe(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(_admin)): Extension<CurrentAdmin>,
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

    // No caller-controlled "fresh" boolean is accepted. The authentication
    // boundary for a fresh destructive-action proof belongs to integration.
    render_locate_page(
        &state,
        Some(id),
        Some("Wipe was not queued: fresh parent proof is not wired yet.".to_string()),
    )
    .await
    .into_response()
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
