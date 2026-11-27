//! Admin UI for Android runtime-permission policy.
//!
//! Missing override rows intentionally mean "inherit"; the device API resolves
//! the ordered device-default, catalog, then device/app policy.

use std::collections::HashMap;

use crate::AppState;
use crate::models::{Device, PermissionResultReport, TrackedApp};
use crate::permissions::RUNTIME_PERMISSIONS;
use askama::Template;
use axum::Form;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Redirect};
use serde::Deserialize;

const INHERIT: &str = "inherit";
const DEFAULT: &str = "default";
const GRANTED: &str = "granted";
const DENIED: &str = "denied";

#[derive(Template)]
#[template(path = "device_permissions.html")]
struct DevicePermissionsTemplate {
    title: String,
    device: Device,
    default_state: String,
    camera_disabled: bool,
    microphone_disabled: bool,
    named_defaults: Vec<PermissionChoice>,
    apps: Vec<DeviceAppPermissions>,
    results: Vec<ResultLine>,
    results_reported_at: Option<String>,
    results_may_be_truncated: bool,
}

#[derive(Template)]
#[template(path = "tracked_app_permissions.html")]
struct TrackedAppPermissionsTemplate {
    title: String,
    app: TrackedApp,
    permissions: Vec<AppPermission>,
}

struct PermissionChoice {
    permission: String,
    state: String,
}

struct DeviceAppPermissions {
    id: i64,
    name: String,
    permissions: Vec<AppPermission>,
}

struct AppPermission {
    permission: String,
    runtime_supported: bool,
    information_label: String,
    global_state: String,
    device_state: String,
}

struct ResultLine {
    subject: String,
    desired_state: String,
    outcome: String,
    detail: String,
    refused: bool,
    pending: bool,
    hardware_global: bool,
}

#[derive(Deserialize)]
pub struct DeviceSettingsForm {
    default_state: String,
    #[serde(default)]
    camera_disabled: bool,
    #[serde(default)]
    microphone_disabled: bool,
}

#[derive(Deserialize)]
pub struct PermissionStateForm {
    permission: String,
    state: String,
}

#[derive(Deserialize)]
pub struct DeviceAppPermissionForm {
    tracked_app_id: i64,
    permission: String,
    state: String,
}

fn valid_policy_state(value: &str, allow_inherit: bool) -> bool {
    matches!(value, DEFAULT | GRANTED | DENIED) || (allow_inherit && value == INHERIT)
}

fn runtime_permission(permission: &str) -> bool {
    RUNTIME_PERMISSIONS.contains(&permission)
}

/// Classifies declarations we recognize without ever inferring manageability
/// for an arbitrary app-defined permission. The launcher only receives
/// controls for `RUNTIME_PERMISSIONS`; every other category is display-only.
fn informational_label(permission: &str) -> String {
    let label = match permission {
        "android.permission.INTERNET"
        | "android.permission.ACCESS_NETWORK_STATE"
        | "android.permission.ACCESS_WIFI_STATE"
        | "android.permission.CHANGE_WIFI_STATE"
        | "android.permission.VIBRATE"
        | "android.permission.WAKE_LOCK"
        | "android.permission.FOREGROUND_SERVICE"
        | "android.permission.FOREGROUND_SERVICE_DATA_SYNC"
        | "android.permission.FOREGROUND_SERVICE_LOCATION"
        | "android.permission.RECEIVE_BOOT_COMPLETED" => {
            "Known normal permission — informational; Android grants this at install."
        }
        "com.google.android.gms.permission.AD_ID" => {
            "Advertising ID — informational; not an Android runtime permission."
        }
        "android.permission.SYSTEM_ALERT_WINDOW"
        | "android.permission.MANAGE_EXTERNAL_STORAGE"
        | "android.permission.REQUEST_INSTALL_PACKAGES"
        | "android.permission.PACKAGE_USAGE_STATS"
        | "android.permission.SCHEDULE_EXACT_ALARM"
        | "android.permission.WRITE_SETTINGS"
        | "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" => {
            "Special access — informational; Android manages this outside the runtime-permission policy."
        }
        "android.permission.READ_EXTERNAL_STORAGE"
        | "android.permission.WRITE_EXTERNAL_STORAGE"
        | "android.permission.READ_MEDIA_VISUAL_USER_SELECTED" => {
            "Legacy/media compatibility permission — informational; no policy control is guessed."
        }
        "android.permission.BIND_ACCESSIBILITY_SERVICE"
        | "android.permission.BIND_DEVICE_ADMIN"
        | "android.permission.MANAGE_USERS"
        | "android.permission.INTERACT_ACROSS_USERS"
        | "android.permission.DUMP"
        | "android.permission.INSTALL_PACKAGES"
        | "android.permission.DELETE_PACKAGES"
        | "android.permission.MANAGE_DEVICE_ADMINS" => {
            "Signature/privileged permission — informational; ordinary apps cannot be granted this by the launcher."
        }
        _ => "Unknown or app-defined permission — informational; manageability is not assumed.",
    };
    label.to_string()
}

fn declared_permissions(app: &TrackedApp) -> Vec<String> {
    let mut permissions = app
        .latest_apk()
        .map(|apk| apk.permissions)
        .unwrap_or_default();
    permissions.sort();
    permissions.dedup();
    permissions
}

async fn fetch_device(state: &AppState, id: i64) -> Result<Option<Device>, sqlx::Error> {
    sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
}

fn nudge_device(state: &AppState, device_id: i64) {
    let _ = state.command_notify.send(device_id);
}

pub async fn show_device_permissions(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let device = match fetch_device(&state, id).await {
        Ok(Some(device)) => device,
        Ok(None) => {
            return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response();
        }
        Err(error) => {
            tracing::error!("loading permission device {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load device permissions",
            )
                .into_response();
        }
    };

    let settings: Option<(String, bool, bool)> = sqlx::query_as(
        "SELECT default_state, camera_disabled, microphone_disabled \
         FROM device_permission_settings WHERE device_id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let (default_state, camera_disabled, microphone_disabled) =
        settings.unwrap_or_else(|| (DEFAULT.to_string(), false, false));

    let named: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT permission, state FROM device_permission_defaults WHERE device_id = ?",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();
    let named_defaults = RUNTIME_PERMISSIONS
        .iter()
        .map(|permission| PermissionChoice {
            permission: (*permission).to_string(),
            state: named
                .get(*permission)
                .cloned()
                .unwrap_or_else(|| INHERIT.to_string()),
        })
        .collect();

    let apps = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    let global: HashMap<(i64, String), String> = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT tracked_app_id, permission, state FROM app_permission_overrides",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(app, permission, state)| ((app, permission), state))
    .collect();
    let per_device: HashMap<(i64, String), String> = sqlx::query_as::<_, (i64, String, String)>(
        "SELECT tracked_app_id, permission, state FROM device_app_permission_overrides \
             WHERE device_id = ?",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .map(|(app, permission, state)| ((app, permission), state))
    .collect();
    let apps = apps
        .into_iter()
        .map(|app| {
            let permissions = declared_permissions(&app)
                .into_iter()
                .map(|permission| AppPermission {
                    runtime_supported: runtime_permission(&permission),
                    information_label: informational_label(&permission),
                    global_state: global
                        .get(&(app.id, permission.clone()))
                        .cloned()
                        .unwrap_or_else(|| INHERIT.to_string()),
                    device_state: per_device
                        .get(&(app.id, permission.clone()))
                        .cloned()
                        .unwrap_or_else(|| INHERIT.to_string()),
                    permission,
                })
                .collect();
            DeviceAppPermissions {
                id: app.id,
                name: app.name,
                permissions,
            }
        })
        .collect();

    let result: Option<(String, String)> = sqlx::query_as(
        "SELECT results_json, reported_at FROM device_permission_results WHERE device_id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let (results, results_reported_at) = result
        .map(|(json, reported_at)| (result_lines(&json), Some(reported_at)))
        .unwrap_or_default();
    // The device API caps a snapshot at 200 entries and signals truncation to
    // the caller. The persisted snapshot has no separate marker, so exactly
    // 200 entries are honestly labelled as potentially incomplete.
    let results_may_be_truncated = results.len() >= 200;

    Html(
        DevicePermissionsTemplate {
            title: format!("Permissions · {}", device.name),
            device,
            default_state,
            camera_disabled,
            microphone_disabled,
            named_defaults,
            apps,
            results,
            results_reported_at,
            results_may_be_truncated,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

pub async fn save_device_settings(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<DeviceSettingsForm>,
) -> axum::response::Response {
    if !valid_policy_state(&form.default_state, false) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Invalid permission state",
        )
            .into_response();
    }
    match fetch_device(&state, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response(),
        Err(error) => {
            tracing::error!("checking permission device {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save permissions",
            )
                .into_response();
        }
    }
    if let Err(error) = sqlx::query(
        "INSERT INTO device_permission_settings \
         (device_id, default_state, camera_disabled, microphone_disabled) VALUES (?, ?, ?, ?) \
         ON CONFLICT(device_id) DO UPDATE SET default_state = excluded.default_state, \
         camera_disabled = excluded.camera_disabled, microphone_disabled = excluded.microphone_disabled",
    )
    .bind(id)
    .bind(&form.default_state)
    .bind(form.camera_disabled)
    .bind(form.microphone_disabled)
    .execute(&state.db)
    .await
    {
        tracing::error!("saving permission settings for device {id}: {error}");
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Could not save permissions")
            .into_response();
    }
    nudge_device(&state, id);
    Redirect::to(&format!("/devices/{id}/permissions")).into_response()
}

pub async fn save_named_default(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<PermissionStateForm>,
) -> axum::response::Response {
    if !runtime_permission(&form.permission) || !valid_policy_state(&form.state, true) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Invalid permission override",
        )
            .into_response();
    }
    match fetch_device(&state, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response(),
        Err(error) => {
            tracing::error!("checking permission device {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save permissions",
            )
                .into_response();
        }
    }
    let write = if form.state == INHERIT {
        sqlx::query("DELETE FROM device_permission_defaults WHERE device_id = ? AND permission = ?")
            .bind(id)
            .bind(&form.permission)
            .execute(&state.db)
            .await
    } else {
        sqlx::query(
                "INSERT INTO device_permission_defaults (device_id, permission, state) VALUES (?, ?, ?) \
                 ON CONFLICT(device_id, permission) DO UPDATE SET state = excluded.state",
            )
            .bind(id)
            .bind(&form.permission)
            .bind(&form.state)
            .execute(&state.db)
            .await
    };
    if let Err(error) = write {
        tracing::error!("saving named permission default for device {id}: {error}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save permissions",
        )
            .into_response();
    }
    nudge_device(&state, id);
    Redirect::to(&format!("/devices/{id}/permissions")).into_response()
}

pub async fn save_device_app_override(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<DeviceAppPermissionForm>,
) -> axum::response::Response {
    if !runtime_permission(&form.permission) || !valid_policy_state(&form.state, true) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Invalid permission override",
        )
            .into_response();
    }
    let app = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps WHERE id = ?")
        .bind(form.tracked_app_id)
        .fetch_optional(&state.db)
        .await;
    let app = match app {
        Ok(Some(app)) => app,
        Ok(None) => return (axum::http::StatusCode::NOT_FOUND, "App not found").into_response(),
        Err(error) => {
            tracing::error!("checking permission app {}: {error}", form.tracked_app_id);
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save permissions",
            )
                .into_response();
        }
    };
    if !declared_permissions(&app).contains(&form.permission) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Permission is not declared by this app",
        )
            .into_response();
    }
    match fetch_device(&state, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response(),
        Err(error) => {
            tracing::error!("checking permission device {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save permissions",
            )
                .into_response();
        }
    }
    let write = if form.state == INHERIT {
        sqlx::query(
            "DELETE FROM device_app_permission_overrides \
                 WHERE device_id = ? AND tracked_app_id = ? AND permission = ?",
        )
        .bind(id)
        .bind(form.tracked_app_id)
        .bind(&form.permission)
        .execute(&state.db)
        .await
    } else {
        sqlx::query(
                "INSERT INTO device_app_permission_overrides \
                 (device_id, tracked_app_id, permission, state) VALUES (?, ?, ?, ?) \
                 ON CONFLICT(device_id, tracked_app_id, permission) DO UPDATE SET state = excluded.state",
            )
            .bind(id)
            .bind(form.tracked_app_id)
            .bind(&form.permission)
            .bind(&form.state)
            .execute(&state.db)
            .await
    };
    if let Err(error) = write {
        tracing::error!("saving device app permission for device {id}: {error}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save permissions",
        )
            .into_response();
    }
    nudge_device(&state, id);
    Redirect::to(&format!("/devices/{id}/permissions")).into_response()
}

pub async fn show_tracked_app_permissions(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let app = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some(app) = app else {
        return (axum::http::StatusCode::NOT_FOUND, "App not found").into_response();
    };
    let overrides: HashMap<String, String> = sqlx::query_as::<_, (String, String)>(
        "SELECT permission, state FROM app_permission_overrides WHERE tracked_app_id = ?",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();
    let permissions = declared_permissions(&app)
        .into_iter()
        .map(|permission| AppPermission {
            runtime_supported: runtime_permission(&permission),
            information_label: informational_label(&permission),
            global_state: overrides
                .get(&permission)
                .cloned()
                .unwrap_or_else(|| INHERIT.to_string()),
            device_state: INHERIT.to_string(),
            permission,
        })
        .collect();
    Html(
        TrackedAppPermissionsTemplate {
            title: format!("Permissions · {}", app.name),
            app,
            permissions,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

pub async fn save_tracked_app_override(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<PermissionStateForm>,
) -> axum::response::Response {
    if !runtime_permission(&form.permission) || !valid_policy_state(&form.state, true) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Invalid permission override",
        )
            .into_response();
    }
    let app = match sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(app)) => app,
        Ok(None) => return (axum::http::StatusCode::NOT_FOUND, "App not found").into_response(),
        Err(error) => {
            tracing::error!("checking permission app {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save permissions",
            )
                .into_response();
        }
    };
    if !declared_permissions(&app).contains(&form.permission) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Permission is not declared by this app",
        )
            .into_response();
    }
    let write = if form.state == INHERIT {
        sqlx::query(
            "DELETE FROM app_permission_overrides WHERE tracked_app_id = ? AND permission = ?",
        )
        .bind(id)
        .bind(&form.permission)
        .execute(&state.db)
        .await
    } else {
        sqlx::query(
                    "INSERT INTO app_permission_overrides (tracked_app_id, permission, state) VALUES (?, ?, ?) \
                     ON CONFLICT(tracked_app_id, permission) DO UPDATE SET state = excluded.state",
                )
                .bind(id)
                .bind(&form.permission)
                .bind(&form.state)
            .execute(&state.db)
            .await
    };
    if let Err(error) = write {
        tracing::error!("saving catalog permission for app {id}: {error}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save permissions",
        )
            .into_response();
    }
    let device_ids = match sqlx::query_scalar::<_, i64>(
        "SELECT device_id FROM device_tracked_apps WHERE tracked_app_id = ?",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    {
        Ok(ids) => ids,
        Err(error) => {
            tracing::error!("loading devices for catalog permission app {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not sync permissions",
            )
                .into_response();
        }
    };
    for device_id in device_ids {
        nudge_device(&state, device_id);
    }
    Redirect::to(&format!("/apps/tracked/{id}/permissions")).into_response()
}

fn result_lines(json: &str) -> Vec<ResultLine> {
    let Ok(reports) = serde_json::from_str::<Vec<PermissionResultReport>>(json) else {
        return vec![ResultLine {
            subject: "Device report".to_string(),
            desired_state: "Unknown".to_string(),
            outcome: "Unsupported report".to_string(),
            detail: "The device sent an unreadable permission result.".to_string(),
            refused: false,
            pending: true,
            hardware_global: false,
        }];
    };
    reports
        .into_iter()
        .map(|report| {
            let outcome_lower = report.outcome.to_ascii_lowercase();
            ResultLine {
                subject: format!("{} · {}", report.package_name, report.permission),
                desired_state: report.state,
                outcome: report.outcome,
                detail: report.detail.unwrap_or_default(),
                refused: outcome_lower.contains("refus")
                    || outcome_lower.contains("denied")
                    || outcome_lower.contains("error"),
                pending: outcome_lower.contains("pending") || outcome_lower.contains("unsupported"),
                hardware_global: report.package_name == "*",
            }
        })
        .collect()
}
