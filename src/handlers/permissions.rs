//! Admin UI for Android runtime-permission policy.
//!
//! Missing override rows intentionally mean "inherit"; the device API resolves
//! the ordered device-default, catalog, then device/app policy.

use std::collections::HashMap;

use crate::AppState;
use crate::models::{Device, InstalledApp, PermissionResultReport, TrackedApp};
use crate::permission_labels::{CATEGORIES, lookup};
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
    named_categories: Vec<PermissionCategory>,
    profiles: Vec<PermissionProfile>,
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
    manageable_categories: Vec<PermissionCategory>,
    informational_categories: Vec<PermissionCategory>,
    devices: Vec<Device>,
}

struct PermissionCategory {
    name: String,
    permissions: Vec<PermissionRow>,
}

struct PermissionProfile {
    id: i64,
    name: String,
    request_policy: &'static str,
    rules: Vec<(String, &'static str)>,
}

#[derive(Deserialize)]
pub struct ProfileName {
    name: String,
}

fn profile_error(error: sqlx::Error) -> axum::response::Response {
    tracing::error!("permission profiles: {error}");
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        "Could not access permission profiles",
    )
        .into_response()
}

pub async fn save_profile(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<ProfileName>,
) -> axum::response::Response {
    let name = form.name.trim();
    if name.is_empty() || name.chars().count() > 60 || name.chars().any(char::is_control) {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Choose a profile name between 1 and 60 characters",
        )
            .into_response();
    }
    let result = sqlx::query(
        "INSERT INTO permission_profiles(name, default_state, rules)
         SELECT ?, COALESCE(s.default_state, 'default'),
             (SELECT json_group_object(permission, state) FROM device_permission_defaults WHERE device_id = d.id)
         FROM devices d LEFT JOIN device_permission_settings s ON s.device_id = d.id WHERE d.id = ?"
    ).bind(name).bind(id).execute(&state.db).await;
    match result {
        Ok(done) if done.rows_affected() == 0 => {
            (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response()
        }
        Ok(_) => Redirect::to(&format!("/devices/{id}/permissions#profiles")).into_response(),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => (
            axum::http::StatusCode::CONFLICT,
            "A profile already uses that name",
        )
            .into_response(),
        Err(e) => profile_error(e),
    }
}

async fn copy_profile(db: &sqlx::SqlitePool, id: i64, profile: i64) -> Result<bool, sqlx::Error> {
    let mut tx = db.begin().await?;
    let result = sqlx::query(
        "INSERT INTO device_permission_settings(device_id, default_state)
         SELECT d.id, p.default_state FROM devices d, permission_profiles p WHERE d.id = ? AND p.id = ?
         ON CONFLICT(device_id) DO UPDATE SET default_state = excluded.default_state"
    ).bind(id).bind(profile).execute(&mut *tx).await?;
    if result.rows_affected() == 0 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM device_permission_defaults WHERE device_id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO device_permission_defaults(device_id, permission, state)
        SELECT ?, j.key, j.value FROM permission_profiles p, json_each(p.rules) j WHERE p.id = ?",
    )
    .bind(id)
    .bind(profile)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    bump_policy_revision(db, id).await?;
    Ok(true)
}

async fn bump_policy_revision(db: &sqlx::SqlitePool, device_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE device_policy SET policy_revision = policy_revision + 1, \
         updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(device_id)
    .execute(db)
    .await?;
    Ok(())
}

pub async fn apply_profile(
    State(state): State<AppState>,
    Path((id, profile)): Path<(i64, i64)>,
) -> axum::response::Response {
    match copy_profile(&state.db, id, profile).await {
        Ok(true) => {
            nudge_device(&state, id);
            Redirect::to(&format!("/devices/{id}/permissions")).into_response()
        }
        Ok(false) => (
            axum::http::StatusCode::NOT_FOUND,
            "Device or profile not found",
        )
            .into_response(),
        Err(e) => profile_error(e),
    }
}

pub async fn delete_profile(
    State(state): State<AppState>,
    Path((id, profile)): Path<(i64, i64)>,
) -> axum::response::Response {
    match sqlx::query("DELETE FROM permission_profiles WHERE id = ? AND EXISTS (SELECT 1 FROM devices WHERE id = ?)")
        .bind(profile).bind(id).execute(&state.db).await {
        Ok(done) if done.rows_affected() == 0 => (axum::http::StatusCode::NOT_FOUND, "Device or profile not found").into_response(),
        Ok(_) => Redirect::to(&format!("/devices/{id}/permissions#profiles")).into_response(),
        Err(e) => profile_error(e),
    }
}

struct DeviceAppPermissions {
    package: String,
    needs_inventory: bool,
    preinstalled: bool,
    name: String,
    manageable_categories: Vec<PermissionCategory>,
    informational_categories: Vec<PermissionCategory>,
}

struct PermissionRow {
    id: String,
    name: String,
    description: String,
    classification: String,
    global_state: String,
    device_state: String,
    named_state: String,
    requests_only: bool,
    effective_label: String,
    effective_source: String,
    observation: Option<Observation>,
    waiting_confirmation: bool,
}

#[derive(Clone)]
struct Observation {
    outcome: String,
    state: String,
    state_label: String,
    detail: String,
    reported_at: String,
}
impl Observation {
    fn actual_access(&self) -> &'static str {
        if self.detail.contains("granted=true") { "Granted (device-reported)" }
        else if self.detail.contains("granted=false") { "Not granted (device-reported)" }
        else { "Not reported; requested state is not evidence of actual access" }
    }
}

#[derive(Clone)]
struct ResultLine {
    heading: String,
    technical_subject: String,
    package_name: String,
    permission: String,
    requested_state: String,
    raw_state: String,
    outcome: String,
    detail: String,
    reported_at: String,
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
    tracked_app_id: Option<i64>,
    package_name: Option<String>,
    permission: String,
    state: String,
}

fn valid_policy_state(value: &str, allow_inherit: bool) -> bool {
    matches!(value, DEFAULT | GRANTED | DENIED) || (allow_inherit && value == INHERIT)
}

fn runtime_permission(permission: &str) -> bool {
    RUNTIME_PERMISSIONS.contains(&permission)
}

fn policy_label(state: &str) -> &'static str {
    match state {
        GRANTED => "Allow",
        DENIED => "Block",
        DEFAULT => "Let Android decide",
        _ => "Inherit",
    }
}

fn outcome_label(outcome: &str) -> String {
    match outcome.to_ascii_lowercase().as_str() {
        "applied" => "Applied".to_string(),
        "not_applicable" => "Intentionally outside this permission rule (not a failed denial)".to_string(),
        "unmanaged" => "Unmanaged — Android decides".to_string(),
        "restored" => "Restored to Android default".to_string(),
        "pending" => "Waiting".to_string(),
        "unsupported" => "Not supported by this phone".to_string(),
        "refused" | "denied" => "Refused by Android".to_string(),
        "failed" | "error" => "Could not apply".to_string(),
        other => other.to_string(),
    }
}

fn category_rows(mut rows: Vec<(String, PermissionRow)>) -> Vec<PermissionCategory> {
    rows.sort_by_key(|(category, row)| {
        (
            CATEGORIES
                .iter()
                .position(|known| *known == category)
                .unwrap_or(usize::MAX),
            row.name.to_lowercase(),
        )
    });
    let mut categories: Vec<PermissionCategory> = Vec::new();
    for (category, row) in rows {
        match categories.last_mut() {
            Some(existing) if existing.name == category => existing.permissions.push(row),
            _ => categories.push(PermissionCategory {
                name: category,
                permissions: vec![row],
            }),
        }
    }
    categories
}

fn permission_row(
    id: String,
    global_state: String,
    device_state: String,
    named_state: &str,
    device_default: &str,
    observation: Option<Observation>,
) -> (String, PermissionRow) {
    let label = lookup(&id);
    let (effective_state, effective_source) = if device_state != INHERIT {
        (
            device_state.clone(),
            "This device’s app exception".to_string(),
        )
    } else if global_state != INHERIT {
        (global_state.clone(), "Catalog app rule".to_string())
    } else if named_state != INHERIT {
        (named_state.to_string(), "Named device default".to_string())
    } else {
        (
            device_default.to_string(),
            "Device default for new requests".to_string(),
        )
    };
    let requests_only =
        device_state == INHERIT && global_state == INHERIT && named_state == INHERIT;
    let waiting_confirmation = !requests_only
        && observation
            .as_ref()
            .is_some_and(|report| report.state != effective_state);
    (
        label.category.to_string(),
        PermissionRow {
            id,
            name: label.name.to_string(),
            description: label.description.to_string(),
            classification: label.classification.to_string(),
            global_state,
            device_state,
            named_state: named_state.to_string(),
            requests_only,
            effective_label: policy_label(&effective_state).to_string(),
            effective_source,
            waiting_confirmation,
            observation,
        },
    )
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

pub(super) async fn installed_inventory(
    state: &AppState,
    id: i64,
) -> Result<Vec<InstalledApp>, sqlx::Error> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT installed_apps_json FROM device_status WHERE device_id = ? AND installed_apps_json IS NOT NULL ORDER BY reported_at DESC, id DESC LIMIT 1"
    ).bind(id).fetch_optional(&state.db).await?;
    json.map(|text| serde_json::from_str(&text).map_err(|e| sqlx::Error::Decode(Box::new(e))))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn device_declarations(
    catalog: Option<&TrackedApp>,
    installed: Option<&InstalledApp>,
) -> Vec<String> {
    let mut permissions = catalog.map(declared_permissions).unwrap_or_default();
    if let Some(actual) = installed.and_then(|app| app.runtime_permissions.as_ref()) {
        permissions.retain(|p| !runtime_permission(p));
        permissions.extend(actual.iter().cloned());
    }
    permissions.sort();
    permissions.dedup();
    permissions
}

fn device_runtime_permission(permission: &str, installed: Option<&InstalledApp>) -> bool {
    runtime_permission(permission) || (permission != "*" && crate::permissions::is_valid_permission_name(permission)
        && installed.and_then(|a| a.runtime_permissions.as_ref()).is_some_and(|permissions| permissions.iter().any(|p| p == permission)))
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
    let saved = match sqlx::query_as::<_, (i64, String, String, String)>(
        "SELECT id, name, default_state, rules FROM permission_profiles ORDER BY name",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(saved) => saved,
        Err(e) => return profile_error(e),
    };
    let mut profiles = Vec::new();
    for (id, name, default_state, json) in saved {
        let rules = match serde_json::from_str::<HashMap<String, String>>(&json) {
            Ok(rules) => rules,
            Err(e) => return profile_error(sqlx::Error::Decode(Box::new(e))),
        };
        let mut rules: Vec<_> = rules
            .iter()
            .map(|(id, state)| (lookup(id).name, policy_label(state)))
            .collect();
        rules.sort();
        profiles.push(PermissionProfile {
            id,
            name,
            rules,
            request_policy: if default_state == DEFAULT {
                "Ask normally"
            } else {
                policy_label(&default_state)
            },
        });
    }
    let named_categories = category_rows(
        RUNTIME_PERMISSIONS
            .iter()
            .map(|permission| {
                let state = named
                    .get(*permission)
                    .cloned()
                    .unwrap_or_else(|| INHERIT.to_string());
                permission_row(
                    (*permission).to_string(),
                    INHERIT.to_string(),
                    INHERIT.to_string(),
                    &state,
                    &default_state,
                    None,
                )
            })
            .collect(),
    );

    let result: Option<(String, String)> = sqlx::query_as(
        "SELECT results_json, reported_at FROM device_permission_results WHERE device_id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let (results, results_reported_at) = result
        .map(|(json, reported_at)| (result_lines(&json, &reported_at), Some(reported_at)))
        .unwrap_or_default();
    let observations: HashMap<(String, String), Observation> = results
        .iter()
        .filter(|result| !result.hardware_global)
        .map(|result| {
            (
                (result.package_name.clone(), result.permission.clone()),
                Observation {
                    outcome: result.outcome.clone(),
                    state: result.raw_state.clone(),
                    state_label: result.requested_state.clone(),
                    detail: result.detail.clone(),
                    reported_at: result.reported_at.clone(),
                },
            )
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
    let per_device: HashMap<(String, String), String> =
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT package_name, permission, state FROM device_permission_rules \
             WHERE device_id = ? ORDER BY priority, track_order",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(app, permission, state)| ((app, permission), state))
        .collect();
    let inventory = match installed_inventory(&state, id).await {
        Ok(inventory) => inventory,
        Err(e) => return profile_error(e),
    };
    let mut packages = std::collections::BTreeMap::new();
    for app in &apps {
        if !app.package_name.is_empty() {
            packages.insert(app.package_name.as_str(), (Some(app), None));
        }
    }
    for app in &inventory {
        packages.entry(&app.package_name).or_insert((None, None)).1 = Some(app);
    }
    let mut apps: Vec<_> = packages
        .into_iter()
        .map(|(package, (catalog, installed))| {
            let rows: Vec<_> = device_declarations(catalog, installed)
                .into_iter()
                .map(|permission| {
                    let global_state = catalog
                        .and_then(|app| global.get(&(app.id, permission.clone())))
                        .cloned()
                        .unwrap_or_else(|| INHERIT.to_string());
                    let device_state = per_device
                        .get(&(package.to_owned(), permission.clone()))
                        .cloned()
                        .unwrap_or_else(|| INHERIT.to_string());
                    let named_state = named
                        .get(&permission)
                        .map(String::as_str)
                        .unwrap_or(INHERIT);
                    permission_row(
                        permission.clone(),
                        global_state,
                        device_state,
                        named_state,
                        &default_state,
                        observations.get(&(package.to_owned(), permission)).cloned(),
                    )
                })
                .collect();
            let (manageable, informational): (Vec<_>, Vec<_>) = rows
                .into_iter()
                .partition(|(_, row)| device_runtime_permission(&row.id, installed));
            DeviceAppPermissions {
                package: package.to_owned(),
                name: installed
                    .map(|a| &a.label)
                    .or_else(|| catalog.map(|a| &a.name))
                    .cloned()
                    .unwrap_or_else(|| package.to_owned()),
                preinstalled: installed.is_some_and(|a| a.preinstalled),
                needs_inventory: installed.is_some_and(|a| a.runtime_permissions.is_none())
                    && catalog.and_then(|a| a.latest_apk()).is_none(),
                manageable_categories: category_rows(manageable),
                informational_categories: category_rows(informational),
            }
        })
        .collect();
    apps.sort_by_key(|app| app.name.to_lowercase());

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
            named_categories,
            profiles,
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
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save permissions",
        )
            .into_response();
    }
    if let Err(error) = bump_policy_revision(&state.db, id).await {
        tracing::error!("bumping permission policy revision for device {id}: {error}");
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save permissions",
        )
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
    if let Err(error) = bump_policy_revision(&state.db, id).await {
        tracing::error!("bumping permission policy revision for device {id}: {error}");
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
    let response = save_app_permission_batch(State(state), Path(id), axum::Json(vec![form])).await;
    if response.status().is_success() {
        return Redirect::to(&format!("/devices/{id}/permissions")).into_response();
    }
    response
}

pub async fn save_app_permission_batch(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    axum::Json(changes): axum::Json<Vec<DeviceAppPermissionForm>>,
) -> axum::response::Response {
    if changes.is_empty() || changes.len() > 2048 {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            "Invalid number of changes",
        )
            .into_response();
    }
    let inventory = match installed_inventory(&state, id).await {
        Ok(list) => list,
        Err(e) => return profile_error(e),
    };
    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(e) => return profile_error(e),
    };
    for form in changes {
        if !valid_policy_state(&form.state, true) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Invalid permission override",
            )
                .into_response();
        }
        let app = sqlx::query_as::<_, TrackedApp>(
            "SELECT * FROM tracked_apps WHERE id = ? OR package_name = ? ORDER BY id DESC LIMIT 1",
        )
        .bind(form.tracked_app_id)
        .bind(&form.package_name)
        .fetch_optional(&mut *tx)
        .await;
        let app = match app {
            Ok(app) => app,
            Err(error) => {
                tracing::error!("checking permission app: {error}");
                return (
                    axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not save permissions",
                )
                    .into_response();
            }
        };
        let package = form
            .package_name
            .as_deref()
            .or_else(|| app.as_ref().map(|app| app.package_name.as_str()))
            .unwrap_or("");
        if !crate::permissions::is_valid_package_name(package)
            || package == "*"
            || app.as_ref().is_some_and(|a| a.package_name != package)
        {
            return (axum::http::StatusCode::BAD_REQUEST, "Invalid package").into_response();
        }
        let installed = inventory.iter().find(|a| a.package_name == package);
        if !device_runtime_permission(&form.permission, installed) || !device_declarations(app.as_ref(), installed).contains(&form.permission) {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                "Permission is not declared by this app",
            )
                .into_response();
        }
        let write: Result<(), sqlx::Error> = async {
        sqlx::query(
            "DELETE FROM device_app_permission_overrides \
                 WHERE device_id = ? AND tracked_app_id IN (SELECT id FROM tracked_apps WHERE package_name = ?) AND permission = ?",
        )
        .bind(id)
        .bind(package)
        .bind(&form.permission)
        .execute(&mut *tx)
        .await?;
        if form.state == INHERIT {
            sqlx::query("DELETE FROM device_package_permissions WHERE device_id = ? AND package_name = ? AND permission = ?")
                .bind(id).bind(package).bind(&form.permission).execute(&mut *tx).await?;
        } else {
        sqlx::query(
                "INSERT INTO device_package_permissions \
                 (device_id, package_name, permission, state) VALUES (?, ?, ?, ?) \
                 ON CONFLICT(device_id, package_name, permission) DO UPDATE SET state = excluded.state",
            )
            .bind(id)
            .bind(package)
            .bind(&form.permission)
            .bind(&form.state)
            .execute(&mut *tx)
            .await?;
        }
        Ok(())
    }.await;
        if let Err(error) = write {
            tracing::error!("saving device app permission for device {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not save permissions",
            )
                .into_response();
        }
    }
    if let Err(e) = tx.commit().await {
        return profile_error(e);
    }
    if let Err(error) = bump_policy_revision(&state.db, id).await {
        return profile_error(error);
    }
    nudge_device(&state, id);
    axum::http::StatusCode::NO_CONTENT.into_response()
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
    let rows: Vec<_> = declared_permissions(&app)
        .into_iter()
        .map(|permission| {
            let global_state = overrides
                .get(&permission)
                .cloned()
                .unwrap_or_else(|| INHERIT.to_string());
            permission_row(
                permission,
                global_state,
                INHERIT.to_string(),
                INHERIT,
                DEFAULT,
                None,
            )
        })
        .collect();
    let (manageable, informational): (Vec<_>, Vec<_>) = rows
        .into_iter()
        .partition(|(_, row)| runtime_permission(&row.id));
    let devices = match sqlx::query_as::<_, Device>("SELECT * FROM devices ORDER BY name")
        .fetch_all(&state.db)
        .await
    {
        Ok(devices) => devices,
        Err(error) => {
            tracing::error!("loading devices for catalog permission app {id}: {error}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load devices",
            )
                .into_response();
        }
    };
    Html(
        TrackedAppPermissionsTemplate {
            title: format!("Permissions · {}", app.name),
            app,
            manageable_categories: category_rows(manageable),
            informational_categories: category_rows(informational),
            devices,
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
        // A package can already be installed without being assigned through the catalog.
        // The global permission policy also applies to those phones.
        "SELECT id FROM devices",
    )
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
        if let Err(error) = bump_policy_revision(&state.db, device_id).await {
            tracing::error!(
                "bumping catalog permission policy revision for device {device_id}: {error}"
            );
            continue;
        }
        nudge_device(&state, device_id);
    }
    Redirect::to(&format!("/apps/tracked/{id}/permissions")).into_response()
}

fn result_lines(json: &str, reported_at: &str) -> Vec<ResultLine> {
    let Ok(reports) = serde_json::from_str::<Vec<PermissionResultReport>>(json) else {
        return vec![ResultLine {
            heading: "Permission report".to_string(),
            technical_subject: "Unreadable report".to_string(),
            package_name: String::new(),
            permission: String::new(),
            requested_state: "Unknown".to_string(),
            raw_state: "unknown".to_string(),
            outcome: "Unsupported report".to_string(),
            detail: "The device sent an unreadable permission result.".to_string(),
            reported_at: reported_at.to_string(),
            refused: false,
            pending: true,
            hardware_global: false,
        }];
    };
    reports
        .into_iter()
        .map(|report| {
            let outcome_lower = report.outcome.to_ascii_lowercase();
            let label = lookup(&report.permission);
            let hardware_global = report.package_name == "*";
            ResultLine {
                heading: if hardware_global && report.permission == "*" {
                    "New permission requests".to_string()
                } else if hardware_global {
                    label.name
                } else {
                    format!("{} · {}", label.name, report.package_name)
                },
                technical_subject: format!("{} · {}", report.package_name, report.permission),
                package_name: report.package_name.clone(),
                permission: report.permission,
                requested_state: policy_label(&report.state).to_string(),
                raw_state: report.state,
                outcome: outcome_label(&report.outcome),
                detail: report.detail.unwrap_or_default(),
                reported_at: reported_at.to_string(),
                refused: outcome_lower == "failed"
                    || outcome_lower.contains("refus")
                    || outcome_lower.contains("denied")
                    || outcome_lower.contains("error"),
                pending: outcome_lower.contains("pending") || outcome_lower.contains("unsupported"),
                hardware_global,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn profile_copies_defaults_between_devices_without_copying_hardware_locks() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::raw_sql("INSERT INTO devices(id,name) VALUES (101,'Source'),(102,'Target');
            INSERT INTO device_permission_settings VALUES (101,'denied',0,1),(102,'granted',1,0);
            INSERT INTO device_permission_defaults VALUES (101,'android.permission.CAMERA','default'),(102,'android.permission.RECORD_AUDIO','denied');")
            .execute(&db).await.unwrap();
        let state = AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: "https://mdm.example".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
            command_notify: tokio::sync::broadcast::channel(1).0,
        };
        let response = save_profile(
            State(state),
            Path(101),
            Form(ProfileName {
                name: "School".into(),
            }),
        )
        .await;
        assert_eq!(response.status(), axum::http::StatusCode::SEE_OTHER);
        assert!(!copy_profile(&db, 102, 999).await.unwrap());
        assert!(copy_profile(&db, 102, 1).await.unwrap());
        let settings: (String,bool,bool) = sqlx::query_as("SELECT default_state,camera_disabled,microphone_disabled FROM device_permission_settings WHERE device_id=102").fetch_one(&db).await.unwrap();
        assert_eq!(settings, ("denied".into(), true, false));
        let rules: Vec<(String, String)> = sqlx::query_as(
            "SELECT permission,state FROM device_permission_defaults WHERE device_id=102",
        )
        .fetch_all(&db)
        .await
        .unwrap();
        assert_eq!(
            rules,
            vec![("android.permission.CAMERA".into(), "default".into())]
        );
    }

    #[test]
    fn device_settings_post_body_parses_checked_and_unchecked_boxes() {
        let checked: DeviceSettingsForm = serde_urlencoded::from_str(
            "default_state=denied&camera_disabled=true&microphone_disabled=true",
        )
        .unwrap();
        assert_eq!(checked.default_state, "denied");
        assert!(checked.camera_disabled);
        assert!(checked.microphone_disabled);

        let unchecked: DeviceSettingsForm =
            serde_urlencoded::from_str("default_state=default").unwrap();
        assert!(!unchecked.camera_disabled);
        assert!(!unchecked.microphone_disabled);
    }

    #[test]
    fn device_template_renders_resolved_policy_and_stale_report_separately() {
        let html = DevicePermissionsTemplate {
            title: "Permissions · Sam’s phone".into(),
            device: Device {
                id: 7,
                name: "Sam’s phone".into(),
                enrollment_code: None,
                enrollment_code_expires_at: None,
                token_hash: None,
                enrolled_at: Some("2026-11-01".into()),
                last_seen_at: Some("2026-11-02".into()),
            },
            default_state: DEFAULT.into(),
            camera_disabled: false,
            microphone_disabled: false,
            profiles: vec![],
            named_categories: vec![PermissionCategory {
                name: "Camera and microphone".into(),
                permissions: vec![PermissionRow {
                    id: "android.permission.CAMERA".into(),
                    name: "Camera".into(),
                    description: "Take photos and video.".into(),
                    classification: "Runtime".into(),
                    global_state: INHERIT.into(),
                    device_state: INHERIT.into(),
                    named_state: INHERIT.into(),
                    requests_only: true,
                    effective_label: "Let Android decide".into(),
                    effective_source: "Device runtime default".into(),
                    observation: None,
                    waiting_confirmation: false,
                }],
            }],
            apps: vec![DeviceAppPermissions {
                package: "com.example.camera".into(),
                preinstalled: false,
                needs_inventory: false,
                name: "Camera app".into(),
                manageable_categories: vec![PermissionCategory {
                    name: "Camera and microphone".into(),
                    permissions: vec![PermissionRow {
                        id: "android.permission.CAMERA".into(),
                        name: "Camera".into(),
                        description: "Take photos and video.".into(),
                        classification: "Runtime".into(),
                        global_state: DENIED.into(),
                        device_state: INHERIT.into(),
                        named_state: INHERIT.into(),
                        requests_only: false,
                        effective_label: "Block".into(),
                        effective_source: "Catalog app rule".into(),
                        observation: None,
                        waiting_confirmation: false,
                    }],
                }],
                informational_categories: vec![PermissionCategory {
                    name: "Other".into(),
                    permissions: vec![PermissionRow {
                        id: "android.permission.INTERNET".into(),
                        name: "Internet access".into(),
                        description: "Access the internet.".into(),
                        classification: "Normal".into(),
                        global_state: INHERIT.into(),
                        device_state: INHERIT.into(),
                        named_state: INHERIT.into(),
                        requests_only: true,
                        effective_label: "Let Android decide".into(),
                        effective_source: "Device runtime default".into(),
                        observation: None,
                        waiting_confirmation: false,
                    }],
                }],
            }],
            results: vec![ResultLine {
                heading: "Camera · com.example.camera".into(),
                technical_subject: "com.example.camera · android.permission.CAMERA".into(),
                package_name: "com.example.camera".into(),
                permission: "android.permission.CAMERA".into(),
                requested_state: "Allow".into(),
                raw_state: GRANTED.into(),
                outcome: "Applied".into(),
                detail: String::new(),
                reported_at: "2026-11-01 10:00:00".into(),
                refused: false,
                pending: false,
                hardware_global: false,
            }],
            results_reported_at: Some("2026-11-01 10:00:00".into()),
            results_may_be_truncated: false,
        }
        .render()
        .unwrap();

        assert!(html.contains("Requested (resolved): <strong>Block</strong> · Catalog app rule"));
        assert!(html.contains("Snapshot reported 2026-11-01 10:00:00"));
        assert!(html.contains("may describe an earlier policy"));
        assert!(html.contains("Other permissions declared by Camera app"));
        assert!(html.contains("Use device runtime default"));
    }
}
