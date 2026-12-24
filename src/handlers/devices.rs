use askama::Template;
use axum::extract::{Path, State};
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};

use crate::AppState;
use crate::handlers::app_groups::{self, AppGroupSummary};
use crate::models::{
    ControlFailureReport, Device, DevicePolicy, DeviceStatus, InstalledApp, TrackedApp,
    now_epoch_ms,
};
use crate::security::{self, CurrentAdmin};

/// How long a freshly-generated enrollment code stays valid before it must
/// be regenerated - long enough to walk from the computer to the phone and
/// type it in, short enough that a code shown once on screen isn't a
/// standing credential.
const ENROLLMENT_CODE_MINUTES: i64 = 30;

#[derive(sqlx::FromRow)]
struct DeviceOverviewRecord {
    id: i64,
    name: String,
    enrolled: bool,
    last_seen_at: Option<String>,
    lock_reason: Option<String>,
    reported_at: Option<String>,
    policy_state: Option<String>,
    custom_schedule_enabled: Option<bool>,
    vpn_filter_enabled: Option<bool>,
    used_minutes: Option<i64>,
    pending_requests: i64,
}

struct DeviceListRow {
    id: i64,
    name: String,
    initial: String,
    status_text: String,
    online: bool,
    enrolled: bool,
    restriction_text: String,
    schedule_text: String,
    filter_text: String,
    usage_text: String,
    pending_requests: i64,
}

fn overview_row(record: DeviceOverviewRecord, now: chrono::NaiveDateTime) -> DeviceListRow {
    let seen = record.last_seen_at.as_deref().and_then(parse_report_time);
    let elapsed = seen.map(|seen| (now - seen).num_seconds().max(0));
    let online = record.enrolled && elapsed.is_some_and(|seconds| seconds <= 600);
    let status_text = if !record.enrolled {
        "Setup needed".into()
    } else {
        match elapsed {
            Some(0..=59) => "Seen just now".into(),
            Some(seconds @ 60..=3599) => format!("Seen {} min ago", seconds / 60),
            Some(seconds @ 3600..=86399) => format!("Seen {} h ago", seconds / 3600),
            Some(seconds) => format!("Seen {} days ago", seconds / 86400),
            None => "Waiting for first check-in".into(),
        }
    };
    // Policy intent and observed enforcement are different. Only call a restriction current
    // when the device has recently reported it; an old lock report is not live evidence.
    let fresh_status = record.reported_at.as_deref().and_then(parse_report_time)
        .is_some_and(|reported| (now - reported).num_seconds().abs() <= 600);
    let restriction_text = if !record.enrolled {
        "Finish device setup".into()
    } else if record.policy_state.as_deref() != Some("active") {
        "Restrictions need setup".into()
    } else if !fresh_status {
        "Awaiting current device status".into()
    } else {
        match record.lock_reason.as_deref() {
            Some("NONE") => "Unlocked at last check-in".into(),
            Some("PARENT") => "Locked by you".into(),
            Some("BEDTIME") => "Bedtime".into(),
            Some("OUTSIDE_HOURS") | Some("SCHEDULE") => "Outside allowed hours".into(),
            Some(_) => "Screen time locked".into(),
            None => "Awaiting device status".into(),
        }
    };
    DeviceListRow {
        id: record.id,
        initial: record.name.chars().next().unwrap_or('?').to_uppercase().collect(),
        name: record.name,
        status_text,
        online,
        enrolled: record.enrolled,
        restriction_text,
        schedule_text: if record.custom_schedule_enabled == Some(true) {
            "Device schedule".into()
        } else {
            "Family schedule".into()
        },
        filter_text: match record.vpn_filter_enabled {
            Some(true) => "Content filter on".into(),
            Some(false) => "Content filter off".into(),
            None => "Filter not configured".into(),
        },
        // Group usage is not total screen time. Never present this partial metric as a total.
        usage_text: record.used_minutes.map(|minutes| format!("{} min in app groups today", minutes.max(0)))
            .unwrap_or_else(|| "App time not reported today".into()),
        pending_requests: record.pending_requests,
    }
}

fn parse_report_time(value: &str) -> Option<chrono::NaiveDateTime> {
    chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S").ok()
        .or_else(|| chrono::DateTime::parse_from_rfc3339(value).ok().map(|time| time.naive_utc()))
}

#[derive(sqlx::FromRow, serde::Serialize)]
struct ParentDeviceSummary {
    id: i64,
    name: String,
    enrolled: bool,
    last_seen_at: Option<String>,
    launcher_version: Option<String>,
}

#[derive(serde::Serialize)]
struct ParentDashboard {
    devices: Vec<ParentDeviceSummary>,
    pending_requests: i64,
}

async fn load_parent_dashboard(db: &sqlx::SqlitePool) -> Result<ParentDashboard, sqlx::Error> {
    let mut tx = db.begin().await?;
    let devices = sqlx::query_as::<_, ParentDeviceSummary>(
        "SELECT d.id, d.name, d.enrolled_at IS NOT NULL AS enrolled, d.last_seen_at,
                (SELECT app_version FROM device_status WHERE device_id=d.id
                 ORDER BY reported_at DESC, id DESC LIMIT 1) AS launcher_version
         FROM devices d ORDER BY d.name COLLATE NOCASE, d.id",
    )
    .fetch_all(&mut *tx)
    .await?;
    let pending_requests = sqlx::query_scalar("SELECT COUNT(*) FROM actionable_app_requests")
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(ParentDashboard { devices, pending_requests })
}

/// Same authenticated admin session as the PWA. Never serialize the enrollment record to clients.
pub async fn parent_dashboard(
    State(state): State<AppState>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    match load_parent_dashboard(&state.db).await {
        Ok(summary) => (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            axum::Json(summary),
        ).into_response(),
        Err(error) => {
            tracing::error!(%error, "loading parent dashboard");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Template)]
#[template(path = "devices_list.html")]
struct DevicesListTemplate {
    title: String,
    devices: Vec<DeviceListRow>,
    online_count: usize,
    pending_requests: i64,
    unread_alerts: i64,
}

pub async fn list_devices(State(state): State<AppState>) -> impl IntoResponse {
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let devices = sqlx::query_as::<_, DeviceOverviewRecord>(
        "SELECT d.id, d.name, d.enrolled_at IS NOT NULL AS enrolled, d.last_seen_at,
                s.lock_reason, s.reported_at, p.policy_state, p.custom_schedule_enabled,
                p.vpn_filter_enabled,
                (SELECT SUM(g.used_minutes) FROM app_groups g
                 WHERE g.device_id=d.id AND g.usage_day=?) AS used_minutes,
                (SELECT COUNT(*) FROM actionable_app_requests r
                 WHERE r.device_id=d.id) AS pending_requests
         FROM devices d
         LEFT JOIN device_policy p ON p.device_id=d.id
         LEFT JOIN device_status s ON s.id=(
             SELECT id FROM device_status WHERE device_id=d.id ORDER BY reported_at DESC,id DESC LIMIT 1
         )
         ORDER BY d.name COLLATE NOCASE, d.id"
    )
        .bind(today)
        .fetch_all(&state.db)
        .await;
    let Ok(devices) = devices else {
        tracing::error!("could not load family overview");
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Could not load your devices. Please try again.").into_response();
    };
    let unread_alerts = super::parent_events::unread_alert_count(&state.db).await;
    let Ok(unread_alerts) = unread_alerts else {
        return (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "Could not load family alerts. Please try again.").into_response();
    };
    let now = chrono::Utc::now().naive_utc();
    let rows: Vec<_> = devices.into_iter().map(|d| overview_row(d, now)).collect();
    let online_count = rows.iter().filter(|d| d.online).count();
    let pending_requests = rows.iter().map(|d| d.pending_requests).sum();

    Html(
        DevicesListTemplate {
            title: "Family overview".to_string(),
            devices: rows,
            online_count,
            pending_requests,
            unread_alerts,
        }
        .render()
        .unwrap(),
    ).into_response()
}

#[derive(Template)]
#[template(path = "device_add.html")]
struct DeviceAddTemplate {
    title: String,
}

pub async fn new_device_form() -> impl IntoResponse {
    Html(
        DeviceAddTemplate {
            title: "Add a device".to_string(),
        }
        .render()
        .unwrap(),
    )
}

#[derive(Deserialize)]
pub struct CreateDeviceForm {
    name: String,
}

pub async fn create_device(
    State(state): State<AppState>,
    Form(form): Form<CreateDeviceForm>,
) -> impl IntoResponse {
    let code = security::generate_enrollment_code();
    let result: Result<i64, sqlx::Error> = async {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO devices (name, enrollment_code, enrollment_code_expires_at) \
             VALUES (?, ?, datetime('now', ?)) RETURNING id",
        )
        .bind(&form.name)
        .bind(&code)
        .bind(format!("+{ENROLLMENT_CODE_MINUTES} minutes"))
        .fetch_one(&mut *tx)
        .await?;

        // New managed devices start with the launcher and no optional apps.
        // Store [] explicitly: missing policy and unrestricted access are distinct.
        sqlx::query(
            "INSERT INTO device_policy \
             (device_id, kiosk_desired, lock_task_features, policy_state, app_access_mode, allowlist_json, policy_revision) \
             VALUES (?, 1, ?, 'active', 'allowlist', '[]', 1)",
        )
        .bind(id)
        .bind(DEFAULT_LOCK_TASK_FEATURES)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(id)
    }
    .await;
    match result {
        Ok(id) => Redirect::to(&format!("/devices/{id}")).into_response(),
        Err(error) => {
            tracing::error!("could not create device and initial policy: {error}");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub async fn regenerate_code(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let code = security::generate_enrollment_code();
    sqlx::query(
        "UPDATE devices SET enrollment_code = ?, \
         enrollment_code_expires_at = datetime('now', ?) WHERE id = ?",
    )
    .bind(&code)
    .bind(format!("+{ENROLLMENT_CODE_MINUTES} minutes"))
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    Redirect::to(&format!("/devices/{id}"))
}

/// One row in the unified Apps list - either an app the device has actually reported installed
/// (`status` is `Preinstalled` or `Installed`), or a catalog (`tracked_apps`) app it doesn't have
/// yet (`status` is `NotInstalled`). Replaces what used to be two separate lists/cards ("Allowed
/// apps" from `device_status.installed_apps_json`, "Apps to install" from the full `tracked_apps`
/// catalog) - an app that's both installed *and* in the catalog now gets exactly one row, not two
/// independently-checkable ones telling two different, sometimes-contradictory stories.
///
/// `package_name` can be empty only for a manual-upload catalog app nobody's typed a package name
/// for yet - it can never be matched against a real installed app by name, so it always shows as
/// `NotInstalled` until an admin adds one (see `tracked_apps.rs`).
struct UnifiedAppRow {
    icon_url: Option<String>,
    preinstalled: bool,
    catalog_blocked: bool,
    package_name: String,
    label: String,
    tracked_app_id: Option<i64>,
    is_launcher: bool,
    checked: bool,
    /// Precomputed display text rather than a template-side call to `status.label()` - lets a
    /// `NotInstalled` row show live download progress ("Installing 42%") instead of the plain
    /// static label when a fresh `device_install_progress` row exists for it - see `view_device`.
    status_label: String,
    /// True exactly when `status_label` carries a live percentage - drives device_detail.html's
    /// self-polling reload (there's no push mechanism to this page, so it has to ask again) rather
    /// than the template trying to parse `status_label`'s text back apart.
    is_installing: bool,
    /// True when the device reported a failed install attempt for this app that hasn't cleared yet
    /// (see `device_install_progress.failed`) - a separate flag from `is_installing` so
    /// device_detail.html can style it distinctly rather than parsing `status_label`'s text.
    install_failed: bool,
    /// Why the install failed, in plain words plus Android's own code - empty if not failed or the
    /// launcher didn't say (older than v0.55.1). See `install_failure_text`.
    failure_text: String,
    /// Ticked to install but not on the phone yet - progress.js keeps polling while any row is.
    awaiting_install: bool,
    /// Already on the phone, so any progress is an update ("Updating 45%"), and once its download
    /// is done it's "Installed" again rather than "Installing…".
    is_update: bool,
    /// Precomputed rather than compared in the template (`status == AppRowStatus::NotInstalled`) -
    /// flags a catalog app that's checked but has nothing to actually push yet (no GitHub release
    /// synced, or a manual-upload app nobody's uploaded a build to yet). Selecting it used to
    /// silently do nothing until a release showed up, with no indication why.
    show_no_release_hint: bool,
}

/// The six parent-facing LockTask features, decoded from/encoded into the
/// raw `lock_task_features` bitmask Android's `setLockTaskFeatures` expects.
/// Not exposing `LOCK_TASK_FEATURE_BLOCK_ACTIVITY_START_IN_TASK` (64) - no
/// clear parent-facing meaning.
const LOCK_FEATURE_SYSTEM_INFO: i64 = 1;
const LOCK_FEATURE_HOME: i64 = 4;
const LOCK_FEATURE_OVERVIEW: i64 = 8;
const LOCK_FEATURE_GLOBAL_ACTIONS: i64 = 16;
const LOCK_FEATURE_KEYGUARD: i64 = 32;

/// None of the six are admin-configurable anymore - see `update_policy`'s doc comment on why each
/// one is always on whenever kiosk mode is - so this is just the one value `lock_task_features`
/// ever takes for a kiosk-mode device. Used both there and in `create_device`, so a newly enrolled
/// device starts with the exact same features a save from the device detail page would produce.
const DEFAULT_LOCK_TASK_FEATURES: i64 = LOCK_FEATURE_SYSTEM_INFO
    | LOCK_FEATURE_HOME
    | LOCK_FEATURE_OVERVIEW
    | LOCK_FEATURE_KEYGUARD
    | LOCK_FEATURE_GLOBAL_ACTIONS;

#[derive(sqlx::FromRow)]
struct ComplianceReport {
    reported_at: String,
    last_applied_policy_revision: Option<i64>,
    control_failures_json: Option<sqlx::types::Json<Vec<ControlFailureReport>>>,
}

impl ComplianceReport {
    fn older_than(&self, status: &Option<DeviceStatus>) -> bool {
        status.as_ref().is_some_and(|s| s.reported_at > self.reported_at)
    }

    fn issue_groups(&self) -> std::collections::BTreeMap<&str, Vec<&ControlFailureReport>> {
        let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
        for failure in self.failures().unwrap_or_default() {
            if failure.unmanaged_grant().is_some() {
                continue;
            }
            let label = match failure.control.as_str() {
                "package_hidden" | "package_suspension" => "App visibility and suspension",
                key if key.starts_with("package_access:") => "App visibility and suspension",
                "uninstall_block" => "Uninstall protection",
                "play_foreground_containment" => "Google Play containment",
                "incomplete_diagnostics" => "Incomplete report",
                key if key.contains(":android.permission.") => "Permission rules",
                key => key,
            };
            groups.entry(label).or_default().push(failure);
        }
        groups
    }

    fn unmanaged_grants(&self) -> std::collections::BTreeMap<&str, Vec<&str>> {
        let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
        for failure in self.failures().unwrap_or_default() {
            if let Some((package, permission)) = failure.unmanaged_grant() {
                groups.entry(package).or_default().push(permission);
            }
        }
        groups
    }

    fn failures(&self) -> Option<&[ControlFailureReport]> {
        self.control_failures_json
            .as_ref()
            .map(|list| list.0.as_slice())
    }
}

impl ControlFailureReport {
    fn unmanaged_grant(&self) -> Option<(&str, &str)> {
        if self.reason != "grant_state=0 granted=true" {
            return None;
        }
        self.control.split_once(':')
    }
}

#[derive(Template)]
#[template(path = "device_detail.html")]
struct DeviceDetailTemplate {
    kiosk_minutes: i64,
    app_pauses: HashMap<String, i64>,
    pause_now_ms: i64,
    pending_uninstalls: HashSet<String>,
    volume_limits: [(String, String, i64); 3],
    title: String,
    device: Device,
    apps: Vec<UnifiedAppRow>,
    app_evidence: HashMap<String, String>,
    installer_labels: HashMap<String, &'static str>,
    delivery_tests: HashMap<i64, String>,
    installation_sources: HashMap<i64,String>,
    installation_overrides: HashMap<i64,String>,
    protected_apps: HashSet<String>,
    pin_configured: bool,
    offline_override_used: bool,
    vpn_filter_enabled: bool,
    google_play_compatibility: bool,
    google_play_reported: String,
    google_storefront_reported: String,
    latest_status: Option<DeviceStatus>,
    compliance: Result<Option<ComplianceReport>, ()>,
    /// The parent's "Lock now"/"Unlock now" currently in effect (`"lock"`/`"unlock"`), None when
    /// following the schedule (including once an override has expired).
    lock_override: Option<String>,
    /// e.g. "for another 45 min" - empty when the override has no end time.
    lock_override_remaining: String,
    /// Plain-language lock state from the last status report ("Locked (bedtime)" etc).
    lock_state_label: String,
    /// This device's app groups, one line each - see `handlers::app_groups::summaries`.
    app_groups: Vec<AppGroupSummary>,
    time_report: Option<app_groups::TimeReport>,
    /// Warning when app groups can't fully work on this phone, else empty.
    app_groups_note: String,
    /// The "Apps that skip the content filter" checkboxes - see [set_vpn_bypass].
    vpn_bypass_apps: Vec<VpnBypassRow>,
    vpn_bypass_count: usize,
    policy_setup_required: bool,
}

impl DeviceDetailTemplate {
    fn category(&self, app: &UnifiedAppRow) -> &'static str {
        super::tracked_apps::app_category(&app.package_name, app.is_launcher, app.preinstalled)
    }
    fn uses_play(&self, id: &i64) -> bool {
        self.installation_sources.get(id).is_some_and(|source| source == "google_play")
    }
}

struct VpnBypassRow {
    package_name: String,
    label: String,
    checked: bool,
}

#[derive(serde::Serialize)]
struct InstallStatusEntry {
    percent: i64,
    failed: bool,
    /// " from Google Play" etc, or empty - see [source_suffix].
    source: &'static str,
}

const PLAY_STORE_PACKAGE: &str = "com.android.vending";
/// Launcher v0.58.1 - pauses the Play Store instead of hiding it when it isn't allowed.
const PLAY_STORE_PAUSE_LAUNCHER_VERSION_CODE: i64 = 143;

/// Where the phone said it's downloading from, as shown after the percentage ("Downloading 45%
/// from Google Play") - so a parent can tell a direct download (launcher v0.56.0+, see
/// src/direct.rs) from one off this server. Empty for older launchers, which don't say.
fn source_suffix(source: Option<&str>) -> &'static str {
    match source {
        Some("google_play") => " from Google Play",
        Some("github") => " from GitHub",
        Some("server") => " from this server",
        _ => "",
    }
}

#[derive(serde::Serialize)]
struct InstallStatus {
    apps: std::collections::HashMap<String, InstallStatusEntry>,
}

/// The device's current install progress per catalog app, for the device page's live status
/// labels (static/progress.js) - same freshness rules as `view_device`.
pub async fn install_status(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let rows = sqlx::query_as::<_, (i64, i64, bool, Option<String>)>(
        "SELECT p.tracked_app_id, p.percent, p.failed, p.source FROM device_install_progress p \
         JOIN tracked_apps t ON t.id=p.tracked_app_id \
         LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=p.device_id \
         WHERE p.device_id = ? AND COALESCE(o.installation_source,t.installation_source)='mdm_server' \
         AND (p.updated_at > datetime('now', '-10 minutes') \
         OR (p.failed = 1 AND p.updated_at > datetime('now', '-1 day')))",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    axum::Json(InstallStatus {
        apps: rows
            .into_iter()
            .map(|(app, percent, failed, source)| {
                (
                    app.to_string(),
                    InstallStatusEntry {
                        percent,
                        failed,
                        source: source_suffix(source.as_deref()),
                    },
                )
            })
            .collect(),
    })
}

/// Turns Android's install failure message (e.g. "INSTALL_FAILED_OLDER_SDK: Requires newer sdk
/// version #35 (current version is #34)") into something a parent can act on, keeping the original
/// for anyone who wants the detail.
fn install_failure_text(message: &str) -> String {
    let hints = [
        (
            "INSTALL_FAILED_OLDER_SDK",
            "needs a newer Android version than this device has",
        ),
        (
            "INSTALL_FAILED_UPDATE_INCOMPATIBLE",
            "a copy of this app signed by a different developer key is already on the device - \
             uninstall that copy first",
        ),
        (
            "INSTALL_FAILED_VERSION_DOWNGRADE",
            "the device already has a newer version of this app",
        ),
        (
            "INSTALL_FAILED_INSUFFICIENT_STORAGE",
            "not enough free storage on the device",
        ),
        (
            "INSTALL_FAILED_MISSING_SPLIT",
            "a piece of this app is missing",
        ),
        (
            "INSTALL_FAILED_NO_MATCHING_ABIS",
            "this app isn't built for this device's processor",
        ),
        (
            "Download failed",
            "the device couldn't download it from this server",
        ),
    ];
    match hints.iter().find(|(code, _)| message.contains(code)) {
        Some((_, hint)) => format!("{hint} ({message})"),
        None => message.to_string(),
    }
}

/// Turns the device's reported `LockReason` enum name into something a parent can read.
fn lock_reason_label(reason: &str) -> String {
    match reason {
        "NONE" => "Unlocked".to_string(),
        "BEDTIME" => "Locked (bedtime)".to_string(),
        "SCREEN_TIME" => "Locked (outside screen time hours)".to_string(),
        "PARENT" => "Locked (by a parent)".to_string(),
        other => other.to_string(),
    }
}

/// "for another 1 h 5 min" style countdown for the device page, rounded up to the minute.
pub(crate) fn remaining_label(until_ms: i64, now_ms: i64) -> String {
    let minutes = ((until_ms - now_ms).max(0) + 59_999) / 60_000;
    let (h, m) = (minutes / 60, minutes % 60);
    match (h, m) {
        (0, m) => format!("for another {m} min"),
        (h, 0) => format!("for another {h} h"),
        (h, m) => format!("for another {h} h {m} min"),
    }
}

pub async fn view_device(State(state): State<AppState>, Path(id): Path<i64>) -> impl IntoResponse {
    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

    let Some(device) = device else {
        return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response();
    };

    let policy =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(DevicePolicy {
                speaker_max: 100, wired_max: 100, bluetooth_max: 100,
                device_id: id,
                policy_state: "setup_required".into(),
                // See the matching comment in device_api::policy - bool::default() is false,
                // but a never-configured device must still show/default to filtering on.
                vpn_filter_enabled: true,
                ..Default::default()
            });

    let latest_status = sqlx::query_as::<_, DeviceStatus>(
        "SELECT * FROM device_status WHERE device_id = ? ORDER BY reported_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    let compliance = sqlx::query_as::<_, ComplianceReport>(
        "SELECT reported_at, last_applied_policy_revision, control_failures_json
         FROM device_compliance WHERE device_id = ?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .map_err(|error| tracing::warn!(device_id = id, %error, "could not read compliance report"));

    let allowed: std::collections::HashSet<String> = policy
        .allowlist_json
        .as_deref()
        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
        .unwrap_or_default()
        .into_iter()
        .collect();

    let installed = match super::permissions::installed_inventory(&state, id).await {
        Ok(apps) => apps,
        Err(e) => {
            tracing::error!("reading app inventory for device {id}: {e}");
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load device apps",
            )
                .into_response();
        }
    };

    let catalog_blocks: std::collections::HashSet<String> =
        sqlx::query_scalar("SELECT package_name FROM device_catalog_blocks WHERE device_id = ?")
            .bind(id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();
    let pending_uninstalls: std::collections::HashSet<String> = sqlx::query_scalar(
        "SELECT package_name FROM device_pending_uninstalls WHERE device_id = ?",
    )
    .bind(id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();
    let all_tracked = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
    // `is_launcher` is a parent-editable catalog marker, not proof that a row
    // is the device owner. Only the immutable release manifest for the
    // canonical signed production launcher may make a row required.
    let canonical_launcher_id = canonical_launcher_id(&state, &all_tracked).await;
    let selected_app_ids: std::collections::HashSet<i64> =
        sqlx::query_scalar("SELECT tracked_app_id FROM device_tracked_apps WHERE device_id = ?")
            .bind(id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();

    // Fresh (not stale) download-progress rows for this device - only ever meaningful for a
    // NotInstalled row below, so this is the only place they're consulted. The 10-minute window
    // matches the client's own in-flight-attempt timeout (TrackedAppUpdateState) for consistency -
    // long enough to cover a slow download, short enough that an abandoned attempt's last-reported
    // percentage doesn't linger looking "in progress" forever.
    // A failure stays visible for a day (not just 10 minutes) so a parent who checks back later
    // still sees that - and why - it didn't install.
    let install_progress: std::collections::HashMap<i64, (i64, bool, Option<String>, &str)> =
        sqlx::query_as::<_, (i64, i64, bool, Option<String>, Option<String>)>(
            "SELECT tracked_app_id, percent, failed, failure_message, source \
             FROM device_install_progress \
             WHERE device_id = ? AND (updated_at > datetime('now', '-10 minutes') \
             OR (failed = 1 AND updated_at > datetime('now', '-1 day')))",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|(tracked_app_id, percent, failed, message, source)| {
            (
                tracked_app_id,
                (percent, failed, message, source_suffix(source.as_deref())),
            )
        })
        .collect();

    let launcher_version_code = latest_status
        .as_ref()
        .and_then(|s| s.app_version_code)
        .unwrap_or(0);
    let mut apps: Vec<UnifiedAppRow> = Vec::new();
    let mut seen_packages: std::collections::HashSet<String> = std::collections::HashSet::new();

    // First pass: every app the device actually reports installed (preinstalled or otherwise),
    // matched against the catalog by package name where possible so an app that's both installed
    // *and* trackable still gets exactly one row.
    for app in &installed {
        let tracked_match = all_tracked
            .iter()
            .find(|t| !t.package_name.is_empty() && t.package_name == app.package_name);
        // An update on its way - only while it's downloading: once the phone reports 100% the
        // installed version is about to be replaced, so "Installed" is right again.
        // A block or already-queued uninstall wins over every catalog duplicate
        // and its stale progress row. Re-selecting the package clears both.
        let removal_requested = catalog_blocks.contains(&app.package_name)
            || pending_uninstalls.contains(&app.package_name);
        let updating = (!removal_requested)
            .then(|| tracked_match.and_then(|t| install_progress.get(&t.id)))
            .flatten()
            .filter(|(percent, failed, _, _)| !failed && *percent < 100);
        let checked = allowed.contains(&app.package_name);
        apps.push(UnifiedAppRow {
            icon_url: tracked_match.and_then(|t| t.play_icon_url.clone()),
            preinstalled: app.preinstalled,
            status_label: match updating {
                _ if removal_requested => {
                    "Removal requested · still reported installed".to_string()
                }
                Some((percent, _, _, source)) => format!("Updating {percent}%{source}"),
                // On the phone but not set up for this user - see InstalledApp::installed.
                None if !app.installed && checked => "Setting up on the phone…".to_string(),
                None if !app.installed => "Not set up on the phone".to_string(),
                // Launcher v0.58.1+ pauses rather than hides it when it's not allowed, so games
                // can still use it in the background - "Preinstalled" + unticked read as off.
                None if app.package_name == PLAY_STORE_PACKAGE
                    && !checked
                    && launcher_version_code >= PLAY_STORE_PAUSE_LAUNCHER_VERSION_CODE =>
                {
                    "Foreground paused · licensing compatibility unverified".to_string()
                }
                None if app.preinstalled => "Preinstalled".to_string(),
                None => "Installed".to_string(),
            },
            is_update: app.installed,
            catalog_blocked: catalog_blocks.contains(&app.package_name),
            is_installing: updating.is_some(),
            install_failed: false,
            failure_text: String::new(),
            awaiting_install: false,
            checked,
            tracked_app_id: tracked_match.map(|t| t.id),
            show_no_release_hint: false,
            package_name: app.package_name.clone(),
            label: app.label.clone(),
            is_launcher: false,
        });
        seen_packages.insert(app.package_name.clone());
    }

    // Second pass: catalog apps not currently installed (including manual-upload apps with no
    // package name typed yet, which can never match an installed app by name) - the launcher's
    // own row is handled separately below, it never belongs here.
    for t in &all_tracked {
        if canonical_launcher_id == Some(t.id) {
            continue;
        }
        if !t.family_catalog
            && !allowed.contains(&t.package_name)
            && !selected_app_ids.contains(&t.id)
            && !catalog_blocks.contains(&t.package_name)
            && !pending_uninstalls.contains(&t.package_name)
        {
            continue;
        }
        if !t.package_name.is_empty() && seen_packages.contains(&t.package_name) {
            continue;
        }
        let blocked = catalog_blocks.contains(&t.package_name)
            || pending_uninstalls.contains(&t.package_name);
        let selected = selected_app_ids.contains(&t.id) && !blocked;
        let has_release = t.latest_release_id.is_some();
        // A stale device report must never make a parent-removed app appear
        // to be installing. Keep genuinely assigned apps' progress intact.
        let progress = selected.then(|| install_progress.get(&t.id)).flatten();
        let (status_label, is_installing, install_failed) = match progress {
            Some((_, true, _, _)) => ("Install failed".to_string(), false, true),
            // The phone reports 100% once the download is done; Android's own install of a big
            // app can take minutes more after that.
            Some((percent, false, _, _)) if *percent >= 100 => {
                ("Installing…".to_string(), true, false)
            }
            Some((percent, false, _, source)) => {
                (format!("Downloading {percent}%{source}"), true, false)
            }
            None if selected && !t.enabled => ("Assigned · updates disabled".to_string(), false, false),
            None if selected && !has_release => ("Assigned · no verified release".to_string(), false, false),
            None if selected => ("Assigned · waiting for install report".to_string(), false, false),
            None => ("Not installed".to_string(), false, false),
        };
        let failure_text = match progress {
            Some((_, true, Some(message), _)) => install_failure_text(message),
            _ => String::new(),
        };
        apps.push(UnifiedAppRow {
            icon_url: t.play_icon_url.clone(),
            preinstalled: false,
            status_label,
            catalog_blocked: catalog_blocks.contains(&t.package_name),
            is_installing,
            install_failed,
            failure_text,
            is_update: false,
            awaiting_install: selected && t.enabled && has_release && !install_failed,
            checked: selected,
            tracked_app_id: Some(t.id),
            show_no_release_hint: !has_release,
            package_name: t.package_name.clone(),
            label: t.name.clone(),
            is_launcher: false,
        });
    }

    // Keep an uninstall reversible even if the last inventory no longer lists the package.
    for package in catalog_blocks.union(&pending_uninstalls).chain(allowed.iter()) {
        if package == super::device_api::PRODUCTION_LAUNCHER_PACKAGE {
            continue;
        }
        if apps.iter().any(|app| &app.package_name == package) {
            continue;
        }
        apps.push(UnifiedAppRow {
            icon_url: None,
            preinstalled: false,
            status_label: "Not reported installed · no catalog installer".into(),
            catalog_blocked: catalog_blocks.contains(package),
            is_installing: false,
            install_failed: false,
            failure_text: String::new(),
            is_update: false,
            awaiting_install: false,
            checked: false,
            tracked_app_id: None,
            show_no_release_hint: false,
            package_name: package.clone(),
            label: package.clone(),
            is_launcher: false,
        });
    }
    apps.sort_by(|a, b| a.label.to_lowercase().cmp(&b.label.to_lowercase()));

    // The launcher's own row is pinned first rather than sorted alphabetically with everything
    // else - it's not really "one app among many" the way the rest of this list is, it's the
    // thing enforcing the rest of this list, so calling that out up top reads better than letting
    // it land wherever its name happens to sort.
    if let Some(launcher) = all_tracked
        .iter()
        .find(|app| canonical_launcher_id == Some(app.id))
    {
        apps.insert(
            0,
            UnifiedAppRow {
                icon_url: launcher.play_icon_url.clone(),
                preinstalled: false,
                catalog_blocked: false,
                status_label: "Installed".to_string(),
                is_update: true,
                is_installing: false,
                install_failed: false,
                failure_text: String::new(),
                awaiting_install: false,
                checked: true,
                tracked_app_id: Some(launcher.id),
                show_no_release_hint: false,
                package_name: launcher.package_name.clone(),
                label: launcher.name.clone(),
                is_launcher: true,
            },
        );
    }

    let offline_override_used = latest_status
        .as_ref()
        .map(|s| s.offline_override_used)
        .unwrap_or(false);

    let now_ms = now_epoch_ms();
    let (lock_override, lock_override_remaining) = match policy.active_lock_override(now_ms) {
        Some((mode, until)) => (
            Some(mode.to_string()),
            until
                .map(|u| remaining_label(u, now_ms))
                .unwrap_or_default(),
        ),
        None => (None, String::new()),
    };
    let lock_state_label = latest_status
        .as_ref()
        .map(|s| lock_reason_label(&s.lock_reason))
        .unwrap_or_default();

    // Allowed apps (the only ones a kid can open), plus any already skipping the filter so they
    // can always be unticked again.
    let bypassed: std::collections::HashSet<String> =
        policy.vpn_bypass_packages().into_iter().collect();
    let mut vpn_bypass_apps: Vec<VpnBypassRow> = installed
        .iter()
        .filter(|app| allowed.contains(&app.package_name) || bypassed.contains(&app.package_name))
        .map(|app| VpnBypassRow {
            package_name: app.package_name.clone(),
            label: app.label.clone(),
            checked: bypassed.contains(&app.package_name),
        })
        .collect();
    vpn_bypass_apps.sort_by_key(|row| row.label.to_lowercase());
    vpn_bypass_apps.dedup_by(|a, b| a.package_name == b.package_name);
    let vpn_bypass_count = vpn_bypass_apps.iter().filter(|row| row.checked).count();

    let groups = app_groups::groups_for_device(&state, id).await;
    let today = chrono::Local::now().format("%Y-%m-%d").to_string();
    let app_groups_note = app_groups::usage_note(&groups, latest_status.as_ref());
    let app_pauses = match sqlx::query_as::<_, (String, i64)>(
        "SELECT package_name,resume_until_ms FROM device_app_pauses WHERE device_id=?"
    ).bind(id).fetch_all(&state.db).await {
        Ok(rows) => rows.into_iter().collect(),
        Err(_) => return axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut app_groups = app_groups::summaries(&groups, now_ms, &today);
    let labels: HashMap<_, _> = installed.iter().map(|app| (&app.package_name, &app.label)).collect();
    for group in &mut app_groups {
        for (pkg, name) in &mut group.members {
            if let Some(label) = labels.get(pkg) { *name = (*label).clone(); }
        }
        group.members.sort_by_key(|(_, label)| label.to_lowercase());
        for (pkg, name, _, _) in &mut group.passes {
            if let Some(label) = labels.get(pkg) { *name = (*label).clone(); }
        }
    }
    let time_report = app_groups::time_report(&installed, &groups);

    let google_report = sqlx::query_scalar::<_,Option<String>>("SELECT capabilities_json FROM device_capabilities WHERE device_id=?")
        .bind(id).fetch_optional(&state.db).await.ok().flatten().flatten()
        .and_then(|json| serde_json::from_str::<serde_json::Value>(&json).ok());
    let mut google_play_reported:String=match google_report.as_ref().and_then(|v|v["google_play_compatibility"].as_bool()) {
        Some(true)=>"Enabled (device-reported)".into(), Some(false)=>"Disabled (device-reported)".into(),
        None=>"Not reported by device".into(),
    };
    let play=installed.iter().find(|app|app.package_name=="com.android.vending");
    if let Some(app)=play {
        google_play_reported.push_str(&format!("; client installed={} enabled={} hidden={} suspended={}",
            app.installed,
            app.observed_enabled.map(|v|v.to_string()).unwrap_or("unknown".into()),
            app.observed_hidden.map(|v|v.to_string()).unwrap_or("unknown".into()),
            app.observed_suspended.map(|v|v.to_string()).unwrap_or("unknown".into())));
        let ready = app.installed && app.observed_enabled==Some(true) &&
            app.observed_hidden==Some(false) && app.observed_suspended==Some(false) &&
            google_report.as_ref().and_then(|v|v["google_play_containment"].as_bool())==Some(true) &&
            google_report.as_ref().and_then(|v|v["google_play_compatibility"].as_bool())==Some(true);
        google_play_reported.push_str(if ready {
            "; background client available under verified containment (delivery/licensing not proven)"
        } else { "; background compatibility availability not verified" });
    }
    let google_storefront_reported=if play.is_some_and(|a| a.observed_hidden==Some(true) || a.observed_suspended==Some(true)) {
        "Blocked by reported hiding/suspension".into()
    } else if google_report.as_ref().and_then(|v|v["google_play_containment"].as_bool())==Some(true) {
        "Blocked by device-verified lock-task containment, including indirect activity starts".into()
    } else { "Unverified — do not assume storefront access is blocked".into() };
    let protected_apps: HashSet<String> = installed.iter()
        .filter(|app| app.access_class.as_deref() == Some("protected_service"))
        .map(|app| app.package_name.clone()).collect();
    let network_labels = super::network::policy_labels(&state,id).await;
    let source_rows:Vec<(i64,String,Option<String>)>=sqlx::query_as("SELECT t.id,COALESCE(o.installation_source,t.installation_source),o.installation_source FROM tracked_apps t LEFT JOIN device_installation_sources o ON o.tracked_app_id=t.id AND o.device_id=?")
        .bind(id).fetch_all(&state.db).await.unwrap_or_default();
    let installation_sources:HashMap<i64,String>=source_rows.iter().map(|(id,source,_)|(*id,source.clone())).collect();
    let installation_overrides:HashMap<i64,String>=source_rows.into_iter().filter_map(|(id,_,source)|source.map(|s|(id,s))).collect();
    for row in &mut apps {
        if pending_uninstalls.contains(&row.package_name) {
            row.status_label = "Uninstall requested · waiting for device report".into();
            continue;
        }
        if !row.is_update && !row.checked && allowed.contains(&row.package_name) && !row.catalog_blocked {
            row.status_label = "Not installed · still allowed".into();
            row.show_no_release_hint = false;
            continue;
        }
        if row.tracked_app_id.and_then(|id|installation_sources.get(&id)).is_some_and(|s|s=="google_play") {
            row.show_no_release_hint=false;row.is_installing=false;row.awaiting_install=false;
            row.install_failed=false;row.failure_text.clear();
            let observed=installed.iter().find(|a|a.package_name==row.package_name && a.installed);
            row.status_label=match observed {
                Some(a) if a.installer_package.as_deref()==Some("com.android.vending")=>"Installed through Google Play",
                Some(_)=>"Installed · Google Play acquisition unverified",
                None if row.checked=>"Approved · awaiting Google Play installation",
                None=>"Not installed · Google Play",
            }.into();
        }
    }
    let installer_labels = installed.iter().filter(|a| a.installed).filter_map(|a| {
        let label = match a.installer_package.as_deref() {
            Some("com.android.vending") => "Google Play",
            Some("com.kidslauncher.mdm") => "MDM APK",
            _ => return None,
        };
        Some((a.package_name.clone(),label))
    }).collect();
    let delivery_tests = all_tracked.iter()
        .filter(|a| a.mdm_result != "Untested" || a.play_result != "Untested" || !a.compatibility_note.is_empty())
        .map(|a| (a.id,format!("MDM: {} · Play: {} — {}",a.mdm_result,a.play_result,a.compatibility_note)))
        .collect();
    let app_evidence: HashMap<String,String> = apps.iter().map(|row| {
        let evidence = installed.iter().find(|app| app.package_name == row.package_name)
            .map(|app| format!("{}Reported hidden: {} · suspended: {} · installer: {} · version: {} ({}) · restriction: {}",
                if row.checked && app.observed_hidden == Some(true) {
                    "Enforcement mismatch: requested approved but reported hidden. Check applied policy revision and parent-maintenance state. "
                } else if row.checked && app.access_restriction.is_some() {
                    "Installed; temporarily restricted by reported schedule or app group. "
                } else if row.checked && app.observed_suspended == Some(true) {
                    "Requested approved but reported suspended: check app-group restrictions and package-access compliance failures. "
                } else if row.checked && app.installed && app.observed_hidden==Some(false) &&
                    app.observed_suspended==Some(false) && app.observed_enabled==Some(true) {
                    "Installed; reported accessible under app policy. "
                } else { "" },
                app.observed_hidden.map(|v| if v {"yes"} else {"no"}).unwrap_or("unknown"),
                app.observed_suspended.map(|v| if v {"yes"} else {"no"}).unwrap_or("unknown"),
                app.installer_package.as_deref().unwrap_or("unknown"),
                app.version_name.as_deref().unwrap_or("unknown"),
                app.version_code.map(|v|v.to_string()).unwrap_or("unknown".into()),
                app.access_restriction.as_deref().unwrap_or("none reported")))
            .unwrap_or_else(|| "No observed application-state report".into());
        let network = network_labels.as_ref().map(|(default, global, local)| {
            let (minutes, source) = local.get(&row.package_name).map(|m| (*m,"device override"))
                .or_else(|| global.get(&row.package_name).map(|m| (*m,"inherited app rule")))
                .unwrap_or((*default,"inherited device default"));
            let mode = match minutes { -1 => "allowed".into(), 0 => "blocked".into(), n => format!("{n}-minute launch window") };
            format!("Desired network: {mode} ({source}); live connectivity not inferred")
        }).unwrap_or_else(|| "Network policy unavailable".into());
        (row.package_name.clone(),format!("{evidence} · {network}"))
    }).collect();
    Html(
        DeviceDetailTemplate {
            kiosk_minutes: sqlx::query_scalar::<_,i64>("SELECT kiosk_pause_until_ms FROM device_policy WHERE device_id=?")
                .bind(id).fetch_one(&state.db).await.map(|until| (until-now_epoch_ms()+59999).max(0)/60000).unwrap_or(0),
            app_pauses,
            pause_now_ms: now_ms,
            pending_uninstalls,
            installation_sources,
            installation_overrides,
            app_evidence,
            installer_labels,
            delivery_tests,
            protected_apps,
            volume_limits: [
                ("speaker_max".into(), "Built-in speakers".into(), policy.speaker_max),
                ("wired_max".into(), "Wired / USB headphones".into(), policy.wired_max),
                ("bluetooth_max".into(), "Bluetooth audio".into(), policy.bluetooth_max),
            ],
            title: device.name.clone(),
            pin_configured: policy.override_pin_hash.is_some(),
            offline_override_used,
            vpn_filter_enabled: policy.vpn_filter_enabled,
            google_play_compatibility: policy.google_play_compatibility,
            google_play_reported,
            google_storefront_reported,
            device,
            apps,
            latest_status,
            compliance,
            lock_override,
            lock_override_remaining,
            lock_state_label,
            app_groups,
            time_report,
            app_groups_note,
            vpn_bypass_apps,
            vpn_bypass_count,
            policy_setup_required: policy.policy_state == "setup_required",
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

/// Explicitly activates the safest usable policy: an active empty allowlist.
/// This must be available before a phone has reported inventory or capability
/// evidence; old launchers still fail closed on the resulting empty list.
pub async fn activate_empty_allowlist(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    let result = sqlx::query(
        "UPDATE device_policy SET allowlist_json = '[]', policy_state = 'active', \
         app_access_mode = 'allowlist', policy_revision = policy_revision + 1, \
         updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(id)
    .execute(&state.db)
    .await;
    match result {
        Ok(done) if done.rows_affected() == 1 => {
            let _ = state.command_notify.send(id);
            Redirect::to(&format!("/devices/{id}")).into_response()
        }
        Ok(_) => axum::http::StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!("could not activate empty allowlist for device {id}: {error}");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Flips one row of the unified Apps list for one device - a standalone auto-submitting toggle
/// (see device_detail.html), not folded into the big `update_policy` form like the rest of a
/// device's settings. Deliberately different from that form's "edit several things, then click
/// Save" pattern - live testing (back when this was two separate lists) showed an admin checking
/// a box and *not* separately scrolling down to hit an unrelated form's Save button, since every
/// other on/off switch in this app already auto-saves on change. The launcher's own row never
/// reaches this handler - its checkbox in the template is `disabled`, and a disabled control can't
/// be interacted with to submit a request in the first place.
///
/// Takes both `package_name` and `tracked_app_id` as (independently optional) form fields rather
/// than a single path-scoped id, since a row here might be catalog-only (no package name on file
/// yet), install-only (a preinstalled or otherwise-installed app never added to the catalog), or
/// both - see `UnifiedAppRow`'s own doc comment. At least one is expected to be present; a toggle
/// with neither is a no-op.
///
/// Checking: adds the `device_tracked_apps` row if there's a catalog entry to track (so a
/// not-yet-installed app actually gets pushed, and an already-installed one starts picking up
/// future updates), and allows the package if there's one on file - both no-ops if already in
/// that state.
///
/// Unchecking: removes the `device_tracked_apps` row and disallows the package the same way.
/// Whether it *also* queues a silent uninstall depends on current on-device status - a preinstalled
/// app can never actually be uninstalled (only suspended/hidden), so that step is skipped entirely
/// for one; any other currently-installed package gets queued via `device_pending_uninstalls`,
/// same as before this was generalized from tracked-apps-only.
pub async fn toggle_app(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(form): Form<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let checked = form.contains_key("selected");
    let package_name = form
        .get("package_name")
        .map(String::as_str)
        .unwrap_or("")
        .to_string();
    let tracked_app_id: Option<i64> = form.get("tracked_app_id").and_then(|s| s.parse().ok());

    let result = apply_apps(
        State(state),
        Path(id),
        axum::Json(vec![AppChange {
            uninstall_only: false,
            checked,
            tracked_app_id,
            package_name,
        }]),
    )
    .await;
    if !result.status().is_success() {
        return result;
    }
    Redirect::to(&format!("/devices/{id}")).into_response()
}

#[derive(Deserialize)]
pub struct AppChange {
    #[serde(default)]
    uninstall_only: bool,
    checked: bool,
    tracked_app_id: Option<i64>,
    package_name: String,
}

pub async fn apply_apps(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    axum::Json(changes): axum::Json<Vec<AppChange>>,
) -> axum::response::Response {
    use axum::http::StatusCode;
    if changes.is_empty() || changes.len() > 2048 {
        return (StatusCode::BAD_REQUEST, "Invalid number of app changes").into_response();
    }
    let all_tracked = match sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps")
        .fetch_all(&state.db)
        .await
    {
        Ok(apps) => apps,
        Err(error) => {
            tracing::error!("loading catalog for device {id}: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let canonical_launcher_id = canonical_launcher_id(&state, &all_tracked).await;
    let result: Result<_, sqlx::Error> = async {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let json: Option<String> = sqlx::query_scalar(
            "SELECT installed_apps_json FROM device_status WHERE device_id = ? AND installed_apps_json IS NOT NULL ORDER BY reported_at DESC, id DESC LIMIT 1"
        ).bind(id).fetch_optional(&mut *tx).await?;
        let installed: Vec<InstalledApp> = serde_json::from_str(json.as_deref().unwrap_or("[]")).map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
        for change in changes {
            let pkg = change.package_name.as_str();
            if change.checked && matches!(pkg, "com.android.settings" | "com.android.vending" | "com.google.android.gms" | "com.google.android.gsf") {
                return Ok((StatusCode::BAD_REQUEST, "Android Settings and Google Play Store are reserved for parent maintenance."));
            }
            if (!pkg.is_empty() && !crate::permissions::is_valid_package_name(pkg)) || pkg.len() > 255 {
                return Ok((StatusCode::BAD_REQUEST, "Invalid Android package name."));
            }
            let phone_app = installed.iter().find(|a| a.package_name == pkg);
            if phone_app.is_some_and(|app| app.access_class.as_deref() == Some("protected_service")) {
                return Ok((StatusCode::BAD_REQUEST,"This package provides an enabled protected system service; its foreground UI is not approved here."));
            }
            if let Some(tid) = change.tracked_app_id {
                let track: Option<String> = sqlx::query_scalar("SELECT package_name FROM tracked_apps WHERE id=?")
                    .bind(tid).fetch_optional(&mut *tx).await?;
                if track.as_deref() != Some(pkg) || canonical_launcher_id == Some(tid) {
                    return Ok((StatusCode::CONFLICT,"The catalog entry changed; review your selections."));
                }
            } else if phone_app.is_none()
                && !sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM device_policy p,json_each(p.allowlist_json) j WHERE p.device_id=? AND j.value=?)")
                    .bind(id).bind(pkg).fetch_one(&mut *tx).await?
                && !(change.checked
                    && sqlx::query_scalar::<_, bool>(
                        "SELECT EXISTS(SELECT 1 FROM device_catalog_blocks WHERE device_id = ? AND package_name = ?) \
                         OR EXISTS(SELECT 1 FROM device_pending_uninstalls WHERE device_id = ? AND package_name = ?)",
                    )
                    .bind(id)
                    .bind(pkg)
                    .bind(id)
                    .bind(pkg)
                    .fetch_one(&mut *tx)
                    .await?)
            {
                return Ok((StatusCode::CONFLICT,"The app is no longer reported by the phone."));
            }
            if pkg == crate::handlers::device_api::PRODUCTION_LAUNCHER_PACKAGE {
                return Ok((StatusCode::BAD_REQUEST,"The device launcher must remain installed."));
            }
            if change.uninstall_only {
                if change.checked || pkg.is_empty() || !phone_app.is_some_and(|a| a.installed && !a.preinstalled)
                    || matches!(pkg, "com.android.settings" | "com.android.vending" | "com.google.android.gms" | "com.google.android.gsf")
                    || sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM device_catalog_blocks WHERE device_id=? AND package_name=?)")
                        .bind(id).bind(pkg).fetch_one(&mut *tx).await?
                {
                    return Ok((StatusCode::CONFLICT,"Refresh the device page. Only installed, unblocked user apps can be removed once."));
                }
                // Stop delivery without changing access, source overrides or catalog eligibility.
                sqlx::query("DELETE FROM device_tracked_apps WHERE device_id=? AND tracked_app_id IN
                             (SELECT id FROM tracked_apps WHERE package_name=?)")
                    .bind(id).bind(pkg).execute(&mut *tx).await?;
                // Retire the completed install cycle. A later Play tap needs a fresh
                // request ID for notification deduplication; event history is retained.
                let old = sqlx::query_scalar::<_,i64>("DELETE FROM app_requests WHERE device_id=? AND package_name=? AND status='approved' RETURNING id")
                    .bind(id).bind(pkg).fetch_optional(&mut *tx).await?;
                if let Some(request) = old {
                    sqlx::query("UPDATE parent_events SET actionable_state='resolved' WHERE device_id=? AND event_id IN (?,?)")
                        .bind(id).bind(format!("request-{request}-app_request_created"))
                        .bind(format!("request-{request}-app_request_decided")).execute(&mut *tx).await?;
                }
                sqlx::query("INSERT OR IGNORE INTO device_pending_uninstalls(device_id,package_name) VALUES (?,?)")
                    .bind(id).bind(pkg).execute(&mut *tx).await?;
                continue;
            }
            save_app_selection(&mut tx,id,change.checked,change.tracked_app_id,pkg,
                phone_app.is_some_and(|a| a.installed && !a.preinstalled)).await?;
        }
        // App assignments/blocks are parent authority, not inventory authority.
        // One committed revision covers the entire submitted batch.
        sqlx::query("UPDATE device_policy SET policy_state = 'active', policy_revision = policy_revision + 1, updated_at = datetime('now') WHERE device_id = ?")
            .bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok((StatusCode::NO_CONTENT,""))
    }.await;
    match result {
        Ok((StatusCode::NO_CONTENT, _)) => {
            let _ = state.command_notify.send(id);
            StatusCode::NO_CONTENT.into_response()
        }
        Ok(failure) => failure.into_response(),
        Err(e) => {
            tracing::error!("app batch for device {id}: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "App changes were not applied",
            )
                .into_response()
        }
    }
}

pub(super) async fn save_app_selection(
    tx: &mut sqlx::SqliteConnection,
    id: i64,
    checked: bool,
    tracked_app_id: Option<i64>,
    package_name: &str,
    uninstall: bool,
) -> Result<(), sqlx::Error> {
    if !package_name.is_empty() {
        if checked {
            sqlx::query(
                "DELETE FROM device_catalog_blocks WHERE device_id = ? AND package_name = ?",
            )
            .bind(id)
            .bind(&package_name)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM device_pending_uninstalls WHERE device_id = ? AND package_name = ?",
            )
            .bind(id)
            .bind(&package_name)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query("INSERT OR IGNORE INTO device_catalog_blocks(device_id, package_name) VALUES (?, ?)")
                    .bind(id).bind(&package_name).execute(&mut *tx).await?;
        }
    }
    if checked {
        if let Some(tid) = tracked_app_id {
            assign_tracked_app(tx, id, tid, package_name).await?;
        } else if !package_name.is_empty() {
            allow_package(tx, id, package_name).await?;
        }
    } else {
        if let Some(tid) = tracked_app_id {
            if package_name.is_empty() {
                sqlx::query(
                    "DELETE FROM device_tracked_apps WHERE device_id = ? AND tracked_app_id = ?",
                )
                .bind(id)
                .bind(tid)
                .execute(&mut *tx)
                .await?;
            } else {
                // Catalog duplicates must not keep an app installable after
                // its package is blocked. They are one package-level choice.
                sqlx::query(
                    "DELETE FROM device_tracked_apps WHERE device_id = ? \
                     AND tracked_app_id IN (SELECT id FROM tracked_apps WHERE package_name = ?)",
                )
                .bind(id)
                .bind(package_name)
                .execute(&mut *tx)
                .await?;
            }
        }
        if !package_name.is_empty() {
            sqlx::query("UPDATE device_policy SET allowlist_json = (SELECT json_group_array(value) FROM json_each(allowlist_json) WHERE value != ?), policy_revision = policy_revision + 1, updated_at = datetime('now') WHERE device_id = ? AND EXISTS (SELECT 1 FROM json_each(allowlist_json) WHERE value = ?)")
                .bind(&package_name).bind(id).bind(&package_name).execute(&mut *tx).await?;
            if uninstall {
                sqlx::query(
                    "INSERT OR IGNORE INTO device_pending_uninstalls (device_id, package_name) \
                     VALUES (?, ?)",
                )
                .bind(id)
                .bind(&package_name)
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    Ok(())
}

async fn canonical_launcher_id(state: &AppState, apps: &[TrackedApp]) -> Option<i64> {
    for app in apps {
        let Some(release_id) = app.latest_release_id.as_deref() else {
            continue;
        };
        let Some(release) = crate::releases::load(state, release_id).await else {
            continue;
        };
        if crate::handlers::device_api::is_verified_production_launcher(app, &release) {
            return Some(app.id);
        }
    }
    None
}

pub(crate) async fn assign_tracked_app(
    conn: &mut sqlx::SqliteConnection,
    device_id: i64,
    tracked_app_id: i64,
    package: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT OR IGNORE INTO device_tracked_apps(device_id, tracked_app_id) VALUES (?, ?)",
    )
    .bind(device_id)
    .bind(tracked_app_id)
    .execute(&mut *conn)
    .await?;
    if !package.is_empty() {
        allow_package(conn, device_id, package).await?;
    }
    Ok(())
}

/// Modify the JSON array in SQLite so a heartbeat cannot lose a concurrent selection.
async fn allow_package(
    conn: &mut sqlx::SqliteConnection,
    id: i64,
    package: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE device_policy SET allowlist_json = json_insert(coalesce(allowlist_json, '[]'), '$[#]', ?), policy_revision=policy_revision+1, updated_at = datetime('now')
        WHERE device_id = ? AND NOT EXISTS (SELECT 1 FROM json_each(allowlist_json) WHERE value = ?)
        AND NOT EXISTS (SELECT 1 FROM device_catalog_blocks WHERE device_id = ? AND package_name = ?)")
        .bind(package).bind(id).bind(package).bind(id).bind(package).execute(conn).await?;
    Ok(())
}

pub(crate) async fn add_to_allowlist(state: &AppState, device_id: i64, package_name: &str) {
    let result: Result<(), sqlx::Error> = async {
        let mut conn = state.db.acquire().await?;
        allow_package(&mut conn, device_id, package_name).await
    }
    .await;
    if let Err(e) = result {
        tracing::error!("allowlist update for device {device_id}: {e}");
    }
}

/// Handles everything on a device's page *except* the Apps list, which is now its own set of
/// per-row [toggle_app] saves - this form used to also carry "Allowed apps" checkboxes, which
/// needed the allowlist-reconciliation dance now gone from here entirely (see git history if that
/// logic is ever needed for reference). `Form<HashMap<...>>` is safe to use directly again now
/// that nothing here is a repeated-name checkbox group.
pub async fn kiosk_pause(
    State(state):State<AppState>, Path(id):Path<i64>, Form(fields):Form<HashMap<String,String>>,
) -> Result<Redirect,axum::http::StatusCode> {
    use axum::http::StatusCode;
    let minutes=fields.get("minutes").and_then(|s|s.parse::<i64>().ok())
        .filter(|n|matches!(n,0|5|15|30)).ok_or(StatusCode::BAD_REQUEST)?;
    let until=if minutes==0 {0} else {now_epoch_ms()+minutes*60000};
    let changed=sqlx::query("UPDATE device_policy SET kiosk_pause_until_ms=?,policy_revision=policy_revision+1,
        updated_at=CURRENT_TIMESTAMP WHERE device_id=? AND ( ?=0 OR (policy_state='active' AND kiosk_desired=1))")
        .bind(until).bind(id).bind(minutes).execute(&state.db).await.map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)?;
    if changed.rows_affected()!=1 {return Err(StatusCode::CONFLICT)}
    let _=state.command_notify.send(id);
    Ok(Redirect::to(&format!("/devices/{id}")))
}

pub async fn update_google_play(
    State(state):State<AppState>, Path(id):Path<i64>,
    Form(fields):Form<std::collections::HashMap<String,String>>,
) -> impl IntoResponse {
    match sqlx::query("UPDATE device_policy SET google_play_compatibility=?,policy_revision=policy_revision+1,updated_at=CURRENT_TIMESTAMP WHERE device_id=?")
        .bind(fields.contains_key("google_play_compatibility")).bind(id).execute(&state.db).await {
        Ok(done) if done.rows_affected()==1 => {
            let _=state.command_notify.send(id);
            Redirect::to(&format!("/devices/{id}#google-play")).into_response()
        },
        Ok(_) => axum::http::StatusCode::NOT_FOUND.into_response(),
        Err(_) => axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn update_policy(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    Form(fields): Form<std::collections::HashMap<String, String>>,
) -> impl IntoResponse {
    let field = |k: &str| fields.get(k).cloned().unwrap_or_default();

    // Home, status bar info, recents, notifications, and the power button menu don't let a kid
    // reach anything outside the pinned/allowed app set - Home just re-navigates within it,
    // recents only lists apps already in it, status bar info is read-only, notifications can only
    // come from allowed apps, and the power button menu just offers power off/restart/etc, not
    // app access. None of these are real restrictions, just navigation/system convenience, so
    // they're always on rather than admin-configurable - previously notifications and the power
    // button menu had their own checkboxes, but there was never a real reason for a parent to want
    // either one off while kiosk mode is on, so those were removed (see device_detail.html).
    //
    // Keyguard is also forced on unconditionally, for a very different reason: a real device got
    // stuck at boot after GrapheneOS's own auto-reboot-after-inactivity feature re-locked storage
    // (Before First Unlock/FBE) while this bit was off. LOCK_TASK_FEATURE_KEYGUARD is disabled by
    // default in lock-task mode, and that suppression is a DevicePolicyManager-level setting
    // enforced by system_server itself - it keeps applying even before the device is decrypted,
    // when this app's own process can't run at all (its components aren't resolvable pre-unlock).
    // With keyguard off and this app the exclusive enforced Home app, there was no lock screen to
    // enter a PIN into *and* no launcher available either - a total deadlock recoverable only via
    // hardware-level recovery mode. Forcing this bit on guarantees Android's own (already
    // direct-boot-aware) keyguard can always come up after any reboot, regardless of kiosk
    // config. The real tradeoff: every kiosk-mode device now also requires a PIN to resume from
    // sleep, not just after a reboot - Android doesn't expose those as separate bits.
    let lock_task_features: i64 = DEFAULT_LOCK_TASK_FEATURES;

    let vpn_filter_enabled = fields.contains_key("vpn_filter_enabled");

    // The PIN fields are optional on every save (this form saves everything
    // together) - leave the stored hash/salt untouched unless the admin
    // actually typed a new PIN or explicitly asked to clear it, so blank
    // fields on an unrelated save can't silently wipe an already-configured
    // PIN.
    let current =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let current_pin = current.as_ref().and_then(|p| p.override_pin_hash.clone());
    let current_salt = current.as_ref().and_then(|p| p.override_pin_salt.clone());

    let new_pin = field("new_pin");
    let new_pin = new_pin.trim();
    let (override_pin_hash, override_pin_salt, pin_event) = if fields.contains_key("clear_pin") {
        (None, None, Some("override_pin_cleared"))
    } else if !new_pin.is_empty() {
        if new_pin.len() >= 6 && new_pin.chars().all(|c| c.is_ascii_digit()) {
            let (hash, salt) = security::hash_pin(new_pin);
            (Some(hash), Some(salt), Some("override_pin_changed"))
        } else {
            // Invalid PIN typed - ignore it rather than fail the whole save,
            // keeping whatever was already configured.
            (current_pin, current_salt, None)
        }
    } else {
        (current_pin, current_salt, None)
    };

    if let Some(event_type) = pin_event {
        security::record_security_event(
            &state.db,
            event_type,
            Some(&admin.username),
            None,
            Some(&format!("device {id}")),
        )
        .await;
    }

    sqlx::query(
        "UPDATE device_policy SET kiosk_desired = 1, \
         lock_task_features = ?, override_pin_hash = ?, override_pin_salt = ?, \
          quick_controls_mask = ?, vpn_filter_enabled = ?, \
         policy_revision = policy_revision + 1, updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(lock_task_features)
    .bind(&override_pin_hash)
    .bind(&override_pin_salt)
    .bind(0_i64)
    .bind(vpn_filter_enabled)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    // Nudges the device to re-sync immediately over the same SSE connection Find My Device uses
    // for ring/lock, rather than waiting out the rest of the background poll interval - the nudge
    // itself carries no data, the device just re-fetches /api/devices/policy on it, so this reuses
    // the exact same dispatch path as a normal scheduled sync.
    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}"))
}

/// Longest "Lock now"/"Unlock now" duration accepted from the form - anything longer should just
/// use "until I change it" instead.
const MAX_LOCK_OVERRIDE_MINUTES: i64 = 7 * 24 * 60;

#[derive(Deserialize)]
pub struct LockOverrideForm {
    /// `lock`, `unlock`, or `schedule` (clear the override and follow the schedule again).
    action: String,
    /// Blank = until the parent changes it.
    #[serde(default)]
    duration_minutes: String,
}

/// The device page's "Lock now" / "Unlock now" / "Back to schedule" buttons. Overrides the
/// bedtime/screen-time schedule for this one device, for a set time or until changed - it's only
/// about the screen-time lock, not the app allowlist or anything else. Delivered the same way as
/// any policy save: an SSE nudge, then the phone re-fetches `/api/devices/policy` (see
/// `PolicyResponse.lock_override`), and the phone checks the end time against its own clock so it
/// goes back to the schedule on time even if it's offline by then.
pub async fn set_lock_override(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<LockOverrideForm>,
) -> impl IntoResponse {
    let (mode, until_ms) = match form.action.as_str() {
        "lock" | "unlock" => {
            let until_ms = form
                .duration_minutes
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|m| (1..=MAX_LOCK_OVERRIDE_MINUTES).contains(m))
                .map(|m| now_epoch_ms() + m * 60_000);
            (Some(form.action.as_str()), until_ms)
        }
        "schedule" => (None, None),
        _ => return Redirect::to(&format!("/devices/{id}")),
    };

    sqlx::query(
        "UPDATE device_policy SET lock_override = ?, lock_override_until_ms = ?, \
         policy_revision = policy_revision + 1, updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(mode)
    .bind(until_ms)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}"))
}

/// Saves which apps skip the launcher's content-filter VPN on this device (repeated `packages`
/// checkboxes, so raw form parsing - see the `Form` gotcha in CLAUDE.md). For apps that refuse to
/// work while any VPN is running: the launcher (v0.57.0+) leaves them out of the VPN entirely, so
/// Android reports no VPN to them - and their traffic isn't filtered. Delivered like any policy
/// save (SSE nudge, then the phone re-fetches its policy).
pub async fn set_vpn_bypass(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let mut packages: Vec<String> = form_urlencoded::parse(&body)
        .filter(|(key, _)| key == "packages")
        .map(|(_, value)| value.trim().to_string())
        .filter(|p| !p.is_empty() && p.len() <= 255)
        .collect();
    packages.sort();
    packages.dedup();
    let json = (!packages.is_empty())
        .then(|| serde_json::to_string(&packages).unwrap_or_else(|_| "[]".to_string()));

    sqlx::query(
        "UPDATE device_policy SET vpn_bypass_json = ?, policy_revision = policy_revision + 1, \
         updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(json)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let _ = state.command_notify.send(id);

    Redirect::to(&format!("/devices/{id}#vpn-bypass"))
}

pub async fn delete_device(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    sqlx::query("DELETE FROM devices WHERE id = ?")
        .bind(id)
        .execute(&state.db)
        .await
        .ok();

    Redirect::to("/")
}

#[cfg(test)]
mod compliance_tests {
    use super::*;

    #[tokio::test]
    async fn google_play_control_does_not_change_filtering_or_approval() {
        let db=sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Test')").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_policy(device_id,vpn_filter_enabled,allowlist_json) VALUES(1,0,'[\"school.app\"]')").execute(&db).await.unwrap();
        let state=AppState { db:db.clone(),trusted_proxies:vec![],canonical_origin:"https://example.test".into(),
            shutdown:tokio::sync::watch::channel(false).0,command_notify:tokio::sync::broadcast::channel(1).0,
            dns_compiled:crate::dns_engine::empty_compiled_blocklist() };
        let response=update_google_play(State(state),Path(1),Form(HashMap::from([("google_play_compatibility".into(),"on".into())]))).await.into_response();
        assert!(response.status().is_redirection());
        let row:(bool,bool,String)=sqlx::query_as("SELECT google_play_compatibility,vpn_filter_enabled,allowlist_json FROM device_policy WHERE device_id=1").fetch_one(&db).await.unwrap();
        assert_eq!(row,(true,false,"[\"school.app\"]".into()));
    }

    #[tokio::test]
    async fn approval_only_policy_requires_containment_in_forward_migration() {
        let db=sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Existing')").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_policy(device_id,policy_state,app_access_mode,allowlist_json,kiosk_desired,network_default_minutes) VALUES(1,'active','allowlist','[\"school.app\"]',0,10)")
            .execute(&db).await.unwrap();
        sqlx::query(include_str!("../../migrations/0055_require_approved_app_containment.sql")).execute(&db).await.unwrap();
        let row:(bool,String,i64)=sqlx::query_as("SELECT kiosk_desired,allowlist_json,network_default_minutes FROM device_policy WHERE device_id=1")
            .fetch_one(&db).await.unwrap();
        assert_eq!(row,(true,"[\"school.app\"]".into(),10));
    }

    #[test]
    fn play_inventory_preserves_provenance_version_and_group_restriction() {
        let app:InstalledApp=serde_json::from_str(r#"{"package_name":"com.lego.supermario","label":"LEGO","installer_package":"com.android.vending","version_name":"1.2","version_code":123,"observed_enabled":true,"observed_hidden":false,"observed_suspended":true,"access_restriction":"app_group:PAUSED"}"#).unwrap();
        assert_eq!(app.installer_package.as_deref(),Some("com.android.vending"));
        assert_eq!(app.version_code,Some(123));
        assert_eq!(app.observed_enabled,Some(true));
        assert_eq!(app.access_restriction.as_deref(),Some("app_group:PAUSED"));
    }

    #[test]
    fn legacy_inventory_does_not_claim_observed_enforcement() {
        let app:InstalledApp=serde_json::from_str(r#"{"package_name":"school.app","label":"School"}"#).unwrap();
        assert!(app.access_class.is_none());
        assert!(app.observed_hidden.is_none());
        assert!(app.observed_suspended.is_none());
        assert!(app.installer_package.is_none());
        assert!(app.observed_enabled.is_none());
        assert!(app.version_code.is_none());
    }

    #[tokio::test]
    async fn secure_default_migration_preserves_approvals_and_network_policy() {
        let db=sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Existing'),(2,'Approved')")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_policy(device_id,policy_state,app_access_mode,allowlist_json,network_default_minutes) VALUES(1,'active','unrestricted','[\"approved.app\",\"com.android.vending\"]',0),(2,'active','allowlist','[\"school.app\"]',-1)")
            .execute(&db).await.unwrap();
        sqlx::query(include_str!("../../migrations/0053_secure_application_defaults.sql"))
            .execute(&db).await.unwrap();
        let row:(String,String,i64)=sqlx::query_as("SELECT app_access_mode,allowlist_json,network_default_minutes FROM device_policy WHERE device_id=1")
            .fetch_one(&db).await.unwrap();
        assert_eq!(row,("allowlist".into(),"[\"approved.app\"]".into(),0));
        let untouched:(String,i64)=sqlx::query_as("SELECT allowlist_json,policy_revision FROM device_policy WHERE device_id=2")
            .fetch_one(&db).await.unwrap();
        assert_eq!(untouched,("[\"school.app\"]".into(),1));
    }

    #[tokio::test]
    async fn device_page_shows_only_its_latest_report_and_distinguishes_missing_evidence() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let state = AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: "https://example.test".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            command_notify: tokio::sync::broadcast::channel(1).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
        };
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet'),(2,'Other')")
            .execute(&db)
            .await
            .unwrap();
        async fn page(state: &AppState, id: i64) -> String {
            let response = view_device(State(state.clone()), Path(id))
                .await
                .into_response();
            assert!(response.status().is_success());
            let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap();
            String::from_utf8(bytes.to_vec()).unwrap()
        }
        sqlx::query("INSERT INTO device_compliance(device_id, control_failures_json, reported_at) VALUES(1, ?, '2026-11-29 12:34:56')")
            .bind(r#"[{"control":"package_suspension","reason":"failed_packages=com.example.protected"}]"#).execute(&db).await.unwrap();
        let reported = page(&state, 1).await;
        assert!(reported.contains("2026-11-29 12:34:56 UTC"));
        assert!(reported.contains("<code>com.example.protected</code>"));
        let other = page(&state, 2).await;
        assert!(other.contains("No compliance report received"));
        assert!(!other.contains("com.example.protected"));
        sqlx::query("UPDATE device_compliance SET control_failures_json=? WHERE device_id=1")
            .bind(r#"[{"control":"com.android.settings:android.permission.CAMERA","reason":"grant_state=0 granted=true"},{"control":"com.android.settings:android.permission.READ_CONTACTS","reason":"grant_state=0 granted=true"},{"control":"package_suspension","reason":"other failure"}]"#)
            .execute(&db).await.unwrap();
        let grouped = page(&state, 1).await;
        assert!(grouped.contains("<details><summary>Older permission records"));
        assert!(grouped.contains("<details><summary>App visibility and suspension · 1"));
        assert!(grouped.contains("Android Settings · 2 still granted"));
        assert!(grouped.contains("android.permission.CAMERA"));
        assert!(grouped.contains("other failure"));
        sqlx::query("UPDATE device_compliance SET control_failures_json=? WHERE device_id=1")
            .bind(r#"[{"control":"com.android.settings:android.permission.CAMERA","reason":"grant_state=0 granted=true"}]"#)
            .execute(&db).await.unwrap();
        let legacy = page(&state, 1).await;
        assert!(legacy.contains("Older permission records"));
        assert!(!legacy.contains("reported problems applying"));
        assert!(!legacy.contains("No control failures were reported"));
        for (json, expected) in [
            (None, "did not include control failure details"),
            (Some("[]"), "No control failures were reported"),
            (
                Some("bad json"),
                "saved compliance report could not be read",
            ),
        ] {
            sqlx::query("UPDATE device_compliance SET control_failures_json=? WHERE device_id=1")
                .bind(json)
                .execute(&db)
                .await
                .unwrap();
            assert!(page(&state, 1).await.contains(expected));
        }
    }
}

#[cfg(test)]
mod install_failure_tests {
    use super::install_failure_text;

    #[test]
    fn explains_known_android_codes_and_keeps_the_original() {
        let text = install_failure_text(
            "INSTALL_FAILED_OLDER_SDK: Requires newer sdk version #35 (current version is #34)",
        );
        assert!(text.starts_with("needs a newer Android version"));
        assert!(text.contains("current version is #34"));
        assert_eq!(install_failure_text("something new"), "something new");
    }
}

#[cfg(test)]
mod overview_tests {
    use super::*;

    fn record() -> DeviceOverviewRecord {
        DeviceOverviewRecord {
            id: 1, name: "Alex's tablet".into(), enrolled: true,
            last_seen_at: Some("2026-12-20 10:59:00".into()),
            lock_reason: Some("NONE".into()),
            reported_at: Some("2026-12-20 10:59:00".into()),
            policy_state: Some("active".into()), custom_schedule_enabled: Some(false),
            vpn_filter_enabled: Some(true), used_minutes: Some(42), pending_requests: 2,
        }
    }

    fn now() -> chrono::NaiveDateTime {
        parse_report_time("2026-12-20 11:00:00").unwrap()
    }

    #[test]
    fn overview_distinguishes_recent_presence_from_current_restriction_evidence() {
        let row = overview_row(record(), now());
        assert!(row.online);
        assert_eq!(row.usage_text, "42 min in app groups today");
        assert_eq!(row.restriction_text, "Unlocked at last check-in");
        let mut old = record();
        old.lock_reason = Some("PARENT".into());
        old.reported_at = Some("2026-12-19 09:00:00".into());
        let row = overview_row(old, now());
        assert!(row.online); // A locked-boot heartbeat can be recent while status is old.
        assert_eq!(row.restriction_text, "Awaiting current device status");
    }

    #[test]
    fn overview_does_not_imply_usage_or_protection_when_setup_is_incomplete() {
        let mut missing = record();
        missing.enrolled = false;
        missing.used_minutes = None;
        let row = overview_row(missing, now());
        assert!(!row.online);
        assert_eq!(row.status_text, "Setup needed");
        assert_eq!(row.usage_text, "App time not reported today");
        assert_eq!(row.restriction_text, "Finish device setup");
        let mut inactive = record();
        inactive.policy_state = None;
        assert_eq!(overview_row(inactive, now()).restriction_text, "Restrictions need setup");
    }

    #[tokio::test]
    async fn overview_renders_real_scoped_usage_and_escapes_device_names() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name,enrolled_at,last_seen_at) VALUES(1,'<Alex>',datetime('now'),datetime('now')),(2,'Sam',datetime('now'),datetime('now','-1 day'))")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO device_policy(device_id,policy_state) VALUES(1,'active'),(2,'active')")
            .execute(&db).await.unwrap();
        sqlx::query("INSERT INTO app_groups(device_id,name,packages_json,usage_day,used_minutes) VALUES(1,'Games','[]',date('now','localtime'),42),(2,'Games','[]','2000-01-01',500)")
            .execute(&db).await.unwrap();
        let state = AppState {
            db: db.clone(), trusted_proxies: vec![], canonical_origin: "https://example.test".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            command_notify: tokio::sync::broadcast::channel(1).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
        };
        let response = list_devices(State(state)).await.into_response();
        assert!(response.status().is_success());
        let html = String::from_utf8(axum::body::to_bytes(response.into_body(), 1024 * 1024).await.unwrap().to_vec()).unwrap();
        assert!(html.contains("42 min in app groups today"));
        assert!(!html.contains("500 min"));
        assert!(!html.contains("<Alex>"));
        assert!(html.contains("App time not reported today"));
        assert!(html.contains("1 of 2 devices online"));
        assert!(html.contains("/devices/1/lock-override"));
        assert!(html.contains("Changes take effect when the device reconnects."));
    }
}
