//! App groups - a parent-named set of apps on one device ("Streaming", "Games") sharing one daily
//! time limit, one allowed-hours window and one pause/allow override, so a parent manages a few
//! groups instead of a setting per app. See migrations/0024_app_groups.sql.
//!
//! Everyday controls (time used, Pause/Allow) live on the device page - see [summaries]. Setting
//! groups up lives on its own page (`/devices/{id}/app-groups`) so the device page stays short.
//! The phone does all the enforcing and time counting against its own clock (kids-launcher-mdm's
//! `AppGroups.kt`), so it keeps working offline - this module only stores the rules and shows the
//! phone's last report.

use std::collections::{HashMap, HashSet};

use askama::Template;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::handlers::devices::remaining_label;
use crate::handlers::schedules::{minutes_to_time_input, time_input_to_minutes};
use crate::models::{AppGroup, Device, DevicePolicy, DeviceStatus, InstalledApp, now_epoch_ms};
use crate::security::CurrentAdmin;

/// Longest group name accepted - it has to fit on one line on the device page.
const MAX_NAME_CHARS: usize = 40;

/// Daily-limit choices offered in the edit form, in minutes.
const LIMIT_CHOICES: [i64; 9] = [15, 30, 45, 60, 90, 120, 180, 240, 360];

/// Longest Pause/Allow accepted from the form - anything longer should use "until I change it".
const MAX_OVERRIDE_MINUTES: i64 = 7 * 24 * 60;

pub async fn groups_for_device(state: &AppState, device_id: i64) -> Vec<AppGroup> {
    sqlx::query_as::<_, AppGroup>(
        "SELECT * FROM app_groups WHERE device_id = ? ORDER BY name COLLATE NOCASE, id",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
}

/// "45 min", "1 h", "1 h 30 min".
fn duration_label(minutes: i64) -> String {
    let (h, m) = (minutes / 60, minutes % 60);
    match (h, m) {
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

pub struct AppTime {
    pub label: String,
    pub group: Option<String>,
    pub duration: String,
    pub percent: i64,
}

pub struct TimeReport {
    pub day: String,
    pub total: String,
    pub rows: Vec<AppTime>,
}

pub fn time_report(installed: &[InstalledApp], groups: &[AppGroup]) -> Option<TimeReport> {
    let day = installed.iter().find(|a| a.foreground_seconds.is_some())?.usage_day.clone()?;
    let mut apps: Vec<_> = installed.iter().filter_map(|a| {
        let seconds = a.foreground_seconds?;
        (a.installed && a.usage_day.as_ref() == Some(&day) && (1..=90_000).contains(&seconds))
            .then_some((seconds, a))
    }).collect();
    apps.sort_by_key(|(seconds, _)| std::cmp::Reverse(*seconds));
    let total = apps.iter().map(|(seconds, _)| seconds).sum::<i64>();
    let display = |seconds| if (1..60).contains(&seconds) { "<1 min".into() } else { duration_label(seconds / 60) };
    let mut membership = HashMap::new();
    for group in groups {
        for package in group.packages() {
            membership.insert(package, group.name.clone());
        }
    }
    let rows = apps.into_iter().map(|(seconds, app)| AppTime {
        label: app.label.clone(),
        group: membership.get(&app.package_name).cloned(),
        duration: display(seconds),
        percent: (seconds * 100 / total).max(1),
    }).collect();
    Some(TimeReport { day, total: display(total), rows })
}

/// "3:00 PM" for a minutes-since-midnight value.
fn clock_label(minutes: i64) -> String {
    let (h, m) = (minutes / 60 % 24, minutes % 60);
    let suffix = if h < 12 { "AM" } else { "PM" };
    let h12 = match h % 12 {
        0 => 12,
        h => h,
    };
    format!("{h12}:{m:02} {suffix}")
}

/// The allowed-hours window as text, or None when there isn't one (any time). Same "null or
/// start == end means no restriction" rule as the phone.
fn hours_label(start: Option<i64>, end: Option<i64>) -> Option<String> {
    match (start, end) {
        (Some(s), Some(e)) if s != e => Some(format!("{} to {}", clock_label(s), clock_label(e))),
        _ => None,
    }
}

/// One group's line on the device page - see `device_detail.html`.
pub struct AppGroupSummary {
    pub members: Vec<(String, String)>,
    pub passes: Vec<(String, String, String, i64)>,
    pub progress: Option<i64>,
    pub goal: String,
    pub id: i64,
    pub name: String,
    /// e.g. "3 apps · 1 h a day · 3:00 PM to 8:00 PM".
    pub rules_label: String,
    /// e.g. "35 min of 1 h used today" - empty when there's nothing to show yet.
    pub usage_label: String,
    /// e.g. "Available", "Paused by you for another 45 min", "Blocked - time's up for today".
    pub status_label: String,
    /// The group's apps can't be opened right now.
    pub blocked: bool,
    /// A parent's Pause/Allow is in effect - the page offers "Back to rules".
    pub has_override: bool,
}

/// Builds the device page's group lines. `today` is the server's local date (YYYY-MM-DD) - the
/// phone reports usage against its own date, so a report from an earlier day is labelled with
/// that day instead of passing for today's.
pub fn summaries(groups: &[AppGroup], now_ms: i64, today: &str) -> Vec<AppGroupSummary> {
    groups
        .iter()
        .map(|g| {
            let app_count = g.packages().len();
            let plural = if app_count == 1 { "" } else { "s" };
            let mut rules = vec![format!("{app_count} app{plural}")];
            if let Some(limit) = g.daily_limit_minutes {
                rules.push(format!("{} a day", duration_label(limit)));
            }
            if let Some(hours) = hours_label(g.allowed_start_minutes, g.allowed_end_minutes) {
                rules.push(hours);
            }
            if rules.len() == 1 {
                rules.push("no limit or hours set".to_string());
            }

            let usage_label = match (g.used_minutes, g.usage_day.as_deref()) {
                (Some(used), Some(day)) if day == today => {
                    let used = duration_label(used);
                    match g.daily_limit_minutes {
                        Some(limit) => format!("{used} of {} used today", duration_label(limit)),
                        None => format!("{used} used today"),
                    }
                }
                (Some(used), Some(day)) => {
                    format!("{} used on {day} (last report)", duration_label(used))
                }
                _ => String::new(),
            };

            let until_text = |until: Option<i64>| match until {
                Some(u) => remaining_label(u, now_ms),
                None => "until you change it".to_string(),
            };
            let active_override = g.active_override(now_ms);
            let (status_label, blocked) = match active_override {
                Some(("pause", until)) => (format!("Paused by you {}", until_text(until)), true),
                Some((_, until)) => (format!("Allowed by you {}", until_text(until)), false),
                // No parent override - go by what the phone last reported. A "PAUSED" report with
                // no override left means one just ended and the phone hasn't re-reported yet.
                None => match g.blocked_reason.as_deref() {
                    Some("OUTSIDE_HOURS") => ("Blocked - outside allowed hours".to_string(), true),
                    Some("TIME_UP") => ("Blocked - time's up for today".to_string(), true),
                    Some("LEARNING_GOAL") => ("Learning goal not met".into(), true),
                    Some("TRACKING_UNAVAILABLE") => ("Blocked · check time tracking".into(), true),
                    Some("PAUSED") => ("Paused at last report".into(), true),
                    _ if g.usage_reported_at.is_none() => {
                        ("Waiting for the phone to pick this up".to_string(), false)
                    }
                    _ => ("Available".to_string(), false),
                },
            };

            AppGroupSummary {
                members: g.packages().into_iter().map(|p| (p.clone(), p)).collect(),
                passes: g.active_passes(now_ms).into_iter().map(|(package, pass)| {
                    let label = if package == "*" { "Whole group".to_owned() } else { package.clone() };
                    let mode = if pass.mode == "goal" { "Goal skipped" } else { "Allowed" };
                    (package, label, format!("{mode} {}", remaining_label(pass.until_ms, now_ms)), pass.until_ms)
                }).collect(),
                progress: g.used_minutes.zip(g.daily_limit_minutes)
                    .filter(|(_, limit)| *limit > 0 && g.usage_day.as_deref() == Some(today))
                    .map(|(used, limit)| used.saturating_mul(100).saturating_div(limit).clamp(0, 100)),
                goal: g.learn_first_minutes.map(|goal| {
                    let schedule = if g.learn_first_daily { "daily" } else { "manual" };
                    let progress = match (g.learn_first_remaining, g.usage_day.as_deref()) {
                        (Some(0), Some(day)) => format!("Other apps released from learning · {day}"),
                        (Some(left), Some(day)) => format!("{left} min left · {day}"),
                        _ => "Waiting for device report".into(),
                    };
                    format!("Learn first · {goal} min · {schedule} · {progress}")
                }).or_else(|| g.learning_group_id.zip(g.learning_goal_minutes).and_then(|(id, goal)| {
                    let source = groups.iter().find(|s| s.id == id)?;
                    let progress = source.used_minutes.filter(|_| source.usage_day.as_deref() == Some(today))
                        .map(|used| format!("{} of ", duration_label(used))).unwrap_or_default();
                    Some(format!("Learn first: {} · {progress}{} required", source.name, duration_label(goal)))
                })).unwrap_or_default(),
                id: g.id,
                name: g.name.clone(),
                rules_label: rules.join(" · "),
                usage_label,
                status_label,
                blocked,
                has_override: active_override.is_some(),
            }
        })
        .collect()
}

const NOTE_OLD_LAUNCHER: &str = "This phone's launcher is too old for app groups - they'll \
    start working after its next update.";

const NOTE_NO_USAGE_ACCESS: &str = "This phone can't count app time yet, so daily limits don't \
    apply. On the phone, open the launcher's Settings and tap \"App time tracking\". Allowed hours \
    and Pause work without it.";

/// A warning for the device page/manage page when app groups can't fully work on this phone, or
/// an empty string when they can.
pub fn usage_note(groups: &[AppGroup], latest_status: Option<&DeviceStatus>) -> String {
    if groups.iter().any(|g| g.learn_first_minutes.is_some()) &&
        latest_status.and_then(|s| s.app_version_code).unwrap_or(0) < 168 {
        return "Device-wide Learn first requires launcher 0.59.22 or newer. This device hasn't reported support yet.".into();
    }
    if groups.is_empty() {
        return String::new();
    }
    if latest_status.and_then(|s| s.app_version_code).unwrap_or(0) < 167 &&
        groups.iter().any(|g| g.learning_group_id.is_some() || !g.active_passes(now_epoch_ms()).is_empty()) {
        return "Learning goals and timed passes require launcher 0.59.21 or newer. Older launchers ignore them.".into();
    }
    match latest_status.map(|s| s.usage_access_granted) {
        Some(None) => NOTE_OLD_LAUNCHER.to_string(),
        Some(Some(false)) if groups.iter().any(|g| g.learning_group_id.is_some() || g.learn_first_minutes.is_some()) =>
            "App time tracking is off. Groups with learning goals stay locked on supported launchers. Enable App time tracking in launcher settings.".into(),
        Some(Some(false)) if groups.iter().any(|g| g.daily_limit_minutes.is_some()) => {
            NOTE_NO_USAGE_ACCESS.to_string()
        }
        _ => String::new(),
    }
}

/// One app checkbox on the manage page.
struct AppChoice {
    package_name: String,
    label: String,
    checked: bool,
    /// Name of the other group this app is in, if any - ticking it here moves it.
    other_group: Option<String>,
}

struct LimitChoice {
    minutes: i64,
    label: String,
    selected: bool,
}

struct GroupForm {
    learning_group_id: i64,
    learning_goal_minutes: i64,
    member_count: usize,
    required_by: bool,
    id: i64,
    name: String,
    no_limit: bool,
    limit_choices: Vec<LimitChoice>,
    allowed_start: String,
    allowed_end: String,
    apps: Vec<AppChoice>,
}

#[derive(Template)]
#[template(path = "app_groups.html")]
struct AppGroupsTemplate {
    has_learning_candidate: bool,
    learning_id: i64,
    learning_minutes: i64,
    learning_daily: bool,
    selected_app: Option<(String, String, i64)>,
    title: String,
    device: Device,
    groups: Vec<GroupForm>,
    note: String,
    invalid: bool,
    summaries: Vec<AppGroupSummary>,
}

pub async fn show_app_groups(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(params): Query<HashMap<String, String>>,
) -> impl IntoResponse {
    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some(device) = device else {
        return (axum::http::StatusCode::NOT_FOUND, "Device not found").into_response();
    };

    let allowlist: Option<HashSet<String>> =
        sqlx::query_as::<_, DevicePolicy>("SELECT * FROM device_policy WHERE device_id = ?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .and_then(|p| p.allowlist_json)
            .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
            .filter(|list| !list.is_empty())
            .map(|list| list.into_iter().collect());

    let latest_status = sqlx::query_as::<_, DeviceStatus>(
        "SELECT * FROM device_status WHERE device_id = ? ORDER BY reported_at DESC,id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();

    // Only apps the kid is actually allowed - a disallowed app is hidden on the phone anyway, so
    // offering it here would only confuse.
    let mut candidates: Vec<InstalledApp> = latest_status
        .as_ref()
        .and_then(|s| s.installed_apps_json.as_deref())
        .and_then(|j| serde_json::from_str::<Vec<InstalledApp>>(j).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|a| {
            a.installed && a.access_class.as_deref() != Some("protected_service") && allowlist
                .as_ref()
                .is_none_or(|al| al.contains(&a.package_name))
        })
        .collect();
    candidates.sort_by_key(|a| a.label.to_lowercase());

    let groups = groups_for_device(&state, id).await;
    let mut owner: HashMap<String, (i64, String)> = HashMap::new();
    for g in &groups {
        for package in g.packages() {
            owner.insert(package, (g.id, g.name.clone()));
        }
    }

    let forms: Vec<GroupForm> = groups
        .iter()
        .map(|g| {
            let in_group: HashSet<String> = g.packages().into_iter().collect();
            let mut apps: Vec<AppChoice> = candidates
                .iter()
                .map(|a| AppChoice {
                    package_name: a.package_name.clone(),
                    label: a.label.clone(),
                    checked: in_group.contains(&a.package_name),
                    other_group: owner
                        .get(&a.package_name)
                        .filter(|(gid, _)| *gid != g.id)
                        .map(|(_, name)| name.clone()),
                })
                .collect();
            // Keep packages that are in the group but no longer offered (uninstalled, or taken off
            // the allowlist) visible, so they can still be unticked.
            for package in &in_group {
                if !candidates.iter().any(|a| &a.package_name == package) {
                    apps.push(AppChoice {
                        package_name: package.clone(),
                        label: format!("{package} (not currently on the phone or allowed)"),
                        checked: true,
                        other_group: None,
                    });
                }
            }

            let mut limits: Vec<i64> = LIMIT_CHOICES.to_vec();
            if let Some(current) = g.daily_limit_minutes {
                if !limits.contains(&current) {
                    limits.push(current);
                    limits.sort_unstable();
                }
            }
            GroupForm {
                learning_group_id: g.learning_group_id.unwrap_or(0),
                learning_goal_minutes: g.learning_goal_minutes.unwrap_or(20),
                member_count: in_group.len(),
                required_by: groups.iter().any(|other| other.learning_group_id == Some(g.id)),
                id: g.id,
                name: g.name.clone(),
                no_limit: g.daily_limit_minutes.is_none(),
                limit_choices: limits
                    .into_iter()
                    .map(|m| LimitChoice {
                        minutes: m,
                        label: duration_label(m),
                        selected: g.daily_limit_minutes == Some(m),
                    })
                    .collect(),
                allowed_start: minutes_to_time_input(g.allowed_start_minutes),
                allowed_end: minutes_to_time_input(g.allowed_end_minutes),
                apps,
            }
        })
        .collect();

    let learning = groups.iter().find(|g| g.learn_first_minutes.is_some());
    Html(
        AppGroupsTemplate {
            has_learning_candidate: forms.iter().any(|g| g.member_count > 0 && g.learning_group_id == 0 &&
                g.no_limit && g.allowed_start == g.allowed_end),
            learning_id: learning.map_or(0, |g| g.id),
            learning_minutes: learning.and_then(|g| g.learn_first_minutes).unwrap_or(20),
            learning_daily: learning.is_none_or(|g| g.learn_first_daily),
            selected_app: params.get("app").and_then(|package| {
                candidates.iter().find(|a| a.package_name == *package).map(|a| {
                    (package.clone(), a.label.clone(), owner.get(package).map_or(0, |o| o.0))
                })
            }),
            invalid: params.contains_key("invalid"),
            summaries: summaries(&groups, now_epoch_ms(), &chrono::Local::now().format("%Y-%m-%d").to_string()),
            title: format!("App groups · {}", device.name),
            note: usage_note(&groups, latest_status.as_ref()),
            device,
            groups: forms,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

#[derive(Deserialize)]
pub struct CreateGroupForm {
    name: String,
    limit: Option<i64>,
}

fn clean_name(raw: &str) -> Option<String> {
    let name: String = raw.trim().chars().take(MAX_NAME_CHARS).collect();
    (!name.is_empty()).then_some(name)
}

pub async fn create_group(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<CreateGroupForm>,
) -> impl IntoResponse {
    let Some(name) = clean_name(&form.name) else {
        return Redirect::to(&format!("/devices/{id}/app-groups"));
    };
    let new_id: Option<i64> =
        sqlx::query_scalar("INSERT INTO app_groups (device_id, name, daily_limit_minutes) VALUES (?, ?, ?) RETURNING id")
            .bind(id)
            .bind(&name)
            .bind(form.limit.filter(|m| (1..=1440).contains(m)))
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    match new_id {
        Some(gid) => {
            bump_policy_revision(&state, id).await;
            let _ = state.command_notify.send(id);
            Redirect::to(&format!("/devices/{id}/app-groups#group-{gid}"))
        }
        None => Redirect::to(&format!("/devices/{id}/app-groups")),
    }
}

/// Saves one group's edit form. Takes the raw body rather than `Form<T>` because `packages` is a
/// repeated checkbox field, which axum's `Form` can't deserialize - see the matching gotcha in
/// CLAUDE.md. Ticking an app that's in another of this device's groups moves it here, so an app is
/// never in two groups (which would make "which limit applies?" ambiguous).
pub async fn update_group(
    State(state): State<AppState>,
    Path((id, gid)): Path<(i64, i64)>,
    Extension(_admin): Extension<CurrentAdmin>,
    body: Bytes,
) -> impl IntoResponse {
    let back = Redirect::to(&format!("/devices/{id}/app-groups#group-{gid}"));

    let mut name = String::new();
    let mut limit_raw = String::new();
    let mut start_raw = String::new();
    let mut end_raw = String::new();
    let mut packages: Vec<String> = Vec::new();
    let mut learning_id = None;
    let mut goal = None;
    for (key, value) in form_urlencoded::parse(&body) {
        match &*key {
            "name" => name = value.into_owned(),
            "daily_limit_minutes" => limit_raw = value.into_owned(),
            "allowed_start" => start_raw = value.into_owned(),
            "allowed_end" => end_raw = value.into_owned(),
            "learning_group_id" => learning_id = Some(value.parse::<i64>().unwrap_or(-1)),
            "learning_goal_minutes" => goal = value.parse::<i64>().ok(),
            "packages" => {
                let package = value.trim().to_string();
                if !package.is_empty() && !packages.contains(&package) {
                    packages.push(package);
                }
            }
            _ => {}
        }
    }

    let Some(name) = clean_name(&name) else {
        return back;
    };
    let daily_limit_minutes = limit_raw
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|m| (1..=24 * 60).contains(m));
    let parse_time = |raw: &str| time_input_to_minutes(raw).filter(|m| (0..24 * 60).contains(m));
    let start = parse_time(start_raw.as_str());
    let end = parse_time(end_raw.as_str());
    let (allowed_start, allowed_end) = match (start, end) {
        (Some(s), Some(e)) if s != e => (Some(s), Some(e)),
        _ => (None, None),
    };
    let Ok(packages_json) = serde_json::to_string(&packages) else {
        return back;
    };

    let invalid = || Redirect::to(&format!("/devices/{id}/app-groups?invalid=1"));
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else { return invalid() };
    let Ok(groups) = sqlx::query_as::<_, AppGroup>("SELECT * FROM app_groups WHERE device_id=?")
        .bind(id).fetch_all(&mut *tx).await else { return invalid() };
    let Some(current) = groups.iter().find(|g| g.id == gid) else { return invalid() };
    // A form opened before the upgrade must not clear a newly configured goal.
    let (source, minutes) = match learning_id {
        None => (current.learning_group_id, current.learning_goal_minutes),
        Some(0) => (None, None),
        Some(source) => (Some(source), goal),
    };
    let updated = sqlx::query(
        "UPDATE app_groups SET name = ?, packages_json = ?, daily_limit_minutes = ?, \
         allowed_start_minutes = ?, allowed_end_minutes = ?, learning_group_id=?, learning_goal_minutes=?,
         usage_reported_at=NULL,blocked_reason=NULL,used_minutes=NULL WHERE id = ? AND device_id = ?",
    )
    .bind(&name)
    .bind(&packages_json)
    .bind(daily_limit_minutes)
    .bind(allowed_start)
    .bind(allowed_end)
    .bind(source)
    .bind(minutes)
    .bind(gid)
    .bind(id)
    .execute(&mut *tx)
    .await
    .map(|r| r.rows_affected() > 0)
    .unwrap_or(false);
    if !updated {
        return back;
    }

    let moved: HashSet<&String> = packages.iter().collect();
    for other in groups {
        if other.id == gid {
            continue;
        }
        let before = other.packages();
        let after: Vec<&String> = before.iter().filter(|p| !moved.contains(p)).collect();
        if after.len() == before.len() {
            continue;
        }
        let Ok(json) = serde_json::to_string(&after) else {
            continue;
        };
        if sqlx::query("UPDATE app_groups SET packages_json = ?,usage_reported_at=NULL,used_minutes=NULL,blocked_reason=NULL WHERE id = ?")
            .bind(&json)
            .bind(other.id)
            .execute(&mut *tx)
            .await
            .is_err() { return invalid(); }
    }

    let Ok(proposed) = sqlx::query_as::<_, AppGroup>("SELECT * FROM app_groups WHERE device_id=?")
        .bind(id).fetch_all(&mut *tx).await else { return invalid() };
    if !valid_goals(&proposed) { return invalid(); }
    if sqlx::query("UPDATE device_policy SET policy_revision=policy_revision+1,updated_at=CURRENT_TIMESTAMP WHERE device_id=?")
        .bind(id).execute(&mut *tx).await.is_err() || tx.commit().await.is_err() { return invalid(); }
    let _ = state.command_notify.send(id);
    back
}

fn valid_goals(groups: &[AppGroup]) -> bool {
    if groups.iter().any(|g| g.learn_first_minutes.is_some() &&
        (g.packages().is_empty() || g.learning_group_id.is_some() || g.daily_limit_minutes.is_some() ||
         g.allowed_start_minutes.zip(g.allowed_end_minutes).is_some_and(|(a,b)| a != b))) {
        return false;
    }
    groups.iter().all(|target| match (target.learning_group_id, target.learning_goal_minutes) {
        (None, None) => true,
        (Some(id), Some(goal @ 1..=1440)) => groups.iter().any(|source| {
            source.id == id && source.device_id == target.device_id && source.id != target.id
                && source.learning_group_id.is_none() && !source.packages().is_empty()
                && source.daily_limit_minutes.is_none_or(|limit| limit >= goal)
        }),
        _ => false,
    })
}

pub async fn delete_group(
    State(state): State<AppState>,
    Path((id, gid)): Path<(i64, i64)>,
    Extension(_admin): Extension<CurrentAdmin>,
) -> impl IntoResponse {
    let deleted = sqlx::query("DELETE FROM app_groups WHERE id = ? AND device_id = ? AND learn_first_minutes IS NULL
        AND NOT EXISTS (SELECT 1 FROM app_groups WHERE learning_group_id=?)")
        .bind(gid)
        .bind(id)
        .bind(gid)
        .execute(&state.db)
        .await
        .map(|result| result.rows_affected() > 0)
        .unwrap_or(false);
    if deleted {
        bump_policy_revision(&state, id).await;
        let _ = state.command_notify.send(id);
    } else {
        return Redirect::to(&format!("/devices/{id}/app-groups?invalid=1"));
    }
    Redirect::to(&format!("/devices/{id}/app-groups"))
}

#[derive(Deserialize)]
pub struct Assignment {
    package: String,
    group_id: i64,
    previous: i64,
}

/// A single-app edit must not overwrite other members selected on another page.
pub async fn assign_one(
    State(state): State<AppState>, Path(id): Path<i64>, Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<Assignment>,
) -> Result<Redirect, axum::http::StatusCode> {
    use axum::http::StatusCode;
    let db_error = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let pkg = &form.package;
    if !super::google_play::valid_bookmark(pkg) { return Err(StatusCode::BAD_REQUEST); }
    let inventory = super::permissions::installed_inventory(&state, id).await.map_err(db_error)?;
    if !inventory.iter().any(|a| a.installed && a.package_name == *pkg && a.access_class.as_deref() != Some("protected_service")) {
        return Err(StatusCode::CONFLICT);
    }
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    let mut groups = sqlx::query_as::<_, AppGroup>("SELECT * FROM app_groups WHERE device_id=?")
        .bind(id).fetch_all(&mut *tx).await.map_err(db_error)?;
    let owner = groups.iter().find(|g| g.packages().contains(pkg)).map_or(0, |g| g.id);
    if owner != form.previous || (form.group_id != 0 && !groups.iter().any(|g| g.id == form.group_id)) {
        return Err(StatusCode::CONFLICT);
    }
    for g in &mut groups {
        if g.id != owner && g.id != form.group_id { continue; }
        let mut members = g.packages();
        members.retain(|p| p != pkg);
        if g.id == form.group_id { members.push(pkg.clone()); }
        g.packages_json = serde_json::to_string(&members).map_err(|_| StatusCode::BAD_REQUEST)?;
        sqlx::query("UPDATE app_groups SET packages_json=?,usage_reported_at=NULL,used_minutes=NULL,blocked_reason=NULL WHERE id=? AND device_id=?")
            .bind(&g.packages_json).bind(g.id).bind(id).execute(&mut *tx).await.map_err(db_error)?;
    }
    if !valid_goals(&groups) {
        return Ok(Redirect::to(&format!("/devices/{id}/app-groups?invalid=1")));
    }
    commit_group_change(&state, tx, id).await?;
    Ok(Redirect::to(&format!("/devices/{id}/app-groups?app={pkg}")))
}

async fn commit_group_change(state: &AppState, mut tx: sqlx::Transaction<'_, sqlx::Sqlite>, id: i64)
    -> Result<(), axum::http::StatusCode> {
    let db_error = |_| axum::http::StatusCode::INTERNAL_SERVER_ERROR;
    sqlx::query("UPDATE device_policy SET policy_revision=policy_revision+1,updated_at=CURRENT_TIMESTAMP WHERE device_id=?")
        .bind(id).execute(&mut *tx).await.map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let _ = state.command_notify.send(id);
    Ok(())
}

#[derive(Deserialize)]
pub struct LearningForm {
    group_id: i64,
    minutes: Option<i64>,
    schedule: Option<String>,
    action: String,
}

pub async fn learn_first(
    State(state): State<AppState>, Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>, Form(form): Form<LearningForm>,
) -> Result<Redirect, axum::http::StatusCode> {
    use axum::http::StatusCode;
    let db_error = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    let invalid = || Redirect::to(&format!("/devices/{id}/app-groups?invalid=1"));
    match form.action.as_str() {
        "save" | "start" => {
            let Some(minutes) = form.minutes.filter(|v| (1..=1440).contains(v)) else { return Ok(invalid()) };
            let daily = match form.schedule.as_deref() {
                Some("daily") => true,
                Some("manual") => false,
                _ => return Ok(invalid()),
            };
            sqlx::query("UPDATE app_groups SET learn_first_minutes=NULL,learn_first_daily=0,
                learn_first_action=NULL,learn_first_at_ms=NULL,learn_first_remaining=NULL
                WHERE device_id=? AND learn_first_minutes IS NOT NULL")
                .bind(id).execute(&mut *tx).await.map_err(db_error)?;
            let row = sqlx::query_as::<_, AppGroup>("UPDATE app_groups SET learn_first_minutes=?,
                learn_first_daily=?,learn_first_action=?,learn_first_at_ms=?,learn_first_remaining=NULL
                WHERE device_id=? AND id=? RETURNING *")
                .bind(minutes).bind(daily).bind((form.action == "start").then_some("start"))
                .bind(now_epoch_ms()).bind(id).bind(form.group_id)
                .fetch_optional(&mut *tx).await.map_err(db_error)?;
            let Some(group) = row else { return Ok(invalid()) };
            if !valid_goals(&[group]) { return Ok(invalid()); }
        }
        "skip" | "off" => {
            let changed = sqlx::query("UPDATE app_groups SET
                learn_first_minutes=CASE WHEN ? THEN NULL ELSE learn_first_minutes END,
                learn_first_action=?,learn_first_at_ms=?,learn_first_remaining=NULL
                WHERE device_id=? AND id=? AND learn_first_minutes IS NOT NULL")
                .bind(form.action == "off").bind((form.action == "skip").then_some("skip"))
                .bind(now_epoch_ms()).bind(id).bind(form.group_id)
                .execute(&mut *tx).await.map_err(db_error)?;
            if changed.rows_affected() != 1 { return Ok(invalid()); }
        }
        _ => return Err(StatusCode::BAD_REQUEST),
    }
    commit_group_change(&state, tx, id).await?;
    Ok(Redirect::to(&format!("/devices/{id}/app-groups#learn-first")))
}

#[derive(Deserialize)]
pub struct PauseAppForm {
    package: String,
    action: String,
}

#[derive(Deserialize)]
pub struct BulkPause { action: String, packages: Vec<String> }

pub async fn bulk_pause(
    State(state): State<AppState>, Path(id): Path<i64>, axum::Json(form): axum::Json<BulkPause>,
) -> Result<axum::http::StatusCode, axum::http::StatusCode> {
    use axum::http::StatusCode;
    if !matches!(form.action.as_str(), "pause"|"resume") || form.packages.is_empty() || form.packages.len()>512 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut tx=state.db.begin_with("BEGIN IMMEDIATE").await.map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)?;
    for package in form.packages {
        change_pause(&mut tx,id,&PauseAppForm{package,action:form.action.clone()}).await?;
    }
    commit_group_change(&state,tx,id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn pause_app(
    State(state): State<AppState>, Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>, Form(form): Form<PauseAppForm>,
) -> Result<axum::Json<Option<i64>>, axum::http::StatusCode> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.map_err(|_|axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    change_pause(&mut tx,id,&form).await?;
    let until = sqlx::query_scalar("SELECT resume_until_ms FROM device_app_pauses WHERE device_id=? AND package_name=?")
        .bind(id).bind(&form.package).fetch_optional(&mut *tx).await.map_err(|_|axum::http::StatusCode::INTERNAL_SERVER_ERROR)?;
    commit_group_change(&state, tx, id).await?;
    Ok(axum::Json(until))
}

async fn change_pause(tx: &mut sqlx::SqliteConnection,id:i64,form:&PauseAppForm) -> Result<(),axum::http::StatusCode> {
    use axum::http::StatusCode;
    let db_error = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let pkg = form.package.as_str();
    if !super::google_play::valid_bookmark(pkg) { return Err(StatusCode::BAD_REQUEST); }
    if form.action == "resume" {
        sqlx::query("DELETE FROM device_app_pauses WHERE device_id=? AND package_name=?")
            .bind(id).bind(pkg).execute(&mut *tx).await.map_err(db_error)?;
    } else {
        let eligible = sqlx::query_scalar::<_,bool>("SELECT EXISTS(
            SELECT 1 FROM device_policy p, json_each((SELECT installed_apps_json FROM device_status
                WHERE device_id=p.device_id AND installed_apps_json IS NOT NULL ORDER BY reported_at DESC,id DESC LIMIT 1)) a
            WHERE p.device_id=? AND p.policy_state='active'
              AND (p.app_access_mode='unrestricted' OR ? IN (SELECT value FROM json_each(p.allowlist_json)))
              AND json_extract(a.value,'$.package_name')=? AND COALESCE(json_extract(a.value,'$.installed'),1)
              AND COALESCE(json_extract(a.value,'$.access_class'),'')!='protected_service'
              AND NOT EXISTS(SELECT 1 FROM device_self_install_blocks b WHERE b.device_id=p.device_id AND b.package_name=?))")
            .bind(id).bind(pkg).bind(pkg).bind(pkg).fetch_one(&mut *tx).await.map_err(db_error)?;
        if !eligible { return Err(StatusCode::CONFLICT); }
        match form.action.as_str() {
            "pause" => {
                sqlx::query("INSERT INTO device_app_pauses(device_id,package_name) VALUES(?,?)
                    ON CONFLICT(device_id,package_name) DO UPDATE SET resume_until_ms=0")
                    .bind(id).bind(pkg).execute(&mut *tx).await.map_err(db_error)?;
            }
            minutes @ ("15" | "30" | "60") => {
                let until = now_epoch_ms() + minutes.parse::<i64>().unwrap() * 60_000;
                let result = sqlx::query("UPDATE device_app_pauses SET resume_until_ms=? WHERE device_id=? AND package_name=?")
                    .bind(until).bind(id).bind(pkg).execute(&mut *tx).await.map_err(db_error)?;
                if result.rows_affected() != 1 { return Err(StatusCode::CONFLICT); }
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct PassForm {
    package: String,
    mode: String,
    duration_minutes: Option<i64>,
}

pub async fn set_time_pass(
    State(state): State<AppState>, Path((id, gid)): Path<(i64, i64)>,
    Extension(_admin): Extension<CurrentAdmin>, Form(form): Form<PassForm>,
) -> Result<Redirect, axum::http::StatusCode> {
    use axum::http::StatusCode;
    let db_error = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.map_err(db_error)?;
    let group = sqlx::query_as::<_, AppGroup>("SELECT * FROM app_groups WHERE device_id=? AND id=?")
        .bind(id).bind(gid).fetch_optional(&mut *tx).await.map_err(db_error)?.ok_or(StatusCode::NOT_FOUND)?;
    let now = now_epoch_ms();
    let mut passes = group.active_passes(now);
    let key = form.package;
    if form.mode == "end" {
        passes.remove(&key);
    } else {
        let minutes = form.duration_minutes.filter(|m| (1..=1440).contains(m)).ok_or(StatusCode::BAD_REQUEST)?;
        if !(form.mode == "goal" && group.learning_group_id.is_some() || form.mode == "allow" && key != "*")
            || key != "*" && (!group.packages().contains(&key) || !super::google_play::valid_bookmark(&key)) {
            return Err(StatusCode::BAD_REQUEST);
        }
        passes.insert(key, crate::models::TimePass { mode: form.mode, until_ms: now + minutes * 60_000 });
    }
    let json = serde_json::to_string(&passes).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    sqlx::query("UPDATE app_groups SET time_passes_json=? WHERE id=? AND device_id=?")
        .bind(json).bind(gid).bind(id).execute(&mut *tx).await.map_err(db_error)?;
    commit_group_change(&state, tx, id).await?;
    Ok(Redirect::to(&format!("/devices/{id}#app-groups")))
}

#[derive(Deserialize)]
pub struct GroupOverrideForm {
    /// `pause`, `allow`, or `rules` (clear the override and follow the group's rules again).
    action: String,
    /// Blank = until the parent changes it.
    #[serde(default)]
    duration_minutes: String,
}

/// The device page's per-group "Pause" / "Allow" / "Back to rules" buttons. Pause blocks the
/// group's apps regardless of its limit and hours; Allow lets them be used regardless (e.g. extra
/// time once today's limit is used up). Same delivery as the screen-time "Lock now": an SSE nudge,
/// then the phone checks the end time against its own clock.
pub async fn set_group_override(
    State(state): State<AppState>,
    Path((id, gid)): Path<(i64, i64)>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<GroupOverrideForm>,
) -> impl IntoResponse {
    let (mode, until_ms) = match form.action.as_str() {
        "pause" | "allow" => {
            if !form.duration_minutes.trim().is_empty() &&
                !form.duration_minutes.trim().parse::<i64>().is_ok_and(|m| (1..=MAX_OVERRIDE_MINUTES).contains(&m)) {
                return Redirect::to(&format!("/devices/{id}#app-groups"));
            }
            let until_ms = form
                .duration_minutes
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|m| (1..=MAX_OVERRIDE_MINUTES).contains(m))
                .map(|m| now_epoch_ms() + m * 60_000);
            (Some(form.action.as_str()), until_ms)
        }
        "rules" => (None, None),
        _ => return Redirect::to(&format!("/devices/{id}")),
    };

    sqlx::query(
        "UPDATE app_groups SET override_mode = ?, override_until_ms = ?, \
         time_passes_json=CASE WHEN ?='pause' THEN '{}' ELSE time_passes_json END \
         WHERE id = ? AND device_id = ?",
    )
    .bind(mode)
    .bind(until_ms)
    .bind(mode)
    .bind(gid)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    bump_policy_revision(&state, id).await;
    let _ = state.command_notify.send(id);
    Redirect::to(&format!("/devices/{id}#app-groups"))
}

async fn bump_policy_revision(state: &AppState, device_id: i64) {
    if let Err(error) = sqlx::query(
        "UPDATE device_policy SET policy_revision = policy_revision + 1, \
         updated_at = datetime('now') WHERE device_id = ?",
    )
    .bind(device_id)
    .execute(&state.db)
    .await
    {
        tracing::error!("bumping policy revision for device {device_id}: {error}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(limit: Option<i64>, start: Option<i64>, end: Option<i64>) -> AppGroup {
        AppGroup {
            id: 1,
            name: "Streaming".to_string(),
            packages_json: r#"["a","b"]"#.to_string(),
            daily_limit_minutes: limit,
            allowed_start_minutes: start,
            allowed_end_minutes: end,
            ..Default::default()
        }
    }

    #[test]
    fn only_live_member_passes_reach_the_device() {
        let mut g = group(None, None, None);
        g.learning_group_id = Some(2);
        g.time_passes_json = r#"{"a":{"mode":"allow","until_ms":100},"b":{"mode":"goal","until_ms":99},"gone":{"mode":"allow","until_ms":999},"*":{"mode":"allow","until_ms":999}}"#.into();
        let wire = serde_json::to_value(crate::models::AppGroupPolicy::from_group(&g, 99)).unwrap();
        assert_eq!(wire["time_passes"], serde_json::json!({"a":{"mode":"allow","until_ms":100}}));
        assert!(g.active_passes(100).is_empty());
    }

    #[tokio::test]
    async fn moving_an_app_revokes_only_its_pass_and_switching_goals_revokes_goal_skips() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices (id,name) VALUES (1,'Tablet')").execute(&db).await.unwrap();
        sqlx::query("INSERT INTO app_groups (id,device_id,name,packages_json,learning_group_id,learning_goal_minutes,time_passes_json)
            VALUES(1,1,'Games','[\"a\",\"b\"]',2,20,?)")
            .bind(r#"{"a":{"mode":"allow","until_ms":100},"b":{"mode":"allow","until_ms":101},"*":{"mode":"goal","until_ms":100}}"#)
            .execute(&db).await.unwrap();
        sqlx::query("UPDATE app_groups SET packages_json='[\"b\"]'").execute(&db).await.unwrap();
        let load = || sqlx::query_as::<_,AppGroup>("SELECT * FROM app_groups").fetch_one(&db);
        let passes = load().await.unwrap().active_passes(1);
        assert!(passes.contains_key("*") && passes.contains_key("b") && !passes.contains_key("a"));
        sqlx::query("UPDATE app_groups SET learning_goal_minutes=25, packages_json='[\"a\",\"b\"]'").execute(&db).await.unwrap();
        let passes = load().await.unwrap().active_passes(1);
        assert_eq!(passes.len(), 1);
        assert_eq!(passes["b"].until_ms, 101);
    }

    #[test]
    fn daily_goals_require_a_reachable_independent_group_on_the_same_device() {
        let mut games = group(Some(60), None, None);
        games.learning_group_id = Some(2);
        games.learning_goal_minutes = Some(20);
        let mut source = group(Some(20), None, None);
        source.id = 2;
        let valid = |source: &AppGroup| valid_goals(&[games.clone(), source.clone()]);
        assert!(valid(&source));
        source.device_id = 99;
        assert!(!valid(&source));
        source.device_id = games.device_id;
        source.learning_group_id = Some(games.id);
        source.learning_goal_minutes = Some(10);
        assert!(!valid(&source));
        source.learning_group_id = None;
        source.learning_goal_minutes = None;
        source.daily_limit_minutes = Some(19);
        assert!(!valid(&source));
        source.daily_limit_minutes = None;
        source.packages_json = "[]".into();
        assert!(!valid(&source));
    }

    #[test]
    fn time_breakdown_uses_only_the_reported_day_and_actual_installs() {
        let apps: Vec<InstalledApp> = serde_json::from_value(serde_json::json!([
            {"label":"Math","package_name":"a","usage_day":"2026-12-23","foreground_seconds":45},
            {"label":"Paint","package_name":"c","usage_day":"2026-12-23","foreground_seconds":90},
            {"label":"Old","package_name":"d","usage_day":"2026-12-22","foreground_seconds":400},
            {"label":"Absent","package_name":"e","usage_day":"2026-12-23","foreground_seconds":900,"installed":false}
        ])).unwrap();
        let report = time_report(&apps, &[group(None, None, None)]).unwrap();
        assert_eq!(report.total, "2 min");
        assert_eq!(report.rows.len(), 2);
        assert_eq!(report.rows[0].label, "Paint");
        assert_eq!(report.rows[1].group.as_deref(), Some("Streaming"));
        assert_eq!(report.rows[1].duration, "<1 min");
        assert!(time_report(&[], &[]).is_none());
    }

    #[test]
    fn labels() {
        assert_eq!(duration_label(45), "45 min");
        assert_eq!(duration_label(60), "1 h");
        assert_eq!(duration_label(90), "1 h 30 min");
        assert_eq!(clock_label(0), "12:00 AM");
        assert_eq!(clock_label(15 * 60 + 5), "3:05 PM");
        assert_eq!(hours_label(Some(60), Some(60)), None);
        assert_eq!(hours_label(None, Some(60)), None);
    }

    #[test]
    fn summary_shows_rules_usage_and_status() {
        let mut g = group(Some(60), Some(15 * 60), Some(20 * 60));
        g.used_minutes = Some(35);
        g.usage_day = Some("2026-11-16".to_string());
        g.usage_reported_at = Some("2026-11-16 15:40:00".to_string());
        let s = &summaries(&[g], 0, "2026-11-16")[0];
        assert_eq!(s.rules_label, "2 apps · 1 h a day · 3:00 PM to 8:00 PM");
        assert_eq!(s.usage_label, "35 min of 1 h used today");
        assert_eq!(s.status_label, "Available");
        assert!(!s.blocked && !s.has_override);
    }

    #[test]
    fn summary_labels_an_old_report_with_its_day() {
        let mut g = group(None, None, None);
        g.used_minutes = Some(10);
        g.usage_day = Some("2026-11-15".to_string());
        let s = &summaries(&[g], 0, "2026-11-16")[0];
        assert_eq!(s.rules_label, "2 apps · no limit or hours set");
        assert_eq!(s.usage_label, "10 min used on 2026-11-15 (last report)");
    }

    #[test]
    fn parent_override_beats_the_phones_report() {
        let mut g = group(Some(60), None, None);
        g.blocked_reason = Some("TIME_UP".to_string());
        g.usage_reported_at = Some("x".to_string());
        assert!(summaries(std::slice::from_ref(&g), 0, "d")[0].blocked);

        g.override_mode = Some("allow".to_string());
        g.override_until_ms = Some(30 * 60_000);
        let s = &summaries(std::slice::from_ref(&g), 0, "d")[0];
        assert!(!s.blocked && s.has_override);
        assert_eq!(s.status_label, "Allowed by you for another 30 min");

        g.override_mode = Some("pause".to_string());
        g.override_until_ms = None;
        let s = &summaries(std::slice::from_ref(&g), 0, "d")[0];
        assert!(s.blocked);
        assert_eq!(s.status_label, "Paused by you until you change it");
    }
}
