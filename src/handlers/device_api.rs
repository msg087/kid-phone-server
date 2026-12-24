use std::convert::Infallible;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::{Extension, Json};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::AppState;
use crate::models::now_epoch_ms;
use crate::models::{
    AppGroupPolicy, BrowserHistoryUpload, CommandResultRequest, DeviceCommand, DevicePolicy,
    DnsBlocklistCategory, DnsEventReport, EnrollRequest, EnrollResponse, GlobalSchedule,
    InstallProgressReport, JournalEntryUpload, LockedReportRequest, PendingCommand,
    PermissionResultReport, PlaySigninRequest, PolicyResponse,
    StatusReportRequest, TrackedApp, TrackedAppSplit, TrackedAppUpdate,
};
use crate::permissions::{self, PermissionState};
use crate::security::{self, AuthedDevice};

/// First launcher build that installs split APKs (v0.55.0) - see `tracked_app_updates`.
const MIN_SPLIT_APK_LAUNCHER_VERSION_CODE: i64 = 135;

pub async fn enroll(
    State(state): State<AppState>,
    Json(req): Json<EnrollRequest>,
) -> impl IntoResponse {
    let recovery_proof = req.recovery_proof.as_deref();
    if recovery_proof.is_some_and(|proof| !security::valid_recovery_proof(proof)) {
        return (StatusCode::BAD_REQUEST, "invalid enrollment recovery proof").into_response();
    }
    // New launchers create this 256-bit proof before their first request.
    // It is also their token, so a lost response is harmless: retrying with
    // the same proof returns the same identity without making a stored token
    // recoverable by an attacker. Legacy launchers retain the old one-shot
    // response behavior until staged upgrade.
    let token = recovery_proof
        .map(str::to_owned)
        .unwrap_or_else(security::generate_device_token);
    let token_hash = security::hash_token(&token);
    let recovery_hash = recovery_proof.map(security::hash_token);
    let generation = security::generate_device_token();
    // Consume the one-shot code and persist its token together. Only report success
    // after SQLite has accepted the change. Never include either credential in logs.
    let device_id = sqlx::query_scalar::<_, i64>(
        "UPDATE devices SET token_hash = ?, enrollment_code = NULL, \
          enrollment_code_expires_at = NULL, enrolled_at = datetime('now'), \
          enrollment_recovery_hash = ?, enrollment_recovery_expires_at = datetime('now', '+10 minutes'), \
          enrollment_retry_token_hash = ?, enrollment_generation = ? \
          WHERE enrollment_code = ? AND enrollment_code_expires_at > datetime('now') RETURNING id",
    )
    .bind(&token_hash)
    .bind(&recovery_hash)
    .bind(&token_hash)
    .bind(&generation)
    .bind(&req.enrollment_code)
    .fetch_optional(&state.db)
    .await;
    let (device_id, generation) = match device_id {
        Ok(Some(id)) => (id, generation),
        Ok(None) => {
            // Only a pre-created high-entropy proof can recover a dropped
            // response. The consumed code itself is never a recovery key.
            if let Some(proof_hash) = recovery_hash {
                match sqlx::query_as::<_, (i64, String)>(
                    "SELECT id, enrollment_generation FROM devices
                     WHERE enrollment_recovery_hash = ?
                       AND enrollment_recovery_expires_at > datetime('now')
                       AND enrollment_retry_token_hash = ?",
                )
                .bind(&proof_hash)
                .bind(&token_hash)
                .fetch_optional(&state.db)
                .await
                {
                    Ok(Some((id, generation))) => (id, generation),
                    Ok(None) => {
                        return (
                            StatusCode::UNAUTHORIZED,
                            "invalid or expired enrollment code",
                        )
                            .into_response();
                    }
                    Err(error) => {
                        tracing::error!("could not check enrollment recovery: {error}");
                        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                    }
                }
            } else {
                tracing::warn!(target: "provisioning_events", "device enrollment rejected: invalid or expired code");
                return (
                    StatusCode::UNAUTHORIZED,
                    "invalid or expired enrollment code",
                )
                    .into_response();
            }
        }
        Err(error) => {
            tracing::error!("could not persist device enrollment: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    tracing::info!(target: "provisioning_events", device_id, "device enrollment accepted");
    Json(EnrollResponse {
        device_id,
        device_token: token,
        enrollment_generation: generation,
    })
    .into_response()
}

pub async fn policy(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    headers: HeaderMap,
) -> impl IntoResponse {
    // This is intentionally all fail-closed. A client with a cached valid policy can
    // retain it on a 500; a first-time client must remain in protected setup.
    let response: Result<PolicyResponse, sqlx::Error> = async {
        let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
        let policy = sqlx::query_as::<_, DevicePolicy>(
            "SELECT * FROM device_policy WHERE device_id = ?",
        )
        .bind(device.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(sqlx::Error::RowNotFound)?;
        let (policy_state, app_access_mode, policy_revision, policy_epoch):
            (String, String, i64, String) = sqlx::query_as(
            "SELECT policy_state, app_access_mode, policy_revision, policy_epoch \
             FROM device_policy WHERE device_id = ?",
        )
        .bind(device.id)
        .fetch_one(&mut *tx)
        .await?;
        if !matches!(policy_state.as_str(), "setup_required" | "active")
            || !matches!(app_access_mode.as_str(), "allowlist" | "unrestricted")
            || policy_revision < 1
            || policy_epoch.len() != 32
        {
            return Err(sqlx::Error::Protocol("invalid persisted policy authority state".into()));
        }
        let (reported_v2, online_wipe): (bool, bool) = sqlx::query_as(
            "SELECT launcher_policy_v2, online_wipe_v1 FROM device_capabilities WHERE device_id = ?",
        )
        .bind(device.id)
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or((false, false));
        // This header negotiates only the representation on this authenticated GET.
        // The first policy fetch precedes the first persisted status report.
        let v2 = reported_v2 || headers.get("x-kids-policy-format").is_some_and(|v| v == "2");
        let mut allowlist = match (&policy_state[..], &app_access_mode[..], policy.allowlist_json.as_deref()) {
            (_, "unrestricted", _) => None,
            (_, "allowlist", Some(json)) => {
                let values = serde_json::from_str::<Vec<String>>(json)
                    .map_err(|_| sqlx::Error::Protocol("invalid allowlist JSON".into()))?;
                if values.iter().any(|p| !permissions::is_valid_package_name(p)) {
                    return Err(sqlx::Error::Protocol("invalid package in allowlist".into()));
                }
                Some(values)
            }
            // A v2 launcher understands protected setup. Legacy launchers
            // interpret [] permissively and must retry after upgrade instead.
            ("setup_required", "allowlist", None) if v2 => Some(Vec::new()),
            _ => return Err(sqlx::Error::Protocol("missing allowlist authority".into())),
        };
        if let Some(packages) = &mut allowlist {
            packages.retain(|package| package != "com.android.settings");
        }
        // An older launcher can omit its capability bit and interpret [] as unrestricted.
        // For an explicitly active minimal policy, the mandatory HOME package alone
        // expresses the same zero-optional-app policy without sending an ambiguous [].
        if !v2 && matches!(&allowlist, Some(values) if values.is_empty()) {
            if policy_state != "active" {
                return Err(sqlx::Error::Protocol("legacy launcher cannot enforce setup policy".into()));
            }
            allowlist = Some(vec![PRODUCTION_LAUNCHER_PACKAGE.to_owned()]);
        }
        let permission_policy = permission_policy_for_device_transaction(&mut tx, device.id).await?;
        let global = if policy.custom_schedule_enabled {
            None
        } else {
            Some(sqlx::query_as::<_, GlobalSchedule>("SELECT * FROM global_schedule WHERE id = 1")
                .fetch_optional(&mut *tx).await?.ok_or(sqlx::Error::RowNotFound)?)
        };
        let (weekday_start_minutes, weekday_end_minutes, weekend_start_minutes, weekend_end_minutes, bedtime_start_minutes, bedtime_end_minutes) =
            global.map(|g| (g.weekday_start_minutes, g.weekday_end_minutes, g.weekend_start_minutes, g.weekend_end_minutes, g.bedtime_start_minutes, g.bedtime_end_minutes))
            .unwrap_or((policy.weekday_start_minutes, policy.weekday_end_minutes, policy.weekend_start_minutes, policy.weekend_end_minutes, policy.bedtime_start_minutes, policy.bedtime_end_minutes));
        let dns_upstream_provider: String = sqlx::query_scalar("SELECT upstream FROM dns_filter_settings WHERE id = 1")
            .fetch_one(&mut *tx).await?;
        let packages_to_uninstall: Vec<String> = sqlx::query_scalar(
            "SELECT package_name FROM device_pending_uninstalls WHERE device_id = ?",
        ).bind(device.id).fetch_all(&mut *tx).await?;
        let now_ms = now_epoch_ms();
        let (lock_override, lock_override_until_ms) = match policy.active_lock_override(now_ms) {
            Some((mode, until)) => (Some(mode.to_string()), until), None => (None, None),
        };
        // Polling reads commands; it does not consume them. Only durable clients
        // receive expiry-bound commands. Legacy clients get safe best-effort actions.
        let pending = sqlx::query_as::<_, DeviceCommand>(
            "SELECT * FROM device_commands WHERE device_id = ? AND enrollment_generation = \
             (SELECT enrollment_generation FROM devices WHERE id = ?) \
             AND state IN ('pending', 'delivered', 'accepted') \
             AND (expires_at IS NULL OR expires_at > datetime('now')) \
             AND (command != 'wipe' OR (? AND wipe_admin_id IS NOT NULL AND state='pending' AND expires_at IS NOT NULL)) ORDER BY requested_at ASC LIMIT 1",
        ).bind(device.id).bind(device.id).bind(online_wipe).fetch_optional(&mut *tx).await?;
        let pending_command = pending.map(|cmd| PendingCommand { id: cmd.id, command: cmd.command, command_uuid: cmd.command_uuid, expires_at: cmd.expires_at });
        let mut network_rules: std::collections::BTreeMap<String,i64> = sqlx::query_as::<_,(String,i64)>("SELECT package_name,minutes FROM app_network_defaults")
            .fetch_all(&mut *tx).await?.into_iter().collect();
        let default_minutes: i64 = sqlx::query_scalar("SELECT network_default_minutes FROM device_policy WHERE device_id=?").bind(device.id).fetch_one(&mut *tx).await?;
        network_rules.insert("*".into(),default_minutes);
        network_rules.extend(sqlx::query_as::<_,(String,i64)>("SELECT package_name,minutes FROM device_network_rules WHERE device_id=?")
            .bind(device.id).fetch_all(&mut *tx).await?);
        // Kept on the wire for older launchers; activation is derived, never an experimental switch.
        let network_firewall_enabled=network_rules.values().any(|minutes| (0..=1440).contains(minutes));
        let groups=sqlx::query_as::<_,crate::models::AppGroup>("SELECT * FROM app_groups WHERE device_id=? ORDER BY name COLLATE NOCASE,id")
            .bind(device.id).fetch_all(&mut *tx).await?;
        let mut app_groups: Vec<_> = groups.iter().map(|g| AppGroupPolicy::from_group(g, now_ms)).collect();
        let pauses = sqlx::query_as::<_,(String,i64)>("SELECT package_name,resume_until_ms FROM device_app_pauses WHERE device_id=? ORDER BY package_name")
            .bind(device.id).fetch_all(&mut *tx).await?;
        if !pauses.is_empty() {
            // A separate suspension layer; do not move these apps out of their real groups.
            let mut pause = AppGroupPolicy::from_group(&crate::models::AppGroup {
                id: -2, name: "Paused apps".into(), override_mode: Some("pause".into()),
                packages_json: "[]".into(), ..Default::default()
            }, now_ms);
            for (pkg, until_ms) in pauses {
                if until_ms > now_ms {
                    pause.time_passes.insert(pkg.clone(), crate::models::TimePass { mode: "allow".into(), until_ms });
                }
                pause.packages.push(pkg);
            }
            app_groups.push(pause);
        }
        let kiosk_pause_until_ms = sqlx::query_scalar("SELECT kiosk_pause_until_ms FROM device_policy WHERE device_id=?")
            .bind(device.id).fetch_one(&mut *tx).await?;
        let dns_filter_version=compute_dns_filter_version_transaction(&state,&mut tx,device.id).await?;
        tx.commit().await?;
        let vpn_bypass_packages = policy.vpn_bypass_packages();
        Ok(PolicyResponse {
            kiosk_pause_until_ms,
            network_firewall_enabled,
            network_rules,
            speaker_max: policy.speaker_max, wired_max: policy.wired_max, bluetooth_max: policy.bluetooth_max,
            allowlist, policy_state, app_access_mode, policy_revision, policy_epoch,
            weekday_start_minutes, weekday_end_minutes, weekend_start_minutes, weekend_end_minutes,
            bedtime_start_minutes, bedtime_end_minutes, kiosk_desired: policy.kiosk_desired,
            lock_task_features: policy.lock_task_features.unwrap_or(0) & !2, override_pin_hash: policy.override_pin_hash,
            override_pin_salt: policy.override_pin_salt, quick_controls_mask: 0,
            pending_command, vpn_filter_enabled: policy.vpn_filter_enabled,
            google_play_compatibility: policy.google_play_compatibility,
            dns_filter_version, dns_upstream_provider,
            packages_to_uninstall, lock_override, lock_override_until_ms,
            app_groups,
            vpn_bypass_packages, permission_policy,
        })
    }.await;
    match response {
        Ok(response) => Json(response).into_response(),
        Err(error) => {
            tracing::error!(
                device_id = device.id,
                "policy snapshot unavailable: {error}"
            );
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn compute_dns_filter_version_strict(
    state: &AppState,
    device_id: i64,
) -> Result<String, sqlx::Error> {
    let mut tx=state.db.begin().await?;
    let version=compute_dns_filter_version_transaction(state,&mut tx,device_id).await?;
    tx.commit().await?;
    Ok(version)
}

async fn compute_dns_filter_version_transaction(
    state:&AppState,
    tx:&mut sqlx::Transaction<'_,sqlx::Sqlite>,
    device_id:i64,
) ->Result<String,sqlx::Error>{
    use sha2::{Digest, Sha256};
    let global_hash = state.dns_compiled.read().await.content_hash.clone();
    let overrides: Vec<(i64, bool)> = sqlx::query_as("SELECT blocklist_id, enabled FROM device_blocklist_overrides WHERE device_id = ? ORDER BY blocklist_id").bind(device_id).fetch_all(&mut **tx).await?;
    let custom: Vec<(String, String)> = sqlx::query_as(
        "SELECT domain, list_type FROM dns_custom_domains WHERE device_id = ? ORDER BY domain",
    )
    .bind(device_id)
    .fetch_all(&mut **tx)
    .await?;
    let mut hasher = Sha256::new();
    hasher.update(global_hash.as_bytes());
    for (id, enabled) in overrides {
        hasher.update(format!("\nov:{id}:{enabled}").as_bytes());
    }
    for (domain, list_type) in custom {
        hasher.update(format!("\ncd:{list_type}:{domain}").as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Resolves the policy layers the device needs without exposing the persistence
/// hierarchy on the wire: catalog app rows first, then per-device app rows.
/// This is also the callable server API for an admin handler to preview a
/// device's effective permission policy.
pub async fn permission_policy_for_device(
    state: &AppState,
    device_id: i64,
) -> Result<crate::permissions::PermissionPolicy, sqlx::Error> {
    let mut transaction = state.db.begin().await?;
    let policy = permission_policy_for_device_transaction(&mut transaction, device_id).await?;
    transaction.commit().await?;
    Ok(policy)
}

async fn permission_policy_for_device_transaction(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    device_id: i64,
) -> Result<crate::permissions::PermissionPolicy, sqlx::Error> {
    let settings: Option<(String, bool, bool)> = sqlx::query_as(
        "SELECT default_state, camera_disabled, microphone_disabled \
         FROM device_permission_settings WHERE device_id = ?",
    )
    .bind(device_id)
    .fetch_optional(&mut **transaction)
    .await?;
    let (default_state, camera_disabled, microphone_disabled) = settings
        .map(|(state, camera, microphone)| {
            (
                PermissionState::parse(&state).unwrap_or_default(),
                camera,
                microphone,
            )
        })
        .unwrap_or((PermissionState::Default, false, false));

    let strict: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM device_policy WHERE device_id=? AND permission_sets_enabled)")
        .bind(device_id).fetch_one(&mut **transaction).await?;
    if strict {
        let grants = sqlx::query_as::<_, (String,String)>("SELECT a.package_name,j.value FROM permission_set_assignments a JOIN resolved_permission_sets s USING(device_id,slot), json_each(s.allowed) j WHERE a.device_id=?")
            .bind(device_id).fetch_all(&mut **transaction).await?;
        let exceptions = sqlx::query_as::<_, (String,String,String)>(
            "SELECT package_name,permission,state FROM permission_set_exceptions WHERE device_id=?")
            .bind(device_id).fetch_all(&mut **transaction).await?;
        let mut policy = permissions::compose_policy(PermissionState::Denied, camera_disabled, microphone_disabled,
            permissions::RUNTIME_PERMISSIONS.iter().map(|p| (p.to_string(),PermissionState::Denied)),
            grants.into_iter().map(|(pkg,p)| (pkg,p,PermissionState::Granted)),
            exceptions.into_iter().filter_map(valid_app_permission_row));
        policy.deny_unlisted = true;
        return Ok(policy);
    }
    let defaults: Vec<(String, PermissionState)> = sqlx::query_as::<_, (String, String)>(
        "SELECT permission, state FROM device_permission_defaults WHERE device_id = ?",
    )
    .bind(device_id)
    .fetch_all(&mut **transaction)
    .await?
    .into_iter()
    .filter_map(|(permission, state)| {
        permissions::is_valid_permission_name(&permission)
            .then(|| PermissionState::parse(&state))
            .flatten()
            .map(|state| (permission, state))
    })
    .collect();

    let catalog: Vec<(String, String, PermissionState)> =
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT ta.package_name, apo.permission, apo.state \
              FROM app_permission_overrides apo \
              JOIN tracked_apps ta ON ta.id = apo.tracked_app_id \
              WHERE ta.package_name <> '' \
              ORDER BY ta.package_name ASC, apo.permission ASC, ta.id ASC",
        )
        .fetch_all(&mut **transaction)
        .await?
        .into_iter()
        .filter_map(valid_app_permission_row)
        .collect();
    let device: Vec<(String, String, PermissionState)> =
        sqlx::query_as::<_, (String, String, String)>(
            "SELECT package_name, permission, state FROM device_permission_rules \
             WHERE device_id = ? ORDER BY priority, track_order",
        )
        .bind(device_id)
        .fetch_all(&mut **transaction)
        .await?
        .into_iter()
        .filter_map(valid_app_permission_row)
        .collect();

    Ok(permissions::compose_policy(
        default_state,
        camera_disabled,
        microphone_disabled,
        defaults,
        catalog,
        device,
    ))
}

fn valid_app_permission_row(
    (package, permission, state): (String, String, String),
) -> Option<(String, String, PermissionState)> {
    (permissions::is_valid_package_name(&package)
        && permissions::is_valid_permission_name(&permission))
    .then(|| PermissionState::parse(&state))
    .flatten()
    .map(|state| (package, permission, state))
}

/// Opaque per-device token combining the global compiled blocklist's content
/// hash with a summary of this device's own overrides/custom domains, so the
/// client can tell "has my effective blocklist changed since I last fetched
/// it" (see `PolicyResponse.dns_filter_version`'s doc comment) without
/// needing to compare the full ~100k+ domain list on every poll.
async fn compute_dns_filter_version(state: &AppState, device_id: i64) -> String {
    use sha2::{Digest, Sha256};

    let global_hash = state.dns_compiled.read().await.content_hash.clone();

    let mut overrides: Vec<(i64, bool)> = sqlx::query_as(
        "SELECT blocklist_id, enabled FROM device_blocklist_overrides WHERE device_id = ? \
         ORDER BY blocklist_id",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    overrides.sort();

    let mut custom: Vec<(String, String)> = sqlx::query_as(
        "SELECT domain, list_type FROM dns_custom_domains WHERE device_id = ? ORDER BY domain",
    )
    .bind(device_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    custom.sort();

    let mut hasher = Sha256::new();
    hasher.update(global_hash.as_bytes());
    for (id, enabled) in overrides {
        hasher.update(format!("\nov:{id}:{enabled}").as_bytes());
    }
    for (domain, list_type) in custom {
        hasher.update(format!("\ncd:{list_type}:{domain}").as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// This device's fully-resolved effective blocklist: every feed the global
/// default has on (minus this device's overrides that turn one off), plus
/// any feed this device's override turns on even if the global default has
/// it off, plus global + device-scoped custom block domains, minus global +
/// device-scoped custom allow domains. Only fetched by the client when
/// `PolicyResponse.dns_filter_version` changes - see that field's doc
/// comment - since this can be a large (~100k+ domain) payload.
pub async fn dns_blocklist(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let global_enabled: std::collections::HashMap<i64, bool> =
        sqlx::query_as::<_, (i64, bool)>("SELECT id, enabled FROM dns_blocklists")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .into_iter()
            .collect();

    let overrides: std::collections::HashMap<i64, bool> = sqlx::query_as::<_, (i64, bool)>(
        "SELECT blocklist_id, enabled FROM device_blocklist_overrides WHERE device_id = ?",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .into_iter()
    .collect();

    let device_custom = sqlx::query_as::<_, crate::models::DnsCustomDomain>(
        "SELECT * FROM dns_custom_domains WHERE device_id = ?",
    )
    .bind(device.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let device_allow: std::collections::HashSet<String> = device_custom
        .iter()
        .filter(|d| d.list_type == "allow")
        .map(|d| d.domain.to_lowercase())
        .collect();
    let device_block: std::collections::HashSet<String> = device_custom
        .iter()
        .filter(|d| d.list_type == "block")
        .map(|d| d.domain.to_lowercase())
        .collect();

    let compiled = state.dns_compiled.read().await;
    let mut effective_allow = compiled.global_custom_allow.clone();
    effective_allow.extend(device_allow.iter().cloned());

    let mut categories: Vec<DnsBlocklistCategory> = compiled
        .lists
        .iter()
        .filter(|list| {
            let effective = overrides
                .get(&list.blocklist_id)
                .copied()
                .unwrap_or_else(|| {
                    global_enabled
                        .get(&list.blocklist_id)
                        .copied()
                        .unwrap_or(false)
                });
            effective
        })
        .map(|list| DnsBlocklistCategory {
            category: list.category.clone(),
            domains: list
                .domains
                .iter()
                .filter(|d| !effective_allow.contains(*d))
                .cloned()
                .collect(),
            allow_domains: effective_allow.iter().cloned().collect(),
        })
        .collect();

    let custom_block: Vec<String> = compiled
        .global_custom_block
        .iter()
        .chain(device_block.iter())
        .filter(|d| !device_allow.contains(*d) && !compiled.global_custom_allow.contains(*d))
        .cloned()
        .collect();
    if !custom_block.is_empty() {
        categories.push(DnsBlocklistCategory {
            category: "Custom".to_string(),
            domains: custom_block,
            allow_domains: effective_allow.iter().cloned().collect(),
        });
    }

    Json(categories).into_response()
}

/// Ingests a batch of blocked-domain events the device's on-device filter
/// has queued since its last successful report - see
/// `PolicyResponse.dns_filter_version`'s doc comment and
/// migrations/0011_client_side_dns_filtering.sql. Fire-and-forget per row,
/// same pattern as `status()`'s single `location` insert - a failed insert
/// here should never fail the whole batch/block the client's sync cycle.
pub async fn dns_events(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(events): Json<Vec<DnsEventReport>>,
) -> impl IntoResponse {
    for event in events.into_iter().take(200) {
        sqlx::query(
            "INSERT INTO device_dns_events (device_id, domain, category, blocked_at) \
             VALUES (?, ?, ?, ?)",
        )
        .bind(device.id)
        .bind(&event.domain)
        .bind(&event.category)
        .bind(&event.blocked_at)
        .execute(&state.db)
        .await
        .ok();
    }

    StatusCode::NO_CONTENT
}

pub async fn status(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(mut report): Json<StatusReportRequest>,
) -> impl IntoResponse {
    let installed_apps_json = report
        .installed_apps
        .as_ref()
        .and_then(|apps| serde_json::to_string(apps).ok());

    if let Some(usage) = &report.network_usage {
        if !usage.valid() {
            tracing::warn!(device_id = device.id, "ignored invalid network usage snapshot");
        } else if sqlx::query("INSERT INTO device_network_reports(device_id,report) VALUES(?,?) ON CONFLICT(device_id) DO UPDATE SET report=excluded.report,received_at=CURRENT_TIMESTAMP")
            .bind(device.id).bind(serde_json::to_string(usage).unwrap_or_default()).execute(&state.db).await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    let status_write = sqlx::query(
        "INSERT INTO device_status \
         (device_id, lock_reason, kiosk_engaged, installed_apps_json, app_version, app_version_code, \
          offline_override_used, usage_access_granted, dns_forwarding_status, media_volume, media_output, volume_enforcement) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(device.id)
    .bind(&report.lock_reason)
    .bind(report.kiosk_engaged)
    .bind(&installed_apps_json)
    .bind(&report.app_version)
    .bind(report.app_version_code)
    .bind(report.offline_override_used)
    .bind(report.usage_access_granted)
    .bind(report.dns_forwarding_status.as_deref().filter(|value| {
        matches!(*value, "forwarded" | "forward_failed" | "not_observed" | "no_tunnel")
    }))
    .bind(report.media_volume.filter(|v| (0..=100).contains(v)))
    .bind(report.media_output.as_deref().filter(|s| matches!(*s, "speaker" | "wired/USB" | "Bluetooth" | "multiple" | "unknown")))
    .bind(report.volume_enforcement.as_deref().filter(|s| matches!(*s, "unrestricted" | "within limit" | "above limit" | "fixed volume" | "unavailable")))
    .execute(&state.db)
    .await;
    if let Err(error) = status_write {
        tracing::error!(device_id = device.id, "could not persist status: {error}");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Latest per-group usage straight onto the group's own row - only the newest report matters
    // for the device page, so there's no history table. Scoped by device_id so a phone can only
    // ever update its own groups.
    for usage in report.app_group_usage.iter().flatten() {
        sqlx::query(
            "UPDATE app_groups SET used_minutes = ?, usage_day = ?, blocked_reason = ?, \
             learn_first_remaining = CASE WHEN learn_first_at_ms = ? THEN ? ELSE learn_first_remaining END, \
             usage_reported_at = datetime('now') WHERE id = ? AND device_id = ?",
        )
        .bind(usage.used_minutes)
        .bind(&usage.day)
        .bind(&usage.blocked_reason)
        .bind(usage.learn_first_at_ms)
        .bind(usage.learn_first_remaining)
        .bind(usage.group_id)
        .bind(device.id)
        .execute(&state.db)
        .await
        .ok();
    }

    // Older launchers omit this field entirely. Preserve their last known
    // snapshot rather than treating absence as an empty current result set.
    let permission_results = validated_permission_results(report.permission_results.take());
    if let Some(results) = permission_results.results {
        if let Ok(results_json) = serde_json::to_string(&results) {
            sqlx::query(
                "INSERT INTO device_permission_results (device_id, results_json, reported_at) \
                 VALUES (?, ?, datetime('now')) \
                 ON CONFLICT(device_id) DO UPDATE SET \
                 results_json = excluded.results_json, reported_at = excluded.reported_at",
            )
            .bind(device.id)
            .bind(results_json)
            .execute(&state.db)
            .await
            .ok();
        }
    }

    sqlx::query("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?")
        .bind(device.id)
        .execute(&state.db)
        .await
        .ok();
    if let Err(status) = store_compliance(&state, device.id, &report).await {
        tracing::warn!(device_id = device.id, %status, "could not save device compliance");
        return status.into_response();
    }

    // Self-cleans device_pending_uninstalls - once a real installed-apps report no longer lists a
    // package that was queued for uninstall, it's confirmed gone, so there's nothing left to keep
    // asking the device to do. See migrations/0014_device_pending_uninstalls.sql's doc comment for
    // why this table exists instead of reusing the device_commands queue.
    if let Some(installed) = &report.installed_apps {
        if let Err(error)=super::app_requests::reconcile_install_inventory(&state,device.id,installed).await {
            tracing::error!("Installation inventory reconciliation: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let removable: Vec<_> = installed
            .iter()
            .filter(|app| {
                app.installed && !app.preinstalled && app.package_name != "com.kidslauncher.mdm"
            })
            .map(|app| &app.package_name)
            .collect();
        let removable = serde_json::to_string(&removable).expect("package names serialize");
        let reconcile: Result<(), sqlx::Error> = async {
            let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await?;
            sqlx::query("DELETE FROM device_pending_uninstalls WHERE device_id = ? AND package_name NOT IN (SELECT value FROM json_each(?))")
                .bind(device.id)
                .bind(&removable)
                .execute(&mut *tx)
                .await?;
            // Also catch an install which was still in flight when its parent removed it.
            sqlx::query("INSERT OR IGNORE INTO device_pending_uninstalls(device_id,package_name)
                SELECT device_id,package_name FROM device_catalog_blocks WHERE device_id = ?
                AND package_name IN (SELECT value FROM json_each(?))
                AND device_catalog_blocks.package_name != ?")
                .bind(device.id)
                .bind(&removable)
                .bind(PRODUCTION_LAUNCHER_PACKAGE)
                .execute(&mut *tx)
                .await?;
            tx.commit().await
        }.await;
        if let Err(e) = reconcile {
            tracing::error!("reconciling pending removals for {}: {e}", device.id);
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    // Attached on every regular heartbeat when the device has a location
    // reading available, not just after a `locate` command - see
    // LocationReport's doc comment. Pruned on a schedule (30 days) by
    // handlers::locate::run_location_pruning.
    if let Some(loc) = report.location {
        sqlx::query(
            "INSERT INTO device_locations \
             (device_id, latitude, longitude, accuracy_meters, captured_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(device.id)
        .bind(loc.latitude)
        .bind(loc.longitude)
        .bind(loc.accuracy_meters)
        .bind(&loc.captured_at)
        .execute(&state.db)
        .await
        .ok();
    }

    let mut response = StatusCode::NO_CONTENT.into_response();
    if permission_results.truncated {
        // A launcher can retry/report the remainder rather than silently
        // believing every result made it into this snapshot.
        response.headers_mut().insert(
            "x-permission-results-truncated",
            HeaderValue::from_static("true"),
        );
    }
    response
}

async fn store_compliance(
    state: &AppState,
    device_id: i64,
    report: &StatusReportRequest,
) -> Result<(), StatusCode> {
    let sdk = report.sdk_int.filter(|value| (21..=100).contains(value));
    if report.sdk_int.is_some() && sdk.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let abis = report
        .abi_list
        .as_ref()
        .map(|items| {
            (items.len() <= 16
                && items.iter().all(|abi| {
                    !abi.is_empty() && abi.len() <= 64 && !abi.chars().any(char::is_control)
                }))
            .then(|| serde_json::to_string(items).ok())
            .flatten()
            .ok_or(StatusCode::BAD_REQUEST)
        })
        .transpose()?;
    let build = report
        .build_fingerprint
        .as_deref()
        .map(|value| {
            (value.len() <= 512 && !value.chars().any(char::is_control))
                .then_some(value)
                .ok_or(StatusCode::BAD_REQUEST)
        })
        .transpose()?;
    let failures = report.control_failures.as_deref().map(|items| {
        let rows = bounded_control_failures(items);
        if rows.len() != items.len() || rows.last().is_some_and(|r| r.control == "incomplete_diagnostics") {
            tracing::warn!(device_id, received = items.len(), "incomplete control diagnostics");
        }
        serde_json::to_string(&rows).expect("control strings serialize")
    });
    let result = sqlx::query("INSERT INTO device_capabilities(device_id, launcher_policy_v2, durable_commands_v1, online_wipe_v1, sdk_int, abi_json, build_fingerprint, capabilities_json, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, datetime('now')) ON CONFLICT(device_id) DO UPDATE SET launcher_policy_v2=excluded.launcher_policy_v2, durable_commands_v1=excluded.durable_commands_v1, online_wipe_v1=excluded.online_wipe_v1, sdk_int=excluded.sdk_int, abi_json=excluded.abi_json, build_fingerprint=excluded.build_fingerprint, updated_at=excluded.updated_at")
        .bind(device_id).bind(report.launcher_policy_v2).bind(report.durable_commands_v1).bind(report.online_wipe_v1).bind(sdk).bind(abis).bind(build).execute(&state.db).await;
    if result.is_err() {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let mut google=serde_json::Map::new();
    if let Some(value)=report.google_play_compatibility { google.insert("google_play_compatibility".into(),value.into()); }
    if let Some(value)=report.google_play_containment { google.insert("google_play_containment".into(),value.into()); }
    if !google.is_empty() {
        sqlx::query("UPDATE device_capabilities SET capabilities_json=json_patch(COALESCE(capabilities_json,'{}'),?) WHERE device_id=?")
            .bind(serde_json::Value::Object(google).to_string()).bind(device_id).execute(&state.db).await
            .map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    let result = sqlx::query("INSERT INTO device_compliance(device_id,last_applied_policy_revision,control_failures_json,reported_at) VALUES(?,?,?,datetime('now')) ON CONFLICT(device_id) DO UPDATE SET last_applied_policy_revision=excluded.last_applied_policy_revision,control_failures_json=excluded.control_failures_json,reported_at=excluded.reported_at")
        .bind(device_id).bind(report.last_applied_policy_revision).bind(failures).execute(&state.db).await;
    result
        .map(|_| ())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub const MAX_PERMISSION_RESULTS: usize = 200;

// Launcher reports up to 100 controls plus permission failures and lock-task state.
// Keys can include both a package and a permission. Reasons are 500 Kotlin chars,
// not 500 UTF-8 bytes. Invalid diagnostics must never turn into a clean report.
fn bounded_control_failures(items: &[crate::models::ControlFailureReport]) -> Vec<crate::models::ControlFailureReport> {
    const LIMIT: usize = MAX_PERMISSION_RESULTS + 101;
    let mut rows: Vec<_> = items.iter().take(LIMIT)
        .filter(|f| is_bounded_report_text(&f.control, 1024, false)
            && is_bounded_report_text(&f.reason, 2000, true))
        .cloned()
        .collect();
    if rows.len() < items.len() {
        rows.push(crate::models::ControlFailureReport {
            control: "incomplete_diagnostics".into(),
            reason: format!("{} additional results could not be displayed.", items.len() - rows.len()),
        });
    }
    rows
}

/// Keeps status payloads bounded before they are persisted. An explicitly empty
/// array is a legitimate current snapshot; a non-empty array with no valid rows
/// is ignored so malformed input cannot erase a prior useful report.
struct ValidatedPermissionResults {
    results: Option<Vec<PermissionResultReport>>,
    truncated: bool,
}

fn validated_permission_results(
    results: Option<Vec<PermissionResultReport>>,
) -> ValidatedPermissionResults {
    let Some(results) = results else {
        return ValidatedPermissionResults {
            results: None,
            truncated: false,
        };
    };
    let truncated = results.len() > MAX_PERMISSION_RESULTS;
    if results.is_empty() {
        return ValidatedPermissionResults {
            results: Some(results),
            truncated,
        };
    }
    let valid: Vec<_> = results
        .into_iter()
        .take(MAX_PERMISSION_RESULTS)
        .filter(|result| {
            permissions::is_valid_package_name(&result.package_name)
                && permissions::is_valid_permission_name(&result.permission)
                && is_bounded_report_text(&result.state, 32, false)
                && is_bounded_report_text(&result.outcome, 64, false)
                && result
                    .detail
                    .as_deref()
                    .is_none_or(|detail| is_bounded_report_text(detail, 1_000, true))
        })
        .collect();
    ValidatedPermissionResults {
        results: (!valid.is_empty()).then_some(valid),
        truncated,
    }
}

fn is_bounded_report_text(value: &str, max_len: usize, allow_empty: bool) -> bool {
    (allow_empty || !value.is_empty())
        && value.len() <= max_len
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod permission_result_tests {
    use super::validated_permission_results;
    use crate::models::PermissionResultReport;

    #[test]
    fn large_or_malformed_diagnostics_stay_bounded_and_never_look_clean() {
        let mut item = crate::models::ControlFailureReport {
            control: "package_hidden".into(),
            reason: "測".repeat(500),
        };
        assert_eq!(super::bounded_control_failures(&vec![item.clone(); 100]).len(), 100);
        let rows = super::bounded_control_failures(&vec![item.clone(); 500]);
        assert_eq!(rows.len(), 302);
        assert_eq!(rows.last().unwrap().control, "incomplete_diagnostics");
        item.reason = "broken\nrecord".into();
        assert_eq!(super::bounded_control_failures(&[item])[0].control, "incomplete_diagnostics");
    }

    #[test]
    fn omitted_permission_results_do_not_request_a_snapshot_replacement() {
        assert!(validated_permission_results(None).results.is_none());
    }

    #[test]
    fn accepts_a_bounded_runtime_permission_result() {
        let results = validated_permission_results(Some(vec![PermissionResultReport {
            package_name: "com.example.game".into(),
            permission: "com.example.game.permission.SPECIAL".into(),
            state: "denied".into(),
            outcome: "applied".into(),
            detail: None,
        }]))
        .results
        .unwrap();
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn accepts_android_global_and_hardware_sentinels() {
        let results = validated_permission_results(Some(vec![PermissionResultReport {
            package_name: "*".into(),
            permission: "*".into(),
            state: "denied".into(),
            outcome: "hardware_disabled".into(),
            detail: None,
        }]))
        .results
        .unwrap();
        assert_eq!(results[0].package_name, "*");
    }

    #[test]
    fn reports_when_the_device_sent_more_than_the_stored_limit() {
        let report = PermissionResultReport {
            package_name: "com.example.game".into(),
            permission: "android.permission.CAMERA".into(),
            state: "denied".into(),
            outcome: "applied".into(),
            detail: None,
        };
        let results =
            validated_permission_results(Some(vec![report; super::MAX_PERMISSION_RESULTS + 1]));
        assert!(results.truncated);
        assert_eq!(
            results.results.unwrap().len(),
            super::MAX_PERMISSION_RESULTS
        );
    }

    #[tokio::test]
    async fn new_devices_have_no_optional_apps_even_without_a_capability_report() {
        use axum::Extension;
        use axum::extract::{Form, State};
        use axum::response::IntoResponse;
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let state = crate::AppState {
            db,
            trusted_proxies: vec![],
            canonical_origin: "https://example.test".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            command_notify: tokio::sync::broadcast::channel(1).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
        };
        let form = serde_json::from_value(serde_json::json!({"name":"fixture"})).unwrap();
        let response = crate::handlers::devices::create_device(State(state.clone()), Form(form))
            .await
            .into_response();
        assert!(response.status().is_redirection());
        let device: crate::models::Device = sqlx::query_as("SELECT * FROM devices")
            .fetch_one(&state.db)
            .await
            .unwrap();
        for capable in [false, true] {
            if capable {
                sqlx::query(
                    "INSERT INTO device_capabilities(device_id,launcher_policy_v2) VALUES(1,1)",
                )
                .execute(&state.db)
                .await
                .unwrap();
            }
            let response = super::policy(
                State(state.clone()),
                Extension(super::AuthedDevice(device.clone())),
                super::HeaderMap::new(),
            )
            .await
            .into_response();
            assert!(response.status().is_success());
            let bytes = axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap();
            let policy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(policy["policy_state"], "active");
            assert_eq!(policy["google_play_compatibility"], false);
            let expected = if capable {
                vec![]
            } else {
                vec![super::PRODUCTION_LAUNCHER_PACKAGE]
            };
            assert_eq!(policy["allowlist"], serde_json::json!(expected));
        }
        sqlx::query("DELETE FROM device_capabilities")
            .execute(&state.db)
            .await
            .unwrap();
        sqlx::query("UPDATE device_policy SET policy_state='setup_required', allowlist_json=NULL WHERE device_id=1")
            .execute(&state.db).await.unwrap();
        for (format, expected_status) in [("1", 503), ("2", 200)] {
            let mut headers = super::HeaderMap::new();
            headers.insert("x-kids-policy-format", format.parse().unwrap());
            let response = super::policy(
                State(state.clone()),
                Extension(super::AuthedDevice(device.clone())),
                headers,
            )
            .await
            .into_response();
            assert_eq!(response.status().as_u16(), expected_status);
            if response.status().is_success() {
                let bytes = axum::body::to_bytes(response.into_body(), 65536)
                    .await
                    .unwrap();
                let policy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(policy["policy_state"], "setup_required");
                assert_eq!(policy["allowlist"], serde_json::json!([]));
            }
        }
        sqlx::query("DROP TABLE app_groups").execute(&state.db).await.unwrap();
        let mut headers=super::HeaderMap::new();
        headers.insert("x-kids-policy-format","2".parse().unwrap());
        let response=super::policy(State(state),Extension(super::AuthedDevice(device)),headers).await.into_response();
        assert_eq!(response.status(),axum::http::StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn permission_policy_database_error_is_returned() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (command_notify, _) = tokio::sync::broadcast::channel(1);
        let state = crate::AppState {
            db,
            trusted_proxies: vec![],
            canonical_origin: "https://mdm.example".into(),
            shutdown,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
            command_notify,
        };
        assert!(
            super::permission_policy_for_device(&state, 1)
                .await
                .is_err()
        );
    }
}

/// See [LockedReportRequest] - only proves the phone is alive (`last_seen_at`) and adds a point to
/// the Find My Device trail; never touches `device_status`.
/// The launcher's "Sign in to Google Play" screen hands over the one-time sign-in code Google's
/// page set once the parent signed in there. Only accepted while the parent has "Sign in using a
/// phone" open on Settings → Google Play (a few minutes), and the window closes on success - so a
/// kid's device can never quietly swap in some other Google account. The server keeps only the
/// long-lived token it gets for the code (see `play::sign_in`), never a password.
pub async fn play_signin(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(request): Json<PlaySigninRequest>,
) -> impl IntoResponse {
    let result=super::google_play::complete_phone_signin(&state,&request.oauth_token).await;
    if result.ok {
            security::record_security_event(
                &state.db,
                "google_play_signed_in",
                None,
                None,
                Some(&format!("From device {}", device.id)),
            )
            .await;
    }
    Json(result)
}

pub async fn locked_report(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(report): Json<LockedReportRequest>,
) -> impl IntoResponse {
    sqlx::query("UPDATE devices SET last_seen_at = datetime('now') WHERE id = ?")
        .bind(device.id)
        .execute(&state.db)
        .await
        .ok();

    if let Some(loc) = report.location {
        sqlx::query(
            "INSERT INTO device_locations \
             (device_id, latitude, longitude, accuracy_meters, captured_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(device.id)
        .bind(loc.latitude)
        .bind(loc.longitude)
        .bind(loc.accuracy_meters)
        .bind(&loc.captured_at)
        .execute(&state.db)
        .await
        .ok();
    }

    StatusCode::NO_CONTENT
}

/// The device reports back whether a delivered command actually succeeded -
/// never called for `wipe` (the device is gone by the time it would report).
/// Scoped to this device's own commands only, so one device can't ack
/// another's queue entry.
pub async fn command_result(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(req): Json<CommandResultRequest>,
) -> impl IntoResponse {
    let requested_phase = req
        .phase
        .as_deref()
        .filter(|phase| matches!(*phase, "accepted" | "executed" | "failed"));
    let durable_commands = sqlx::query_scalar::<_, bool>(
        "SELECT durable_commands_v1 FROM device_capabilities WHERE device_id = ?",
    )
    .bind(device.id)
    .fetch_optional(&state.db)
    .await;
    let durable_commands = match durable_commands {
        Ok(Some(value)) => value,
        Ok(None) => false,
        Err(error) => {
            tracing::error!(
                device_id = device.id,
                "could not read command capability: {error}"
            );
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // Pre-ledger launchers identify commands only by their numeric SQLite id.
    // They may acknowledge safe actions exactly once, but can never receive or
    // acknowledge a destructive command through this compatibility path.
    let legacy_numeric = req.command_uuid.is_none() && !durable_commands;
    let Some(phase) = requested_phase.or(legacy_numeric.then_some("executed")) else {
        return (StatusCode::BAD_REQUEST, "command phase is required").into_response();
    };
    if legacy_numeric && phase == "accepted" {
        return (
            StatusCode::BAD_REQUEST,
            "legacy commands cannot be accepted",
        )
            .into_response();
    }
    let detail = req
        .message
        .as_deref()
        .filter(|message| is_bounded_report_text(message, 1_000, true));
    if req.message.is_some() && detail.is_none() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let target_state = if phase == "accepted" {
        "accepted"
    } else if req.success {
        "executed"
    } else {
        "failed"
    };
    if legacy_numeric {
        let result = sqlx::query(
            "UPDATE device_commands SET state = ?, executed_at = coalesce(executed_at, datetime('now')), \
             acknowledged_at = datetime('now'), result = ?, outcome_detail = ? \
             WHERE id = ? AND device_id = ? \
             AND enrollment_generation = (SELECT enrollment_generation FROM devices WHERE id = ?) \
             AND command NOT IN ('wipe') AND state IN ('pending', 'delivered', 'accepted')",
        )
        .bind(target_state)
        .bind(if req.success { "ok" } else { "failed" })
        .bind(detail)
        .bind(req.command_id)
        .bind(device.id)
        .bind(device.id)
        .execute(&state.db)
        .await;
        return match result {
            Ok(done) if done.rows_affected() == 1 => StatusCode::NO_CONTENT.into_response(),
            Ok(_) => (StatusCode::CONFLICT, "command is not in a compatible state").into_response(),
            Err(error) => {
                tracing::error!(
                    device_id = device.id,
                    "could not persist legacy command result: {error}"
                );
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        };
    }
    let result = sqlx::query(
        "UPDATE device_commands SET state = ?, accepted_at = CASE WHEN ? = 'accepted' THEN coalesce(accepted_at, datetime('now')) ELSE accepted_at END, executed_at = CASE WHEN ? IN ('executed', 'failed') THEN coalesce(executed_at, datetime('now')) ELSE executed_at END, acknowledged_at = CASE WHEN ? IN ('executed', 'failed') THEN datetime('now') ELSE acknowledged_at END, result = ?, outcome_detail = ? WHERE id = ? AND device_id = ? AND enrollment_generation = (SELECT enrollment_generation FROM devices WHERE id = ?) AND command_uuid = ? AND ((state IN ('pending', 'delivered') AND ? = 'accepted') OR (state = 'accepted' AND ? IN ('executed', 'failed')) OR (state = ? AND result = ? AND coalesce(outcome_detail, '') = coalesce(?, '')))",
    )
    .bind(target_state).bind(phase).bind(target_state).bind(target_state)
     .bind(if req.success { "ok" } else { "failed" }).bind(detail).bind(req.command_id).bind(device.id).bind(device.id)
     .bind(req.command_uuid.as_deref()).bind(phase).bind(target_state).bind(target_state).bind(if req.success { "ok" } else { "failed" }).bind(detail)
     .execute(&state.db).await;
    match result {
        Ok(done) if done.rows_affected() == 1 => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => (StatusCode::CONFLICT, "command is not in a compatible state").into_response(),
        Err(error) => {
            tracing::error!(
                device_id = device.id,
                "could not persist command result: {error}"
            );
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Upserts this device's current download/install status for one tracked app - purely transient,
/// driving the unified Apps list's "Installing NN%"/"Install failed" status label (see
/// `handlers::devices::view_device`), not permanent history. The device calls this on its own
/// throttled schedule during a download (see kids-launcher-mdm's `checkForTrackedAppUpdates`), and
/// once more on a failure (from either that function or `AppInstallReceiver`) so a failed install
/// is visible here instead of silently vanishing - previously a failure only ever showed up as a
/// client-local, permanently-sticky "don't retry" marker with nothing surfaced server-side at all,
/// which looked to the admin exactly like the request never left the device. Best-effort,
/// fire-and-forget from the client's side either way - a dropped report just means one
/// stale-looking status until the next one lands or the row goes stale entirely (see the staleness
/// window in `view_device`).
pub async fn install_progress(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(report): Json<InstallProgressReport>,
) -> impl IntoResponse {
    sqlx::query(
        "INSERT INTO device_install_progress \
         (device_id, tracked_app_id, percent, failed, failure_message, source, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, datetime('now')) \
         ON CONFLICT(device_id, tracked_app_id) DO UPDATE SET \
         percent = excluded.percent, failed = excluded.failed, \
         failure_message = excluded.failure_message, \
         source = excluded.source, \
         updated_at = excluded.updated_at",
    )
    .bind(device.id)
    .bind(report.tracked_app_id)
    .bind(report.percent)
    .bind(report.failed)
    // Capped so a misbehaving client can't fill the database with one report.
    .bind(
        report
            .message
            .as_deref()
            .filter(|_| report.failed)
            .map(|m| m.chars().take(500).collect::<String>()),
    )
    // Only the known values, so nothing else ever reaches the page.
    .bind(
        report
            .source
            .as_deref()
            .filter(|s| matches!(*s, "google_play" | "github" | "server")),
    )
    .execute(&state.db)
    .await
    .ok();

    StatusCode::NO_CONTENT
}

/// Held open by the client's foreground service (see kids-launcher-mdm's `CommandListenerService`)
/// for near-instant ring/lock/stop-ring/wipe delivery - a supplement to, not a replacement for,
/// the regular 2-minute policy poll (which is still the actual delivery mechanism; this only tells
/// the device *when* to poll early). Every event is a content-free "something changed, go check"
/// nudge, not the command payload itself - the client always re-fetches `GET /api/devices/policy`
/// to get the real `pending_command`, reusing the exact same dispatch path as a normal scheduled
/// sync. `KeepAlive` pings keep the connection alive through idle proxies/NATs and let the client
/// detect a silently-dead connection and reconnect.
pub async fn commands_stream(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let device_id = device.id;
    let rx = state.command_notify.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(move |msg| match msg {
        Ok(id) if id == device_id => Some(Ok(Event::default().data("command"))),
        _ => None,
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// Every enabled tracked app with an immutable release that is actually scoped to this device.
/// The canonical signed production launcher is also included without a mutable catalog assignment.
/// `download_url` is computed per-row rather than a fixed string, since there's one download
/// endpoint per app id. `release_tag` is composited with the asset id when one's cached
/// (GitHub-sourced apps) - see `handlers::tracked_apps::sync_one_app`'s doc comment for why a
/// rolling tag alone can't be trusted to signal "this is a new build" client-side.
pub async fn tracked_app_updates(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let apps = sqlx::query_as::<_, TrackedApp>(
        "SELECT ta.* FROM tracked_apps ta JOIN tracked_app_releases r \
         ON r.release_id=ta.latest_release_id AND r.tracked_app_id=ta.id ORDER BY r.version_code DESC, ta.id",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    // Split-APK releases (Google Play) are only offered to launchers that can install them - an
    // older one would install just the base APK, which Android refuses, and then never retry that
    // release. It picks them up after its own self-update.
    let launcher_version_code: i64 = sqlx::query_scalar(
        "SELECT app_version_code FROM device_status WHERE device_id = ? \
         ORDER BY reported_at DESC LIMIT 1",
    )
    .bind(device.id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .flatten()
    .unwrap_or(0);
    let can_install_splits = launcher_version_code >= MIN_SPLIT_APK_LAUNCHER_VERSION_CODE;

    let mut updates: Vec<TrackedAppUpdate> = Vec::new();
    for app in apps {
        let Some(release_id) = app.latest_release_id.clone() else {
            continue;
        };
        let Some(release) = crate::releases::load(&state, &release_id).await else {
            continue;
        };
        let canonical_launcher = is_verified_production_launcher(&app, &release);
        if canonical_launcher && updates.iter().any(|u| u.is_launcher) {
            continue;
        }
        if (!canonical_launcher && app_is_blocked(&state, device.id, &app.package_name).await)
            || (!canonical_launcher && crate::handlers::app_requests::effective_source(&state.db,device.id,app.id).await.ok().as_deref()!=Some("mdm_server"))
            || (!app.enabled && !canonical_launcher)
            || (!app_is_assigned(&state, device.id, app.id).await && !canonical_launcher)
        {
            continue;
        }
        if release.manifest.files.len() > 1 && !can_install_splits {
            continue;
        }
        let Some(tag) = app.latest_release_tag.clone() else {
            continue;
        };
        let release_tag = match app.latest_release_asset_id {
            Some(asset_id) => format!("{tag}@{asset_id}"),
            None => tag,
        };
        let size = release.manifest.files.first().map(|file| file.size);
        let mut split_entries = Vec::new();
        for (index, file) in release.manifest.files.iter().skip(1).enumerate() {
            split_entries.push(TrackedAppSplit {
                name: format!("split{index}"),
                download_url: format!(
                    "/api/devices/apps/{}/releases/{release_id}/files/{}",
                    app.id,
                    index + 1
                ),
                size: Some(file.size),
            });
        }
        updates.push(TrackedAppUpdate {
            vps_replacement_authorized: crate::handlers::app_requests::replacement_authorized(&state.db,device.id,app.id).await,
            id: app.id,
            name: app.name,
            package_name: app.package_name,
            release_tag,
            release_id: Some(release_id.clone()),
            download_url: format!("/api/devices/apps/{}/releases/{release_id}/files/0", app.id),
            size,
            is_launcher: canonical_launcher,
            splits: split_entries,
        });
    }

    Json(updates).into_response()
}

/// Exact immutable manifest for a listed release. Paths are canonical-server
/// relative and every file URL names this same release id.
pub async fn tracked_app_release_manifest(
    State(state): State<AppState>,
    Path((id, release_id)): Path<(i64, String)>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let Some((app, release)) = authorized_release(&state, device.id, id, &release_id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let files: Vec<_> = release
        .manifest
        .files
        .iter()
        .enumerate()
        .map(|(index, file)| {
            serde_json::json!({
                "role": file.role,
                "name": file.name,
                "size": file.size,
                "sha256": file.sha256,
                "url": format!("/api/devices/apps/{}/releases/{}/files/{index}", app.id, release.manifest.release_id),
            })
        })
        .collect();
    Json(serde_json::json!({
        "vps_replacement_authorized": crate::handlers::app_requests::replacement_authorized(&state.db,device.id,app.id).await,
        "release_id": release.manifest.release_id,
        "package_name": release.manifest.package_name,
        "version_code": release.manifest.version_code,
        "version_name": release.manifest.version_name,
        "signer_sha256": release.manifest.signer_sha256,
        "min_sdk": release.manifest.min_sdk,
        "native_abis": release.manifest.native_abis,
        "files": files,
    }))
    .into_response()
}

pub async fn tracked_app_release_file(
    State(state): State<AppState>,
    Path((id, release_id, index)): Path<(i64, String, usize)>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let Some((_, release)) = authorized_release(&state, device.id, id, &release_id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(file) = release.manifest.files.get(index) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !crate::releases::file_matches(file).await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "release file is temporarily unavailable",
        )
            .into_response();
    }
    send_apk(&file.path).await
}

pub async fn tracked_app_release_direct(
    State(state): State<AppState>,
    Path((id, release_id)): Path<(i64, String)>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let Some((app, release)) = authorized_release(&state, device.id, id, &release_id).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match crate::direct::direct_links_for_release(&state, &app, &release).await {
        Ok(links) => Json(links).into_response(),
        Err(why) => {
            tracing::info!(
                "no immutable direct download of '{}' release {} for device {}: {why}",
                app.name,
                release_id,
                device.id
            );
            StatusCode::NOT_FOUND.into_response()
        }
    }
}

pub async fn tracked_app_download(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    // A mutable app-only URL cannot promise the bytes the device selected.
    // New list responses carry immutable URLs; old clients safely retry after
    // upgrading instead of receiving a newer release mid-install.
    let _ = (state, id, device);
    StatusCode::GONE.into_response()
}

/// One split APK of a tracked app's live release, by its position in the list
/// `tracked_app_updates` sent - see migrations/0026_split_apks.sql.
pub async fn tracked_app_split_download(
    State(state): State<AppState>,
    Path((id, index)): Path<(i64, usize)>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let _ = (state, id, index, device);
    StatusCode::GONE.into_response()
}

/// Fresh links to a tracked app's live release straight from Google Play / GitHub, so the phone
/// can skip this server's slow Wi-Fi (launcher v0.56.0+) - see src/direct.rs. 404 when there's no
/// direct option right now (manual upload, no fingerprint yet, the source said no or was slow);
/// the phone then downloads this server's copy as before.
pub async fn tracked_app_direct(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
) -> impl IntoResponse {
    let _ = (state, id, device);
    // Direct links need a release_id too, otherwise a later publication could
    // make an in-flight install fetch a different source artifact.
    StatusCode::GONE.into_response()
}

async fn app_is_assigned(state: &AppState, device_id: i64, id: i64) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT 1 FROM device_tracked_apps WHERE device_id = ? AND tracked_app_id = ?",
    )
    .bind(device_id)
    .bind(id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .is_some()
}

async fn app_is_blocked(state: &AppState, device_id: i64, package_name: &str) -> bool {
    !package_name.is_empty()
        && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM device_catalog_blocks WHERE device_id = ? AND package_name = ?) \
             OR EXISTS(SELECT 1 FROM device_pending_uninstalls WHERE device_id = ? AND package_name = ?)",
        )
        .bind(device_id)
        .bind(package_name)
        .bind(device_id)
        .bind(package_name)
        .fetch_one(&state.db)
        .await
        .unwrap_or(true)
}

pub(crate) const PRODUCTION_LAUNCHER_REPOSITORY: &str = "msg087/kids-launcher-mdm";
pub(crate) const PRODUCTION_LAUNCHER_PACKAGE: &str = "com.kidslauncher.mdm";
pub(crate) const PRODUCTION_LAUNCHER_SIGNER_SHA256: &str =
    "7212a57fc358f304fe775f3b227737355afb3f8a08969685e9fb571e6cbb5d8e";

/// This is deliberately based only on immutable release evidence and stable
/// production identity. `is_launcher`, package text, enabled state, and
/// release metadata on the mutable catalog row are parent-editable UI state,
/// not authority to make an app mandatory on every phone.
pub(crate) fn is_verified_production_launcher(
    app: &TrackedApp,
    release: &crate::releases::StoredRelease,
) -> bool {
    is_verified_production_launcher_manifest(
        app,
        &release.source_type,
        &release.source_tag,
        &release.manifest,
    )
}

pub(crate) fn is_verified_production_launcher_manifest(
    app: &TrackedApp,
    source_type: &str,
    source_tag: &str,
    manifest: &crate::releases::ReleaseManifest,
) -> bool {
    app.source_type == "github"
        && app
            .github_repo
            .eq_ignore_ascii_case(PRODUCTION_LAUNCHER_REPOSITORY)
        && source_type == "github"
        && source_tag.starts_with("prd-v")
        && manifest.package_name == PRODUCTION_LAUNCHER_PACKAGE
        && manifest.signer_sha256 == PRODUCTION_LAUNCHER_SIGNER_SHA256
}

async fn authorized_release(
    state: &AppState,
    device_id: i64,
    id: i64,
    release_id: &str,
) -> Option<(TrackedApp, crate::releases::StoredRelease)> {
    let app = sqlx::query_as::<_, TrackedApp>("SELECT * FROM tracked_apps WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()?;
    let release = crate::releases::load(state, release_id).await?;
    if release.tracked_app_id != app.id {
        return None;
    }
    let canonical_launcher = is_verified_production_launcher(&app, &release);
    (canonical_launcher
        || (!app_is_blocked(state, device_id, &app.package_name).await
            && crate::handlers::app_requests::effective_source(&state.db,device_id,app.id).await.ok().as_deref()==Some("mdm_server")
            && app.enabled
            && app_is_assigned(state, device_id, app.id).await))
        .then_some((app, release))
}

/// Streams an APK from disk with its length set, so the phone can show download progress and the
/// Pi never holds a whole (possibly several-hundred-MB) file in memory.
pub(super) async fn send_apk(path: &str) -> axum::response::Response {
    let Ok(file) = tokio::fs::File::open(path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let length = file.metadata().await.map(|m| m.len()).ok();
    let body = axum::body::Body::from_stream(tokio_util::io::ReaderStream::with_capacity(
        crate::disk::CacheDroppingReader::new(file),
        64 * 1024,
    ));
    let mut response = (
        [(
            header::CONTENT_TYPE,
            "application/vnd.android.package-archive",
        )],
        body,
    )
        .into_response();
    if let Some(length) = length {
        response
            .headers_mut()
            .insert(header::CONTENT_LENGTH, length.into());
    }
    response
}

const JOURNAL_MEDIA_DIR: &str = "data/journal_media";

/// Batch-ingests conversation journal rows pulled from kids-mdm-im by the client - see
/// migrations/0015_device_journal.sql and kids-launcher-mdm's JournalSync.kt. Runs as one
/// transaction, all-or-nothing: the client only advances its own sync cursor after this returns
/// success, so a partial write here (some rows landed, one failed) would let it silently skip the
/// failed row forever on the next sync. `ON CONFLICT` upsert makes a full-batch retry after a
/// genuine failure safe - same `remote_id` just overwrites itself with identical data.
pub async fn journal_upload(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(entries): Json<Vec<JournalEntryUpload>>,
) -> impl IntoResponse {
    let Ok(mut tx) = state.db.begin().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    for entry in entries.iter().take(200) {
        let result = sqlx::query(
            "INSERT INTO device_journal_entries \
             (device_id, remote_id, thread_id, recipient_id, display_name, direction, \
              entry_type, occurred_at, body, media_content_type, call_type, call_event, \
              device_created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_id, remote_id) DO UPDATE SET \
                display_name = excluded.display_name, \
                body = excluded.body, \
                media_content_type = excluded.media_content_type",
        )
        .bind(device.id)
        .bind(entry.remote_id)
        .bind(entry.thread_id)
        .bind(&entry.recipient_id)
        .bind(&entry.display_name)
        .bind(&entry.direction)
        .bind(&entry.entry_type)
        .bind(entry.occurred_at)
        .bind(&entry.body)
        .bind(&entry.media_content_type)
        .bind(&entry.call_type)
        .bind(&entry.call_event)
        .bind(entry.device_created_at)
        .execute(&mut *tx)
        .await;

        if result.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

/// Uploads the media bytes for one already-ingested MEDIA row - kept as a separate call from
/// [journal_upload] rather than inlined (e.g. base64 in the JSON batch) since photos/video can run
/// well past what belongs in a single JSON request, and one bad/huge attachment shouldn't be able
/// to fail an entire batch of otherwise-fine text entries. Requires the row to already exist (i.e.
/// [journal_upload] must run first for this `remote_id`) - both scopes a device to only ever
/// overwrite its own rows and rejects an orphan upload for a `remote_id` that was never announced.
pub async fn journal_media_upload(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Path(remote_id): Path<i64>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let exists: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM device_journal_entries WHERE device_id = ? AND remote_id = ?",
    )
    .bind(device.id)
    .bind(remote_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if exists.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }

    let dir = format!("{JOURNAL_MEDIA_DIR}/{}", device.id);
    if tokio::fs::create_dir_all(&dir).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    let ext = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(guess_media_extension)
        .unwrap_or("bin");
    let file_path = format!("{dir}/{remote_id}.{ext}");
    if tokio::fs::write(&file_path, &body).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    sqlx::query(
        "UPDATE device_journal_entries SET media_path = ? WHERE device_id = ? AND remote_id = ?",
    )
    .bind(&file_path)
    .bind(device.id)
    .bind(remote_id)
    .execute(&state.db)
    .await
    .ok();

    StatusCode::NO_CONTENT.into_response()
}

/// Cosmetic only - the extension just makes a file on disk recognizable at a glance. The admin
/// viewer renders using the DB's own `media_content_type` column, never this.
fn guess_media_extension(content_type: &str) -> &'static str {
    match content_type.split(';').next().unwrap_or("").trim() {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "video/mp4" => "mp4",
        "video/3gpp" => "3gp",
        "audio/mpeg" => "mp3",
        "audio/aac" => "aac",
        "audio/ogg" => "ogg",
        // Signal-style voice notes (recorded messages, not just forwarded audio files) - m4a
        // container, 3gpp for older/low-bitrate recordings.
        "audio/mp4" => "m4a",
        "audio/3gpp" => "3ga",
        _ => "bin",
    }
}

/// Batch-ingests browsing-history rows pulled from the kids-mdm-browser fork by the client -
/// see migrations/0016_device_browser_history.sql and kids-launcher-mdm's BrowserHistorySync.kt.
/// Same all-or-nothing transaction and upsert-on-conflict rationale as [journal_upload]: the
/// client only advances its sync cursor after this returns success, and a retried batch after a
/// genuine failure is safe because `remote_id` just overwrites itself with identical data.
pub async fn browser_history_upload(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(entries): Json<Vec<BrowserHistoryUpload>>,
) -> impl IntoResponse {
    let Ok(mut tx) = state.db.begin().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    for entry in entries.iter().take(200) {
        let result = sqlx::query(
            "INSERT INTO device_browser_history_entries \
             (device_id, remote_id, url, title, visited_at, device_created_at) \
             VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT(device_id, remote_id) DO UPDATE SET \
                title = excluded.title",
        )
        .bind(device.id)
        .bind(entry.remote_id)
        .bind(&entry.url)
        .bind(&entry.title)
        .bind(entry.visited_at)
        .bind(entry.device_created_at)
        .execute(&mut *tx)
        .await;

        if result.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}
