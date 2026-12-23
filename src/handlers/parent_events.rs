//! Durable parent-alert ingestion and Web Push delivery. Callers ACK only after
//! an event and notification intent commit; the worker claims outbox leases and
//! uses a DNS-pinned, allowlisted provider transport.

use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::{Extension, Json, Form};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Sqlite, Transaction};
use std::collections::HashSet;
use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tower_sessions::Session;
use url::Url;
use web_push::request_builder::build_request;
use web_push::{
    ContentEncoding, SubscriptionInfo, VapidSignatureBuilder, WebPushMessage, WebPushMessageBuilder,
};

use crate::AppState;
use crate::security::{self, AuthedDevice, CurrentAdmin};

const MAX_BATCH: usize = 50;
const MAX_EVENT_ID: usize = 128;
const MAX_PAYLOAD_BYTES: usize = 4 * 1024;
const MAX_OBSERVED_AT: usize = 64;
const INBOX_PAGE_SIZE: i64 = 50;
const MAX_ENDPOINT_LEN: usize = 2048;
const MAX_KEY_LEN: usize = 512;
const PUSH_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PUSH_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const PUSH_READ_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
pub struct InboxQuery {
    #[serde(default)]
    tab: String,
    #[serde(default)]
    page: i64,
    #[serde(default)]
    resolved: bool,
}

#[derive(sqlx::FromRow)]
struct InboxRow {
    id: i64,
    device_id: i64,
    device_name: String,
    event_type: String,
    source: String,
    observed_at: Option<String>,
    received_at: String,
    actionable_state: String,
    read_at: Option<String>,
    delivery_health: String,
    payload_json: String,
    first_occurred_at: Option<String>,
    latest_occurred_at: Option<String>,
    recurrence_count: i64,
}
impl InboxRow {
    fn label(&self)->&str {match self.event_type.as_str() {
        "policy_apply_failed"=>"Device needs attention",
        "policy_apply_recovered"=>"Device protection restored",
        "app_request_created"=>"App requested",
        "app_request_decided" if self.actionable_state=="action_required"=>"Finish Google Play installation",
        "app_request_decided"=>"App request reviewed",
        "offline_override_used"=>"Parent unlock code used",
        "parent_pin_failed"=>"Unsuccessful parent code attempt",
        "unauthorized_package_observed"=>"Unapproved app detected",
        "management_state_changed"=>"Device protection changed",
        _=>"Device activity",
    }}
    fn field(&self,key:&str)->String {
        serde_json::from_str::<Value>(&self.payload_json).ok()
            .and_then(|v|v.get(key).and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(||"Not reported".into())
    }
    fn application(&self)->String { let name=self.field("application_name");
        if name=="Not reported" {self.field("package_name")} else {name} }
    fn control(&self)->String {self.field("control")}
    fn desired(&self)->String {self.field("desired")}
    fn observed(&self)->String {self.field("observed")}
    fn reason(&self)->String {self.field("reason")}
    fn severity(&self)->String {self.field("severity")}
}

#[derive(Template)]
#[template(path = "parent_inbox.html")]
struct InboxTemplate {
    title: String,
    events: Vec<InboxRow>,
    next_page: Option<i64>,
    previous_page: Option<i64>,
    csrf_token: String,
    resolved: bool,
    tab: String,
    unread_count: i64,
    requests: Vec<super::app_requests::AppRequestRow>,
}

#[derive(Template)]
#[template(path = "parent_alerts.html")]
struct AlertsTemplate {
    native_android: bool,
    title: String,
    csrf_token: String,
    vapid_public_key: Option<String>,
    subscriptions: Vec<SubscriptionStatus>,
    configured: bool,
}

#[derive(sqlx::FromRow)]
struct SubscriptionStatus {
    id: i64,
    endpoint_host: String,
    created_at: String,
    last_provider_status: String,
}

struct ValidatedEndpoint {
    endpoint: Url,
    addresses: Vec<SocketAddr>,
}

#[derive(sqlx::FromRow)]
struct ClaimedPushJob {
    id: i64,
    event_row_id: i64,
    endpoint: String,
    p256dh: String,
    auth: String,
}

struct PushConfiguration {
    subject: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ProviderResponse {
    status: u16,
    retry_after: Option<Duration>,
}

#[derive(Deserialize)]
pub struct PushSubscriptionRequest {
    endpoint: String,
    keys: PushKeys,
}

#[derive(Deserialize)]
pub struct PushKeys {
    p256dh: String,
    auth: String,
}

#[derive(Deserialize)]
pub struct RevokeSubscriptionRequest {
    subscription_id: i64,
}

#[derive(Serialize)]
struct SubscriptionResponse {
    subscription_id: i64,
}

/// Home and Inbox both count only unread events visible in the default Alerts tab.
pub(super) async fn unread_alert_count(db: &sqlx::SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM parent_events WHERE read_at IS NULL AND actionable_state != 'resolved'
         AND event_type IN ('policy_apply_failed','parent_pin_failed','offline_override_used',
                            'unauthorized_package_observed','management_state_changed')",
    )
    .fetch_one(db)
    .await
}

/// Reading the inbox does not mark events as read.
pub async fn inbox(
    State(state): State<AppState>,
    Extension(_admin): Extension<CurrentAdmin>,
    Query(query): Query<InboxQuery>,
    session: Session,
) -> Response {
    let csrf_token = session.get::<String>("parent_alerts_csrf").await.ok().flatten()
        .unwrap_or_else(security::generate_csrf_token);
    if session.insert("parent_alerts_csrf",csrf_token.clone()).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let page = query.page.max(0);
    let tab = match query.tab.as_str() {"alerts"=>"alerts","history"=>"history",_=>"requests"}.to_string();
    let requests = super::app_requests::request_cards(&state.db,true).await.unwrap_or_default();
    let unread_count = unread_alert_count(&state.db).await.unwrap_or(0);
    let rows = sqlx::query_as::<_, InboxRow>(
        "SELECT e.id, e.device_id, d.name AS device_name, e.event_type, e.source, e.observed_at,
                e.received_at, e.actionable_state, e.read_at, e.payload_json,
                e.first_occurred_at,e.latest_occurred_at,e.recurrence_count,
                COALESCE(GROUP_CONCAT(DISTINCT o.state), 'not queued') AS delivery_health
         FROM parent_events e
         JOIN devices d ON d.id = e.device_id
         LEFT JOIN parent_push_outbox o ON o.event_row_id = e.id
         WHERE (? OR e.actionable_state != 'resolved')
           AND (?='history' OR e.event_type IN ('policy_apply_failed','parent_pin_failed','offline_override_used','unauthorized_package_observed','management_state_changed'))
         GROUP BY e.id
         ORDER BY e.received_at DESC, e.id DESC
         LIMIT ? OFFSET ?",
    )
    .bind(query.resolved)
    .bind(&tab)
    .bind(INBOX_PAGE_SIZE + 1)
    .bind(page * INBOX_PAGE_SIZE)
    .fetch_all(&state.db)
    .await;
    let Ok(mut events) = rows else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not load the parent inbox.",
        )
            .into_response();
    };
    let next_page = (events.len() as i64 > INBOX_PAGE_SIZE).then_some(page + 1);
    events.truncate(INBOX_PAGE_SIZE as usize);
    Html(
        InboxTemplate {
            title: "Parent inbox".to_string(),
            events,
            next_page,
            previous_page: (page > 0).then_some(page - 1),
            csrf_token,
            resolved: query.resolved,
            tab,
            unread_count,
            requests,
        }
        .render()
        .unwrap_or_else(|_| "Could not render the parent inbox.".to_string()),
    )
    .into_response()
}

#[derive(Deserialize)]
pub struct ReadForm { csrf_token:String, id:Option<i64> }
pub async fn mark_read(State(state):State<AppState>, Extension(_):Extension<CurrentAdmin>,
    session:Session, Form(form):Form<ReadForm>) -> Response {
    let Ok(Some(expected))=session.get::<String>("parent_alerts_csrf").await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if expected != form.csrf_token { return StatusCode::FORBIDDEN.into_response(); }
    match sqlx::query("UPDATE parent_events SET read_at=COALESCE(read_at,datetime('now')) WHERE (? IS NULL OR id=?)")
        .bind(form.id).bind(form.id).execute(&state.db).await {
        Ok(_) => axum::response::Redirect::to("/inbox?tab=alerts").into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// A small authenticated watermark for Android notifications. Family details stay in the inbox.
pub async fn notification_cursor(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
) -> Response {
    let latest: Result<i64, _> = sqlx::query_scalar("SELECT coalesce(max(id),0) FROM parent_notification_events")
        .fetch_one(&state.db).await;
    match latest {
        Ok(id) => (
            [(axum::http::header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"account": admin.id, "latest": id})),
        ).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

pub async fn alerts(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    session: Session,
    headers: HeaderMap,
) -> Response {
    let csrf_token = match session.get::<String>("parent_alerts_csrf").await {
        Ok(Some(token)) => token,
        _ => {
            let token = security::generate_csrf_token();
            if session
                .insert("parent_alerts_csrf", token.clone())
                .await
                .is_err()
            {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            token
        }
    };
    let subscriptions = sqlx::query_as::<_, SubscriptionStatus>(
        "SELECT id,
                substr(replace(endpoint, 'https://', ''), 1,
                       instr(replace(endpoint, 'https://', '') || '/', '/') - 1)
                AS endpoint_host,
                created_at, COALESCE(last_provider_status, 'not sent') AS last_provider_status
         FROM parent_push_subscriptions
         WHERE admin_id = ? AND revoked_at IS NULL ORDER BY id DESC",
    )
    .bind(admin.id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let vapid_public_key = std::env::var("WEB_PUSH_VAPID_PUBLIC_KEY")
        .ok()
        .filter(|key| valid_base64url(key, MAX_KEY_LEN));
    Html(
        AlertsTemplate {
            native_android: headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok())
                .is_some_and(|agent| agent.split_ascii_whitespace().any(|part| part == "KidsMDMParentAndroid")),
            title: "Parent alerts".to_string(),
            csrf_token,
            configured: vapid_public_key.is_some()
                && std::env::var_os("WEB_PUSH_VAPID_PRIVATE_KEY_PATH").is_some()
                && push_subject().is_some()
                && !allowed_push_hosts().is_empty(),
            vapid_public_key,
            subscriptions,
        }
        .render()
        .unwrap_or_else(|_| "Could not render parent alerts.".to_string()),
    )
    .into_response()
}

pub async fn subscribe(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    session: Session,
    headers: HeaderMap,
    Json(subscription): Json<PushSubscriptionRequest>,
) -> Response {
    if !csrf_valid(&session, &headers).await {
        return StatusCode::FORBIDDEN.into_response();
    }
    let endpoint = match validate_subscription(&subscription).await {
        Ok(endpoint) => endpoint,
        Err(_) => return (StatusCode::BAD_REQUEST, "Invalid push subscription.").into_response(),
    };
    let inserted: Result<i64, _> = sqlx::query_scalar(
        "INSERT INTO parent_push_subscriptions (admin_id, endpoint, p256dh, auth)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(endpoint) DO UPDATE SET
           admin_id = excluded.admin_id, p256dh = excluded.p256dh, auth = excluded.auth,
           revoked_at = NULL, last_provider_status = NULL
         RETURNING id",
    )
    .bind(admin.id)
    .bind(endpoint.endpoint.as_str())
    .bind(&subscription.keys.p256dh)
    .bind(&subscription.keys.auth)
    .fetch_one(&state.db)
    .await;
    match inserted {
        Ok(subscription_id) => Json(SubscriptionResponse { subscription_id }).into_response(),
        Err(error) => {
            tracing::error!("saving parent push subscription: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub async fn revoke_subscription(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    session: Session,
    headers: HeaderMap,
    Json(request): Json<RevokeSubscriptionRequest>,
) -> Response {
    if !csrf_valid(&session, &headers).await {
        return StatusCode::FORBIDDEN.into_response();
    }
    match sqlx::query(
        "UPDATE parent_push_subscriptions SET revoked_at = datetime('now')
         WHERE id = ? AND admin_id = ? AND revoked_at IS NULL",
    )
    .bind(request.subscription_id)
    .bind(admin.id)
    .execute(&state.db)
    .await
    {
        Ok(result) if result.rows_affected() == 1 => StatusCode::NO_CONTENT.into_response(),
        Ok(_) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!("revoking parent push subscription: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn csrf_valid(session: &Session, headers: &HeaderMap) -> bool {
    let Ok(Some(expected)) = session.get::<String>("parent_alerts_csrf").await else {
        return false;
    };
    let Some(actual) = headers
        .get("x-csrf-token")
        .and_then(|header| header.to_str().ok())
    else {
        return false;
    };
    actual.len() == expected.len()
        && actual
            .bytes()
            .zip(expected.bytes())
            .fold(0u8, |difference, (actual, expected)| {
                difference | (actual ^ expected)
            })
            == 0
}

fn allowed_push_hosts() -> HashSet<String> {
    std::env::var("WEB_PUSH_ALLOWED_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(|host| host.to_ascii_lowercase())
        .collect()
}

async fn validate_subscription(
    subscription: &PushSubscriptionRequest,
) -> Result<ValidatedEndpoint, ()> {
    validate_endpoint(
        &subscription.endpoint,
        &subscription.keys.p256dh,
        &subscription.keys.auth,
    )
    .await
}

async fn validate_endpoint(
    raw_endpoint: &str,
    p256dh: &str,
    auth: &str,
) -> Result<ValidatedEndpoint, ()> {
    if raw_endpoint.len() > MAX_ENDPOINT_LEN
        || !valid_base64url(p256dh, MAX_KEY_LEN)
        || !valid_base64url(auth, MAX_KEY_LEN)
    {
        return Err(());
    }
    let endpoint = Url::parse(raw_endpoint).map_err(|_| ())?;
    let host = endpoint.host_str().ok_or(())?.to_ascii_lowercase();
    if endpoint.scheme() != "https"
        || endpoint.username() != ""
        || endpoint.password().is_some()
        || endpoint.port().is_some_and(|port| port != 443)
        || !allowed_push_hosts().contains(&host)
    {
        return Err(());
    }
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 443))
        .await
        .map_err(|_| ())?
        .collect();
    if addresses.is_empty() {
        return Err(());
    }
    for address in &addresses {
        if !public_destination(address.ip()) {
            return Err(());
        }
    }
    Ok(ValidatedEndpoint {
        endpoint,
        addresses,
    })
}

fn valid_base64url(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn public_destination(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 0 || b == 168 || (b == 0 && c == 2) || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19 || b == 51 && c == 100))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unspecified()
                && !ip.is_unicast_link_local()
                && !ip.is_unique_local()
                && ip.to_ipv4_mapped().is_none()
                && !segments[..6].iter().all(|segment| *segment == 0)
                && !(segments[0] == 0x0100 && segments[1] == 0)
                && !(segments[0] == 0x2001 && matches!(segments[1], 0x0002 | 0x0db8))
        }
    }
}

/// Runs the bounded, durable outbox loop. Each request resolves an allowlisted
/// host once, rejects unsafe/mixed answers, then pins reqwest's connection to
/// precisely those addresses while retaining the original hostname in the URL
/// for normal certificate validation and TLS SNI.
pub async fn run_push_worker(state: AppState) {
    recover_after_restore(&state).await;
    loop {
        if *state.shutdown.subscribe().borrow() {
            return;
        }
        expire_and_release_leases(&state).await;
        if let Some(job_id) = claim_due_job(&state).await {
            deliver_claimed_job(&state, job_id).await;
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}

/// Called at startup after migrations. A restore marker is outside SQLite, so
/// it survives replacing the database snapshot.
pub async fn apply_restore_marker(state: &AppState) {
    const MARKER: &str = "data/push_recovery_required";
    if std::fs::remove_file(MARKER).is_ok() {
        let _ = sqlx::query(
            "UPDATE parent_push_worker_state
             SET recovery_mode = 1, recovery_note = 'backup restore', updated_at = datetime('now')
             WHERE id = 1",
        )
        .execute(&state.db)
        .await;
    }
}

async fn recover_after_restore(state: &AppState) {
    let recovery: bool =
        sqlx::query_scalar("SELECT recovery_mode FROM parent_push_worker_state WHERE id = 1")
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(false);
    if !recovery {
        return;
    }
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let result = sqlx::query(
        "UPDATE parent_push_outbox
         SET state = 'expired', lease_until = NULL, provider_status = 'restore_suppressed'
         WHERE state IN ('pending', 'leased', 'retry')",
    )
    .execute(&mut *tx)
    .await;
    if result.is_ok()
        && sqlx::query(
            "UPDATE parent_push_worker_state
             SET recovery_mode = 0, recovery_note = 'unsent rows suppressed after restore',
                 updated_at = datetime('now')
             WHERE id = 1",
        )
        .execute(&mut *tx)
        .await
        .is_ok()
    {
        let _ = tx.commit().await;
    }
}

async fn expire_and_release_leases(state: &AppState) {
    // Lease recovery makes a crash before provider acceptance retryable. A crash
    // after acceptance can duplicate a generic display; stable tags prevent it
    // from becoming an exactly-once claim.
    let _ = sqlx::query(
        "UPDATE parent_push_outbox
         SET state = CASE WHEN expires_at <= datetime('now') THEN 'expired' ELSE 'retry' END,
             lease_until = NULL,
             available_at = CASE WHEN expires_at <= datetime('now') THEN available_at
                                 ELSE datetime('now', '+1 minute') END
         WHERE (state = 'leased' AND lease_until <= datetime('now'))
            OR (state IN ('pending', 'retry') AND expires_at <= datetime('now'))",
    )
    .execute(&state.db)
    .await;
}

async fn claim_due_job(state: &AppState) -> Option<i64> {
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.ok()?;
    let id: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM parent_push_outbox
         WHERE state IN ('pending', 'retry') AND available_at <= datetime('now')
           AND expires_at > datetime('now')
           AND EXISTS (SELECT 1 FROM parent_notification_events n WHERE n.id = event_row_id)
         ORDER BY id LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await
    .ok()?;
    let id = id?;
    let changed = sqlx::query(
        "UPDATE parent_push_outbox
         SET state = 'leased', attempts = attempts + 1,
             lease_until = datetime('now', '+2 minutes')
         WHERE id = ? AND state IN ('pending', 'retry')",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .ok()?;
    (changed.rows_affected() == 1 && tx.commit().await.is_ok()).then_some(id)
}

fn push_subject() -> Option<String> {
    let subject = std::env::var("WEB_PUSH_VAPID_SUBJECT").ok()?;
    let subject = subject.trim();
    if let Some(address) = subject.strip_prefix("mailto:") {
        return (!address.is_empty() && !address.chars().any(char::is_control))
            .then(|| subject.to_string());
    }
    let url = Url::parse(subject).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none())
    .then(|| subject.to_string())
}

fn push_configuration() -> Option<PushConfiguration> {
    let public_key = std::env::var("WEB_PUSH_VAPID_PUBLIC_KEY").ok()?;
    let private_key = std::env::var_os("WEB_PUSH_VAPID_PRIVATE_KEY_PATH")?;
    let subject = push_subject()?;
    (valid_base64url(&public_key, MAX_KEY_LEN)
        && !private_key.is_empty()
        && std::fs::metadata(private_key)
            .ok()
            .is_some_and(|file| file.is_file())
        && !allowed_push_hosts().is_empty())
    .then(|| PushConfiguration { subject })
}

async fn defer_claimed_job(state: &AppState, job_id: i64, status: &'static str) {
    let _ = sqlx::query(
        "UPDATE parent_push_outbox
         SET state = 'retry', lease_until = NULL, available_at = datetime('now', '+10 minutes'),
             provider_status = ?
         WHERE id = ? AND state = 'leased'",
    )
    .bind(status)
    .bind(job_id)
    .execute(&state.db)
    .await;
}

async fn deliver_claimed_job(state: &AppState, job_id: i64) {
    let Some(configuration) = push_configuration() else {
        defer_claimed_job(state, job_id, "configuration_missing").await;
        return;
    };
    let job: Option<ClaimedPushJob> = sqlx::query_as(
        "SELECT o.id, o.event_row_id, s.endpoint, s.p256dh, s.auth
         FROM parent_push_outbox o
         JOIN parent_push_subscriptions s ON s.id = o.subscription_id
         WHERE o.id = ? AND o.state = 'leased' AND s.revoked_at IS NULL",
    )
    .bind(job_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let Some(job) = job else {
        let _ = sqlx::query(
            "UPDATE parent_push_outbox
             SET state = 'retired', lease_until = NULL, provider_status = 'subscription_inactive'
             WHERE id = ? AND state = 'leased'",
        )
        .bind(job_id)
        .execute(&state.db)
        .await;
        return;
    };
    let validated = match validate_endpoint(&job.endpoint, &job.p256dh, &job.auth).await {
        Ok(validated) => validated,
        Err(_) => {
            defer_claimed_job(state, job.id, "endpoint_rejected").await;
            return;
        }
    };
    let response = match send_pinned_web_push(&configuration, &job, &validated).await {
        Ok(response) => response,
        Err(error) => {
            // Neither the endpoint nor VAPID material belongs in a log.
            tracing::warn!(job_id = job.id, "parent push transport failed: {error}");
            defer_claimed_job(state, job.id, "transport_error").await;
            return;
        }
    };
    record_provider_response(state, job.id, response).await;
}

/// Converts web-push 0.11's documented generic `http::Request<Vec<u8>>` into
/// a reqwest request. The endpoint URL retains its reviewed hostname, while
/// `resolve_to_addrs` pins the TCP destination to the DNS result reviewed
/// immediately above. No proxy, redirect, cookie, or automatic retry is used.
async fn send_pinned_web_push(
    configuration: &PushConfiguration,
    job: &ClaimedPushJob,
    validated: &ValidatedEndpoint,
) -> Result<ProviderResponse, &'static str> {
    let message = encrypted_generic_message(
        &job.endpoint,
        &job.p256dh,
        &job.auth,
        job.event_row_id,
        &configuration.subject,
    )
    .map_err(|_| "push message construction failed")?;
    let wire_request = build_request::<Vec<u8>>(message);
    let method = reqwest::Method::from_bytes(wire_request.method().as_str().as_bytes())
        .map_err(|_| "invalid push method")?;
    let host = validated
        .endpoint
        .host_str()
        .ok_or("missing endpoint host")?;
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in wire_request.headers() {
        let name = reqwest::header::HeaderName::from_bytes(name.as_str().as_bytes())
            .map_err(|_| "invalid push header")?;
        let value = reqwest::header::HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| "invalid push header")?;
        headers.append(name, value);
    }
    let client = reqwest::Client::builder()
        .https_only(true)
        .tls_sni(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .referer(false)
        .retry(reqwest::retry::for_host(host.to_owned()).max_retries_per_request(0))
        .connect_timeout(PUSH_CONNECT_TIMEOUT)
        .read_timeout(PUSH_READ_TIMEOUT)
        .timeout(PUSH_REQUEST_TIMEOUT)
        .pool_max_idle_per_host(0)
        .resolve_to_addrs(host, &validated.addresses)
        .build()
        .map_err(|_| "push client configuration failed")?;
    let response = client
        .request(method, validated.endpoint.as_str())
        .headers(headers)
        .body(wire_request.into_body())
        .send()
        .await
        .map_err(|_| "push request failed")?;
    Ok(ProviderResponse {
        status: response.status().as_u16(),
        retry_after: parse_retry_after(response.headers().get(reqwest::header::RETRY_AFTER)),
    })
}

fn parse_retry_after(header: Option<&reqwest::header::HeaderValue>) -> Option<Duration> {
    let value = header?.to_str().ok()?.trim();
    if let Ok(seconds) = value.parse::<u64>() {
        return Some(Duration::from_secs(seconds.clamp(1, 24 * 60 * 60)));
    }
    let date = chrono::DateTime::parse_from_rfc2822(value).ok()?;
    let seconds = (date.with_timezone(&chrono::Utc) - chrono::Utc::now())
        .num_seconds()
        .max(1) as u64;
    Some(Duration::from_secs(seconds.clamp(1, 24 * 60 * 60)))
}

/// The DNS-pinned transport reports only an HTTP status and a parsed,
/// bounded Retry-After duration. Keeping the state transition separate makes
/// it testable against SQLite without contacting a provider.
pub async fn record_provider_result(
    state: &AppState,
    job_id: i64,
    status: u16,
    retry_after: Option<Duration>,
) {
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return;
    };
    let outcome = match status {
        200..=299 => {
            sqlx::query(
                "UPDATE parent_push_outbox
             SET state = 'accepted', lease_until = NULL, provider_accepted_at = datetime('now'),
                 provider_status = ?
             WHERE id = ? AND state = 'leased'",
            )
            .bind(format!("http_{status}"))
            .bind(job_id)
            .execute(&mut *tx)
            .await
        }
        404 | 410 => {
            let subscription_id: Option<i64> =
                sqlx::query_scalar("SELECT subscription_id FROM parent_push_outbox WHERE id = ?")
                    .bind(job_id)
                    .fetch_optional(&mut *tx)
                    .await
                    .ok()
                    .flatten();
            if let Some(subscription_id) = subscription_id {
                let _ = sqlx::query(
                    "UPDATE parent_push_subscriptions
                     SET revoked_at = datetime('now'), last_provider_status = ?
                     WHERE id = ?",
                )
                .bind(format!("http_{status}"))
                .bind(subscription_id)
                .execute(&mut *tx)
                .await;
            }
            sqlx::query(
                "UPDATE parent_push_outbox
                 SET state = 'retired', lease_until = NULL, provider_status = ?
                 WHERE id = ? AND state = 'leased'",
            )
            .bind(format!("http_{status}"))
            .bind(job_id)
            .execute(&mut *tx)
            .await
        }
        408 | 425 | 429 | 500..=599 => {
            let seconds = retry_after
                .map(|duration| duration.as_secs().clamp(1, 24 * 60 * 60))
                // Deterministic bounded jitter in SQLite avoids synchronization
                // without a new RNG dependency in the persistence path.
                .unwrap_or_else(|| 30 + ((job_id.unsigned_abs() * 37) % 90));
            sqlx::query(
                "UPDATE parent_push_outbox
                 SET state = 'retry', lease_until = NULL,
                     available_at = datetime('now', '+' || ? || ' seconds'),
                     provider_status = ?
                 WHERE id = ? AND state = 'leased'",
            )
            .bind(seconds.to_string())
            .bind(format!("http_{status}"))
            .bind(job_id)
            .execute(&mut *tx)
            .await
        }
        _ => {
            sqlx::query(
                "UPDATE parent_push_outbox
             SET state = 'failed', lease_until = NULL, provider_status = ?
             WHERE id = ? AND state = 'leased'",
            )
            .bind(format!("http_{status}"))
            .bind(job_id)
            .execute(&mut *tx)
            .await
        }
    };
    if outcome.is_ok() {
        let _ = tx.commit().await;
    }
}

async fn record_provider_response(state: &AppState, job_id: i64, response: ProviderResponse) {
    record_provider_result(state, job_id, response.status, response.retry_after).await;
}

/// Creates the encrypted, generic wire payload for a claimed job. The caller
/// must use a transport pinned to `validate_subscription`'s resolved address;
/// secrets and endpoint keys are intentionally never logged or exported.
fn encrypted_generic_message(
    endpoint: &str,
    p256dh: &str,
    auth: &str,
    event_row_id: i64,
    subject: &str,
) -> Result<WebPushMessage, String> {
    let private_key_path =
        std::env::var("WEB_PUSH_VAPID_PRIVATE_KEY_PATH").map_err(|_| "VAPID key not configured")?;
    let subscription = SubscriptionInfo::new(endpoint, p256dh, auth);
    let key = File::open(private_key_path).map_err(|_| "VAPID key unavailable")?;
    let mut signature =
        VapidSignatureBuilder::from_pem(key, &subscription).map_err(|_| "VAPID key invalid")?;
    signature.add_claim("sub", subject);
    let signature = signature
        .build()
        .map_err(|_| "VAPID signature unavailable")?;
    let payload = serde_json::json!({ "event_ref": event_row_id.to_string() }).to_string();
    let mut message = WebPushMessageBuilder::new(&subscription);
    message.set_payload(ContentEncoding::Aes128Gcm, payload.as_bytes());
    message.set_ttl(60 * 60);
    message.set_topic(format!("event-{event_row_id}"));
    message.set_vapid_signature(signature);
    message
        .build()
        .map_err(|_| "push payload unavailable".to_string())
}

#[derive(Template)]
#[template(path = "parent_event.html")]
struct EventTemplate {
    title: String,
    event: InboxRow,
    requests: Vec<super::app_requests::AppRequestRow>,
    csrf_token: String,
}

/// Notification clicks are allowed to navigate only to this same-origin,
/// authenticated view. It has no side effects: a click is never approval/read.
pub async fn detail(
    State(state): State<AppState>,
    Extension(_admin): Extension<CurrentAdmin>,
    Path(id): Path<i64>,
    session: Session,
) -> Response {
    let event = match sqlx::query_as::<_, InboxRow>(
        "SELECT e.*,d.name AS device_name,
            COALESCE((SELECT GROUP_CONCAT(DISTINCT state) FROM parent_push_outbox WHERE event_row_id=e.id),'not queued') AS delivery_health
         FROM parent_events e JOIN devices d ON d.id=e.device_id WHERE e.id=?"
    ).bind(id).fetch_optional(&state.db).await {
        Ok(Some(event)) => event,
        Ok(None) => return axum::response::Redirect::to("/inbox?tab=history&resolved=true").into_response(),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let mut requests = Vec::new();
    if event.source == "server" && event.event_type.starts_with("app_request_") &&
        event.actionable_state != "resolved" {
        if let Some(request) = serde_json::from_str::<Value>(&event.payload_json).ok()
            .and_then(|v|v["request_id"].as_i64()) {
            requests = match super::app_requests::request_cards_for(&state.db,true,Some((request,event.device_id))).await {
                Ok(cards) => cards,
                Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            };
        }
    }
    let csrf_token = session.get::<String>("parent_alerts_csrf").await.ok().flatten()
        .unwrap_or_else(security::generate_csrf_token);
    if session.insert("parent_alerts_csrf",csrf_token.clone()).await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    match (EventTemplate { title: event.label().into(), event, requests, csrf_token }).render() {
        Ok(html) => Html(html).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

#[derive(Deserialize)]
pub struct EventBatch {
    pub events: Vec<DeviceEvent>,
}

#[derive(Deserialize)]
pub struct DeviceEvent {
    pub event_id: String,
    pub event_type: String,
    #[serde(default)]
    pub observed_at: Option<String>,
    #[serde(default)]
    pub policy_revision: Option<i64>,
    pub payload: Value,
}

#[derive(Serialize)]
pub struct EventBatchResult {
    pub accepted_event_ids: Vec<String>,
    pub rejected_events: Vec<RejectedEvent>,
}

#[derive(Serialize)]
pub struct RejectedEvent {
    pub event_id: String,
    pub reason_code: &'static str,
    pub retryable: bool,
}

enum InsertResult {
    Accepted,
    Rejected(&'static str),
}

/// `/api/devices/events`: each submitted item is isolated so one permanently
/// malformed record cannot block a later urgent event. Valid items commit as one
/// transaction together with their outbox intents. A database failure returns no
/// ACKs, allowing the device to retry the original stable IDs.
pub async fn ingest(
    State(state): State<AppState>,
    Extension(AuthedDevice(device)): Extension<AuthedDevice>,
    Json(batch): Json<EventBatch>,
) -> Response {
    if batch.events.is_empty() || batch.events.len() > MAX_BATCH {
        return (StatusCode::BAD_REQUEST, "events must contain 1 to 50 items").into_response();
    }

    let mut tx = match state.db.begin_with("BEGIN IMMEDIATE").await {
        Ok(tx) => tx,
        Err(error) => {
            tracing::error!("starting parent event batch: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let mut accepted_event_ids = Vec::new();
    let mut rejected_events = Vec::new();
    for event in &batch.events {
        match persist_device_event(&mut tx, device.id, event).await {
            Ok(InsertResult::Accepted) => accepted_event_ids.push(event.event_id.clone()),
            Ok(InsertResult::Rejected(reason_code)) => rejected_events.push(RejectedEvent {
                event_id: event.event_id.clone(),
                reason_code,
                retryable: false,
            }),
            Err(error) => {
                tracing::error!("persisting parent event batch: {error}");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    if let Err(error) = tx.commit().await {
        tracing::error!("committing parent event batch: {error}");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    super::inbox_socket::committed();
    Json(EventBatchResult {
        accepted_event_ids,
        rejected_events,
    })
    .into_response()
}

async fn persist_device_event(
    tx: &mut Transaction<'_, Sqlite>,
    device_id: i64,
    event: &DeviceEvent,
) -> Result<InsertResult, sqlx::Error> {
    let Some(payload_json) = valid_device_event(event) else {
        return Ok(InsertResult::Rejected("invalid_event"));
    };
    let existing: Option<(String, Option<String>, Option<i64>, String)> = sqlx::query_as(
        "SELECT event_type, observed_at, policy_revision, payload_json
         FROM parent_events WHERE device_id = ? AND event_id = ?",
    )
    .bind(device_id)
    .bind(&event.event_id)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((event_type, observed_at, policy_revision, existing_payload)) = existing {
        if !matches!(event.event_type.as_str(),"policy_apply_failed"|"policy_apply_recovered") {
        return Ok(
            if event_type == event.event_type
                && observed_at == event.observed_at
                && policy_revision == event.policy_revision
                && existing_payload == payload_json
            {
                InsertResult::Accepted
            } else {
                InsertResult::Rejected("event_id_conflict")
            },
        );
        }
    }

    let is_failure = event.event_type == "policy_apply_failed";
    let is_recovery = event.event_type == "policy_apply_recovered";
    let control_key = format!("{}:{}",event.payload["control"].as_str().unwrap_or("unknown"),
        event.payload["package_name"].as_str().unwrap_or(""));
    if is_failure || is_recovery {
        let old:Option<(String,Option<String>,Option<i64>,String)>=sqlx::query_as(
            "SELECT event_type,observed_at,policy_revision,payload_json FROM parent_control_reports WHERE device_id=? AND event_id=?")
            .bind(device_id).bind(&event.event_id).fetch_optional(&mut **tx).await?;
        if let Some(old)=old {
            return Ok(if old==(event.event_type.clone(),event.observed_at.clone(),event.policy_revision,payload_json.clone()) {
                InsertResult::Accepted
            } else { InsertResult::Rejected("event_id_conflict") });
        }
        sqlx::query("INSERT INTO parent_control_reports(device_id,event_id,event_type,observed_at,policy_revision,payload_json) VALUES(?,?,?,?,?,?)")
            .bind(device_id).bind(&event.event_id).bind(&event.event_type).bind(&event.observed_at)
            .bind(event.policy_revision).bind(&payload_json).execute(&mut **tx).await?;
        let outcome=event.payload["outcome"].as_str().unwrap_or_else(||
            event.payload["reason"].as_str().unwrap_or("").split(':').next().unwrap_or(""));
        if is_failure && matches!(outcome,"unchanged"|"not_applicable"|"pending"|"applied") {
            return Ok(InsertResult::Accepted);
        }
        let active:Option<i64>=sqlx::query_scalar("SELECT id FROM parent_events WHERE device_id=? AND control_key=? AND actionable_state='active' ORDER BY id DESC LIMIT 1")
            .bind(device_id).bind(&control_key).fetch_optional(&mut **tx).await?;
        if let Some(id)=active {
            sqlx::query("UPDATE parent_events SET latest_occurred_at=datetime('now'),recurrence_count=recurrence_count+?,payload_json=?,actionable_state=? WHERE id=?")
                .bind(if is_failure {1} else {0}).bind(&payload_json)
                .bind(if is_failure {"active"} else {"resolved"}).bind(id).execute(&mut **tx).await?;
            return Ok(InsertResult::Accepted);
        }
        if is_recovery { return Ok(InsertResult::Accepted); }
    }
    let event_row_id: i64 = sqlx::query_scalar(
        "INSERT INTO parent_events
         (device_id, event_id, event_type, source, observed_at, policy_revision, payload_json,
          actionable_state)
         VALUES (?, ?, ?, 'device', ?, ?, ?, 'none') RETURNING id",
    )
    .bind(device_id)
    .bind(&event.event_id)
    .bind(&event.event_type)
    .bind(&event.observed_at)
    .bind(event.policy_revision)
    .bind(payload_json)
    .fetch_one(&mut **tx)
    .await?;
    if is_failure {
        sqlx::query("UPDATE parent_events SET control_key=?,actionable_state='active',first_occurred_at=received_at,latest_occurred_at=received_at WHERE id=?")
            .bind(&control_key).bind(event_row_id).execute(&mut **tx).await?;
    }
    queue_subscriber_jobs(tx, event_row_id).await?;
    Ok(InsertResult::Accepted)
}

async fn queue_subscriber_jobs(
    tx: &mut Transaction<'_, Sqlite>,
    event_row_id: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT OR IGNORE INTO parent_push_outbox (event_row_id, subscription_id, expires_at)
         SELECT ?, id, datetime('now', '+7 days')
         FROM parent_push_subscriptions WHERE revoked_at IS NULL
           AND EXISTS (SELECT 1 FROM parent_notification_events WHERE id = ?)",
    )
    .bind(event_row_id)
    .bind(event_row_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Used only while an existing server-side business transaction is open. Request
/// creation/decision code calls this rather than attempting to send a second,
/// child-authored copy of the same logical event.
pub async fn record_request_event(
    tx: &mut Transaction<'_, Sqlite>,
    device_id: i64,
    request_id: i64,
    event_type: &'static str,
    package_name: &str,
    actionable_state: &'static str,
) -> Result<(), sqlx::Error> {
    debug_assert!(matches!(
        event_type,
        "app_request_created" | "app_request_decided" | "app_request_installed"
    ));
    let event_id = format!("request-{request_id}-{event_type}");
    let payload_json = serde_json::json!({
        "request_id": request_id,
        "package_name": package_name,
    })
    .to_string();
    let inserted: Option<i64> = sqlx::query_scalar(
        "INSERT INTO parent_events
         (device_id, event_id, event_type, source, payload_json, actionable_state)
         VALUES (?, ?, ?, 'server', ?, ?)
         ON CONFLICT(device_id, event_id) DO NOTHING
         RETURNING id",
    )
    .bind(device_id)
    .bind(event_id)
    .bind(event_type)
    .bind(payload_json)
    .bind(actionable_state)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(event_row_id) = inserted {
        queue_subscriber_jobs(tx, event_row_id).await?;
    }
    Ok(())
}

fn valid_device_event(event: &DeviceEvent) -> Option<String> {
    if event.event_id.is_empty()
        || event.event_id.len() > MAX_EVENT_ID
        || !event
            .event_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        || event.observed_at.as_ref().is_some_and(|time| {
            time.is_empty() || time.len() > MAX_OBSERVED_AT || time.chars().any(char::is_control)
        })
        || !matches!(
            event.event_type.as_str(),
            "unauthorized_package_observed"
                | "app_launch_denied"
                | "policy_apply_failed"
                | "policy_apply_recovered"
                | "management_state_changed"
                | "parent_pin_failed"
                | "offline_override_used"
                | "dns_block_observed"
        )
    {
        return None;
    }
    let payload = serde_json::to_string(&event.payload).ok()?;
    (payload.len() <= MAX_PAYLOAD_BYTES).then_some(payload)
}

#[cfg(test)]
mod tests {
    use super::{
        DeviceEvent, InsertResult, ProviderResponse, parse_retry_after, persist_device_event,
        public_destination, record_provider_response, recover_after_restore, valid_device_event,
    };
    use serde_json::json;

    #[test]
    fn device_cannot_spoof_server_only_decisions_or_contact_events() {
        for event_type in [
            "app_request_decided",
            "device_contact_lost",
            "app_request_created",
        ] {
            assert!(
                valid_device_event(&DeviceEvent {
                    event_id: "evt-1".into(),
                    event_type: event_type.into(),
                    observed_at: None,
                    policy_revision: None,
                    payload: json!({}),
                })
                .is_none()
            );
        }
    }

    #[test]
    fn bounded_event_payload_and_stable_id_are_required() {
        assert!(
            valid_device_event(&DeviceEvent {
                event_id: "bad id".into(),
                event_type: "policy_apply_failed".into(),
                observed_at: None,
                policy_revision: None,
                payload: json!({}),
            })
            .is_none()
        );
        assert!(
            valid_device_event(&DeviceEvent {
                event_id: "evt-1".into(),
                event_type: "policy_apply_failed".into(),
                observed_at: None,
                policy_revision: None,
                payload: json!({"detail": "x".repeat(5000)}),
            })
            .is_none()
        );
    }

    #[tokio::test]
    async fn repeated_control_failure_updates_episode_without_new_notifications_and_recovers() {
        let db=sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet')").execute(&db).await.unwrap();
        let mut event=DeviceEvent {event_id:"first".into(),event_type:"policy_apply_failed".into(),
            observed_at:None,policy_revision:Some(1),
            payload:json!({"control":"kiosk","desired":"locked","observed":"none","reason":"refused"})};
        let mut tx=db.begin().await.unwrap();
        persist_device_event(&mut tx,1,&event).await.unwrap();
        event.event_id="retry".into();
        persist_device_event(&mut tx,1,&event).await.unwrap();
        persist_device_event(&mut tx,1,&event).await.unwrap();
        let row:(i64,i64,String)=sqlx::query_as("SELECT count(*),recurrence_count,actionable_state FROM parent_events")
            .fetch_one(&mut *tx).await.unwrap();
        assert_eq!(row,(1,2,"active".into()));
        event.event_id="recovered".into();event.event_type="policy_apply_recovered".into();
        persist_device_event(&mut tx,1,&event).await.unwrap();
        assert_eq!(sqlx::query_scalar::<_,String>("SELECT actionable_state FROM parent_events")
            .fetch_one(&mut *tx).await.unwrap(),"resolved");
        event.event_id="new-episode".into();event.event_type="policy_apply_failed".into();
        persist_device_event(&mut tx,1,&event).await.unwrap();
        assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM parent_events")
            .fetch_one(&mut *tx).await.unwrap(),2);
        event.event_id="ordinary-pending".into();event.payload=json!({"control":"other","reason":"pending: waiting"});
        persist_device_event(&mut tx,1,&event).await.unwrap();
        assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM parent_events")
            .fetch_one(&mut *tx).await.unwrap(),2);
        tx.commit().await.unwrap();
    }

    #[tokio::test]
    async fn replay_creates_one_event_and_one_subscription_job_while_conflict_is_quarantined() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO admin_users (id, username, password_hash) VALUES (1, 'parent', 'hash')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO devices (id, name) VALUES (1, 'tablet')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO parent_push_subscriptions (admin_id, endpoint, p256dh, auth)
             VALUES (1, 'https://push.example.test/subscription', 'key', 'auth')",
        )
        .execute(&db)
        .await
        .unwrap();
        let event = DeviceEvent {
            event_id: "stable-1".into(),
            event_type: "policy_apply_failed".into(),
            observed_at: Some("2026-11-29T13:01:00Z".into()),
            policy_revision: Some(9),
            payload: json!({"control": "kiosk"}),
        };
        let mut tx = db.begin().await.unwrap();
        assert!(matches!(
            persist_device_event(&mut tx, 1, &event).await.unwrap(),
            InsertResult::Accepted
        ));
        tx.commit().await.unwrap();

        let mut tx = db.begin().await.unwrap();
        assert!(matches!(
            persist_device_event(&mut tx, 1, &event).await.unwrap(),
            InsertResult::Accepted
        ));
        let conflicting = DeviceEvent {
            payload: json!({"control": "allowlist"}),
            ..event
        };
        assert!(matches!(
            persist_device_event(&mut tx, 1, &conflicting)
                .await
                .unwrap(),
            InsertResult::Rejected("event_id_conflict")
        ));
        tx.commit().await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM parent_events")
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM parent_push_outbox")
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn history_is_retained_but_only_actionable_events_queue_push() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        let mut tx = db.begin().await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet')")
            .execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO admin_users(id,username,password_hash) VALUES(1,'parent','hash')")
            .execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO parent_push_subscriptions(admin_id,endpoint,p256dh,auth)
                     VALUES(1,'https://push.example.test/subscription','key','auth')")
            .execute(&mut *tx).await.unwrap();
        for kind in ["dns_block_observed", "app_launch_denied", "parent_pin_failed"] {
            persist_device_event(&mut tx, 1, &DeviceEvent {
                event_id: kind.into(), event_type: kind.into(), payload: json!({}),
                observed_at: None, policy_revision: None,
            }).await.unwrap();
        }
        super::record_request_event(&mut tx, 1, 2, "app_request_decided", "org.example", "action_required").await.unwrap();
        super::record_request_event(&mut tx, 1, 2, "app_request_installed", "org.example", "resolved").await.unwrap();
        let queued: Vec<String> = sqlx::query_scalar(
            "SELECT e.event_type FROM parent_push_outbox o JOIN parent_events e ON e.id=o.event_row_id ORDER BY e.id",
        ).fetch_all(&mut *tx).await.unwrap();
        assert_eq!(queued, ["parent_pin_failed", "app_request_decided"]);
        assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM parent_events")
            .fetch_one(&mut *tx).await.unwrap(), 5);
    }

    #[test]
    fn private_loopback_and_link_local_destinations_are_never_provider_targets() {
        for address in [
            "127.0.0.1",
            "10.0.0.2",
            "100.64.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
        ] {
            assert!(!public_destination(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn injected_provider_headers_have_bounded_retry_after_interpretation() {
        let seconds = reqwest::header::HeaderValue::from_static("90");
        assert_eq!(
            parse_retry_after(Some(&seconds)),
            Some(std::time::Duration::from_secs(90))
        );
        let excessive = reqwest::header::HeaderValue::from_static("999999");
        assert_eq!(
            parse_retry_after(Some(&excessive)),
            Some(std::time::Duration::from_secs(24 * 60 * 60))
        );
        let invalid = reqwest::header::HeaderValue::from_static("not-a-date");
        assert_eq!(parse_retry_after(Some(&invalid)), None);
    }

    #[tokio::test]
    async fn restore_suppresses_unsent_jobs_without_erasing_the_inbox_event() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query(
            "INSERT INTO admin_users (id, username, password_hash) VALUES (1, 'parent', 'hash')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO devices (id, name) VALUES (1, 'tablet')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO parent_events (id, device_id, event_id, event_type, source, payload_json)
             VALUES (1, 1, 'server-1', 'app_request_created', 'server', '{}')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO parent_push_subscriptions (id, admin_id, endpoint, p256dh, auth)
             VALUES (1, 1, 'https://push.example.test/subscription', 'key', 'auth')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO parent_push_outbox (event_row_id, subscription_id, expires_at)
             VALUES (1, 1, datetime('now', '+1 day'))",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("UPDATE parent_push_worker_state SET recovery_mode = 1 WHERE id = 1")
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
        recover_after_restore(&state).await;
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT state FROM parent_push_outbox WHERE id = 1")
                .fetch_one(&db)
                .await
                .unwrap(),
            "expired"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM parent_events")
                .fetch_one(&db)
                .await
                .unwrap(),
            1
        );
        sqlx::query(
            "INSERT INTO parent_events (id, device_id, event_id, event_type, source, payload_json)
             VALUES (2, 1, 'server-2', 'app_request_created', 'server', '{}')",
        )
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO parent_push_outbox (event_row_id, subscription_id, state, expires_at)
             VALUES (2, 1, 'leased', datetime('now', '+1 day'))",
        )
        .execute(&db)
        .await
        .unwrap();
        // A synthetic transport result exercises the same durable mapping as
        // reqwest without opening a socket to a push provider.
        record_provider_response(
            &state,
            2,
            ProviderResponse {
                status: 410,
                retry_after: None,
            },
        )
        .await;
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT state FROM parent_push_outbox WHERE id = 2")
                .fetch_one(&db)
                .await
                .unwrap(),
            "retired"
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM parent_push_subscriptions WHERE revoked_at IS NOT NULL",
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            1
        );
        sqlx::query(
            "INSERT INTO parent_events (id, device_id, event_id, event_type, source, payload_json)
             VALUES (3, 1, 'server-3', 'app_request_created', 'server', '{}')",
        )
        .execute(&db)
        .await
        .unwrap();
        // A second, synthetic provider response verifies Retry-After reaches
        // the durable state machine without a network listener or endpoint.
        sqlx::query(
            "INSERT INTO parent_push_outbox (event_row_id, subscription_id, state, expires_at)
             VALUES (3, 1, 'leased', datetime('now', '+1 day'))",
        )
        .execute(&db)
        .await
        .unwrap();
        record_provider_response(
            &state,
            3,
            ProviderResponse {
                status: 429,
                retry_after: Some(std::time::Duration::from_secs(90)),
            },
        )
        .await;
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT state FROM parent_push_outbox WHERE id = 3")
                .fetch_one(&db)
                .await
                .unwrap(),
            "retry"
        );
        assert_eq!(
            sqlx::query_scalar::<_, String>(
                "SELECT provider_status FROM parent_push_outbox WHERE id = 3",
            )
            .fetch_one(&db)
            .await
            .unwrap(),
            "http_429"
        );
    }
}
