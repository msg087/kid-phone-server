mod apk;
mod box_api;
mod direct;
mod disk;
mod dns_engine;
mod handlers;
mod models;
mod permission_labels;
mod permissions;
mod play;
mod releases;
mod security;

#[cfg(test)]
mod store_router_tests;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Redirect};
use axum::routing::{get, post};
use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteSynchronous};
use std::str::FromStr;
use tower_http::services::ServeDir;
use tower_sessions::cookie::time::Duration as CookieDuration;
use tower_sessions::session_store::ExpiredDeletion;
use tower_sessions::{Expiry, SessionManagerLayer};
use tower_sessions_sqlx_store::SqliteStore;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub(crate) trusted_proxies: Vec<std::net::IpAddr>,
    pub canonical_origin: String,
    shutdown: tokio::sync::watch::Sender<bool>,
    /// The compiled blocklist every device's on-device filter resolves its own effective list
    /// from - see `dns_engine::CompiledBlocklist`'s doc comment. This server no longer runs a
    /// live DNS server itself (Phase E of the on-device-filtering migration retired it, see
    /// CLAUDE.md) - filtering happens entirely on-device now.
    pub dns_compiled: dns_engine::SharedCompiledBlocklist,
    /// Broadcasts a device id the instant a command is queued for it (see
    /// `handlers::locate::queue_command`) - lets `handlers::device_api::commands_stream`'s SSE
    /// connection wake a connected device immediately instead of waiting for its next 2-minute
    /// policy poll. A `send` with no active subscribers (device offline/asleep) is expected and
    /// harmless - that device just picks the command up on its next regular poll instead, same as
    /// before this existed.
    pub command_notify: tokio::sync::broadcast::Sender<i64>,
}

pub const APP_VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

fn container_deployment() -> bool {
    std::env::var("CONTAINER_DEPLOYMENT").as_deref() == Ok("true")
}

async fn store_asset_links() -> axum::response::Response {
    let (Ok(package), Ok(fingerprint)) = (
        std::env::var("STORE_ANDROID_PACKAGE"),
        std::env::var("STORE_ANDROID_SIGNER_SHA256"),
    ) else {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "store Android App Links are not configured",
        )
            .into_response();
    };
    if package.is_empty() || fingerprint.is_empty() {
        return (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "store Android App Links are not configured",
        )
            .into_response();
    }
    axum::Json(serde_json::json!([{
        "relation": ["delegate_permission/common.handle_all_urls"],
        "target": {
            "namespace": "android_app",
            "package_name": package,
            "sha256_cert_fingerprints": [fingerprint]
        }
    }]))
    .into_response()
}

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("error,provisioning_events=info")
            }),
        )
        .init();
    tracing::info!("Kids Device MDM {APP_VERSION} starting");

    // Rustls 0.23+ requires an explicit process-wide default crypto provider
    // before any TLS connection works - without this, the DNS filter's
    // upstream (DNS-over-TLS) forwarding silently fails with
    // NetError(NoConnections), no clearer error given. "ring" to match
    // hickory-resolver's "tls-ring" feature.
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("failed to install default rustls crypto provider");

    // A backup restore requested on a Box happens now, before the database is opened
    handlers::backups::apply_pending_restore().await;

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://data/kidphone.db".into());
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:3100".into());

    std::fs::create_dir_all("data").expect("failed to create data directory");

    let connect_options = SqliteConnectOptions::from_str(&database_url)
        .expect("invalid DATABASE_URL")
        .create_if_missing(true)
        .foreign_keys(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(std::time::Duration::from_secs(5));

    let db = SqlitePoolOptions::new()
        .connect_with(connect_options)
        .await
        .expect("failed to connect to database");

    sqlx::migrate!("./migrations")
        .run(&db)
        .await
        .expect("failed to run migrations");

    security::bootstrap_admin(&db).await;

    let session_store = SqliteStore::new(db.clone());
    session_store
        .migrate()
        .await
        .expect("failed to run session store migrations");

    tokio::task::spawn(
        session_store
            .clone()
            .continuously_delete_expired(tokio::time::Duration::from_secs(60 * 60)),
    );

    let insecure_cookies = std::env::var("INSECURE_COOKIES")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(false);
    if insecure_cookies {
        tracing::warn!(
            "INSECURE_COOKIES is set - session cookies will be sent over plain HTTP. \
             This is for local LAN testing only and must never be set in production."
        );
    }

    let session_layer = SessionManagerLayer::new(session_store)
        .with_expiry(Expiry::OnInactivity(CookieDuration::days(30)))
        .with_secure(!insecure_cookies);

    let (command_notify, _) = tokio::sync::broadcast::channel(64);
    let (shutdown, mut stopping) = tokio::sync::watch::channel(false);
    let trusted_proxies = std::env::var("TRUSTED_PROXY_IPS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse()
                .expect("TRUSTED_PROXY_IPS must contain IP addresses")
        })
        .collect();
    let configured_origin = match std::env::var("CANONICAL_ORIGIN")
        .ok()
        .filter(|s| !s.is_empty())
    {
        Some(origin) => origin,
        None => sqlx::query_scalar::<_, String>(
            "SELECT server_url FROM provisioning_settings WHERE id = 1",
        )
        .fetch_one(&db)
        .await
        .expect("read configured provisioning origin"),
    };
    let canonical_origin =
        if configured_origin.is_empty() || configured_origin == "http://localhost:3100" {
            "http://localhost:3100".to_string()
        } else {
            let url = reqwest::Url::parse(&configured_origin)
                .ok()
                .filter(|url| {
                    url.scheme() == "https"
                        && url.has_host()
                        && url.path() == "/"
                        && url.query().is_none()
                        && url.fragment().is_none()
                        && url.username().is_empty()
                        && url.password().is_none()
                })
                .expect("set CANONICAL_ORIGIN to the parent site's HTTPS origin");
            url.origin().ascii_serialization()
        };
    let state = AppState {
        db: db.clone(),
        trusted_proxies,
        canonical_origin,
        shutdown: shutdown.clone(),
        dns_compiled: dns_engine::empty_compiled_blocklist(),
        command_notify,
    };
    handlers::parent_events::apply_restore_marker(&state).await;
    dns_engine::compile_blocklist(&state, &state.dns_compiled).await;

    // Reachable without any session at all. /sw.js lives here too - a
    // service-worker fetch has no session cookie context the way a page
    // load does, so it can't sit behind require_full_auth.
    let public_routes = Router::new()
        .route(
            handlers::provisioning::LAUNCHER_PATH,
            get(handlers::provisioning::download_launcher),
        )
        .route(
            "/login",
            get(handlers::auth::login_form).post(handlers::auth::login),
        )
        .route(
            "/auth/verify-2fa",
            get(handlers::auth::verify_2fa_form).post(handlers::auth::verify_2fa),
        )
        .route("/sw.js", get(handlers::sw::serve_sw))
        .route("/store/register", get(handlers::store::setup))
        .route("/store/setup", get(handlers::store::setup))
        .route("/store/bootstrap", post(handlers::store::bootstrap))
        .route("/.well-known/assetlinks.json", get(store_asset_links))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_same_origin,
        ));

    // Reachable with a valid session, even mid-onboarding (forced password
    // change / mandatory 2FA setup) - these routes ARE the onboarding gate,
    // so they can't themselves require onboarding to be complete.
    let onboarding_routes = Router::new()
        .route(
            "/auth/change-password",
            get(handlers::auth::change_password_form).post(handlers::auth::change_password),
        )
        .route(
            "/auth/setup-2fa",
            get(handlers::auth::setup_2fa_form).post(handlers::auth::setup_2fa_verify),
        )
        .route("/logout", post(handlers::auth::logout))
        .layer(from_fn_with_state(state.clone(), security::require_session))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_same_origin,
        ));

    let admin_routes = Router::new()
        .route("/", get(|| async { Redirect::to("/devices") }))
        .route("/api/parent/dashboard", get(handlers::devices::parent_dashboard))
        .route("/devices", get(handlers::devices::list_devices))
        .route(
            "/store/devices",
            get(handlers::store::list).post(handlers::store::create),
        )
        .route("/store/bootstrap-release", post(handlers::store::save_bootstrap_release))
        .route("/store/devices/{id}/revoke", post(handlers::store::revoke))
        .route(
            "/store/devices/{id}/apps",
            get(handlers::store::apps).post(handlers::store::save_apps),
        )
        .route("/schedules", get(handlers::schedules::show_schedules))
        .route(
            "/schedules/global",
            post(handlers::schedules::save_global_schedule),
        )
        .route(
            "/schedules/device/{id}",
            post(handlers::schedules::save_device_schedule),
        )
        .route(
            "/devices/new",
            get(handlers::devices::new_device_form).post(handlers::devices::create_device),
        )
        .route(
            "/devices/{id}/provision",
            get(handlers::provisioning::provision_form)
                .post(handlers::provisioning::issue_provision),
        )
        .route("/devices/{id}", get(handlers::devices::view_device))
        .route(
            "/devices/{id}/activate-empty-allowlist",
            post(handlers::devices::activate_empty_allowlist),
        )
        .route(
            "/devices/{id}/permissions",
            get(handlers::permission_sets::page).post(handlers::permission_sets::save),
        )
        .route(
            "/devices/{id}/permissions/advanced",
            get(handlers::permissions::show_device_permissions),
        )
        .route(
            "/devices/{id}/permissions/profiles",
            post(handlers::permissions::save_profile),
        )
        .route(
            "/devices/{id}/permissions/profiles/{profile}/apply",
            post(handlers::permissions::apply_profile),
        )
        .route(
            "/devices/{id}/permissions/profiles/{profile}/delete",
            post(handlers::permissions::delete_profile),
        )
        .route(
            "/devices/{id}/permissions/settings",
            post(handlers::permissions::save_device_settings),
        )
        .route(
            "/devices/{id}/permissions/default",
            post(handlers::permissions::save_named_default),
        )
        .route(
            "/devices/{id}/permissions/apps/apply",
            post(handlers::permissions::save_app_permission_batch),
        )
        .route(
            "/devices/{id}/permissions/app",
            post(handlers::permissions::save_device_app_override),
        )
        .route(
            "/devices/{id}/install-status",
            get(handlers::devices::install_status),
        )
        .route(
            "/devices/{id}/policy",
            post(handlers::devices::update_policy),
        )
        .route("/devices/{id}/google-play", post(handlers::devices::update_google_play))
        .route(
            "/devices/{id}/lock-override",
            post(handlers::devices::set_lock_override),
        )
        .route(
            "/devices/{id}/vpn-bypass",
            post(handlers::devices::set_vpn_bypass),
        )
        .route(
            "/devices/{id}/app-groups",
            get(handlers::app_groups::show_app_groups).post(handlers::app_groups::create_group),
        )
        .route(
            "/devices/{id}/app-groups/{gid}",
            post(handlers::app_groups::update_group),
        )
        .route(
            "/devices/{id}/app-groups/{gid}/delete",
            post(handlers::app_groups::delete_group),
        )
        .route(
            "/devices/{id}/app-groups/{gid}/override",
            post(handlers::app_groups::set_group_override),
        )
        .route("/devices/{id}/app-groups/{gid}/pass", post(handlers::app_groups::set_time_pass))
        .route("/devices/{id}/app-groups/assign", post(handlers::app_groups::assign_one))
        .route("/devices/{id}/app-groups/learn-first", post(handlers::app_groups::learn_first))
        .route("/devices/{id}/apps/pause", post(handlers::app_groups::pause_app))
        .route("/devices/{id}/apps/bulk-pause", post(handlers::app_groups::bulk_pause))
        .route("/apps/bulk-visibility", post(handlers::google_play::bulk_visibility))
        .route(
            "/devices/{id}/regenerate-code",
            post(handlers::devices::regenerate_code),
        )
        .route(
            "/devices/{id}/delete",
            post(handlers::devices::delete_device),
        )
        .route("/devices/locate", get(handlers::locate::show_locate))
        .route(
            "/devices/{id}/locations.json",
            get(handlers::locate::locations_json),
        )
        .route("/devices/{id}/command/ring", post(handlers::locate::ring))
        .route("/devices/{id}/volume", post(handlers::locate::set_volume))
        .route("/devices/{id}/network", get(handlers::network::page).post(handlers::network::save))
        .route("/devices/{id}/volume-limits", post(handlers::locate::volume_limits))
        .route(
            "/devices/{id}/command/stop-ring",
            post(handlers::locate::stop_ring),
        )
        .route("/devices/{id}/command/lock", post(handlers::locate::lock))
        .route("/devices/{id}/command/wipe", post(handlers::locate::wipe))
        .route("/apps", get(handlers::tracked_apps::list_apps))
        .route(
            "/apps/tracked/new",
            get(handlers::tracked_apps::new_tracked_app_form)
                .post(handlers::tracked_apps::create_tracked_app),
        )
        .route(
            "/apps/tracked/{id}",
            get(handlers::tracked_apps::view_tracked_app),
        )
        .route(
            "/apps/tracked/{id}/permissions",
            get(handlers::permissions::show_tracked_app_permissions)
                .post(handlers::permissions::save_tracked_app_override),
        )
        .route(
            "/apps/tracked/{id}/edit",
            post(handlers::tracked_apps::update_tracked_app),
        )
        .route(
            "/apps/tracked/{id}/upload",
            post(handlers::tracked_apps::upload_tracked_app_release).layer(DefaultBodyLimit::max(
                (handlers::tracked_apps::MAX_UPLOAD_GB * 1024 * 1024 * 1024) as usize,
            )),
        )
        .route(
            "/apps/tracked/{id}/check",
            post(handlers::tracked_apps::check_now),
        )
        .route(
            "/apps/tracked/{id}/enabled",
            post(handlers::tracked_apps::set_enabled),
        )
        .route(
            "/apps/tracked/{id}/include-prereleases",
            post(handlers::tracked_apps::set_include_prereleases),
        )
        .route(
            "/apps/tracked/{id}/is-launcher",
            post(handlers::tracked_apps::set_is_launcher),
        )
        .route(
            "/apps/tracked/{id}/forget-package-name",
            post(handlers::tracked_apps::forget_package_name),
        )
        .route(
            "/apps/tracked/{id}/publish-pending",
            post(handlers::tracked_apps::publish_pending_release),
        )
        .route(
            "/apps/tracked/{id}/reject-pending",
            post(handlers::tracked_apps::reject_pending_release),
        )
        .route(
            "/apps/tracked/{id}/hold-days",
            post(handlers::tracked_apps::set_hold_days),
        )
        .route(
            "/apps/tracked/{id}/delete",
            post(handlers::tracked_apps::delete_tracked_app),
        )
        .route(
            "/devices/{id}/apps/apply",
            post(handlers::devices::apply_apps),
        )
        .route(
            "/devices/{id}/apps/toggle",
            post(handlers::devices::toggle_app),
        )
        .route("/dns", get(handlers::dns_filter::show_dns_filter))
        .route("/dns/upstream", post(handlers::dns_filter::set_upstream))
        .route(
            "/dns/blocklists/new",
            post(handlers::dns_filter::create_blocklist),
        )
        .route(
            "/dns/blocklists/{id}/toggle",
            post(handlers::dns_filter::toggle_blocklist),
        )
        .route(
            "/dns/blocklists/{id}/delete",
            post(handlers::dns_filter::delete_blocklist),
        )
        .route(
            "/dns/domains/new",
            post(handlers::dns_filter::create_custom_domain),
        )
        .route(
            "/dns/domains/{id}/delete",
            post(handlers::dns_filter::delete_custom_domain),
        )
        .route(
            "/dns/devices/{device_id}/blocklists/{blocklist_id}/override",
            post(handlers::dns_filter::set_device_blocklist_override),
        )
        .route("/dns/log", get(handlers::dns_filter::show_dns_log))
        .route(
            "/devices/{id}/journal",
            get(handlers::journal::show_journal),
        )
        .route(
            "/devices/{id}/journal/media/{remote_id}",
            get(handlers::journal::download_media),
        )
        .route(
            "/devices/{id}/browser-history",
            get(handlers::browser_history::show_history),
        )
        .route("/settings", get(handlers::settings::settings_hub))
        .route(
            "/settings/google-play",
            get(handlers::google_play::show_settings),
        )
        .route(
            "/settings/google-play/phone-signin",
            post(handlers::google_play::start_phone_signin),
        )
        .route("/api/parent/google-play/signin",post(handlers::google_play::parent_phone_signin))
        .route(
            "/settings/google-play/cancel-signin",
            post(handlers::google_play::cancel_phone_signin),
        )
        .route(
            "/settings/google-play/manual-signin",
            post(handlers::google_play::manual_signin),
        )
        .route(
            "/settings/google-play/test",
            post(handlers::google_play::test_connection),
        )
        .route(
            "/settings/google-play/test-remote",
            post(handlers::google_play::test_remote),
        )
        .route(
            "/settings/google-play/sign-out",
            post(handlers::google_play::sign_out),
        )
        .route("/apps/requests", get(handlers::app_requests::inbox))
        .route("/apps/requests/{id}", post(handlers::app_requests::decide))
        .route("/apps/requests/{id}/install", post(handlers::app_requests::retry_install))
        .route("/apps/tracked/{id}/installation-source", post(handlers::app_requests::save_source))
        .route("/apps/tracked/{id}/compatibility", post(handlers::tracked_apps::save_compatibility))
        .route("/devices/{id}/kiosk-pause", post(handlers::devices::kiosk_pause))
        .route("/devices/{id}/permissions/app/{package}", get(handlers::permission_sets::edit_app))
        .route("/inbox", get(handlers::parent_events::inbox))
        .route("/inbox/read", post(handlers::parent_events::mark_read))
        .route("/api/parent/notification-cursor", get(handlers::parent_events::notification_cursor))
        .route("/api/parent/inbox-socket", get(handlers::inbox_socket::connect))
        .route("/inbox/{id}", get(handlers::parent_events::detail))
        .route("/settings/alerts", get(handlers::parent_events::alerts))
        .route(
            "/api/parent/push-subscriptions",
            post(handlers::parent_events::subscribe),
        )
        .route(
            "/api/parent/push-subscriptions/revoke",
            post(handlers::parent_events::revoke_subscription),
        )
        .route(
            "/apps/play/new",
            get(handlers::google_play::add_form).post(handlers::google_play::add_app),
        )
        .route("/apps/play/selection", post(handlers::google_play::add_selected))
        .route("/apps/play/share", post(handlers::google_play::receive_share))
        .route("/apps/play/approve", post(handlers::app_requests::approve_listing))
        .route("/apps/play/list", post(handlers::google_play::list_for_install))
        .route("/apps/tracked/{id}/unlist", post(handlers::google_play::unlist))
        .route("/apps/saved", get(handlers::google_play::saved_apps).post(handlers::google_play::save_bookmark))
        .route("/apps/saved/remove", post(handlers::google_play::remove_bookmark))
        .route(
            "/settings/provisioning",
            get(handlers::settings::provisioning_settings_form)
                .post(handlers::settings::update_provisioning_settings),
        )
        .route("/backups", get(handlers::backups::list_backups))
        .route("/backups/create", post(handlers::backups::create_backup))
        .route(
            "/backups/upload",
            post(handlers::backups::upload_backup).layer(DefaultBodyLimit::max(200 * 1024 * 1024)),
        )
        .route(
            "/backups/{filename}/download",
            get(handlers::backups::download_backup),
        )
        .route(
            "/backups/{filename}/delete",
            post(handlers::backups::delete_backup),
        )
        .route(
            "/backups/{filename}/restore",
            post(handlers::backups::restore_backup),
        )
        .route(
            "/backups/schedule",
            post(handlers::backups::save_backup_schedule),
        )
        .route(
            "/backups/format-drive",
            post(handlers::backups::format_drive),
        )
        .route("/updates", get(handlers::updates::show_updates_page))
        .route("/updates/check", post(handlers::updates::check))
        .route("/updates/system", post(handlers::updates::install_system))
        .route("/updates/app", post(handlers::updates::update_app))
        .route("/updates/restart", post(handlers::updates::restart_box))
        .route("/security", get(handlers::admin::security_log))
        .route("/security/unban/{ip}", post(handlers::admin::unban_ip))
        .route("/account", get(handlers::auth::account_page))
        .route(
            "/account/password",
            post(handlers::auth::update_account_password),
        )
        .route("/account/reset-2fa", post(handlers::auth::reset_totp))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_full_auth,
        ))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_same_origin,
        ));

    // Device-facing API. Enrollment is unauthenticated (the enrollment code
    // itself is the one-shot credential); policy/status require the bearer
    // token issued at enrollment.
    let device_public_routes =
        Router::new().route("/api/devices/enroll", post(handlers::device_api::enroll));

    let store_public_routes = Router::new()
        .route("/api/store/register", post(handlers::store::register))
        .route("/api/store/setup", post(handlers::store::setup_info));

    let store_authed_routes = Router::new()
        .route("/api/store/catalog", get(handlers::store::catalog))
        .route(
            "/api/store/releases/{release_id}/files/{index}",
            get(handlers::store::asset),
        )
        .layer(from_fn_with_state(
            state.clone(),
            security::require_store_token,
        ));

    let device_authed_routes = Router::new()
        .route(
            "/api/devices/discover",
            get(handlers::discover::search).post(handlers::discover::select),
        )
        .route("/api/devices/policy", get(handlers::device_api::policy))
        .route("/api/devices/status", post(handlers::device_api::status))
        .route("/api/devices/wipe/{uuid}/claim", post(handlers::locate::claim_wipe))
        // Pack 09 integration hunk: authenticated durable child event ingestion.
        .route("/api/devices/events", post(handlers::parent_events::ingest))
        .route(
            "/api/devices/play-signin",
            post(handlers::device_api::play_signin),
        )
        .route(
            "/api/devices/locked-report",
            post(handlers::device_api::locked_report),
        )
        .route(
            "/api/devices/command-result",
            post(handlers::device_api::command_result),
        )
        .route(
            "/api/devices/commands/stream",
            get(handlers::device_api::commands_stream),
        )
        .route(
            "/api/devices/apps",
            get(handlers::device_api::tracked_app_updates),
        )
        .route(
            "/api/devices/apps/{id}/download",
            get(handlers::device_api::tracked_app_download),
        )
        .route(
            "/api/devices/apps/{id}/split/{index}",
            get(handlers::device_api::tracked_app_split_download),
        )
        .route(
            "/api/devices/apps/{id}/direct",
            get(handlers::device_api::tracked_app_direct),
        )
        .route(
            "/api/devices/apps/{id}/releases/{release_id}/manifest",
            get(handlers::device_api::tracked_app_release_manifest),
        )
        .route(
            "/api/devices/apps/{id}/releases/{release_id}/files/{index}",
            get(handlers::device_api::tracked_app_release_file),
        )
        .route(
            "/api/devices/apps/{id}/releases/{release_id}/direct",
            get(handlers::device_api::tracked_app_release_direct),
        )
        .route(
            "/api/devices/apps/progress",
            post(handlers::device_api::install_progress),
        )
        .route(
            "/api/devices/dns-blocklist",
            get(handlers::device_api::dns_blocklist),
        )
        .route(
            "/api/devices/dns-events",
            post(handlers::device_api::dns_events),
        )
        .route(
            "/api/devices/journal",
            post(handlers::device_api::journal_upload),
        )
        .route(
            "/api/devices/journal/media/{remote_id}",
            post(handlers::device_api::journal_media_upload)
                .layer(DefaultBodyLimit::max(200 * 1024 * 1024)),
        )
        .route(
            "/api/devices/browser-history",
            post(handlers::device_api::browser_history_upload),
        )
        .layer(from_fn_with_state(
            state.clone(),
            security::require_device_token,
        ));

    tokio::task::spawn(handlers::backups::run_scheduled_backups(state.clone()));
    tokio::task::spawn(handlers::backups::run_live_mirror(state.clone()));
    tokio::task::spawn(handlers::tracked_apps::run_scheduled_tracked_app_sync(
        state.clone(),
    ));
    tokio::task::spawn(handlers::dns_filter::run_blocklist_refresh(state.clone()));
    tokio::task::spawn(handlers::dns_filter::run_dns_event_pruning(state.clone()));
    tokio::task::spawn(handlers::locate::run_location_pruning(state.clone()));
    tokio::task::spawn(handlers::parent_events::run_push_worker(state.clone()));

    let app = Router::new()
        .merge(public_routes)
        .merge(onboarding_routes)
        .merge(admin_routes)
        .merge(device_public_routes)
        .merge(device_authed_routes)
        .merge(store_public_routes)
        .merge(store_authed_routes)
        .nest_service("/static", ServeDir::new("static"))
        .with_state(state)
        .layer(session_layer);

    tracing::info!("listening on {bind_addr}");
    let listener = tokio::net::TcpListener::bind(&bind_addr).await.unwrap();
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let _ = stopping.changed().await;
    });
    let mut stopping = shutdown.subscribe();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("register SIGTERM");
            tokio::select! {
                _ = term.recv() => (),
                _ = tokio::signal::ctrl_c() => (),
            }
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        shutdown.send_replace(true);
    });
    let serving = std::future::IntoFuture::into_future(server);
    tokio::pin!(serving);
    tokio::select! {
        result = &mut serving => result.unwrap(),
        _ = stopping.changed() => {
            tracing::info!("draining HTTP connections");
            if let Ok(result) = tokio::time::timeout(std::time::Duration::from_secs(10), serving).await {
                result.unwrap();
            }
        }
    }
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), db.close()).await;
}
