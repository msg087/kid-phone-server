//! Assembled-router coverage for the standalone store boundary.  Handler unit
//! tests deliberately cover validation details; this test keeps the route,
//! session, origin and bearer middleware wired together as production uses it.

use crate::{AppState, dns_engine, handlers, releases, security};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
    middleware::from_fn_with_state,
    routing::{get, post},
};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use std::{net::SocketAddr, path::PathBuf, str::FromStr};
use tower::ServiceExt;
use tower_sessions::{Expiry, SessionManagerLayer, cookie::time::Duration as CookieDuration};
use tower_sessions_sqlx_store::SqliteStore;

const ORIGIN: &str = "https://store.test";
const APK_FIXTURE: &str =
    "/code/kids_mdm/private-app-store/app/build/outputs/apk/debug/app-debug.apk";

struct Fixture {
    db: SqlitePool,
    state: AppState,
    root: PathBuf,
}

impl Fixture {
    async fn new() -> Self {
        let root = PathBuf::from(format!(
            "/tmp/opencode/store-router-{}",
            security::generate_store_grant()
        ));
        tokio::fs::create_dir_all(&root).await.unwrap();
        let db_path = root.join("store.db");
        let options = SqliteConnectOptions::from_str(&format!("sqlite://{}", db_path.display()))
            .unwrap()
            .create_if_missing(true)
            .foreign_keys(true);
        let db = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(options)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        SqliteStore::new(db.clone()).migrate().await.unwrap();
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let (command_notify, _) = tokio::sync::broadcast::channel(4);
        let state = AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: ORIGIN.into(),
            shutdown,
            dns_compiled: dns_engine::empty_compiled_blocklist(),
            command_notify,
        };
        Self { db, state, root }
    }

    async fn close(self) {
        self.db.close().await;
        tokio::fs::remove_dir_all(self.root).await.unwrap();
    }
}

fn router(state: AppState) -> Router {
    let session_store = SqliteStore::new(state.db.clone());
    // The application creates this table at startup; doing so here makes the
    // test exercise the same persistent cookie session mechanism.
    let session_layer = SessionManagerLayer::new(session_store)
        .with_expiry(Expiry::OnInactivity(CookieDuration::days(30)))
        .with_secure(false);

    let public = Router::new()
        .route("/login", post(handlers::auth::login))
        .route("/auth/verify-2fa", post(handlers::auth::verify_2fa))
        .route("/store/setup", get(handlers::store::setup))
        .route("/store/bootstrap", post(handlers::store::bootstrap))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_same_origin,
        ));
    let store_public = Router::new()
        .route("/api/store/setup", post(handlers::store::setup_info))
        .route("/api/store/register", post(handlers::store::register));
    let admin = Router::new()
        .route("/devices/{id}/apps/pause", post(handlers::app_groups::pause_app))
        .route("/devices/{id}/apps/bulk-pause", post(handlers::app_groups::bulk_pause))
        .route("/apps/bulk-visibility", post(handlers::google_play::bulk_visibility))
        .route("/devices/{id}/app-groups/learn-first", post(handlers::app_groups::learn_first))
        .route("/apps/play/new", get(handlers::google_play::add_form))
        .route("/apps", get(handlers::tracked_apps::list_apps))
        .route("/apps/tracked/{id}", get(handlers::tracked_apps::view_tracked_app))
        .route("/apps/tracked/{id}/delete", post(handlers::tracked_apps::delete_tracked_app))
        .route("/apps/tracked/{id}/compatibility", post(handlers::tracked_apps::save_compatibility))
        .route("/devices/{id}/permissions", get(handlers::permission_sets::page).post(handlers::permission_sets::save))
        .route("/devices/{id}/permissions/app/{package}", get(handlers::permission_sets::edit_app))
        .route("/apps/saved", get(handlers::google_play::saved_apps).post(handlers::google_play::save_bookmark))
        .route("/apps/saved/remove", post(handlers::google_play::remove_bookmark))
        .route("/apps/play/selection", post(handlers::google_play::add_selected))
        .route("/apps/play/approve", post(handlers::app_requests::approve_listing))
        .route("/apps/play/list", post(handlers::google_play::list_for_install))
        .route("/apps/requests/{id}", post(handlers::app_requests::decide))
        .route("/apps/requests/{id}/install", post(handlers::app_requests::retry_install))
        .route("/inbox", get(handlers::parent_events::inbox))
        .route("/inbox/{id}", get(handlers::parent_events::detail))
        .route("/apps/tracked/{id}/unlist", post(handlers::google_play::unlist))
        .route("/api/parent/dashboard", get(handlers::devices::parent_dashboard))
        .route("/api/parent/notification-cursor", get(handlers::parent_events::notification_cursor))
        .route("/api/parent/inbox-socket", get(handlers::inbox_socket::connect))
        .route("/store/devices", post(handlers::store::create))
        .route(
            "/store/bootstrap-release",
            post(handlers::store::save_bootstrap_release),
        )
        .route("/store/devices/{id}/apps", post(handlers::store::save_apps))
        .route("/store/devices/{id}/revoke", post(handlers::store::revoke))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_full_auth,
        ))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_same_origin,
        ));
    let authed = Router::new()
        .route("/api/store/catalog", get(handlers::store::catalog))
        .route(
            "/api/store/releases/{release_id}/files/{index}",
            get(handlers::store::asset),
        )
        .layer(from_fn_with_state(
            state.clone(),
            security::require_store_token,
        ));
    let managed_device = Router::new()
        .route("/api/devices/policy", get(handlers::device_api::policy))
        .layer(from_fn_with_state(
            state.clone(),
            security::require_device_token,
        ));
    Router::new()
        .merge(public)
        .merge(store_public)
        .merge(admin)
        .merge(authed)
        .merge(managed_device)
        .with_state(state)
        .layer(session_layer)
}

fn request(method: &str, uri: impl AsRef<str>, body: impl Into<Body>) -> Request<Body> {
    let mut request = Request::builder()
        .method(method)
        .uri(uri.as_ref())
        .body(body.into())
        .unwrap();
    request.extensions_mut().insert(ConnectInfo(
        "127.0.0.1:40123".parse::<SocketAddr>().unwrap(),
    ));
    request
}

async fn send(app: Router, request: Request<Body>) -> axum::response::Response {
    app.oneshot(request).await.unwrap()
}

fn cookie(response: &axum::response::Response) -> String {
    response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .last()
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn login(app: Router, db: &SqlitePool) -> String {
    let secret = security::generate_totp_secret_base32();
    sqlx::query(
        "INSERT INTO admin_users(username, password_hash, must_change_password, totp_secret, totp_enabled) \
         VALUES ('parent', ?, 0, ?, 1)",
    )
    .bind(security::hash_password("passphrase"))
    .bind(&secret)
    .execute(db)
    .await
    .unwrap();
    let mut first = request("POST", "/login", "username=parent&password=passphrase");
    first
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    first.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    let first = send(app.clone(), first).await;
    assert_eq!(first.status(), StatusCode::SEE_OTHER);
    let session = cookie(&first);
    let code = security::totp_for_secret(&secret, "parent")
        .generate_current()
        .unwrap();
    let mut second = request("POST", "/auth/verify-2fa", format!("code={code}"));
    second
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    second
        .headers_mut()
        .insert(header::COOKIE, session.parse().unwrap());
    second.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    let second = send(app, second).await;
    assert_eq!(second.status(), StatusCode::SEE_OTHER);
    assert_eq!(second.headers()[header::LOCATION], "/");
    cookie(&second)
}

#[tokio::test]
async fn parent_dashboard_requires_admin_and_returns_only_summary_data() {
    let fixture = Fixture::new().await;
    let app = router(fixture.state.clone());
    let path = "/api/parent/dashboard";
    let anonymous = send(app.clone(), request("GET", path, Body::empty())).await;
    assert_eq!(anonymous.status(), StatusCode::SEE_OTHER);
    assert_eq!(anonymous.headers()[header::LOCATION], "/login");

    sqlx::query("INSERT INTO devices(id, name, enrolled_at, enrollment_code)
                 VALUES (1, 'Test tablet', datetime('now'), 'private-code')")
        .execute(&fixture.db).await.unwrap();
    sqlx::query("INSERT INTO device_status(device_id, app_version, reported_at)
                 VALUES (1, 'old', '2026-01-01'), (1, 'new', '2026-01-02')")
        .execute(&fixture.db).await.unwrap();
    sqlx::query("INSERT INTO app_requests(device_id,package_name,title,developer,status)
                 VALUES (1,'one','One','','pending'),(1,'two','Two','','denied')")
        .execute(&fixture.db).await.unwrap();
    let session = login(app.clone(), &fixture.db).await;
    let mut req = request("GET", path, Body::empty());
    req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
    let response = send(app.clone(), req).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(response.into_body(), 4096).await.unwrap();
    let summary: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(summary, serde_json::json!({
        "pending_requests": 1,
        "devices": [{"id": 1, "name": "Test tablet", "enrolled": true,
                     "launcher_version": "new", "last_seen_at": null}]
    }));
    let cursor = "/api/parent/notification-cursor";
    assert_eq!(send(app.clone(), request("GET","/api/parent/inbox-socket",Body::empty())).await.headers()[header::LOCATION], "/login");
    assert_eq!(send(app.clone(), request("GET", cursor, Body::empty())).await.headers()[header::LOCATION], "/login");
    sqlx::query("INSERT INTO parent_events(id,device_id,event_id,event_type,source,payload_json) VALUES(42,1,'test','app_request_created','server','{}')")
        .execute(&fixture.db).await.unwrap();
    let mut req = request("GET", cursor, Body::empty());
    req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
    let response = send(app, req).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let bytes = to_bytes(response.into_body(), 1024).await.unwrap();
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(), serde_json::json!({"account":1,"latest":42}));
    fixture.close().await;
}

#[tokio::test]
async fn two_native_listeners_receive_committed_events_and_resume() {
    use futures_util::{SinkExt,StreamExt};
    use tokio_tungstenite::tungstenite::{client::IntoClientRequest, Message};
    let fixture=Fixture::new().await;
    let app=router(fixture.state.clone());
    let cookie=login(app.clone(), &fixture.db).await;
    sqlx::query("INSERT INTO devices(id,name) VALUES(1,'tablet')").execute(&fixture.db).await.unwrap();
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address=listener.local_addr().unwrap();
    let server=tokio::spawn(async move { axum::serve(listener,app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap(); });
    let open=|after:i64, previews:bool|{
        let mut req=format!("ws://{address}/api/parent/inbox-socket").into_client_request().unwrap();
        if previews { req.headers_mut().insert("x-parent-preview","1".parse().unwrap()); }
        req.headers_mut().insert(header::ORIGIN,ORIGIN.parse().unwrap());
        req.headers_mut().insert(header::COOKIE,cookie.parse().unwrap());
        async move {
            let (mut ws,_)=tokio_tungstenite::connect_async(req).await.unwrap();
            let hello=ws.next().await.unwrap().unwrap().into_text().unwrap();
            assert_eq!(serde_json::from_str::<serde_json::Value>(&hello).unwrap()["account"],1);
            ws.send(Message::Text(after.to_string().into())).await.unwrap();
            ws
        }
    };
    let mut first=open(0,false).await;
    let mut second=open(0,false).await;
    sqlx::query("INSERT INTO parent_events(id,device_id,event_id,event_type,source,payload_json) VALUES
        (1,1,'dns','dns_block_observed','device','{}'),
        (2,1,'test','app_request_created','server','{}')")
        .execute(&fixture.db).await.unwrap();
    handlers::inbox_socket::committed();
    for ws in [&mut first,&mut second] {
        let message=tokio::time::timeout(std::time::Duration::from_secs(2),ws.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(message.into_text().unwrap(),r#"{"id":2}"#);
    }
    drop(first);
    let mut resumed=open(0,true).await;
    let preview = resumed.next().await.unwrap().unwrap().into_text().unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&preview).unwrap(),
        serde_json::json!({"id":2,"kind":"app_request_created","device":"tablet","app":null}));
    drop(resumed);
    drop(second);
    server.abort();
    fixture.close().await;
}

#[tokio::test]
async fn connected_parent_store_lists_apps_before_any_search_or_upstream_request() {
    let fixture = Fixture::new().await;
    let app = router(fixture.state.clone());
    let session = login(app.clone(), &fixture.db).await;
    sqlx::query("UPDATE play_settings SET email='fixture@example.invalid', aas_token='fixture' WHERE id=1")
        .execute(&fixture.db).await.unwrap();
    sqlx::query("INSERT INTO tracked_apps(name,package_name,github_repo,play_icon_url) VALUES \
        ('Family paint','org.example.paint','','https://play-lh.googleusercontent.com/fixture')")
        .execute(&fixture.db).await.unwrap();
    for (path, title) in [
        ("/apps/play/new", "Stellarium Mobile"),
        ("/apps/play/new?collection=games", "PBS KIDS Games"),
        ("/apps/play/new?collection=creative", "Sketchbook"),
        ("/apps/play/new?collection=reading", "Libby"),
    ] {
        let mut req = request("GET", path, Body::empty());
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        let response = send(app.clone(), req).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), 100_000).await.unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains(title));
        assert!(html.contains("data-load-live=\"true\""));
        assert!(html.contains("type=\"checkbox\" name=\"app:"));
        assert!(html.contains("/apps/play/selection"));
        assert!(!html.contains("Set up Google Play"));
        if path.ends_with("reading") {
            assert!(!html.contains("PBS KIDS Games"));
        }
    }
    let mut req = request("GET", "/apps/play/new?collection=recent", Body::empty());
    req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
    let response = send(app, req).await;
    let bytes = to_bytes(response.into_body(), 100_000).await.unwrap();
    let html = std::str::from_utf8(&bytes).unwrap();
    assert!(html.contains("Recently added to your family catalog"));
    assert!(html.contains("Family paint") && html.contains("https://play-lh.googleusercontent.com/fixture"));
    assert!(html.contains("data-load-live=\"false\""));
    fixture.close().await;
}

#[tokio::test]
async fn device_learning_and_individual_pause_are_independent_of_approval() {
    use axum::{Extension, extract::State, response::IntoResponse};
    let fixture = Fixture::new().await;
    let db = &fixture.db;
    let app = router(fixture.state.clone());
    let session = login(app.clone(), db).await;
    sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet'),(2,'Other')").execute(db).await.unwrap();
    sqlx::query("INSERT INTO parent_events(id,device_id,event_id,event_type,source,payload_json)
        VALUES(31,1,'pin-31','parent_pin_failed','device','{}')").execute(db).await.unwrap();
    let mut alert = request("GET","/inbox/31",Body::empty());
    alert.headers_mut().insert(header::COOKIE,session.parse().unwrap());
    let response = send(app.clone(),alert).await;
    assert_eq!(response.status(),StatusCode::OK);
    let body = to_bytes(response.into_body(),200_000).await.unwrap();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(html.contains("/devices/1#parent-pin") && html.contains("Unsuccessful parent code attempt"));
    sqlx::query("INSERT INTO device_policy(device_id,policy_state,app_access_mode,allowlist_json)
        VALUES(1,'active','allowlist','[\"org.example.math\",\"org.example.game\"]')")
        .execute(db).await.unwrap();
    sqlx::query("INSERT INTO device_status(device_id,installed_apps_json) VALUES(1,
        '[{\"package_name\":\"org.example.game\",\"label\":\"Game\"},{\"package_name\":\"org.example.math\",\"label\":\"Math\"}]')")
        .execute(db).await.unwrap();
    sqlx::query("INSERT INTO app_groups(id,device_id,name,packages_json) VALUES
        (1,1,'Learning','[\"org.example.math\"]'),(2,2,'Other','[\"org.example.other\"]'),(3,1,'Empty','[]')")
        .execute(db).await.unwrap();
    let post = |path: &str, body: &'static str| {
        let mut req = request("POST", path, body);
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        req.headers_mut().insert(header::ORIGIN, ORIGIN.parse().unwrap());
        req.headers_mut().insert(header::CONTENT_TYPE, "application/x-www-form-urlencoded".parse().unwrap());
        send(app.clone(), req)
    };
    let policy = || async {
        let device = sqlx::query_as("SELECT * FROM devices WHERE id=1").fetch_one(db).await.unwrap();
        let response = handlers::device_api::policy(State(fixture.state.clone()),
            Extension(security::AuthedDevice(device)), Default::default()).await.into_response();
        assert!(response.status().is_success());
        serde_json::from_slice::<serde_json::Value>(&to_bytes(response.into_body(),65536).await.unwrap()).unwrap()
    };
    let learn = "/devices/1/app-groups/learn-first";
    let pause = "/devices/1/apps/pause";
    let bulk = |path:&str,body:&'static str| {
        let mut req=request("POST",path,body);
        req.headers_mut().insert(header::COOKIE,session.parse().unwrap());
        req.headers_mut().insert(header::ORIGIN,ORIGIN.parse().unwrap());
        req.headers_mut().insert(header::CONTENT_TYPE,"application/json".parse().unwrap());
        send(app.clone(),req)
    };
    let path="/devices/1/apps/bulk-pause";
    assert_eq!(bulk(path,r#"{"action":"pause","packages":["org.example.game","org.example.other"]}"#).await.status(),StatusCode::CONFLICT);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM device_app_pauses").fetch_one(db).await.unwrap(),0);
    assert_eq!(bulk(path,r#"{"action":"pause","packages":["org.example.game","org.example.math"]}"#).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(bulk(path,r#"{"action":"resume","packages":["org.example.game","org.example.math"]}"#).await.status(),StatusCode::NO_CONTENT);
    sqlx::query("INSERT INTO tracked_apps(id,name,package_name,source_type,github_repo,installation_source) VALUES
        (101,'A','org.example.a','play','','google_play'),(102,'B','org.example.b','play','','google_play')").execute(db).await.unwrap();
    assert_eq!(bulk("/apps/bulk-visibility",r#"{"action":"list","ids":[101,102]}"#).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(bulk("/apps/bulk-visibility",r#"{"action":"hide","ids":[101,999]}"#).await.status(),StatusCode::CONFLICT);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM tracked_apps WHERE id IN (101,102) AND self_selection_enabled").fetch_one(db).await.unwrap(),2);
    assert_eq!(bulk("/apps/bulk-visibility",r#"{"action":"hide","ids":[101,102]}"#).await.status(),StatusCode::NO_CONTENT);
    assert_eq!(post(learn,"action=start&schedule=manual&minutes=20&group_id=1").await.status(),StatusCode::SEE_OTHER);
    for body in ["action=save&schedule=daily&minutes=20&group_id=2","action=start&schedule=manual&minutes=20&group_id=3"] {
        assert!(post(learn,body).await.headers()[header::LOCATION].to_str().unwrap().contains("invalid"));
    }
    assert_eq!(post(pause,"action=pause&package=com.android.vending").await.status(),StatusCode::BAD_REQUEST);
    assert_eq!(post(pause,"action=pause&package=org.example.other").await.status(),StatusCode::CONFLICT);
    assert_eq!(post(pause,"action=pause&package=org.example.game").await.status(),StatusCode::OK);
    let wire = policy().await;
    fn group(wire: &serde_json::Value, id: i64) -> &serde_json::Value {
        wire["app_groups"].as_array().unwrap().iter().find(|g| g["id"] == id).unwrap()
    }
    assert_eq!(group(&wire,1)["learn_first_action"],"start");
    assert_eq!(group(&wire,1)["learn_first_minutes"],20);
    assert_eq!(group(&wire,-2)["override_mode"],"pause");
    assert_eq!(group(&wire,-2)["packages"],serde_json::json!(["org.example.game"]));
    assert_eq!(wire["allowlist"],serde_json::json!(["org.example.math","org.example.game"]));
    assert_eq!(wire["packages_to_uninstall"],serde_json::json!([]));
    assert_eq!(post(pause,"action=15&package=org.example.game").await.status(),StatusCode::OK);
    let timed = policy().await;
    assert_eq!(group(&timed,-2)["time_passes"]["org.example.game"]["mode"],"allow");
    assert_eq!(post(learn,"action=skip&group_id=1").await.status(),StatusCode::SEE_OTHER);
    assert_eq!(group(&policy().await,1)["learn_first_action"],"skip");
    assert_eq!(post(pause,"action=resume&package=org.example.game").await.status(),StatusCode::OK);
    assert_eq!(post(learn,"action=off&group_id=1").await.status(),StatusCode::SEE_OTHER);
    let clear = policy().await;
    assert_eq!(clear["app_groups"].as_array().unwrap().len(),2);
    assert!(group(&clear,1)["learn_first_minutes"].is_null());
    assert_eq!(clear["allowlist"],wire["allowlist"]);
    fixture.close().await;
}

#[tokio::test]
async fn profile_exceptions_are_device_scoped_and_deny_all_resets_them() {
    use crate::permissions::PermissionState;
    let fixture=Fixture::new().await;
    let db=&fixture.db;
    let app=router(fixture.state.clone());
    let session=login(app.clone(),db).await;
    sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet'),(2,'Other')").execute(db).await.unwrap();
    sqlx::query("INSERT INTO device_policy(device_id,permission_sets_enabled) VALUES(1,1),(2,1)").execute(db).await.unwrap();
    sqlx::query(r#"INSERT INTO device_status(device_id,installed_apps_json) VALUES(1,
        '[{"package_name":"org.example.paint","label":"Paint","runtime_permissions":["android.permission.CAMERA","android.permission.RECORD_AUDIO"]}]')"#)
        .execute(db).await.unwrap();
    let post=|device:i64,body:&'static str|{
        let mut req=request("POST",format!("/devices/{device}/permissions"),body);
        req.headers_mut().insert(header::COOKIE,session.parse().unwrap());
        req.headers_mut().insert(header::ORIGIN,ORIGIN.parse().unwrap());
        req.headers_mut().insert(header::CONTENT_TYPE,"application/x-www-form-urlencoded".parse().unwrap());
        send(app.clone(),req)
    };
    assert_eq!(post(1,"action=create&name=Art&perm:android.permission.CAMERA=on").await.status(),StatusCode::SEE_OTHER);
    let assign="action=assign&slot=5&app:org.example.paint=1";
    assert_eq!(post(2,assign).await.status(),StatusCode::BAD_REQUEST);
    assert_eq!(post(1,assign).await.status(),StatusCode::SEE_OTHER);
    let before=handlers::device_api::permission_policy_for_device(&fixture.state,1).await.unwrap();
    assert_eq!(before.apps["org.example.paint"]["android.permission.CAMERA"],PermissionState::Granted);
    for path in ["/devices/1/permissions","/devices/1/permissions/app/org.example.paint"] {
        let mut req=request("GET",path,Body::empty());
        req.headers_mut().insert(header::COOKIE,session.parse().unwrap());
        let response=send(app.clone(),req).await;
        assert_eq!(response.status(),StatusCode::OK);
        let body=to_bytes(response.into_body(),500_000).await.unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains("Art"));
    }
    assert_eq!(post(1,"action=app&slot=5&app:org.example.paint=1&rule:android.permission.CAMERA=denied&rule:android.permission.RECORD_AUDIO=granted").await.status(),StatusCode::SEE_OTHER);
    assert_eq!(post(1,"action=app&slot=5&app:org.example.paint=1&rule:android.permission.CONTACTS=granted").await.status(),StatusCode::BAD_REQUEST);
    let after=handlers::device_api::permission_policy_for_device(&fixture.state,1).await.unwrap();
    assert_eq!(after.apps["org.example.paint"]["android.permission.CAMERA"],PermissionState::Denied);
    assert_eq!(after.apps["org.example.paint"]["android.permission.RECORD_AUDIO"],PermissionState::Granted);
    assert_eq!(post(1,"action=assign&slot=0&app:org.example.paint=1").await.status(),StatusCode::SEE_OTHER);
    let reset=handlers::device_api::permission_policy_for_device(&fixture.state,1).await.unwrap();
    assert!(reset.deny_unlisted && reset.apps.is_empty());
    fixture.close().await;
}

#[tokio::test]
async fn catalog_install_targets_are_scoped_and_rechecked_before_delivery() {
    let fixture = Fixture::new().await;
    let db = &fixture.db;
    let app = router(fixture.state.clone());
    let session = login(app.clone(), db).await;
    sqlx::query("INSERT INTO devices(id,name,enrolled_at) VALUES(1,'Lenovo',CURRENT_TIMESTAMP),(2,'Other',CURRENT_TIMESTAMP)")
        .execute(db).await.unwrap();
    sqlx::query("INSERT INTO device_policy(device_id,policy_state,google_play_compatibility)
        VALUES(1,'active',1),(2,'active',0)").execute(db).await.unwrap();
    sqlx::query("INSERT INTO tracked_apps(id,name,package_name,source_type,github_repo,pending_release_tag)
        VALUES(42,'Paint','org.example.paint','play','','1.0')").execute(db).await.unwrap();
    let get = |path: &str| {
        let mut req = request("GET", path, Body::empty());
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        send(app.clone(), req)
    };
    for path in ["/apps/tracked/42", "/apps/saved?package=org.example.paint"] {
        let body = to_bytes(get(path).await.into_body(), 200_000).await.unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert_eq!(html.matches("Install via MDM").count(), 2);
        assert_eq!(html.matches("Open Google Play ↗").count(), 1);
    }
    let mut note=request("POST","/apps/tracked/42/compatibility","mdm_result=Failed&play_result=Works&note=Play+Pass");
    note.headers_mut().insert(header::COOKIE,session.parse().unwrap());
    note.headers_mut().insert(header::ORIGIN,ORIGIN.parse().unwrap());
    note.headers_mut().insert(header::CONTENT_TYPE,"application/x-www-form-urlencoded".parse().unwrap());
    assert_eq!(send(app.clone(),note).await.status(),StatusCode::SEE_OTHER);
    let body=to_bytes(get("/apps").await.into_body(),200_000).await.unwrap();
    let library=std::str::from_utf8(&body).unwrap();
    assert!(library.contains("MDM Failed") && library.contains("Play Works") && library.contains("Play Pass"));
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM device_tracked_apps").fetch_one(db).await.unwrap(),0);
    let post = |device: i64, method: &str| {
        let mut req = request("POST", "/apps/play/approve", format!(
            "tracked_app_id=42&package_name=org.example.paint&name=Paint&device_id={device}&installation_source={method}"));
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        req.headers_mut().insert(header::ORIGIN, ORIGIN.parse().unwrap());
        req.headers_mut().insert(header::CONTENT_TYPE, "application/x-www-form-urlencoded".parse().unwrap());
        send(app.clone(), req)
    };
    assert_eq!(post(2,"google_play").await.status(), StatusCode::CONFLICT);
    assert_eq!(post(2,"mdm_server").await.headers()[header::LOCATION], "/apps/requests");
    assert_eq!(post(1,"mdm_server").await.status(), StatusCode::SEE_OTHER);
    for _ in 0..2 {
        assert_eq!(post(1,"google_play").await.headers()[header::LOCATION],
            "https://play.google.com/store/apps/details?id=org.example.paint");
    }
    let rows = sqlx::query_as::<_,(i64,String)>("SELECT device_id,installation_state FROM app_requests ORDER BY device_id")
        .fetch_all(db).await.unwrap();
    assert_eq!(rows, vec![(1,"awaiting_google_play".into()), (2,"awaiting_mdm".into())]);
    sqlx::query("INSERT INTO device_status(device_id,installed_apps_json) VALUES(1,
        '[{\"package_name\":\"org.example.paint\",\"label\":\"Paint\",\"installer_package\":\"com.android.vending\"}]')")
        .execute(db).await.unwrap();
    assert_eq!(post(1,"mdm_server").await.status(), StatusCode::CONFLICT);
    assert_eq!(handlers::app_requests::effective_source(db,1,42).await.unwrap(), "google_play");
    fixture.close().await;
}

#[tokio::test]
async fn sharing_saves_a_family_bookmark_without_catalog_or_device_authority() {
    let fixture = Fixture::new().await;
    let app = router(fixture.state.clone());
    let anonymous = send(app.clone(), request("GET", "/apps/saved", Body::empty())).await;
    assert_eq!(anonymous.headers()[header::LOCATION], "/login");
    let session = login(app.clone(), &fixture.db).await;
    let get = |path: &str| {
        let mut req = request("GET", path, Body::empty());
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        send(app.clone(), req)
    };
    let post = |path: &str, body: &'static str| {
        let mut req = request("POST", path, body);
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        req.headers_mut().insert(header::ORIGIN, ORIGIN.parse().unwrap());
        req.headers_mut().insert(header::CONTENT_TYPE, "application/x-www-form-urlencoded".parse().unwrap());
        send(app.clone(), req)
    };
    let preview = get("/apps/saved?package=org.khanacademy.android").await;
    assert_eq!(preview.status(), StatusCode::OK);
    let html = to_bytes(preview.into_body(), 100_000).await.unwrap();
    assert!(std::str::from_utf8(&html).unwrap().contains("Add to kids’ store"));
    let count = |sql: &'static str| sqlx::query_scalar::<_,i64>(sql).fetch_one(&fixture.db);
    assert_eq!(count("SELECT count(*) FROM saved_play_apps").await.unwrap(), 0);
    for _ in 0..2 {
        let result = post("/apps/saved", "package_name=org.khanacademy.android&name=Khan+Academy").await;
        assert_eq!(result.headers()[header::LOCATION], "/apps/saved");
    }
    assert_eq!(count("SELECT count(*) FROM saved_play_apps").await.unwrap(), 1);
    assert_eq!(count("SELECT count(*) FROM tracked_apps WHERE package_name='org.khanacademy.android'").await.unwrap(), 0);
    assert_eq!(count("SELECT count(*) FROM device_tracked_apps").await.unwrap(), 0);
    for _ in 0..2 {
        let listed = post("/apps/play/list","package_name=org.example.art&name=Art").await;
        assert_eq!(listed.status(), StatusCode::SEE_OTHER);
    }
    assert_eq!(count("SELECT count(*) FROM tracked_apps WHERE package_name='org.example.art'
        AND family_catalog AND self_selection_enabled AND NOT defer_acquisition").await.unwrap(), 1);
    assert_eq!(count("SELECT count(*) FROM device_tracked_apps").await.unwrap(), 0);
    assert_eq!(count("SELECT count(*) FROM app_requests").await.unwrap(), 0);
    assert_eq!(count("SELECT count(*) FROM child_catalog_releases WHERE package_name='org.example.art'").await.unwrap(), 0);
    let art = count("SELECT id FROM tracked_apps WHERE package_name='org.example.art'").await.unwrap();
    assert_eq!(post(&format!("/apps/tracked/{art}/unlist"), "").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(count("SELECT family_catalog FROM tracked_apps WHERE package_name='org.example.art'").await.unwrap(), 0);
    assert_eq!(post("/apps/play/list","package_name=com.android.vending&name=Store").await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(post("/apps/saved","package_name=com.android.settings&name=Settings").await.status(), StatusCode::BAD_REQUEST);
    let list = get("/apps/saved").await;
    let body = to_bytes(list.into_body(), 100_000).await.unwrap();
    assert!(std::str::from_utf8(&body).unwrap().contains("name=\"app:org.khanacademy.android\""));
    // Reuse an existing track so exercising Apply doesn't start an upstream download.
    sqlx::query("INSERT INTO tracked_apps(name,package_name,github_repo,source_type) VALUES ('Khan Academy','org.khanacademy.android','','play')")
        .execute(&fixture.db).await.unwrap();
    sqlx::query("INSERT INTO devices(id,name) VALUES (1,'Tablet')").execute(&fixture.db).await.unwrap();
    sqlx::query("INSERT INTO device_policy(device_id) VALUES(1)").execute(&fixture.db).await.unwrap();
    let applied = post("/apps/play/selection","app%3Aorg.khanacademy.android=Khan+Academy&device=managed%3A1").await;
    assert_eq!(applied.headers()[header::LOCATION], "/devices/1");
    assert_eq!(post("/apps/saved/remove","package_name=org.khanacademy.android").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(count("SELECT count(*) FROM saved_play_apps").await.unwrap(), 0);
    assert_eq!(count("SELECT count(*) FROM device_tracked_apps WHERE device_id=1").await.unwrap(), 1);
    let approval = "package_name=org.example.paint&device_id=1&name=Paint";
    assert_eq!(post("/apps/play/approve", approval).await.status(), StatusCode::CONFLICT);
    sqlx::query("UPDATE devices SET enrolled_at=datetime('now') WHERE id=1")
        .execute(&fixture.db).await.unwrap();
    sqlx::query("UPDATE device_policy SET google_play_compatibility=1 WHERE device_id=1")
        .execute(&fixture.db).await.unwrap();
    assert_eq!(post("/apps/play/approve", "package_name=com.android.vending&device_id=1&name=Store").await.status(), StatusCode::BAD_REQUEST);
    for _ in 0..2 {
        let response = post("/apps/play/approve", approval).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(response.headers()[header::LOCATION], "https://play.google.com/store/apps/details?id=org.example.paint");
    }
    assert_eq!(count("SELECT count(*) FROM app_requests WHERE device_id=1 AND package_name='org.example.paint'
        AND status='approved' AND installation_state='awaiting_google_play'").await.unwrap(), 1);
    assert_eq!(count("SELECT count(*) FROM tracked_apps t JOIN device_installation_sources o ON t.id=o.tracked_app_id
        WHERE t.package_name='org.example.paint' AND o.device_id=1 AND o.installation_source='google_play'
        AND NOT t.family_catalog AND NOT t.self_selection_enabled AND t.latest_release_id IS NULL").await.unwrap(), 1);

    // Relist, then exercise the launcher's real catalog and request handlers.
    use axum::{Extension, Json, extract::{Query, State}};
    let device = || async {
        Extension(security::AuthedDevice(sqlx::query_as("SELECT * FROM devices WHERE id=1")
            .fetch_one(&fixture.db).await.unwrap()))
    };
    assert_eq!(post("/apps/play/list","package_name=org.example.art&name=Art").await.status(), StatusCode::SEE_OTHER);
    let response = handlers::discover::search(State(fixture.state.clone()), device().await,
        Query(serde_json::from_value(serde_json::json!({"q":"org.example.art"})).unwrap())).await;
    assert_eq!(to_bytes(response.into_body(),8192).await.unwrap(),"[]");
    let request = serde_json::from_value(serde_json::json!({"package_name":"org.example.art"})).unwrap();
    assert_eq!(handlers::discover::select(State(fixture.state.clone()), device().await, Json(request)).await.status(),StatusCode::FORBIDDEN);
    assert_eq!(count("SELECT count(*) FROM app_requests WHERE package_name='org.example.art'").await.unwrap(),0);
    // Listing a Play title is not an install. The child chooses it, then the
    // parent has exactly one Google handoff, even across retries.
    let play = "package_name=org.example.race&name=Race&listing_source=google_play";
    assert_eq!(post("/apps/play/list",play).await.status(), StatusCode::SEE_OTHER);
    assert_eq!(post("/apps/play/list","package_name=org.example.race&name=Race").await.status(), StatusCode::SEE_OTHER);
    assert_eq!(count("SELECT count(*) FROM tracked_apps WHERE package_name='org.example.race'
        AND installation_source='google_play' AND latest_release_id IS NULL AND pending_release_tag IS NULL").await.unwrap(),1);
    assert_eq!(count("SELECT count(*) FROM app_requests WHERE package_name='org.example.race'").await.unwrap(),0);
    sqlx::query("INSERT INTO devices(id,name,enrolled_at) VALUES(99,'New tablet',CURRENT_TIMESTAMP)")
        .execute(&fixture.db).await.unwrap();
    sqlx::query("INSERT INTO device_policy(device_id,policy_state,google_play_compatibility) VALUES(99,'active',1)")
        .execute(&fixture.db).await.unwrap();
    assert_eq!(count("SELECT count(*) FROM device_catalog_installs WHERE package_name='org.example.race'
        AND device_id IN (1,99) AND delivery='google_play'").await.unwrap(),2);
    assert_eq!(count("SELECT count(*) FROM device_tracked_apps WHERE device_id=99").await.unwrap(),0);
    let catalog = || async {
        let response = handlers::discover::search(State(fixture.state.clone()), device().await,
            Query(serde_json::from_value(serde_json::json!({"q":"org.example.race"})).unwrap())).await;
        serde_json::from_slice::<serde_json::Value>(&to_bytes(response.into_body(),8192).await.unwrap()).unwrap()
    };
    let tap = || async {
        let request = serde_json::from_value(serde_json::json!({"package_name":"org.example.race"})).unwrap();
        handlers::discover::select(State(fixture.state.clone()),device().await,Json(request)).await.status()
    };
    assert_eq!(catalog().await[0]["action"],"install");
    sqlx::query("UPDATE device_policy SET google_play_compatibility=0 WHERE device_id=1").execute(&fixture.db).await.unwrap();
    assert_eq!(tap().await,StatusCode::FORBIDDEN);
    sqlx::query("UPDATE device_policy SET google_play_compatibility=1 WHERE device_id=1").execute(&fixture.db).await.unwrap();
    assert_eq!(tap().await,StatusCode::NO_CONTENT);
    assert_eq!(tap().await,StatusCode::NO_CONTENT);
    assert_eq!(catalog().await[0]["action"],"installing");
    let id = count("SELECT id FROM app_requests WHERE package_name='org.example.race' AND status='approved'
        AND installation_state='awaiting_google_play' AND installation_source='google_play'").await.unwrap();
    assert_eq!(count("SELECT count(*) FROM parent_notification_events n JOIN parent_events e ON e.id=n.id
        WHERE json_extract(e.payload_json,'$.package_name')='org.example.race'").await.unwrap(),1);
    assert_eq!(post(&format!("/apps/requests/{id}/install"),"").await.headers()[header::LOCATION],
        "https://play.google.com/store/apps/details?id=org.example.race");
    let inbox = get("/inbox").await;
    let body = to_bytes(inbox.into_body(), 200_000).await.unwrap();
    assert!(std::str::from_utf8(&body).unwrap().contains(&format!("/apps/requests/{id}/install")));
    let event_id = count("SELECT id FROM parent_events WHERE event_type='app_request_decided'
        AND json_extract(payload_json,'$.package_name')='org.example.race'").await.unwrap();
    let path = format!("/inbox/{event_id}");
    let detail = get(&path).await;
    assert_eq!(detail.status(), StatusCode::OK);
    let body = to_bytes(detail.into_body(), 200_000).await.unwrap();
    let html = std::str::from_utf8(&body).unwrap();
    assert!(html.contains(&format!("/apps/requests/{id}/install")) && !html.contains("org.example.paint"));
    assert_eq!(count("SELECT count(*) FROM parent_events WHERE read_at IS NOT NULL").await.unwrap(),0);
    let installed: Vec<crate::models::InstalledApp> = serde_json::from_value(serde_json::json!([
        {"package_name":"org.example.race","label":"Race","installer_package":"com.android.vending"}
    ])).unwrap();
    handlers::app_requests::reconcile_install_inventory(&fixture.state,1,&installed).await.unwrap();
    let body = to_bytes(get(&path).await.into_body(),200_000).await.unwrap();
    assert!(!std::str::from_utf8(&body).unwrap().contains(&format!("/apps/requests/{id}/install")));
    assert_eq!(count("SELECT count(*) FROM actionable_app_requests a JOIN app_requests r ON a.id=r.id
        WHERE r.package_name='org.example.race'").await.unwrap(),0);
    assert_eq!(count("SELECT count(*) FROM app_requests WHERE package_name='org.example.race' AND installation_state='installed'").await.unwrap(),1);
    use axum::response::IntoResponse;
    let present = serde_json::json!([{"package_name":"org.example.race","label":"Race","installer_package":"com.android.vending"}]);
    let send_report = |apps| {
        let state = fixture.state.clone();
        async move {
            let report = serde_json::from_value(serde_json::json!({
                "lock_reason":"NONE", "kiosk_engaged":true, "installed_apps":apps
            })).unwrap();
            let response = handlers::device_api::status(State(state),device().await,Json(report)).await;
            assert!(response.into_response().status().is_success());
        }
    };
    let remove = |only| {
        let state = fixture.state.clone();
        async move {
            let changes = serde_json::from_value(serde_json::json!([{
                "package_name":"org.example.race","checked":false,"uninstall_only":only
            }])).unwrap();
            handlers::devices::apply_apps(State(state),axum::extract::Path(1),Json(changes)).await.status()
        }
    };
    send_report(present.clone()).await;
    assert_eq!(remove(true).await, StatusCode::NO_CONTENT);
    assert_eq!(count("SELECT count(*) FROM device_catalog_blocks WHERE package_name='org.example.race'").await.unwrap(),0);
    assert_eq!(count("SELECT count(*) FROM device_tracked_apps a JOIN tracked_apps t ON t.id=a.tracked_app_id WHERE package_name='org.example.race'").await.unwrap(),0);
    assert_eq!(count("SELECT count(*) FROM device_policy p,json_each(p.allowlist_json) j WHERE p.device_id=1 AND j.value='org.example.race'").await.unwrap(),1);
    send_report(present.clone()).await;
    assert_eq!(tap().await,StatusCode::FORBIDDEN);
    send_report(serde_json::json!([])).await;
    assert_eq!(catalog().await[0]["action"],"install");
    assert_eq!(tap().await,StatusCode::NO_CONTENT);
    assert!(count("SELECT id FROM app_requests WHERE package_name='org.example.race'").await.unwrap()>id);
    send_report(present).await;
    assert_eq!(remove(false).await,StatusCode::NO_CONTENT);
    assert_eq!(remove(true).await,StatusCode::CONFLICT);
    send_report(serde_json::json!([])).await;
    assert_eq!(tap().await,StatusCode::FORBIDDEN);
    fixture.close().await;
}

async fn release(fixture: &Fixture, name: &str, version: i64) -> releases::ReleaseManifest {
    let path = fixture.root.join(format!("{name}-{version}.apk"));
    tokio::fs::copy(APK_FIXTURE, &path).await.unwrap();
    let (_, mut manifest) = releases::verify_and_manifest(path.to_str().unwrap(), &[])
        .await
        .unwrap();
    manifest.version_code = version;
    manifest.release_id = format!("fixture-{}-{version}", name.replace(' ', "-"));
    let app_id: i64 = sqlx::query_scalar(
        "INSERT INTO tracked_apps(name, package_name, github_repo, source_type, enabled) \
         VALUES (?, ?, 'fixture/fixture', 'manual', 1) RETURNING id",
    )
    .bind(name)
    .bind(&manifest.package_name)
    .fetch_one(&fixture.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tracked_app_releases(release_id, tracked_app_id, package_name, version_code, \
         version_name, signer_sha256, min_sdk, native_abis_json, files_json, source_type, source_tag) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'manual', ?)",
    )
    .bind(&manifest.release_id)
    .bind(app_id)
    .bind(&manifest.package_name)
    .bind(manifest.version_code)
    .bind(&manifest.version_name)
    .bind(&manifest.signer_sha256)
    .bind(manifest.min_sdk)
    .bind(serde_json::to_string(&manifest.native_abis).unwrap())
    .bind(serde_json::to_string(&manifest.files).unwrap())
    .bind(format!("fixture-{version}"))
    .execute(&fixture.db)
    .await
    .unwrap();
    sqlx::query("UPDATE tracked_apps SET latest_release_id=? WHERE id=?")
        .bind(&manifest.release_id)
        .bind(app_id)
        .execute(&fixture.db)
        .await
        .unwrap();
    manifest
}

#[tokio::test]
async fn removing_catalog_app_clears_releases_and_delivery_only_after_commit() {
    let fixture = Fixture::new().await;
    let db = &fixture.db;
    let app = router(fixture.state.clone());
    let session = login(app.clone(), db).await;
    let id = 1_000_000_000 + i64::from(std::process::id());
    let path = format!("/apps/tracked/{id}/delete");
    let remove = || {
        let mut req = request("POST", &path, Body::empty());
        req.headers_mut().insert(header::COOKIE, session.parse().unwrap());
        req.headers_mut().insert(header::ORIGIN, ORIGIN.parse().unwrap());
        send(app.clone(), req)
    };
    let cache = PathBuf::from(format!("data/tracked_apps/{id}"));
    tokio::fs::create_dir_all(cache.parent().unwrap()).await.unwrap();
    tokio::fs::create_dir(&cache).await.unwrap();
    let apk = cache.join("paint.apk");
    tokio::fs::write(&apk,b"test bytes").await.unwrap();
    sqlx::query("INSERT INTO tracked_apps(id,name,package_name,github_repo,latest_release_file_path)
        VALUES(?,'Paint','org.example.paint','',?)")
        .bind(id).bind(apk.to_str().unwrap()).execute(db).await.unwrap();
    for release in ["old","published","pending"] {
        sqlx::query("INSERT INTO tracked_app_releases(release_id,tracked_app_id,package_name,version_code,
            signer_sha256,native_abis_json,files_json,source_type,source_tag)
            VALUES(?,?,'org.example.paint',1,'cert','[]','[]','manual','test')")
            .bind(release).bind(id).execute(db).await.unwrap();
    }
    sqlx::query("UPDATE tracked_apps SET latest_release_id='published',pending_release_id='pending' WHERE id=?")
        .bind(id).execute(db).await.unwrap();
    sqlx::query("INSERT INTO devices(id,name) VALUES(1,'Tablet')").execute(db).await.unwrap();
    sqlx::query(r#"INSERT INTO device_policy(device_id,allowlist_json) VALUES(1,'["org.example.paint"]')"#)
        .execute(db).await.unwrap();
    sqlx::query("INSERT INTO device_tracked_apps(device_id,tracked_app_id) VALUES(1,?)")
        .bind(id).execute(db).await.unwrap();
    sqlx::query("INSERT INTO store_devices(id,name) VALUES(1,'Store')").execute(db).await.unwrap();
    sqlx::query("INSERT INTO store_device_apps(device_id,tracked_app_id) VALUES(1,?)")
        .bind(id).execute(db).await.unwrap();
    sqlx::query("UPDATE store_settings SET bootstrap_release_id='published'").execute(db).await.unwrap();
    assert_eq!(remove().await.status(), StatusCode::CONFLICT);
    sqlx::query("UPDATE store_settings SET bootstrap_release_id=NULL").execute(db).await.unwrap();
    sqlx::query("CREATE TRIGGER reject_delete BEFORE DELETE ON tracked_apps BEGIN SELECT RAISE(ABORT,'test'); END")
        .execute(db).await.unwrap();
    assert_eq!(remove().await.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(tokio::fs::read(&apk).await.unwrap(),b"test bytes");
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM tracked_app_releases").fetch_one(db).await.unwrap(),3);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM store_device_apps").fetch_one(db).await.unwrap(),1);
    sqlx::query("DROP TRIGGER reject_delete").execute(db).await.unwrap();
    assert_eq!(remove().await.status(),StatusCode::SEE_OTHER);
    assert!(!cache.exists());
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM tracked_apps WHERE id=?").bind(id).fetch_one(db).await.unwrap(),0);
    for table in ["tracked_app_releases","store_device_apps","device_tracked_apps","device_pending_uninstalls"] {
        assert_eq!(sqlx::query_scalar::<_,i64>(&format!("SELECT count(*) FROM {table}")).fetch_one(db).await.unwrap(),0);
    }
    assert_eq!(sqlx::query_scalar::<_,String>("SELECT allowlist_json FROM device_policy WHERE device_id=1")
        .fetch_one(db).await.unwrap(),r#"["org.example.paint"]"#);
    fixture.close().await;
}

#[tokio::test]
async fn store_router_preserves_grants_assignments_and_immutable_assets() {
    assert!(
        std::path::Path::new(APK_FIXTURE).exists(),
        "build the local Store debug APK first"
    );
    let fixture = Fixture::new().await;
    let app = router(fixture.state.clone());
    let bootstrap = release(&fixture, "Store", 1).await;
    unsafe {
        std::env::set_var("STORE_ANDROID_PACKAGE", &bootstrap.package_name);
        std::env::set_var("STORE_ANDROID_SIGNER_SHA256", &bootstrap.signer_sha256);
    }
    sqlx::query("UPDATE store_settings SET bootstrap_release_id=? WHERE id=1")
        .bind(&bootstrap.release_id)
        .execute(&fixture.db)
        .await
        .unwrap();

    let admin_cookie = login(app.clone(), &fixture.db).await;
    let mut create = request("POST", "/store/devices", "name=Living+room+TV");
    create
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    create
        .headers_mut()
        .insert(header::COOKIE, admin_cookie.parse().unwrap());
    create.headers_mut().insert(
        header::CONTENT_TYPE,
        "application/x-www-form-urlencoded".parse().unwrap(),
    );
    assert_eq!(send(app.clone(), create).await.status(), StatusCode::OK);

    let device_id: i64 =
        sqlx::query_scalar("SELECT id FROM store_devices WHERE name='Living room TV'")
            .fetch_one(&fixture.db)
            .await
            .unwrap();
    let grant = "a".repeat(64);
    sqlx::query(
        "INSERT INTO store_grants(device_id, grant_hash, short_code_hash, expires_at) \
         VALUES (?, ?, ?, datetime('now', '+15 minutes'))",
    )
    .bind(device_id)
    .bind(security::hash_token(&grant))
    .bind(security::hash_token("12345678"))
    .execute(&fixture.db)
    .await
    .unwrap();

    let landing = send(app.clone(), request("GET", "/store/setup", Body::empty())).await;
    assert_eq!(landing.status(), StatusCode::OK);
    assert_eq!(landing.headers()[header::CACHE_CONTROL], "no-store");
    for _ in 0..2 {
        let mut info = request(
            "POST",
            "/api/store/setup",
            format!(r#"{{"grant":"{grant}"}}"#),
        );
        info.headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(send(app.clone(), info).await.status(), StatusCode::OK);
        let mut bootstrap_get = request(
            "POST",
            "/store/bootstrap",
            format!(r#"{{"grant":"{grant}"}}"#),
        );
        bootstrap_get
            .headers_mut()
            .insert(header::ORIGIN, ORIGIN.parse().unwrap());
        bootstrap_get
            .headers_mut()
            .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert_eq!(
            send(app.clone(), bootstrap_get).await.status(),
            StatusCode::OK
        );
    }
    unsafe {
        std::env::set_var("STORE_ANDROID_SIGNER_SHA256", "00".repeat(32));
    }
    let mut wrong_bootstrap = request(
        "POST",
        "/store/bootstrap",
        format!(r#"{{"grant":"{grant}"}}"#),
    );
    wrong_bootstrap
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    wrong_bootstrap
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    assert_eq!(
        send(app.clone(), wrong_bootstrap).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    unsafe {
        std::env::set_var("STORE_ANDROID_SIGNER_SHA256", &bootstrap.signer_sha256);
    }

    // A fresh device has no assignments, and an unknown bearer is rejected.
    let mut first = request(
        "POST",
        "/api/store/register",
        format!(r#"{{"grant":"{grant}"}}"#),
    );
    first
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    let registered = send(app.clone(), first).await;
    assert_eq!(registered.status(), StatusCode::OK);
    let body = to_bytes(registered.into_body(), 16_384).await.unwrap();
    let token = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["device_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut catalog = request("GET", "/api/store/catalog", Body::empty());
    catalog.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(send(app.clone(), catalog).await.status(), StatusCode::OK);
    let mut replay = request(
        "POST",
        "/api/store/register",
        format!(r#"{{"grant":"{grant}"}}"#),
    );
    replay
        .headers_mut()
        .insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    assert_eq!(
        send(app.clone(), replay).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let mut wrong_family = request("GET", "/api/devices/policy", Body::empty());
    wrong_family.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(
        send(app.clone(), wrong_family).await.status(),
        StatusCode::UNAUTHORIZED
    );

    let catalog_app = release(&fixture, "Assigned app", 2).await;
    let app_id: i64 = sqlx::query_scalar("SELECT id FROM tracked_apps WHERE name='Assigned app'")
        .fetch_one(&fixture.db)
        .await
        .unwrap();
    let mut assign = request(
        "POST",
        format!("/store/devices/{device_id}/apps"),
        format!("app_id={app_id}"),
    );
    assign
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    assign
        .headers_mut()
        .insert(header::COOKIE, admin_cookie.parse().unwrap());
    assert_eq!(
        send(app.clone(), assign).await.status(),
        StatusCode::SEE_OTHER
    );
    let mut catalog = request("GET", "/api/store/catalog", Body::empty());
    catalog.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let catalog = send(app.clone(), catalog).await;
    let catalog_body = to_bytes(catalog.into_body(), 16_384).await.unwrap();
    assert!(String::from_utf8_lossy(&catalog_body).contains(&catalog_app.release_id));
    let mut download = request(
        "GET",
        format!("/api/store/releases/{}/files/0", catalog_app.release_id),
        Body::empty(),
    );
    download.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(send(app.clone(), download).await.status(), StatusCode::OK);

    // Updating latest release does not change access to the assigned immutable old release.
    let old_release = catalog_app.release_id.clone();
    let newer = release(&fixture, "Assigned app newer", 3).await;
    sqlx::query("UPDATE tracked_app_releases SET tracked_app_id=? WHERE release_id=?")
        .bind(app_id)
        .bind(&newer.release_id)
        .execute(&fixture.db)
        .await
        .unwrap();
    sqlx::query("UPDATE tracked_apps SET latest_release_id=? WHERE id=?")
        .bind(&newer.release_id)
        .bind(app_id)
        .execute(&fixture.db)
        .await
        .unwrap();
    let mut old_download = request(
        "GET",
        format!("/api/store/releases/{old_release}/files/0"),
        Body::empty(),
    );
    old_download.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(
        send(app.clone(), old_download).await.status(),
        StatusCode::OK
    );

    let mut revoke_assignment = request("POST", format!("/store/devices/{device_id}/apps"), "");
    revoke_assignment
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    revoke_assignment
        .headers_mut()
        .insert(header::COOKIE, admin_cookie.parse().unwrap());
    assert_eq!(
        send(app.clone(), revoke_assignment).await.status(),
        StatusCode::SEE_OTHER
    );
    let mut denied = request(
        "GET",
        format!("/api/store/releases/{old_release}/files/0"),
        Body::empty(),
    );
    denied.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(
        send(app.clone(), denied).await.status(),
        StatusCode::NOT_FOUND
    );

    let mut revoke = request(
        "POST",
        format!("/store/devices/{device_id}/revoke"),
        Body::empty(),
    );
    revoke
        .headers_mut()
        .insert(header::ORIGIN, ORIGIN.parse().unwrap());
    revoke
        .headers_mut()
        .insert(header::COOKIE, admin_cookie.parse().unwrap());
    assert_eq!(send(app, revoke).await.status(), StatusCode::SEE_OTHER);
    let mut revoked = request("GET", "/api/store/catalog", Body::empty());
    revoked.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(
        send(router(fixture.state.clone()), revoked).await.status(),
        StatusCode::UNAUTHORIZED
    );
    fixture.close().await;
}
