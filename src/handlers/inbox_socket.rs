use crate::{
    AppState,
    security::{CurrentAdmin, load_active_admin},
};
use axum::{
    Extension,
    extract::{
        State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use std::{sync::LazyLock, time::Duration};
use tokio::sync::watch;
use tower_sessions::Session;

// Only a wake-up hint; committed inbox rows are authoritative on every connection.
static EVENTS: LazyLock<watch::Sender<()>> = LazyLock::new(|| watch::channel(()).0);
pub fn committed() {
    EVENTS.send_replace(());
}

pub async fn connect(
    State(state): State<AppState>,
    Extension(CurrentAdmin(admin)): Extension<CurrentAdmin>,
    session: Session,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if headers.get("origin").and_then(|v| v.to_str().ok()) != Some(state.canonical_origin.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let previews = headers.get("x-parent-preview").is_some_and(|v| v == "1");
    ws.max_message_size(128)
        .max_frame_size(128)
        .on_upgrade(move |socket| listen(socket, state, session, admin.id, previews))
}
async fn listen(mut socket: WebSocket, state: AppState, session: Session, account: i64, previews: bool) {
    let mut events = EVENTS.subscribe();
    let Ok(latest) = sqlx::query_scalar::<_, i64>("SELECT coalesce(max(id),0) FROM parent_notification_events")
        .fetch_one(&state.db)
        .await
    else {
        return;
    };
    if socket
        .send(Message::Text(
            serde_json::json!({"account":account,"latest":latest})
                .to_string()
                .into(),
        ))
        .await
        .is_err()
    {
        return;
    }
    let Ok(Some(Ok(Message::Text(text)))) =
        tokio::time::timeout(Duration::from_secs(10), socket.recv()).await
    else {
        return;
    };
    let Ok(mut after) = text.parse::<i64>() else {
        return;
    };
    if !(0..=latest).contains(&after) {
        return;
    }
    let mut shutdown = state.shutdown.subscribe();
    loop {
        if session.load().await.is_err()
            || !load_active_admin(&state, &session)
                .await
                .is_some_and(|a| a.id == account && !a.must_change_password && a.totp_enabled)
        {
            return;
        }
        // Only short server-owned labels. Never forward device payloads, URLs or PIN details.
        let Ok(rows) = sqlx::query_as::<_, (i64,String,String,Option<String>)>(
            "SELECT e.id,e.event_type,substr(d.name,1,60),substr(r.title,1,80)
             FROM parent_notification_events n JOIN parent_events e ON e.id=n.id
             JOIN devices d ON d.id=e.device_id
             LEFT JOIN app_requests r ON e.source='server' AND r.device_id=e.device_id
                AND r.id=json_extract(e.payload_json,'$.request_id')
             WHERE e.id>? ORDER BY e.id LIMIT 64",
        )
        .bind(after)
        .fetch_all(&state.db)
        .await
        else {
            return;
        };
        let full = rows.len() == 64;
        for (id, kind, device, app) in rows {
            let message = if previews {
                serde_json::json!({"id":id,"kind":kind,"device":device,"app":app})
            } else {
                serde_json::json!({"id":id})
            };
            if !matches!(
                tokio::time::timeout(
                    Duration::from_secs(10),
                    socket.send(Message::Text(
                        message.to_string().into()
                    ))
                )
                .await,
                Ok(Ok(()))
            ) {
                return;
            }
            after = id;
        }
        if full {
            continue;
        }
        loop {
            tokio::select! {
                _=events.changed()=>break,
                _=shutdown.changed()=>return,
                msg=socket.recv()=> match msg {Some(Ok(Message::Ping(_)|Message::Pong(_)))=>{}, _=>return},
            }
        }
    }
}
