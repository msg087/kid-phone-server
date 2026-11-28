//! Parent review of app requests sent by phones.
//!
//! The device-facing endpoint which creates `app_requests` is intentionally
//! elsewhere.  This module only handles the parent-facing inbox and makes a
//! decision atomically, so a double-click or retried POST cannot assign an
//! app twice or turn a later decision into a different one.

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect};
use axum::{Extension, Form};
use serde::Deserialize;

use crate::AppState;
use crate::security::CurrentAdmin;

#[derive(sqlx::FromRow)]
struct AppRequestRow {
    id: i64,
    device_name: String,
    package_name: String,
    title: String,
    developer: String,
}

#[derive(Template)]
#[template(path = "app_requests.html")]
struct AppRequestsTemplate {
    title: String,
    requests: Vec<AppRequestRow>,
}

/// The parent inbox. Only pending requests are actionable; completed requests
/// are deliberately kept out of the UI rather than inviting a second decision.
pub async fn inbox(State(state): State<AppState>) -> axum::response::Response {
    let requests = match sqlx::query_as::<_, AppRequestRow>(
        "SELECT r.id, d.name AS device_name, r.package_name, r.title, r.developer \
         FROM app_requests r JOIN devices d ON d.id = r.device_id \
         WHERE r.status = 'pending' ORDER BY r.id",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(requests) => requests,
        Err(error) => {
            tracing::error!("loading app request inbox: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load app requests.",
            )
                .into_response();
        }
    };

    Html(
        AppRequestsTemplate {
            title: "App requests".to_string(),
            requests,
        }
        .render()
        .unwrap(),
    )
    .into_response()
}

#[derive(Deserialize)]
pub struct DecideForm {
    decision: String,
}

enum Decision {
    ApproveForPhone,
    ApproveForFamily,
    Deny,
}

impl Decision {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "approve" => Some(Self::ApproveForPhone),
            "family" => Some(Self::ApproveForFamily),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(sqlx::FromRow)]
struct PendingRequest {
    device_id: i64,
    package_name: String,
    title: String,
}

#[derive(sqlx::FromRow)]
struct MatchingApp {
    id: i64,
    package_name: String,
    is_launcher: bool,
    enabled: bool,
    family_catalog: bool,
}

fn approval_conflict(app: &MatchingApp) -> Option<&'static str> {
    if app.is_launcher || app.package_name == "com.kidslauncher.mdm" {
        Some("The system launcher cannot be approved through an app request.")
    } else if !app.enabled {
        Some("This app is disabled in the catalog and cannot be approved.")
    } else {
        None
    }
}

/// Decides one pending request. The immediate transaction and final conditional
/// status update make a retried decision idempotent without partially assigning
/// an app.
pub async fn decide(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Extension(_admin): Extension<CurrentAdmin>,
    Form(form): Form<DecideForm>,
) -> axum::response::Response {
    let Some(decision) = Decision::parse(&form.decision) else {
        return (StatusCode::BAD_REQUEST, "Unknown app request decision.").into_response();
    };

    // SQLite's deferred transactions can both read "no tracked app" before
    // either writes it. Taking the write lock up front serializes approvals
    // for the same package as well as retried clicks.
    let Ok(mut tx) = state.db.begin_with("BEGIN IMMEDIATE").await else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not start the app request decision.",
        )
            .into_response();
    };
    let request = match sqlx::query_as::<_, PendingRequest>(
        "SELECT device_id, package_name, title FROM app_requests WHERE id = ? AND status = 'pending'",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(request)) => request,
        // A retry after a completed decision is intentionally a no-op.
        Ok(None) => return Redirect::to("/apps/requests").into_response(),
        Err(error) => {
            tracing::error!("loading app request {id}: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Could not load the app request.",
            )
                .into_response();
        }
    };

    let mut should_nudge = false;
    let mut start_check = None;
    if !matches!(decision, Decision::Deny) {
        let family_catalog = matches!(decision, Decision::ApproveForFamily);
        let existing = match sqlx::query_as::<_, MatchingApp>(
            "SELECT id, package_name, is_launcher, enabled, family_catalog FROM tracked_apps \
             WHERE package_name = ? ORDER BY is_launcher DESC, id LIMIT 1",
        )
        .bind(&request.package_name)
        .fetch_optional(&mut *tx)
        .await
        {
            Ok(value) => value,
            Err(error) => {
                tracing::error!("finding catalog app for request {id}: {error}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not find the requested app.",
                )
                    .into_response();
            }
        };

        let app = if let Some(app) = existing {
            if let Some(message) = approval_conflict(&app) {
                // No status or assignment write has happened yet, so this
                // remains pending for a parent to resolve.
                return (StatusCode::CONFLICT, message).into_response();
            }
            // A parent explicitly adding a formerly private app makes it part
            // of the family catalog. Never change `enabled`: a disabled app is
            // an intentional parent safety choice.
            if family_catalog
                && !app.family_catalog
                && sqlx::query("UPDATE tracked_apps SET family_catalog = 1 WHERE id = ?")
                    .bind(app.id)
                    .execute(&mut *tx)
                    .await
                    .is_err()
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not add the app to the family catalog.",
                )
                    .into_response();
            }
            app
        } else {
            let name = if request.title.trim().is_empty() {
                request.package_name.clone()
            } else {
                request.title.trim().to_string()
            };
            let Ok(app) = sqlx::query_as::<_, MatchingApp>(
                "INSERT INTO tracked_apps \
                 (name, package_name, source_type, github_repo, hold_days, family_catalog) \
                 VALUES (?, ?, 'play', '', 0, ?) \
                 RETURNING id, package_name, is_launcher, enabled, family_catalog",
            )
            .bind(name)
            .bind(&request.package_name)
            .bind(family_catalog)
            .fetch_one(&mut *tx)
            .await
            else {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not create the requested app.",
                )
                    .into_response();
            };
            start_check = Some(app.id);
            app
        };

        // Launcher rows are hidden/system-managed and are already delivered to
        // every device. Do not create a selectable assignment or alter their
        // allowlist visibility.
        if !app.is_launcher {
            // A request never lets a child undo a parent block. An explicit
            // parent approval does, and also cancels the matching uninstall
            // which the block may have queued. Keep these beside assignment
            // in the transaction so a retry cannot leave a half-approved app.
            if sqlx::query(
                "DELETE FROM device_catalog_blocks WHERE device_id = ? AND package_name = ?",
            )
            .bind(request.device_id)
            .bind(&app.package_name)
            .execute(&mut *tx)
            .await
            .is_err()
                || sqlx::query(
                    "DELETE FROM device_pending_uninstalls WHERE device_id = ? AND package_name = ?",
                )
                .bind(request.device_id)
                .bind(&app.package_name)
                .execute(&mut *tx)
                .await
                .is_err()
                || crate::handlers::devices::assign_tracked_app(
                    &mut *tx,
                    request.device_id,
                    app.id,
                    &app.package_name,
                )
                .await
                .is_err()
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "Could not approve the app for this phone.",
                )
                    .into_response();
            }
            should_nudge = true;
        }
    }

    let status = if matches!(decision, Decision::Deny) {
        "denied"
    } else {
        "approved"
    };
    let Ok(result) =
        sqlx::query("UPDATE app_requests SET status = ? WHERE id = ? AND status = 'pending'")
            .bind(status)
            .bind(id)
            .execute(&mut *tx)
            .await
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the app request decision.",
        )
            .into_response();
    };
    if result.rows_affected() != 1 {
        return Redirect::to("/apps/requests").into_response();
    }

    if tx.commit().await.is_err() {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Could not save the app request decision.",
        )
            .into_response();
    }
    if should_nudge {
        let _ = state.command_notify.send(request.device_id);
    }
    if let Some(app_id) = start_check {
        crate::handlers::tracked_apps::start_check(&state, app_id);
    }
    Redirect::to("/apps/requests").into_response()
}

#[cfg(test)]
mod tests {
    use super::{Decision, MatchingApp, approval_conflict};

    #[test]
    fn only_known_decisions_are_accepted() {
        assert!(matches!(
            Decision::parse("approve"),
            Some(Decision::ApproveForPhone)
        ));
        assert!(matches!(
            Decision::parse("family"),
            Some(Decision::ApproveForFamily)
        ));
        assert!(matches!(Decision::parse("deny"), Some(Decision::Deny)));
        assert!(Decision::parse("approved").is_none());
    }

    #[test]
    fn disabled_and_launcher_catalog_entries_refuse_approval() {
        let private_app = MatchingApp {
            id: 1,
            package_name: "example.private".to_string(),
            is_launcher: false,
            enabled: true,
            family_catalog: false,
        };
        assert!(approval_conflict(&private_app).is_none());

        let disabled = MatchingApp {
            enabled: false,
            ..private_app
        };
        assert_eq!(
            approval_conflict(&disabled),
            Some("This app is disabled in the catalog and cannot be approved.")
        );

        let launcher = MatchingApp {
            is_launcher: true,
            enabled: true,
            ..disabled
        };
        assert_eq!(
            approval_conflict(&launcher),
            Some("The system launcher cannot be approved through an app request.")
        );
    }
}
