use crate::{AppState, models::InstalledApp};
use askama::Template;
use axum::{
    Form,
    extract::{Path, State},
    http::StatusCode,
    response::{Html, Redirect},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize)]
pub struct Counter {
    name: String,
    up: i64,
    down: i64,
}
#[derive(Deserialize, Serialize)]
pub struct Usage {
    state: String,
    enforcement: String,
    boot_up: i64,
    boot_down: i64,
    apps: Vec<Counter>,
}
impl Usage {
    pub fn valid(&self) -> bool {
        self.state.len() <= 150
            && self.enforcement.len() <= 300
            && self.boot_up >= -1
            && self.boot_down >= -1
            && self.apps.len() <= 2048
            && self
                .apps
                .iter()
                .all(|r| r.name.len() <= 1024 && r.up >= 0 && r.down >= 0)
    }
}
fn mb(bytes: &i64) -> String {
    let bytes = *bytes;
    if bytes < 0 {
        "Unavailable".into()
    } else {
        format!("{:.2} MB", bytes as f64 / 1_000_000.)
    }
}
#[derive(Template)]
#[template(path = "network.html")]
struct Page {
    title: String,
    id: i64,
    settings: Vec<(String, String, i64)>,
    usage: Option<Usage>,
    received: String,
}
async fn inventory(state: &AppState, id: i64) -> Result<Vec<InstalledApp>, StatusCode> {
    super::permissions::installed_inventory(state, id)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
pub async fn page(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> Result<Html<String>, StatusCode> {
    let name: String = sqlx::query_scalar("SELECT name FROM devices WHERE id=?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let mut rules: BTreeMap<String, i64> =
        sqlx::query_as("SELECT package_name,minutes FROM device_network_rules WHERE device_id=?")
            .bind(id)
            .fetch_all(&state.db)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .into_iter()
            .collect();
    let mut settings = Vec::new();
    for a in inventory(&state, id)
        .await?
        .into_iter()
        .filter(|a| a.installed)
    {
        let n = rules.remove(&a.package_name).unwrap_or(-1);
        settings.push((a.package_name, a.label, n));
    }
    settings.extend(rules.into_iter().map(|(pkg, n)| (pkg.clone(), pkg, n)));
    settings.sort_by_key(|a| a.1.to_lowercase());
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT received_at,report FROM device_network_reports WHERE device_id=?")
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (received, usage) = match row {
        Some((at, json)) => (
            at,
            Some(serde_json::from_str(&json).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?),
        ),
        None => (String::new(), None),
    };
    Page {
        title: format!("{name} · Network"),
        id,
        settings,
        usage,
        received,
    }
    .render()
    .map(Html)
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}
#[derive(Deserialize)]
pub struct Rule {
    package: String,
    mode: String,
    minutes: i64,
}
pub async fn save(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(rule): Form<Rule>,
) -> Result<Redirect, StatusCode> {
    let minutes = match rule.mode.as_str() {
        "allow" => -1,
        "block" => 0,
        "timed" if (1..=1440).contains(&rule.minutes) => rule.minutes,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let installed: Vec<String> = inventory(&state, id)
        .await?
        .into_iter()
        .filter(|a| a.installed)
        .map(|a| a.package_name)
        .collect();
    let packages = if rule.package == "*" {
        installed
    } else if crate::play::parse_package(&rule.package).as_deref() == Some(&rule.package)
        && (minutes < 0 || installed.contains(&rule.package))
    {
        vec![rule.package]
    } else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let err = |_| StatusCode::INTERNAL_SERVER_ERROR;
    let mut tx = state.db.begin_with("BEGIN IMMEDIATE").await.map_err(err)?;
    for package in packages {
        if minutes < 0 {
            sqlx::query("DELETE FROM device_network_rules WHERE device_id=? AND package_name=?")
                .bind(id)
                .bind(package)
                .execute(&mut *tx)
                .await
                .map_err(err)?;
        } else {
            sqlx::query("INSERT INTO device_network_rules(device_id,package_name,minutes) VALUES(?,?,?) ON CONFLICT(device_id,package_name) DO UPDATE SET minutes=excluded.minutes").bind(id).bind(package).bind(minutes).execute(&mut *tx).await.map_err(err)?;
        }
    }
    if sqlx::query("UPDATE device_policy SET policy_revision=policy_revision+1,updated_at=CURRENT_TIMESTAMP WHERE device_id=?").bind(id).execute(&mut *tx).await.map_err(err)?.rows_affected()!=1{return Err(StatusCode::NOT_FOUND);}
    tx.commit().await.map_err(err)?;
    let _ = state.command_notify.send(id);
    Ok(Redirect::to(&format!("/devices/{id}/network")))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bulk_and_individual_network_rules_are_device_scoped() {
        let db = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
        sqlx::migrate!("./migrations").run(&db).await.unwrap();
        sqlx::query("INSERT INTO devices(id,name) VALUES(1,'First'),(2,'Second')")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_policy(device_id) VALUES(1),(2)")
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO device_status(device_id,lock_reason,kiosk_engaged,installed_apps_json) VALUES(1,'NONE',0,?)")
            .bind(r#"[{"package_name":"com.test.one","label":"One"},{"package_name":"com.test.two","label":"Two"}]"#)
            .execute(&db).await.unwrap();
        let state = AppState {
            db: db.clone(),
            trusted_proxies: vec![],
            canonical_origin: "https://example.test".into(),
            shutdown: tokio::sync::watch::channel(false).0,
            command_notify: tokio::sync::broadcast::channel(1).0,
            dns_compiled: crate::dns_engine::empty_compiled_blocklist(),
        };
        for (package, mode, minutes) in [
            ("*", "timed", 10),
            ("com.test.one", "block", 10),
            ("com.test.two", "allow", 10),
        ] {
            save(
                State(state.clone()),
                Path(1),
                Form(Rule {
                    package: package.into(),
                    mode: mode.into(),
                    minutes,
                }),
            )
            .await
            .unwrap();
        }
        let rows: Vec<(i64, String, i64)> =
            sqlx::query_as("SELECT device_id,package_name,minutes FROM device_network_rules")
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(rows, vec![(1, "com.test.one".into(), 0)]);
        assert!(
            save(
                State(state),
                Path(2),
                Form(Rule {
                    package: "com.test.one".into(),
                    mode: "timed".into(),
                    minutes: 10
                })
            )
            .await
            .is_err()
        );
    }
}
