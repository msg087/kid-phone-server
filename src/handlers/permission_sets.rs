use std::collections::{BTreeMap, BTreeSet};

use askama::Template;
use axum::{Form, extract::{Path, State}, http::StatusCode, response::{Html, Redirect}};
use crate::{AppState, permission_labels::lookup, permissions::{RUNTIME_PERMISSIONS,is_valid_permission_name}};
use super::permissions::installed_inventory;

struct Set { slot:i64, name:String, allowed:BTreeSet<String> }
struct App { package:String, label:String, set:String }
#[derive(Template)]
#[template(path="permission_sets.html")]
struct Page { title:String, id:i64, enabled:bool, sets:Vec<Set>, permissions:Vec<(String,String)>, apps:Vec<App> }

async fn load_sets(state:&AppState,id:i64)->Result<Vec<Set>,sqlx::Error>{
    let rows:Vec<(i64,String,String)>=sqlx::query_as("SELECT slot,name,allowed FROM resolved_permission_sets WHERE device_id=? ORDER BY slot")
        .bind(id).fetch_all(&state.db).await?;
    rows.into_iter().map(|(slot,name,json)|Ok(Set{slot,name,allowed:serde_json::from_str(&json).map_err(|e|sqlx::Error::Decode(Box::new(e)))?})).collect()
}
fn internal(e:sqlx::Error)->StatusCode{ tracing::error!("permission sets: {e}"); StatusCode::INTERNAL_SERVER_ERROR }
fn vocabulary(inventory:&[crate::models::InstalledApp],sets:&[Set])->BTreeSet<String>{
    RUNTIME_PERMISSIONS.iter().map(|p|p.to_string())
        .chain(inventory.iter().flat_map(|app|app.runtime_permissions.iter().flatten().cloned()))
        .chain(sets.iter().flat_map(|set|set.allowed.iter().cloned()))
        .filter(|p|p!="*" && is_valid_permission_name(p)).collect()
}
pub async fn page(State(state):State<AppState>,Path(id):Path<i64>)->Result<Html<String>,StatusCode>{
    let (device,enabled):(String,bool)=sqlx::query_as("SELECT d.name,coalesce(p.permission_sets_enabled,0) FROM devices d LEFT JOIN device_policy p ON d.id=p.device_id WHERE d.id=?")
        .bind(id).fetch_optional(&state.db).await.map_err(internal)?.ok_or(StatusCode::NOT_FOUND)?;
    let sets=load_sets(&state,id).await.map_err(internal)?;
    let inventory=installed_inventory(&state,id).await.map_err(internal)?;
    let permissions=vocabulary(&inventory,&sets).into_iter().map(|p| {let label=lookup(&p).name; (p,label)}).collect();
    let mut assignments:BTreeMap<String,String>=sqlx::query_as("SELECT a.package_name,s.name FROM permission_set_assignments a JOIN resolved_permission_sets s USING(device_id,slot) WHERE a.device_id=?")
        .bind(id).fetch_all(&state.db).await.map_err(internal)?.into_iter().collect();
    let mut apps:Vec<_>=inventory.into_iter().filter(|a|a.installed).map(|a|App{
        set:assignments.remove(&a.package_name).unwrap_or_else(||"Deny all".into()),package:a.package_name,label:a.label
    }).collect();
    apps.extend(assignments.into_iter().map(|(package,set)| App{label:format!("{package} (not in current inventory)"),package,set}));
    apps.sort_by_key(|a|a.label.to_lowercase());
    Page{title:format!("Permissions · {device}"),id,enabled,sets,permissions,apps}.render().map(Html).map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)
}

pub async fn save(State(state):State<AppState>,Path(id):Path<i64>,Form(fields):Form<BTreeMap<String,String>>)->Result<Redirect,StatusCode>{
    let bad=StatusCode::BAD_REQUEST;
    let slot=||fields.get("slot").and_then(|s|s.parse::<i64>().ok()).filter(|s|(0..=4).contains(s)).ok_or(bad);
    let mut tx=state.db.begin_with("BEGIN IMMEDIATE").await.map_err(internal)?;
    match fields.get("action").map(String::as_str) {
        Some("enable"|"disable")=>{
            sqlx::query("UPDATE device_policy SET permission_sets_enabled=? WHERE device_id=?")
                .bind(fields["action"]=="enable").bind(id).execute(&mut *tx).await.map_err(internal)?;
        }
        Some("set")=>{
            let slot=slot()?; let name=fields.get("name").map(|s|s.trim()).unwrap_or("");
            if slot==0 || name.is_empty() || name.chars().count()>60 {return Err(bad)}
            let allowed:Vec<_>=fields.keys().filter_map(|k|k.strip_prefix("perm:")).collect();
            let inventory=installed_inventory(&state,id).await.map_err(internal)?;
            let valid=vocabulary(&inventory,&load_sets(&state,id).await.map_err(internal)?);
            if allowed.iter().any(|p|!valid.contains(*p)){return Err(bad)}
            sqlx::query("INSERT INTO device_permission_sets(device_id,slot,name,allowed) VALUES(?,?,?,?) ON CONFLICT(device_id,slot) DO UPDATE SET name=excluded.name,allowed=excluded.allowed")
                .bind(id).bind(slot).bind(name).bind(serde_json::json!(allowed).to_string()).execute(&mut *tx).await.map_err(internal)?;
        }
        Some("assign")=>{
            let slot=slot()?;
            let packages:Vec<_>=fields.keys().filter_map(|k|k.strip_prefix("app:")).collect();
            if packages.is_empty() || packages.len()>2048{return Err(bad)}
            let mut valid:BTreeSet<String>=installed_inventory(&state,id).await.map_err(internal)?.into_iter().filter(|a|a.installed).map(|a|a.package_name).collect();
            valid.extend(sqlx::query_scalar::<_,String>("SELECT package_name FROM permission_set_assignments WHERE device_id=?").bind(id).fetch_all(&mut *tx).await.map_err(internal)?);
            for pkg in packages {
                if !valid.contains(pkg){return Err(bad)}
                if slot==0 {
                    sqlx::query("DELETE FROM permission_set_assignments WHERE device_id=? AND package_name=?").bind(id).bind(pkg).execute(&mut *tx).await.map_err(internal)?;
                }else{
                    sqlx::query("INSERT INTO permission_set_assignments(device_id,package_name,slot) VALUES(?,?,?) ON CONFLICT(device_id,package_name) DO UPDATE SET slot=excluded.slot")
                        .bind(id).bind(pkg).bind(slot).execute(&mut *tx).await.map_err(internal)?;
                }
            }
        }
        _=>return Err(bad),
    }
    if sqlx::query("UPDATE device_policy SET policy_revision=policy_revision+1, updated_at=CURRENT_TIMESTAMP WHERE device_id=?")
        .bind(id).execute(&mut *tx).await.map_err(internal)?.rows_affected()!=1{return Err(StatusCode::NOT_FOUND)}
    tx.commit().await.map_err(internal)?;
    let _=state.command_notify.send(id);
    Ok(Redirect::to(&format!("/devices/{id}/permissions")))
}
