use std::collections::{BTreeMap, BTreeSet};

use askama::Template;
use axum::{Form, extract::{Path, State}, http::StatusCode, response::{Html, Redirect}};
use crate::{AppState, permission_labels::lookup, permissions::{RUNTIME_PERMISSIONS,is_valid_permission_name}};
use super::permissions::installed_inventory;

struct Set { slot:i64, name:String, allowed:BTreeSet<String> }
struct App { package:String, label:String, set:String, installed:bool, exceptions:i64 }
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
    let counts:BTreeMap<String,i64>=sqlx::query_as("SELECT package_name,count(*) FROM permission_set_exceptions WHERE device_id=? GROUP BY package_name")
        .bind(id).fetch_all(&state.db).await.map_err(internal)?.into_iter().collect();
    let mut apps:Vec<_>=inventory.into_iter().filter(|a|a.installed).map(|a|App{
        installed:true, exceptions:counts.get(&a.package_name).copied().unwrap_or(0),
        set:assignments.remove(&a.package_name).unwrap_or_else(||"Deny all".into()),package:a.package_name,label:a.label
    }).collect();
    apps.extend(assignments.into_iter().map(|(package,set)| App{installed:false,exceptions:counts.get(&package).copied().unwrap_or(0),label:format!("{package} (not in current inventory)"),package,set}));
    apps.sort_by_key(|a|a.label.to_lowercase());
    Page{title:format!("Permissions · {device}"),id,enabled,sets,permissions,apps}.render().map(Html).map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Template)]
#[template(path="permission_app.html")]
struct AppPage {
    title: String, id: i64, package: String, enabled: bool, slot: i64,
    sets: Vec<Set>, rules: Vec<(String,String,String)>,
}

fn declared(app: &crate::models::InstalledApp) -> BTreeSet<String> {
    match &app.runtime_permissions {
        Some(names) => names.iter().filter(|p| p.as_str() != "*" && is_valid_permission_name(p)).cloned().collect(),
        None => RUNTIME_PERMISSIONS.iter().map(|p| p.to_string()).collect(),
    }
}

pub async fn edit_app(
    State(state): State<AppState>, Path((id,package)): Path<(i64,String)>,
) -> Result<Html<String>,StatusCode> {
    let app = installed_inventory(&state,id).await.map_err(internal)?.into_iter()
        .find(|a| a.installed && a.package_name == package).ok_or(StatusCode::NOT_FOUND)?;
    let (enabled,slot):(bool,i64) = sqlx::query_as(
        "SELECT p.permission_sets_enabled,coalesce(a.slot,0) FROM device_policy p
         LEFT JOIN permission_set_assignments a ON a.device_id=p.device_id AND a.package_name=? WHERE p.device_id=?")
        .bind(&package).bind(id).fetch_one(&state.db).await.map_err(internal)?;
    let overrides:BTreeMap<String,String> = sqlx::query_as(
        "SELECT permission,state FROM permission_set_exceptions WHERE device_id=? AND package_name=?")
        .bind(id).bind(&package).fetch_all(&state.db).await.map_err(internal)?.into_iter().collect();
    let sets = load_sets(&state,id).await.map_err(internal)?;
    let mut rules:Vec<_> = declared(&app).into_iter().map(|p| {
        let value = overrides.get(&p).cloned().unwrap_or_default();
        let label = lookup(&p).name;
        (p,label,value)
    }).collect();
    rules.sort_by_key(|(_,label,_)|label.to_lowercase());
    AppPage { title:app.label,id,package,enabled,slot,sets,rules }.render().map(Html)
        .map_err(|_|StatusCode::INTERNAL_SERVER_ERROR)
}

pub async fn save(State(state):State<AppState>,Path(id):Path<i64>,Form(fields):Form<BTreeMap<String,String>>)->Result<Redirect,StatusCode>{
    let bad=StatusCode::BAD_REQUEST;
    let mut tx=state.db.begin_with("BEGIN IMMEDIATE").await.map_err(internal)?;
    let mut slot = fields.get("slot").and_then(|s|s.parse::<i64>().ok()).unwrap_or(-1);
    if matches!(fields.get("action").map(String::as_str), Some("set"|"assign"|"app")) &&
        slot != 0 && !sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM resolved_permission_sets WHERE device_id=? AND slot=?)")
            .bind(id).bind(slot).fetch_one(&mut *tx).await.map_err(internal)? {return Err(bad)}
    match fields.get("action").map(String::as_str) {
        Some("enable"|"disable")=>{
            sqlx::query("UPDATE device_policy SET permission_sets_enabled=? WHERE device_id=?")
                .bind(fields["action"]=="enable").bind(id).execute(&mut *tx).await.map_err(internal)?;
        }
        Some("set"|"create")=>{
            if fields["action"]=="create" {
                slot=sqlx::query_scalar("SELECT coalesce(max(slot),4)+1 FROM resolved_permission_sets WHERE device_id=?")
                    .bind(id).fetch_one(&mut *tx).await.map_err(internal)?;
                if slot>64 {return Err(StatusCode::CONFLICT)}
            }
            let name=fields.get("name").map(|s|s.trim()).unwrap_or("");
            if slot==0 || name.is_empty() || name.chars().count()>60 {return Err(bad)}
            let allowed:Vec<_>=fields.keys().filter_map(|k|k.strip_prefix("perm:")).collect();
            let inventory=installed_inventory(&state,id).await.map_err(internal)?;
            let valid=vocabulary(&inventory,&load_sets(&state,id).await.map_err(internal)?);
            if allowed.iter().any(|p|!valid.contains(*p)){return Err(bad)}
            sqlx::query("INSERT INTO device_permission_sets(device_id,slot,name,allowed) VALUES(?,?,?,?) ON CONFLICT(device_id,slot) DO UPDATE SET name=excluded.name,allowed=excluded.allowed")
                .bind(id).bind(slot).bind(name).bind(serde_json::json!(allowed).to_string()).execute(&mut *tx).await.map_err(internal)?;
        }
        Some("assign"|"app")=>{
            let packages:Vec<_>=fields.keys().filter_map(|k|k.strip_prefix("app:")).collect();
            if packages.is_empty() || packages.len()>2048{return Err(bad)}
            let inventory=installed_inventory(&state,id).await.map_err(internal)?;
            if fields["action"]=="app" {
                if packages.len()!=1 {return Err(bad)}
                let pkg=packages[0];
                let app=inventory.iter().find(|a|a.installed && a.package_name==pkg).ok_or(bad)?;
                let names=declared(app);
                if !crate::permissions::is_valid_package_name(pkg) ||
                    fields.keys().filter_map(|k|k.strip_prefix("rule:")).any(|p| !names.contains(p)) {return Err(bad)}
                sqlx::query("DELETE FROM permission_set_exceptions WHERE device_id=? AND package_name=?")
                    .bind(id).bind(pkg).execute(&mut *tx).await.map_err(internal)?;
                for permission in names {
                    let value=fields.get(&format!("rule:{permission}")).ok_or(bad)?;
                    if value=="inherit" {continue}
                    if !matches!(value.as_str(),"granted"|"denied"){return Err(bad)}
                    sqlx::query("INSERT INTO permission_set_exceptions(device_id,package_name,permission,state) VALUES(?,?,?,?)")
                        .bind(id).bind(pkg).bind(permission).bind(value).execute(&mut *tx).await.map_err(internal)?;
                }
            }
            let mut valid:BTreeSet<String>=inventory.into_iter().filter(|a|a.installed).map(|a|a.package_name).collect();
            valid.extend(sqlx::query_scalar::<_,String>("SELECT package_name FROM permission_set_assignments WHERE device_id=?").bind(id).fetch_all(&mut *tx).await.map_err(internal)?);
            for pkg in packages {
                if !valid.contains(pkg){return Err(bad)}
                if fields["action"]=="assign" && (slot==0 || fields.contains_key("clear_exceptions")) {
                    sqlx::query("DELETE FROM permission_set_exceptions WHERE device_id=? AND package_name=?")
                        .bind(id).bind(pkg).execute(&mut *tx).await.map_err(internal)?;
                }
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
    let anchor=if fields["action"]=="app" {
        format!("#package-{}",fields.keys().find_map(|k| k.strip_prefix("app:")).unwrap_or(""))
    } else if fields["action"]=="assign" {"#assign-sets".to_string()} else {String::new()};
    Ok(Redirect::to(&format!("/devices/{id}/permissions{anchor}")))
}
