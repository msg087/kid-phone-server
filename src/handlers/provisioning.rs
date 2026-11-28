use askama::Template;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::models::{Device, ProvisioningSettings, TrackedApp};

/// Android's standard zero-touch Device Owner provisioning flow: on a
/// factory-reset device, tap the Welcome screen 6 times in the same spot,
/// then scan a QR code encoding this JSON payload. Works on any Android
/// device whose setup wizard implements the standard `ManagedProvisioning`
/// hand-off (stock Android, most custom ROMs) - notably, as of this writing,
/// NOT on GrapheneOS, whose own setup wizard has no `ManagedProvisioning`
/// trigger of any kind (QR or NFC) built in yet - see
/// github.com/GrapheneOS/platform_packages_apps_SetupWizard2/pull/40
/// (open, unmerged). Built anyway so it works everywhere else already, and
/// on GrapheneOS the moment that PR (or equivalent) lands.
///
/// The same QR/JSON is also read by the launcher's own in-app "Scan setup QR" flow
/// (`ui/settings/launcher/SettingsFragmentLauncher` client-side) for exactly the
/// GrapheneOS case above - once Device Owner is granted some other way
/// (currently only `adb shell dpm set-device-owner`), scanning this same
/// code applies `admin_extras`'s three fields and enrolls, collapsing what
/// would otherwise be three manual Settings entries into one scan. The
/// native ManagedProvisioning path ignores `PROVISIONING_ADMIN_EXTRAS_BUNDLE`'s
/// contents entirely and just hands it to the app unopened via
/// `DeviceAdminReceiver.onProfileProvisioningComplete` - see
/// `MdmDeviceAdminReceiver.kt` on the client for that side.
///
const ADMIN_COMPONENT: &str =
    "com.kidslauncher.mdm/com.kidslauncher.mdm.server.MdmDeviceAdminReceiver";

pub const LAUNCHER_PATH: &str = "/provisioning/launcher.apk";

pub(super) fn https_url(value: &str) -> bool {
    reqwest::Url::parse(value).is_ok_and(|u| {
        u.scheme() == "https"
            && u.has_host()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
    })
}

// The public URL takes no app ID, path, enrollment code or release tag from a request.
// Match the independently configured factory pin to the *published APK metadata*,
// not the editable catalog package name or a pending upload.
async fn hosted_launcher(db: &sqlx::SqlitePool) -> Result<Option<String>, sqlx::Error> {
    let apps = sqlx::query_as::<_, TrackedApp>(
        "SELECT a.* FROM tracked_apps a JOIN provisioning_settings s ON s.id = 1
         WHERE a.is_launcher AND a.enabled AND (a.source_type = 'manual'
           OR (a.source_type = 'github' AND lower(a.github_repo) = 'msg087/kids-launcher-mdm'
               AND a.latest_release_tag GLOB 'prd-v*'))
         AND s.launcher_apk_url = '' AND length(s.launcher_cert_sha256) = 64
         AND a.signing_cert_sha256 = s.launcher_cert_sha256
         AND json_extract(a.latest_apk_json, '$.package_name') = 'com.kidslauncher.mdm'
         AND json_extract(a.latest_apk_json, '$.cert_sha256') = s.launcher_cert_sha256
         AND (SELECT count(*) FROM tracked_apps WHERE is_launcher) = 1",
    )
    .fetch_optional(db)
    .await?;
    let Some(app) = apps else { return Ok(None) };
    if !app.latest_splits().is_empty() {
        return Ok(None);
    }
    let Some(file) = app.latest_release_file_path else {
        return Ok(None);
    };
    let path = std::path::Path::new(&file);
    let directory = format!("data/tracked_apps/{}", app.id);
    Ok((path.parent() == Some(std::path::Path::new(&directory))
        && path.extension().is_some_and(|s| s == "apk"))
    .then_some(file))
}

pub async fn download_launcher(State(state): State<AppState>) -> impl IntoResponse {
    let mut response = match hosted_launcher(&state.db).await {
        Ok(Some(path)) => super::device_api::send_apk(&path).await,
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => {
            tracing::error!("could not resolve factory launcher: {error}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    };
    tracing::info!(target: "provisioning_events", status = response.status().as_u16(), "factory launcher download response");
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
}

/// android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE's contents - Android's own
/// documented mechanism for passing arbitrary DPC-defined data through zero-touch/QR/NFC
/// provisioning untouched. Field names here are this project's own choice (unlike the
/// top-level PROVISIONING_* keys, which are Android's), read back on the client via
/// `ProvisioningExtras.fromBundle`/`fromJson` - keep both sides in sync if these change.
#[derive(Serialize)]
struct AdminExtras {
    server_url: String,
    tailscale_auth_key: String,
    enrollment_code: String,
}

#[derive(Serialize)]
struct ProvisioningPayload {
    #[serde(flatten)]
    factory: Option<FactoryDownload>,
    #[serde(rename = "android.app.extra.PROVISIONING_ADMIN_EXTRAS_BUNDLE")]
    admin_extras: AdminExtras,
    #[serde(flatten)]
    wifi: WifiSettings,
}

#[derive(Serialize)]
struct FactoryDownload {
    #[serde(rename = "android.app.extra.PROVISIONING_DEVICE_ADMIN_COMPONENT_NAME")]
    admin_component: &'static str,
    #[serde(rename = "android.app.extra.PROVISIONING_DEVICE_ADMIN_SIGNATURE_CHECKSUM")]
    signature_checksum: String,
    #[serde(rename = "android.app.extra.PROVISIONING_DEVICE_ADMIN_PACKAGE_DOWNLOAD_LOCATION")]
    download_location: String,
}

#[derive(Serialize)]
struct WifiSettings {
    #[serde(
        rename = "android.app.extra.PROVISIONING_WIFI_SSID",
        skip_serializing_if = "Option::is_none"
    )]
    wifi_ssid: Option<String>,
    #[serde(
        rename = "android.app.extra.PROVISIONING_WIFI_PASSWORD",
        skip_serializing_if = "Option::is_none"
    )]
    wifi_password: Option<String>,
    #[serde(
        rename = "android.app.extra.PROVISIONING_WIFI_SECURITY_TYPE",
        skip_serializing_if = "Option::is_none"
    )]
    wifi_security_type: Option<&'static str>,
}

#[derive(Template)]
#[template(path = "provision_qr.html")]
struct ProvisionQrTemplate {
    title: String,
    device: Device,
    qr_svg: String,
    missing_server_url: bool,
    factory_ready: bool,
    wifi_ssid: String,
}

#[derive(Deserialize, Default)]
pub struct ProvisionQueryParams {
    #[serde(default)]
    wifi_ssid: String,
    #[serde(default)]
    wifi_password: String,
}

/// Regenerates this device's enrollment code every time the page loads (same "always fresh"
/// treatment `regenerate_code` already gives the plain-code flow) - simpler than reasoning about
/// whether a previously-generated code is still unexpired, and this page has no reason to prefer
/// reusing an old one. WiFi fields come in as query params from a plain GET form on the page
/// itself (not a separate POST route) so filling them in and regenerating stays one handler.
pub async fn provision_form(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Query(params): Query<ProvisionQueryParams>,
) -> impl IntoResponse {
    let code = crate::security::generate_enrollment_code();
    sqlx::query(
        "UPDATE devices SET enrollment_code = ?, \
         enrollment_code_expires_at = datetime('now', '+30 minutes') WHERE id = ?",
    )
    .bind(&code)
    .bind(id)
    .execute(&state.db)
    .await
    .ok();

    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_one(&state.db)
        .await
        .expect("device must exist to provision it");

    let settings = sqlx::query_as::<_, ProvisioningSettings>(
        "SELECT * FROM provisioning_settings WHERE id = 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();

    let ssid = params.wifi_ssid.trim();
    let password = params.wifi_password.trim();

    let location = if settings.launcher_apk_url.is_empty() {
        match hosted_launcher(&state.db).await {
            Ok(Some(path)) if tokio::fs::metadata(&path).await.is_ok() => Some(format!(
                "{}{LAUNCHER_PATH}",
                settings.server_url.trim_end_matches('/')
            )),
            _ => None,
        }
    } else {
        Some(settings.launcher_apk_url.clone())
    };
    let factory = location
        .filter(|url| https_url(url) && https_url(&settings.server_url))
        .zip(
            hex::decode(&settings.launcher_cert_sha256)
                .ok()
                .filter(|pin| pin.len() == 32),
        )
        .map(|(download_location, digest)| FactoryDownload {
            admin_component: ADMIN_COMPONENT,
            signature_checksum: URL_SAFE_NO_PAD.encode(digest),
            download_location,
        });
    let factory_ready = factory.is_some();
    let payload = ProvisioningPayload {
        factory,
        wifi: WifiSettings {
            wifi_ssid: if ssid.is_empty() {
                None
            } else {
                Some(ssid.to_string())
            },
            wifi_password: if ssid.is_empty() || password.is_empty() {
                None
            } else {
                Some(password.to_string())
            },
            wifi_security_type: if ssid.is_empty() || password.is_empty() {
                None
            } else {
                Some("WPA")
            },
        },
        admin_extras: AdminExtras {
            server_url: settings.server_url.clone(),
            tailscale_auth_key: settings.tailscale_auth_key,
            enrollment_code: code,
        },
    };

    let json = serde_json::to_string(&payload).expect("provisioning payload always serializes");
    let code = QrCode::new(json.as_bytes()).expect("provisioning payload always fits a QR code");
    let qr_svg = code
        .render()
        .min_dimensions(320, 320)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();

    Html(
        ProvisionQrTemplate {
            title: format!("Provision {}", device.name),
            missing_server_url: settings.server_url.is_empty(),
            factory_ready,
            wifi_ssid: ssid.to_string(),
            device,
            qr_svg,
        }
        .render()
        .unwrap(),
    )
}
