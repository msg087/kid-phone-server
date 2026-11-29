use askama::Template;
use axum::extract::{Form, Path, State};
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
// Pre-immutable catalog releases are deliberately unavailable here: provisioning must
// never fall back to a mutable filename or APK metadata after a verified rollout.
async fn hosted_launcher(
    state: &AppState,
) -> Result<Option<crate::releases::ReleaseFile>, sqlx::Error> {
    let apps = sqlx::query_as::<_, TrackedApp>(
        "SELECT a.* FROM tracked_apps a JOIN tracked_app_releases r ON r.release_id=a.latest_release_id AND r.tracked_app_id=a.id ORDER BY r.version_code DESC, a.id",
    )
    .fetch_all(&state.db)
    .await?;
    for app in apps {
        let Some(release_id) = app.latest_release_id.as_deref() else {
            continue;
        };
        let Some(release) = crate::releases::load(state, release_id).await else {
            continue;
        };
        if !super::device_api::is_verified_production_launcher(&app, &release)
            || release.manifest.files.len() != 1
        {
            continue;
        }
        let file = &release.manifest.files[0];
        if file.role != "base" || !crate::releases::file_matches(file).await {
            continue;
        }
        return Ok(Some(file.clone()));
    }
    Ok(None)
}

pub async fn download_launcher(State(state): State<AppState>) -> impl IntoResponse {
    let mut response = match hosted_launcher(&state).await {
        Ok(Some(file)) if crate::releases::file_matches(&file).await => {
            super::device_api::send_apk(&file.path).await
        }
        Ok(Some(_)) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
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
    has_issuance: bool,
}

#[derive(Deserialize, Default)]
pub struct ProvisionQueryParams {
    wifi_ssid: String,
    wifi_password: String,
}

pub async fn provision_form(
    State(state): State<AppState>,
    Path(id): Path<i64>,
) -> impl IntoResponse {
    render_provision(&state, id, None, None).await
}

/// Issuance is intentionally a mutation: GET is safe to reload/prefetch.
/// WiFi credentials stay in the POST body and are never reflected into a URL.
pub async fn issue_provision(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Form(params): Form<ProvisionQueryParams>,
) -> impl IntoResponse {
    if params.wifi_ssid.as_bytes().len() > 32 || params.wifi_password.as_bytes().len() > 63 {
        return (
            StatusCode::BAD_REQUEST,
            "WiFi network name or password is too long for setup QR",
        )
            .into_response();
    }
    render_provision(
        &state,
        id,
        Some(params.wifi_ssid),
        Some(params.wifi_password),
    )
    .await
}

async fn render_provision(
    state: &AppState,
    id: i64,
    wifi_ssid: Option<String>,
    wifi_password: Option<String>,
) -> axum::response::Response {
    let issue = wifi_ssid.is_some();
    if issue {
        let code = crate::security::generate_enrollment_code();
        if let Err(error) = sqlx::query(
            "UPDATE devices SET enrollment_code = ?, enrollment_code_expires_at = datetime('now', '+30 minutes') WHERE id = ?",
        )
        .bind(code)
        .bind(id)
        .execute(&state.db)
        .await
        {
            tracing::error!("could not issue provisioning code: {error}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    let device = sqlx::query_as::<_, Device>("SELECT * FROM devices WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();
    let Some(device) = device else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let code = device.enrollment_code.clone().filter(|_| {
        device
            .enrollment_code_expires_at
            .as_deref()
            .is_some_and(|expiry| expiry > now.as_str())
    });

    let settings = sqlx::query_as::<_, ProvisioningSettings>(
        "SELECT * FROM provisioning_settings WHERE id = 1",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_default();

    let ssid = wifi_ssid.as_deref().unwrap_or("");
    let password = wifi_password.as_deref().unwrap_or("");

    let hosted = settings.launcher_apk_url.is_empty();
    let location = if hosted {
        match hosted_launcher(state).await {
            Ok(Some(_)) => Some(format!(
                "{}{LAUNCHER_PATH}",
                settings.server_url.trim_end_matches('/')
            )),
            _ => None,
        }
    } else {
        Some(settings.launcher_apk_url.clone())
    };
    let signer_pin = if hosted {
        super::device_api::PRODUCTION_LAUNCHER_SIGNER_SHA256
    } else {
        settings.launcher_cert_sha256.as_str()
    };
    let factory = location
        .filter(|url| https_url(url) && https_url(&settings.server_url))
        .zip(hex::decode(signer_pin).ok().filter(|pin| pin.len() == 32))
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
            enrollment_code: code.clone().unwrap_or_default(),
        },
    };

    let json = match serde_json::to_string(&payload) {
        Ok(json) => json,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let qr_svg = if code.is_some() {
        match QrCode::new(json.as_bytes()) {
            Ok(code) => code
                .render()
                .min_dimensions(320, 320)
                .dark_color(svg::Color("#000000"))
                .light_color(svg::Color("#ffffff"))
                .build(),
            Err(_) => {
                return (
                    StatusCode::BAD_REQUEST,
                    "Setup QR is too large; remove WiFi details or shorten settings.",
                )
                    .into_response();
            }
        }
    } else {
        String::new()
    };

    Html(
        ProvisionQrTemplate {
            title: format!("Provision {}", device.name),
            missing_server_url: settings.server_url.is_empty(),
            factory_ready,
            wifi_ssid: ssid.to_string(),
            device,
            qr_svg,
            has_issuance: code.is_some(),
        }
        .render()
        .unwrap_or_else(|_| "Could not render provisioning page".to_string()),
    )
    .into_response()
}
