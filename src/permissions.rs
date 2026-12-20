//! Shared runtime-permission vocabulary and safe policy composition.
//!
//! The UI should offer only `RUNTIME_PERMISSIONS`, but policy/status transport
//! accepts any well-formed Android-style permission name. That keeps policies
//! forward-compatible with platform and app-defined runtime permissions.

use std::collections::BTreeMap;

use serde::Serialize;

/// Conservative set of Android dangerous permissions the parent UI can offer.
pub const RUNTIME_PERMISSIONS: &[&str] = &[
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    // Ordinary dangerous/runtime permissions. Do not confuse READ_PHONE_STATE
    // with the privileged-only READ_PRIVILEGED_PHONE_STATE.
    "android.permission.READ_PHONE_STATE",
    "android.permission.CALL_PHONE",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.BODY_SENSORS",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_ADVERTISE",
];

pub fn is_known_runtime_permission(permission: &str) -> bool {
    RUNTIME_PERMISSIONS.contains(&permission)
}

/// Allows Android platform and app-defined permission identifiers without
/// accepting control characters or unbounded database/input values.
pub fn is_valid_permission_name(permission: &str) -> bool {
    permission == "*" || is_dotted_identifier(permission, 255)
}

pub fn is_valid_package_name(package: &str) -> bool {
    package == "*" || is_dotted_identifier(package, 255)
}

fn is_dotted_identifier(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && value.contains('.')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'$'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionState {
    Default,
    Granted,
    Denied,
}

impl PermissionState {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "default" => Some(Self::Default),
            "granted" => Some(Self::Granted),
            "denied" => Some(Self::Denied),
            _ => None,
        }
    }
}

impl Default for PermissionState {
    fn default() -> Self {
        Self::Default
    }
}

/// Fully resolved policy sent to a phone. A `default` value is intentional: it
/// tells the device to restore Android's unmanaged behavior, even if a catalog
/// policy inherited a granted or denied state.
#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
pub struct PermissionPolicy {
    pub deny_unlisted: bool,
    pub default_state: PermissionState,
    pub camera_disabled: bool,
    pub microphone_disabled: bool,
    pub defaults: BTreeMap<String, PermissionState>,
    pub apps: BTreeMap<String, BTreeMap<String, PermissionState>>,
}

/// Applies catalog rows first and device rows second. Device rows are not
/// discarded when their value is `default`: that explicit value restores
/// unmanaged behavior and must override the catalog row.
pub fn compose_policy(
    default_state: PermissionState,
    camera_disabled: bool,
    microphone_disabled: bool,
    defaults: impl IntoIterator<Item = (String, PermissionState)>,
    catalog_app_overrides: impl IntoIterator<Item = (String, String, PermissionState)>,
    device_app_overrides: impl IntoIterator<Item = (String, String, PermissionState)>,
) -> PermissionPolicy {
    let mut apps = BTreeMap::<String, BTreeMap<String, PermissionState>>::new();
    for (package, permission, state) in catalog_app_overrides {
        apps.entry(package).or_default().insert(permission, state);
    }
    for (package, permission, state) in device_app_overrides {
        apps.entry(package).or_default().insert(permission, state);
    }
    PermissionPolicy {
        deny_unlisted: false,
        default_state,
        camera_disabled,
        microphone_disabled,
        defaults: defaults.into_iter().collect(),
        apps,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_override_beats_catalog_even_when_it_is_default() {
        let policy = compose_policy(
            PermissionState::Default,
            false,
            false,
            [],
            [(
                "com.example.game".into(),
                "android.permission.CAMERA".into(),
                PermissionState::Denied,
            )],
            [(
                "com.example.game".into(),
                "android.permission.CAMERA".into(),
                PermissionState::Default,
            )],
        );
        assert_eq!(
            policy.apps["com.example.game"]["android.permission.CAMERA"],
            PermissionState::Default
        );
    }

    #[test]
    fn ui_allowlist_is_narrow_but_custom_permissions_are_transport_safe() {
        assert!(is_known_runtime_permission("android.permission.CAMERA"));
        assert!(!is_known_runtime_permission(
            "com.example.app.permission.SPECIAL"
        ));
        assert!(is_valid_permission_name(
            "com.example.app.permission.SPECIAL"
        ));
    }

    #[test]
    fn android_global_and_hardware_sentinels_are_safe() {
        assert!(is_valid_package_name("*"));
        assert!(is_valid_permission_name("*"));
    }
}
