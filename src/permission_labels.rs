//! Offline labels for Android permissions shown by the parent UI.
//!
//! Protection-level facts come from the shipped
//! `src/android16_permission_protection_levels.tsv` index, mechanically
//! derived from AOSP
//! `frameworks/base` tag `android-16.0.0_r1`'s `core/res/AndroidManifest.xml`
//! (Apache-2.0; provenance and license notice are in that file). No network is
//! used at runtime. Labels/descriptions are our short UI copy, not AOSP text.

use std::collections::BTreeMap;
use std::sync::LazyLock;

pub const CATEGORIES: &[&str] = &[
    "Camera and microphone",
    "Location",
    "Personal data",
    "Nearby devices",
    "Media",
    "Notifications",
    "Other",
];

pub struct PermissionLabel {
    pub name: String,
    pub description: String,
    pub category: &'static str,
    /// One of Runtime, Normal, Signature, Privileged, Special, Legacy,
    /// Runtime not offered, Unknown Android permission, App-defined, or Play
    /// AD_ID.
    pub classification: &'static str,
}

struct Fact {
    id: &'static str,
    name: &'static str,
    description: &'static str,
    category: &'static str,
    classification: &'static str,
}

macro_rules! fact {
    ($id:literal, $name:literal, $description:literal, $category:literal) => {
        Fact {
            id: concat!("android.permission.", $id),
            name: $name,
            description: $description,
            category: $category,
            classification: "Runtime",
        }
    };
}

const FACTS: &[Fact] = &[
    fact!(
        "CAMERA",
        "Camera",
        "Take photos and video.",
        "Camera and microphone"
    ),
    fact!(
        "RECORD_AUDIO",
        "Microphone",
        "Record audio.",
        "Camera and microphone"
    ),
    fact!(
        "ACCESS_COARSE_LOCATION",
        "Approximate location",
        "Find an approximate location.",
        "Location"
    ),
    fact!(
        "ACCESS_FINE_LOCATION",
        "Precise location",
        "Find a precise location.",
        "Location"
    ),
    fact!(
        "READ_CONTACTS",
        "Read contacts",
        "View saved contacts.",
        "Personal data"
    ),
    fact!(
        "WRITE_CONTACTS",
        "Edit contacts",
        "Add or change saved contacts.",
        "Personal data"
    ),
    fact!(
        "GET_ACCOUNTS",
        "Accounts",
        "View accounts on this device.",
        "Personal data"
    ),
    fact!(
        "READ_CALENDAR",
        "Read calendar",
        "View calendar events.",
        "Personal data"
    ),
    fact!(
        "WRITE_CALENDAR",
        "Edit calendar",
        "Add or change calendar events.",
        "Personal data"
    ),
    fact!(
        "READ_PHONE_STATE",
        "Phone status",
        "Read phone and network status.",
        "Personal data"
    ),
    fact!(
        "CALL_PHONE",
        "Make phone calls",
        "Place calls without opening the dialer.",
        "Personal data"
    ),
    fact!(
        "POST_NOTIFICATIONS",
        "Notifications",
        "Show notifications.",
        "Notifications"
    ),
    fact!("READ_MEDIA_IMAGES", "Photos", "Read photos.", "Media"),
    fact!("READ_MEDIA_VIDEO", "Videos", "Read videos.", "Media"),
    fact!(
        "READ_MEDIA_AUDIO",
        "Music and audio",
        "Read music and other audio.",
        "Media"
    ),
    fact!(
        "READ_MEDIA_VISUAL_USER_SELECTED",
        "Selected photos and videos",
        "Read only photos and videos selected by the user.",
        "Media"
    ),
    fact!(
        "BODY_SENSORS",
        "Body sensors",
        "Read body-sensor data.",
        "Personal data"
    ),
    fact!(
        "ACTIVITY_RECOGNITION",
        "Physical activity",
        "Recognize walking, running, and similar activity.",
        "Personal data"
    ),
    fact!(
        "NEARBY_WIFI_DEVICES",
        "Nearby Wi-Fi devices",
        "Find and connect to nearby Wi-Fi devices.",
        "Nearby devices"
    ),
    fact!(
        "BLUETOOTH_SCAN",
        "Find nearby Bluetooth devices",
        "Scan for nearby Bluetooth devices.",
        "Nearby devices"
    ),
    fact!(
        "BLUETOOTH_CONNECT",
        "Connect to Bluetooth devices",
        "Connect to paired Bluetooth devices.",
        "Nearby devices"
    ),
    fact!(
        "BLUETOOTH_ADVERTISE",
        "Share over Bluetooth",
        "Make this device discoverable to nearby Bluetooth devices.",
        "Nearby devices"
    ),
];

const ANDROID_16_PROTECTION_LEVELS: &str =
    include_str!("android16_permission_protection_levels.tsv");
static PLATFORM_PROTECTION_LEVELS: LazyLock<BTreeMap<&'static str, &'static str>> =
    LazyLock::new(|| {
        ANDROID_16_PROTECTION_LEVELS
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
            .collect()
    });

/// Looks up platform and known non-platform declarations, with a readable,
/// conservative fallback for app-defined or future Android permissions.
pub fn lookup(id: &str) -> PermissionLabel {
    if let Some(fact) = FACTS.iter().find(|fact| fact.id == id) {
        return label(
            fact.name,
            fact.description,
            fact.category,
            fact.classification,
        );
    }
    match id {
        "android.permission.INTERNET" => label(
            "Internet access",
            "Access the internet; Android grants this automatically.",
            "Other",
            "Normal",
        ),
        "android.permission.ACCESS_NETWORK_STATE" => label(
            "Network status",
            "See whether the device has a network connection; Android grants this automatically.",
            "Other",
            "Normal",
        ),
        "android.permission.WAKE_LOCK" => label(
            "Keep device awake",
            "Keep the device awake while working or playing audio; Android grants this automatically.",
            "Other",
            "Normal",
        ),
        "android.permission.FOREGROUND_SERVICE_MEDIA_PLAYBACK" => label(
            "Foreground music playback",
            "Keep a visible playback service running; Android grants this automatically.",
            "Media",
            "Normal",
        ),
        "android.permission.READ_PRIVILEGED_PHONE_STATE" => label(
            "Privileged phone status",
            "Only the operating system or a privileged app can receive this.",
            "Other",
            "Privileged",
        ),
        "android.permission.SYSTEM_ALERT_WINDOW" => label(
            "Display over other apps",
            "Requires a separate Android settings approval; it is not a normal runtime grant.",
            "Other",
            "Special",
        ),
        "android.permission.READ_EXTERNAL_STORAGE" => label(
            "Files and media (legacy)",
            "Legacy storage permission; current Android versions use media permissions instead.",
            "Media",
            "Legacy",
        ),
        "android.permission.WRITE_EXTERNAL_STORAGE" => label(
            "Files and media (legacy)",
            "Legacy storage permission; current Android versions use media permissions instead.",
            "Media",
            "Legacy",
        ),
        "android.permission.WRITE_SETTINGS" => label(
            "Change system settings",
            "Requires the separate Android special-access setting; it is not a runtime grant.",
            "Other",
            "Special",
        ),
        "android.permission.MANAGE_EXTERNAL_STORAGE" => label(
            "Manage all files",
            "Requires the separate Android all-files special access; it is not a runtime grant.",
            "Media",
            "Special",
        ),
        "android.permission.REQUEST_INSTALL_PACKAGES" => label(
            "Install unknown apps",
            "Requires Android's separate install-unknown-apps special access.",
            "Other",
            "Special",
        ),
        "android.permission.SCHEDULE_EXACT_ALARM" => label(
            "Exact alarms",
            "Requires Android's separate alarms and reminders special access.",
            "Other",
            "Special",
        ),
        "android.permission.PACKAGE_USAGE_STATS" => label(
            "App usage access",
            "Requires Android's separate usage-access setting; it is not a runtime grant.",
            "Other",
            "Special",
        ),
        "com.google.android.gms.permission.AD_ID" => label(
            "Advertising ID",
            "Access the Google Play advertising identifier.",
            "Other",
            "Play AD_ID",
        ),
        _ if let Some(protection_level) = platform_protection_level(id) => {
            let suffix = id.trim_start_matches("android.permission.");
            label(
                &humanize(suffix),
                "Android permission not offered by this parent-control UI.",
                "Other",
                platform_classification(protection_level),
            )
        }
        _ if id.starts_with("android.permission.") => label(
            &humanize(id.trim_start_matches("android.permission.")),
            "This permission is not in the Android 16 platform reference shipped with this server.",
            "Other",
            "Unknown Android permission",
        ),
        _ => label(
            &humanize(id.rsplit('.').next().unwrap_or(id)),
            "Permission declared by an installed app; its availability is app-specific.",
            "Other",
            "App-defined",
        ),
    }
}

fn platform_protection_level(id: &str) -> Option<&'static str> {
    PLATFORM_PROTECTION_LEVELS.get(id).copied()
}

fn platform_classification(protection_level: &str) -> &'static str {
    let base = protection_level
        .split('|')
        .next()
        .unwrap_or(protection_level);
    if base == "normal" {
        "Normal"
    } else if protection_level.split('|').any(|flag| flag == "privileged") {
        "Privileged"
    } else if base == "signature" {
        "Signature"
    } else if base == "dangerous" {
        "Runtime not offered"
    } else {
        // e.g. internal|role. A framework-only permission isn't a Settings
        // "special app access" toggle. Those are classified explicitly above.
        "System-only"
    }
}

fn label(
    name: &str,
    description: &str,
    category: &'static str,
    classification: &'static str,
) -> PermissionLabel {
    PermissionLabel {
        name: name.to_string(),
        description: description.to_string(),
        category,
        classification,
    }
}

fn humanize(value: &str) -> String {
    value
        .split('_')
        .filter(|word| !word.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => format!(
                    "{}{}",
                    first.to_ascii_uppercase(),
                    chars.as_str().to_ascii_lowercase()
                ),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_all_manageable_permissions() {
        for permission in crate::permissions::RUNTIME_PERMISSIONS {
            assert_eq!(lookup(permission).classification, "Runtime", "{permission}");
            assert!(
                platform_protection_level(permission)
                    .is_some_and(|level| level.contains("dangerous")),
                "{permission} is not a dangerous Android 16 permission"
            );
        }
    }

    #[test]
    fn classifies_known_android_permission_outside_the_ui_list() {
        let label = lookup("android.permission.INTERNET");
        assert_eq!(label.name, "Internet access");
        assert_eq!(label.classification, "Normal");
    }

    #[test]
    fn normal_permission_with_sdk_flags_is_still_normal() {
        assert_eq!(
            lookup("android.permission.ACCESS_NETWORK_STATE").classification,
            "Normal"
        );
    }

    #[test]
    fn preserves_sdk_protection_level_for_privileged_permission() {
        let label = lookup("android.permission.READ_PRIVILEGED_PHONE_STATE");
        assert_eq!(label.classification, "Privileged");
    }

    #[test]
    fn uses_the_sdk_index_for_a_signature_permission() {
        // ACCOUNT_MANAGER is declared signature in Android 16's framework
        // manifest and is intentionally not one of this UI's controls.
        assert_eq!(
            lookup("android.permission.ACCOUNT_MANAGER").classification,
            "Signature"
        );
    }

    #[test]
    fn recognizes_special_access_without_treating_every_appop_as_special() {
        assert_eq!(
            lookup("android.permission.WRITE_SETTINGS").classification,
            "Special"
        );
        assert_eq!(
            lookup("android.permission.FOREGROUND_SERVICE_SPECIAL_USE").classification,
            "Normal"
        );
    }

    #[test]
    fn missing_android_permission_is_not_claimed_to_be_runtime() {
        assert_eq!(
            lookup("android.permission.FUTURE_PERMISSION").classification,
            "Unknown Android permission"
        );
    }

    #[test]
    fn classifies_play_and_app_declared_permissions() {
        assert_eq!(
            lookup("com.google.android.gms.permission.AD_ID").classification,
            "Play AD_ID"
        );
        assert_eq!(
            lookup("com.example.app.permission.SPECIAL").classification,
            "App-defined"
        );
    }
}
