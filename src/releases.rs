//! Immutable release manifests. A catalog row says what a parent assigned; a
//! release manifest says the exact verified bytes a device may receive.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use crate::AppState;
use crate::apk::ApkInfo;
use crate::models::{ReleaseSplit, TrackedApp};

const MAX_RELEASE_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseFile {
    pub role: String,
    pub name: String,
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseManifest {
    pub release_id: String,
    pub package_name: String,
    pub version_code: i64,
    pub version_name: Option<String>,
    pub signer_sha256: String,
    pub min_sdk: Option<i64>,
    pub native_abis: Vec<String>,
    pub files: Vec<ReleaseFile>,
}

#[derive(Clone, Debug)]
pub struct StoredRelease {
    pub tracked_app_id: i64,
    pub manifest: ReleaseManifest,
    pub source_type: String,
    pub source_tag: String,
    pub source_asset_id: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct ReleaseRow {
    release_id: String,
    tracked_app_id: i64,
    package_name: String,
    version_code: i64,
    version_name: Option<String>,
    signer_sha256: String,
    min_sdk: Option<i64>,
    native_abis_json: String,
    files_json: String,
    source_type: String,
    source_tag: String,
    source_asset_id: Option<i64>,
}

/// Verifies every APK with the Android SDK verifier, then requires one package,
/// version, and signing identity across base and splits. Key rotation is not
/// accepted here: Android lineage evidence needs an explicit implementation,
/// not a certificate mismatch approved in a web form.
pub async fn verify_and_manifest(
    base_path: &str,
    splits: &[ReleaseSplit],
) -> Result<(ApkInfo, ReleaseManifest), String> {
    let base = verify_one(base_path).await?;
    if base.package_name.is_empty() || base.version_code < 0 {
        return Err("APK has no verified package name or has an invalid versionCode".into());
    }
    let signer = base
        .cert_sha256
        .clone()
        .ok_or_else(|| "APK has no verified signing certificate".to_string())?;
    let mut files = vec![fingerprint_file(base_path, "base", "base.apk").await?];
    let mut seen_names = std::collections::HashSet::new();

    for split in splits {
        if split.name.is_empty() || !seen_names.insert(split.name.clone()) {
            return Err("release has an empty or duplicate split name".into());
        }
        let info = verify_one(&split.path).await?;
        if info.package_name != base.package_name
            || info.version_code != base.version_code
            || info.cert_sha256.as_deref() != Some(&signer)
        {
            return Err(format!(
                "split '{}' does not have the base APK's package, versionCode, and signer",
                split.name
            ));
        }
        files.push(fingerprint_file(&split.path, "split", &split.name).await?);
    }

    let identity = ReleaseIdentity {
        package_name: &base.package_name,
        version_code: base.version_code,
        version_name: base.version_name.as_deref(),
        signer_sha256: &signer,
        min_sdk: base.min_sdk,
        native_abis: &base.native_abis,
        files: files
            .iter()
            .map(ReleaseIdentityFile::from)
            .collect::<Vec<_>>(),
    };
    let release_id = hex::encode(Sha256::digest(
        serde_json::to_vec(&identity).map_err(|e| e.to_string())?,
    ));
    Ok((
        base.clone(),
        ReleaseManifest {
            release_id,
            package_name: base.package_name,
            version_code: base.version_code,
            version_name: base.version_name,
            signer_sha256: signer,
            min_sdk: base.min_sdk,
            native_abis: base.native_abis,
            files,
        },
    ))
}

#[derive(Serialize)]
struct ReleaseIdentity<'a> {
    package_name: &'a str,
    version_code: i64,
    version_name: Option<&'a str>,
    signer_sha256: &'a str,
    min_sdk: Option<i64>,
    native_abis: &'a [String],
    files: Vec<ReleaseIdentityFile<'a>>,
}

#[derive(Serialize)]
struct ReleaseIdentityFile<'a> {
    role: &'a str,
    name: &'a str,
    size: u64,
    sha256: &'a str,
}

impl<'a> From<&'a ReleaseFile> for ReleaseIdentityFile<'a> {
    fn from(file: &'a ReleaseFile) -> Self {
        Self {
            role: &file.role,
            name: &file.name,
            size: file.size,
            sha256: &file.sha256,
        }
    }
}

async fn verify_one(path: &str) -> Result<ApkInfo, String> {
    let metadata = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("release file is unavailable: {e}"))?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_RELEASE_FILE_BYTES {
        return Err("release file has an unsupported size or is not a regular file".into());
    }

    let path_owned = std::path::PathBuf::from(path);
    let info = tokio::task::spawn_blocking(move || crate::apk::analyze(&path_owned))
        .await
        .map_err(|e| e.to_string())??;
    let output = tokio::process::Command::new("apksigner")
        .args(["verify", "--print-certs", path])
        .output()
        .await
        .map_err(|e| format!("cannot run apksigner: {e}"))?;
    if !output.status.success() {
        return Err("apksigner rejected the APK signature".into());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let digests: Vec<&str> = stdout
        .lines()
        // Google Play source stamps identify the distributor, not an additional APK signer.
        .filter(|line| line.starts_with("Signer #"))
        .filter_map(|line| {
            line.split_once(" certificate SHA-256 digest: ")
                .map(|(_, d)| d)
        })
        .collect();
    let Some(cert) = info.cert_sha256.as_deref() else {
        return Err("APK has no readable signer certificate".into());
    };
    if digests != [cert] {
        return Err("apksigner signer evidence does not match the APK manifest reader".into());
    }
    Ok(info)
}

async fn fingerprint_file(path: &str, role: &str, name: &str) -> Result<ReleaseFile, String> {
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|e| e.to_string())?;
    let mut reader = crate::disk::CacheDroppingReader::new(file);
    let mut hash = Sha256::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        let count = reader.read(&mut buffer).await.map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        size = size
            .checked_add(count as u64)
            .ok_or("release is too large")?;
    }
    if size == 0 || size > MAX_RELEASE_FILE_BYTES {
        return Err("release file has an unsupported size".into());
    }
    let sha256 = hex::encode(hash.finalize());
    crate::direct::save_fingerprint(path, &sha256, size).await;
    Ok(ReleaseFile {
        role: role.to_owned(),
        name: name.to_owned(),
        path: path.to_owned(),
        size,
        sha256,
    })
}

/// Recheck immutable bytes immediately before delivery. A missing, replaced, or
/// damaged retained file is retryable-unavailable, never silently substituted.
pub async fn file_matches(file: &ReleaseFile) -> bool {
    match fingerprint_file(&file.path, &file.role, &file.name).await {
        Ok(actual) if actual.size == file.size && actual.sha256 == file.sha256 => true,
        Ok(actual) => {
            tracing::warn!(path = %file.path, expected_bytes = file.size, actual_bytes = actual.size,
                "Withholding release file: size or SHA-256 differs from published manifest");
            false
        }
        Err(error) => {
            tracing::warn!(path = %file.path, %error, "Withholding unreadable release file");
            false
        }
    }
}

/// Restore only the exact published bytes, at the paths used by outstanding device URLs.
/// Each replacement is atomic. If disk I/O fails between files the next check can safely retry.
pub(crate) async fn restore_published_play_files(
    manifest: &ReleaseManifest,
    base: &str,
    splits: &[ReleaseSplit],
) -> Result<(), String> {
    let ordered: Vec<_> = manifest.files.iter().skip(1).map(|file| {
        splits.iter().find(|split| split.name == file.name).cloned()
            .ok_or_else(|| format!("Google Play no longer offers the published split {}", file.name))
    }).collect::<Result<_, _>>()?;
    if ordered.len() != splits.len() {
        return Err("Google Play returned a different split set for the published version".into());
    }
    let (_, candidate) = verify_and_manifest(base, &ordered).await?;
    if candidate.release_id != manifest.release_id {
        return Err("Google Play returned different bytes for the published release; repair withheld".into());
    }
    for (source, target) in candidate.files.iter().zip(&manifest.files) {
        if file_matches(target).await {
            continue;
        }
        let parent = std::path::Path::new(&target.path).parent().ok_or("Missing release directory")?;
        tokio::fs::create_dir_all(parent).await.map_err(|e| e.to_string())?;
        tokio::fs::rename(&source.path, &target.path).await.map_err(|e| format!("Cannot restore {}: {e}", target.name))?;
        crate::direct::save_fingerprint(&target.path, &target.sha256, target.size).await;
    }
    Ok(())
}

pub async fn persist(
    state: &AppState,
    app: &TrackedApp,
    manifest: &ReleaseManifest,
    tag: &str,
    asset_id: Option<i64>,
) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO tracked_app_releases \
         (release_id, tracked_app_id, package_name, version_code, version_name, signer_sha256, \
          min_sdk, native_abis_json, files_json, source_type, source_tag, source_asset_id) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
         ON CONFLICT(release_id) DO NOTHING",
    )
    .bind(&manifest.release_id)
    .bind(app.id)
    .bind(&manifest.package_name)
    .bind(manifest.version_code)
    .bind(&manifest.version_name)
    .bind(&manifest.signer_sha256)
    .bind(manifest.min_sdk)
    .bind(serde_json::to_string(&manifest.native_abis).map_err(|e| e.to_string())?)
    .bind(serde_json::to_string(&manifest.files).map_err(|e| e.to_string())?)
    .bind(&app.source_type)
    .bind(tag)
    .bind(asset_id)
    .execute(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn load(state: &AppState, release_id: &str) -> Option<StoredRelease> {
    let row = sqlx::query_as::<_, ReleaseRow>(
        "SELECT release_id, tracked_app_id, package_name, version_code, version_name, signer_sha256, min_sdk, \
         native_abis_json, files_json, source_type, source_tag, source_asset_id \
         FROM tracked_app_releases WHERE release_id = ?",
    )
    .bind(release_id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()?;
    Some(StoredRelease {
        tracked_app_id: row.tracked_app_id,
        manifest: ReleaseManifest {
            release_id: row.release_id,
            package_name: row.package_name,
            version_code: row.version_code,
            version_name: row.version_name,
            signer_sha256: row.signer_sha256,
            min_sdk: row.min_sdk,
            native_abis: serde_json::from_str(&row.native_abis_json).ok()?,
            files: serde_json::from_str(&row.files_json).ok()?,
        },
        source_type: row.source_type,
        source_tag: row.source_tag,
        source_asset_id: row.source_asset_id,
    })
}

#[cfg(test)]
mod tests {
    use super::{ReleaseFile, ReleaseIdentity, ReleaseIdentityFile, verify_and_manifest};
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use std::process::Command;

    #[test]
    fn release_identity_changes_when_any_delivered_byte_changes() {
        let files = vec![ReleaseFile {
            role: "base".into(),
            name: "base.apk".into(),
            path: "ignored-on-wire".into(),
            size: 12,
            sha256: "a".repeat(64),
        }];
        let first = ReleaseIdentity {
            package_name: "org.example.app",
            version_code: 7,
            version_name: Some("1.0"),
            signer_sha256: "b",
            min_sdk: Some(34),
            native_abis: &[],
            files: files.iter().map(ReleaseIdentityFile::from).collect(),
        };
        let mut changed = files.clone();
        changed[0].sha256 = "c".repeat(64);
        let second = ReleaseIdentity {
            package_name: "org.example.app",
            version_code: 7,
            version_name: Some("1.0"),
            signer_sha256: "b",
            min_sdk: Some(34),
            native_abis: &[],
            files: changed.iter().map(ReleaseIdentityFile::from).collect(),
        };
        assert_ne!(
            Sha256::digest(serde_json::to_vec(&first).unwrap()),
            Sha256::digest(serde_json::to_vec(&second).unwrap())
        );
    }

    /// Opt-in integration coverage for the same `aapt` + `apksigner` toolchain
    /// the Docker runtime installs. It makes a disposable manifest, signing key,
    /// and APK; no key or APK fixture is committed.
    #[tokio::test]
    async fn verifies_a_real_disposable_signed_apk() {
        let Ok(platform_jar) = std::env::var("KPS_ANDROID_PLATFORM_JAR") else {
            eprintln!("skipping real APK verifier test: KPS_ANDROID_PLATFORM_JAR is unset");
            return;
        };
        if !command_available("aapt")
            || !command_available("apksigner")
            || !command_available("keytool")
        {
            eprintln!(
                "skipping real APK verifier test: aapt, apksigner, or keytool is unavailable"
            );
            return;
        }
        let directory = std::env::temp_dir().join(format!(
            "kid-phone-release-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let manifest = directory.join("AndroidManifest.xml");
        let unsigned = directory.join("unsigned.apk");
        let apk = directory.join("signed.apk");
        let keystore = directory.join("ephemeral.jks");
        std::fs::write(
            &manifest,
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android"
                package="org.example.fixture" android:versionCode="7" android:versionName="1.0">
                <uses-sdk android:minSdkVersion="23"/>
                <application android:label="Fixture"/>
              </manifest>"#,
        )
        .unwrap();
        run(Command::new("aapt")
            .args(["package", "-f", "-F"])
            .arg(&unsigned)
            .args(["-M"])
            .arg(&manifest)
            .arg("-I")
            .arg(&platform_jar));
        run(Command::new("keytool").args([
            "-genkeypair",
            "-keystore",
            keystore.to_str().unwrap(),
            "-storepass",
            "ephemeral-password",
            "-keypass",
            "ephemeral-password",
            "-alias",
            "fixture",
            "-keyalg",
            "RSA",
            "-dname",
            "CN=fixture",
            "-validity",
            "1",
            "-noprompt",
        ]));
        run(Command::new("apksigner")
            .args(["sign", "--ks"])
            .arg(&keystore)
            .args([
                "--ks-pass",
                "pass:ephemeral-password",
                "--key-pass",
                "pass:ephemeral-password",
                "--ks-key-alias",
                "fixture",
                "--stamp-signer",
                "--ks",
            ])
            .arg(&keystore)
            .args([
                "--ks-pass",
                "pass:ephemeral-password",
                "--ks-key-alias",
                "fixture",
                "--out",
            ])
            .arg(&apk)
            .arg(&unsigned));
        let (info, published) = verify_and_manifest(apk.to_str().unwrap(), &[]).await.unwrap();
        assert_eq!(info.package_name, "org.example.fixture");
        let replacement = directory.join("replacement.apk");
        std::fs::copy(&apk, &replacement).unwrap();
        std::fs::remove_file(&apk).unwrap();
        assert!(!super::file_matches(&published.files[0]).await);
        super::restore_published_play_files(&published, replacement.to_str().unwrap(), &[])
            .await.unwrap();
        assert!(super::file_matches(&published.files[0]).await);

        std::fs::OpenOptions::new()
            .append(true)
            .open(&apk)
            .unwrap()
            .write_all(b"modified")
            .unwrap();
        assert!(
            verify_and_manifest(apk.to_str().unwrap(), &[])
                .await
                .is_err()
        );
        std::fs::remove_dir_all(directory).unwrap();
    }

    fn command_available(command: &str) -> bool {
        std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|path| path.join(command).is_file())
        })
    }

    fn run(command: &mut Command) {
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
