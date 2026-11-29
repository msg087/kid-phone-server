//! GitHub Releases acquisition. Credentials are used only for GitHub's API:
//! release bytes are fetched from the API asset endpoint, then (when GitHub
//! redirects) from a tightly allowlisted HTTPS CDN without credentials.

use std::path::Path;
use std::time::Duration;
use std::net::SocketAddr;

use reqwest::header::{ACCEPT, LOCATION, USER_AGENT};
use reqwest::{Response, StatusCode, Url};
use serde::Deserialize;

const API_ORIGIN: &str = "https://api.github.com";
const API_VERSION: &str = "2022-11-28";
const USER_AGENT_VALUE: &str = "kid-phone-server (self-hosted, github.com)";
const API_TIMEOUT: Duration = Duration::from_secs(15);
const ASSET_TRANSFER_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const MAX_REDIRECTS: usize = 3;

#[derive(Clone, Debug, Deserialize)]
pub struct Asset {
    pub id: i64,
    pub name: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub draft: bool,
    pub assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Repository {
    private: bool,
}

#[derive(Deserialize)]
struct AssetMetadata {
    browser_download_url: String,
}

pub fn validate_repo(repo: &str) -> Result<(), String> {
    let Some((owner, name)) = repo.split_once('/') else {
        return Err("GitHub repository must be owner/repository".into());
    };
    if repo.matches('/').count() != 1
        || !valid_component(owner, 39, false)
        || !valid_component(name, 100, true)
    {
        return Err("invalid GitHub repository identifier".into());
    }
    Ok(())
}

fn valid_component(value: &str, max: usize, dots: bool) -> bool {
    !value.is_empty()
        && value.len() <= max
        && !value.starts_with('-')
        && !value.starts_with('.')
        && !value.ends_with('-')
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || (dots && (byte == b'.' || byte == b'_'))
        })
}

fn token() -> Result<Option<String>, String> {
    if let Some(path) = std::env::var_os("GITHUB_RELEASE_TOKEN_PATH").filter(|p| !p.is_empty()) {
        let token = std::fs::read_to_string(Path::new(&path))
            .map_err(|_| "couldn't read GitHub release token secret".to_string())?;
        let token = token.trim().to_string();
        if token.is_empty() {
            return Err("GitHub release token secret is empty".into());
        }
        return Ok(Some(token));
    }
    Ok(std::env::var("GITHUB_RELEASE_TOKEN")
        .ok()
        .filter(|token| !token.trim().is_empty()))
}

struct Client {
    client: reqwest::Client,
    api_origin: Url,
    token: Option<String>,
}

struct ValidatedCdn {
    host: String,
    addresses: Vec<SocketAddr>,
}

impl Client {
    fn production() -> Result<Self, String> {
        Self::new(API_ORIGIN, token()?)
    }

    fn new(api_origin: &str, token: Option<String>) -> Result<Self, String> {
        let api_origin =
            Url::parse(api_origin).map_err(|_| "invalid GitHub API origin".to_string())?;
        if api_origin.scheme() != "https" && api_origin.host_str() != Some("127.0.0.1") {
            return Err("GitHub API origin must use HTTPS".into());
        }
        let client = reqwest::Client::builder()
            .user_agent(USER_AGENT_VALUE)
            .timeout(API_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            client,
            api_origin,
            token,
        })
    }

    fn api_url(&self, path: &str) -> Result<Url, String> {
        self.api_origin
            .join(path)
            .map_err(|_| "couldn't construct GitHub API URL".to_string())
    }

    fn api_request(&self, url: Url) -> reqwest::RequestBuilder {
        let request = self
            .client
            .get(url)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", API_VERSION)
            .header(USER_AGENT, USER_AGENT_VALUE);
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }

    fn asset_client(&self, cdn: Option<&ValidatedCdn>) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .user_agent(USER_AGENT_VALUE)
            .timeout(ASSET_TRANSFER_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(cdn) = cdn {
            builder = builder.resolve_to_addrs(&cdn.host, &cdn.addresses);
        }
        builder.build().map_err(|error| error.to_string())
    }

    fn asset_api_request(&self, url: Url) -> Result<reqwest::RequestBuilder, String> {
        let request = self
            .asset_client(None)?
            .get(url)
            .header(ACCEPT, "application/octet-stream")
            .header("X-GitHub-Api-Version", API_VERSION);
        Ok(match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        })
    }

    async fn json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, String> {
        let response = self
            .api_request(self.api_url(path)?)
            .send()
            .await
            .map_err(request_error)?;
        if !response.status().is_success() {
            return Err(api_status(response.status()));
        }
        response
            .json()
            .await
            .map_err(|_| "invalid GitHub API response".to_string())
    }

    async fn asset_bytes(&self, repo: &str, asset_id: i64) -> Result<Response, String> {
        let url = self.api_url(&format!("/repos/{repo}/releases/assets/{asset_id}"))?;
        let mut response = self
            .asset_api_request(url)?
            .send()
            .await
            .map_err(request_error)?;
        for _ in 0..MAX_REDIRECTS {
            if response.status().is_success() {
                return Ok(response);
            }
            if !response.status().is_redirection() {
                return Err(api_status(response.status()));
            }
            let redirect = response
                .headers()
                .get(LOCATION)
                .ok_or("GitHub asset redirect has no Location")?
                .to_str()
                .map_err(|_| "GitHub asset redirect has invalid Location")?;
            let url = response
                .url()
                .join(redirect)
                .map_err(|_| "GitHub asset redirect has invalid URL")?;
            let cdn = self.validate_cdn_redirect(&url).await?;
            let client = self.asset_client(cdn.as_ref())?;
            response = client.get(url).send().await.map_err(request_error)?;
        }
        Err("GitHub asset redirect limit exceeded".into())
    }

    async fn validate_cdn_redirect(&self, url: &Url) -> Result<Option<ValidatedCdn>, String> {
        if self.api_origin.host_str() == Some("127.0.0.1")
            && url.scheme() == "http"
            && url.host_str() == Some("127.0.0.1")
            && url.port() == self.api_origin.port()
        {
            return Ok(None);
        }
        if !trusted_redirect(url) {
            return Err("GitHub asset redirect is not a trusted HTTPS CDN".into());
        }
        let Some(host) = url.host_str() else {
            return Err("GitHub asset redirect has no host".into());
        };
        let Ok(addresses) = tokio::net::lookup_host((host, 443)).await else {
            return Err("GitHub asset CDN could not be resolved".into());
        };
        let addresses: Vec<_> = addresses.collect();
        if addresses.is_empty() {
            return Err("GitHub asset CDN resolved to no addresses".into());
        }
        for address in &addresses {
            if !public_address(address.ip()) {
                return Err("GitHub asset CDN resolved to a private address".into());
            }
        }
        Ok(Some(ValidatedCdn {
            host: host.to_owned(),
            addresses,
        }))
    }
}

fn trusted_redirect(url: &Url) -> bool {
    if url.scheme() != "https"
        || url.username() != ""
        || url.password().is_some()
        || url.port().is_some()
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    host == "github-releases.githubusercontent.com"
        || host.ends_with(".github-releases.githubusercontent.com")
        || host == "release-assets.githubusercontent.com"
        || host.ends_with(".release-assets.githubusercontent.com")
        || host == "objects.githubusercontent.com"
        || host.ends_with(".objects.githubusercontent.com")
}

fn public_address(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(address) => {
            !(address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_broadcast()
                || address.is_documentation()
                || address.is_unspecified()
                || address.is_multicast())
        }
        std::net::IpAddr::V6(address) => {
            !(address.is_loopback()
                || address.is_unspecified()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_multicast())
        }
    }
}

fn request_error(error: reqwest::Error) -> String {
    if error.is_timeout() {
        "GitHub request timed out".into()
    } else {
        "GitHub request failed".into()
    }
}

fn api_status(status: StatusCode) -> String {
    match status.as_u16() {
        401 => "GitHub authentication failed".into(),
        403 => "GitHub denied access or rate limited this server".into(),
        429 => "GitHub rate limited this server".into(),
        404 => "GitHub release or repository was not found".into(),
        _ => format!("GitHub API returned {status}"),
    }
}

pub async fn releases(repo: &str) -> Result<Vec<Release>, String> {
    validate_repo(repo)?;
    Client::production()?
        .json(&format!("/repos/{repo}/releases"))
        .await
}

pub async fn latest_release(repo: &str) -> Result<Release, String> {
    validate_repo(repo)?;
    Client::production()?
        .json(&format!("/repos/{repo}/releases/latest"))
        .await
}

pub async fn download_asset(repo: &str, asset_id: i64) -> Result<Response, String> {
    validate_repo(repo)?;
    Client::production()?.asset_bytes(repo, asset_id).await
}

/// Public repositories retain device-side direct downloads. A private repository
/// never exposes its temporary asset URL to a device; it uses the scoped server
/// download of the verified cached bytes instead.
pub async fn public_asset_url(repo: &str, asset_id: i64) -> Result<Option<String>, String> {
    validate_repo(repo)?;
    let client = Client::production()?;
    let repository: Repository = client.json(&format!("/repos/{repo}")).await?;
    if repository.private {
        return Ok(None);
    }
    let asset: AssetMetadata = client
        .json(&format!("/repos/{repo}/releases/assets/{asset_id}"))
        .await?;
    let url = Url::parse(&asset.browser_download_url)
        .map_err(|_| "GitHub returned an invalid public asset URL".to_string())?;
    if url.scheme() != "https" {
        return Err("GitHub returned a non-HTTPS public asset URL".into());
    }
    Ok(Some(asset.browser_download_url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::routing::get;
    use axum::{Router, extract::State};
    use reqwest::header::AUTHORIZATION;
    use std::future::IntoFuture;

    #[derive(Clone)]
    struct Fixture {
        base: String,
    }

    async fn fixture() -> Fixture {
        async fn metadata(headers: HeaderMap) -> &'static str {
            assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer test-token");
            r#"[{"tag_name":"v2","assets":[{"id":42,"name":"app.apk","browser_download_url":"https://ignored"}]}]"#
        }
        async fn asset(
            headers: HeaderMap,
            State(fixture): State<Fixture>,
        ) -> (StatusCode, HeaderMap, Body) {
            assert_eq!(headers.get(AUTHORIZATION).unwrap(), "Bearer test-token");
            let mut headers = HeaderMap::new();
            headers.insert(
                LOCATION,
                HeaderValue::from_str(&format!("{}/binary", fixture.base)).unwrap(),
            );
            (StatusCode::FOUND, headers, Body::empty())
        }
        async fn binary(headers: HeaderMap) -> &'static [u8] {
            assert!(headers.get(AUTHORIZATION).is_none());
            b"verified bytes"
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let fixture = Fixture { base };
        let app = Router::new()
            .route("/repos/owner/repo/releases", get(metadata))
            .route("/repos/owner/repo/releases/assets/42", get(asset))
            .route("/binary", get(binary))
            .with_state(fixture.clone());
        tokio::spawn(axum::serve(listener, app).into_future());
        fixture
    }

    fn install_crypto_provider() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    #[tokio::test]
    async fn authenticates_api_but_not_redirected_binary() {
        install_crypto_provider();
        let fixture = fixture().await;
        let client = Client::new(&fixture.base, Some("test-token".into())).unwrap();
        let release: Vec<Release> = client.json("/repos/owner/repo/releases").await.unwrap();
        assert_eq!(release[0].assets[0].id, 42);
        let bytes = client
            .asset_bytes("owner/repo", 42)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(&bytes[..], b"verified bytes");
    }

    #[tokio::test]
    async fn public_metadata_request_has_no_authorization() {
        install_crypto_provider();
        async fn metadata(headers: HeaderMap) -> &'static str {
            assert!(headers.get(AUTHORIZATION).is_none());
            r#"[{"tag_name":"v2","assets":[]}]"#
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route("/repos/owner/repo/releases", get(metadata));
        tokio::spawn(axum::serve(listener, app).into_future());

        let client = Client::new(&base, None).unwrap();
        let releases: Vec<Release> = client.json("/repos/owner/repo/releases").await.unwrap();
        assert_eq!(releases[0].tag_name, "v2");
    }

    #[tokio::test]
    async fn acquisition_failures_do_not_replace_cached_bytes() {
        install_crypto_provider();
        async fn denied() -> StatusCode {
            StatusCode::FORBIDDEN
        }
        async fn missing() -> StatusCode {
            StatusCode::NOT_FOUND
        }
        async fn rate_limited() -> StatusCode {
            StatusCode::TOO_MANY_REQUESTS
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/denied", get(denied))
            .route("/missing", get(missing))
            .route("/rate-limited", get(rate_limited));
        tokio::spawn(axum::serve(listener, app).into_future());
        let client = Client::new(&base, Some("test-token".into())).unwrap();

        let previous =
            std::env::temp_dir().join(format!("github-cached-{}.apk", std::process::id()));
        tokio::fs::write(&previous, b"previous verified APK")
            .await
            .unwrap();
        for (path, expected) in [
            (
                "/denied",
                "GitHub denied access or rate limited this server",
            ),
            ("/missing", "GitHub release or repository was not found"),
            ("/rate-limited", "GitHub rate limited this server"),
        ] {
            let error = client.json::<Vec<Release>>(path).await.unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(
                tokio::fs::read(&previous).await.unwrap(),
                b"previous verified APK"
            );
        }
        tokio::fs::remove_file(previous).await.unwrap();
    }

    #[test]
    fn rejects_invalid_repositories() {
        for repo in [
            "",
            "owner",
            "owner/repo/extra",
            "../repo",
            "owner/re po",
            "owner/.repo",
        ] {
            assert!(validate_repo(repo).is_err(), "{repo}");
        }
        assert!(validate_repo("owner/repo-name_1.2").is_ok());
    }

    #[test]
    fn rejects_untrusted_redirects() {
        assert!(!trusted_redirect(
            &Url::parse("https://example.test/apk").unwrap()
        ));
        assert!(!trusted_redirect(
            &Url::parse("http://objects.githubusercontent.com/apk").unwrap()
        ));
        assert!(trusted_redirect(
            &Url::parse("https://objects.githubusercontent.com/apk").unwrap()
        ));
        assert!(!trusted_redirect(
            &Url::parse("https://127.0.0.1/apk").unwrap()
        ));
    }

    #[test]
    fn rejects_private_cdn_addresses() {
        for address in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.168.1.1",
            "224.0.0.1",
            "::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(!public_address(address.parse().unwrap()), "{address}");
        }
        assert!(public_address("8.8.8.8".parse().unwrap()));
    }

    #[tokio::test]
    async fn rejects_relative_and_private_redirects() {
        install_crypto_provider();
        async fn relative() -> (StatusCode, HeaderMap) {
            let mut headers = HeaderMap::new();
            headers.insert(LOCATION, HeaderValue::from_static("/private.apk"));
            (StatusCode::FOUND, headers)
        }
        async fn private() -> (StatusCode, HeaderMap) {
            let mut headers = HeaderMap::new();
            headers.insert(
                LOCATION,
                HeaderValue::from_static("https://127.0.0.1/private.apk"),
            );
            (StatusCode::FOUND, headers)
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route("/repos/owner/repo/releases/assets/1", get(relative))
            .route("/repos/owner/repo/releases/assets/2", get(private));
        tokio::spawn(axum::serve(listener, app).into_future());
        let client = Client::new(&base, Some("test-token".into())).unwrap();
        let relative_url = Url::parse("https://api.github.com/repos/owner/repo/releases/assets/1")
            .unwrap()
            .join("/private.apk")
            .unwrap();
        assert!(!trusted_redirect(&relative_url));
        assert_eq!(
            client.asset_bytes("owner/repo", 2).await.unwrap_err(),
            "GitHub asset redirect is not a trusted HTTPS CDN"
        );
    }
}
