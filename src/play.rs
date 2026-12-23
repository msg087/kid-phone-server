//! Google Play as an app source (v0.24.0): looks apps up and fetches their download links through
//! Google's own Play API, the same way Aurora Store does, using a vendored copy of EFF's gpapi
//! crate (vendor/gpapi). The server signs in with the parent's spare Google account - see
//! migrations/0025_google_play.sql for what's stored. Downloading, review and publishing reuse
//! the existing tracked-app pipeline (`handlers::tracked_apps::sync_play_app`).
//!
//! Google can block an account it sees using Play this way (it's against Play's terms), which is
//! why the admin page asks for a spare account rather than the parent's main one.

pub mod remote;

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpapi::Gpapi;
use gpapi::error::ErrorKind as GpapiErrorKind;
use tokio::sync::Mutex;

use crate::AppState;

/// gpapi needs one profile to request a server-side cache copy. This is *not*
/// evidence that a tablet matches it: release offering must use reported
/// device SDK/ABI capabilities once that C1 fixture is available.
const DEVICE_PROFILE: &str = "px_9a";

/// Google's AUTH tokens last about an hour - log in again a little before that.
const SESSION_MAX_AGE: Duration = Duration::from_secs(45 * 60);

/// How long "Sign in using a phone" stays open on the admin page.
pub const SIGNIN_WINDOW_MINUTES: i64 = 10;

#[derive(sqlx::FromRow, Clone, Default)]
pub struct PlaySettings {
    pub id: i64,
    pub email: Option<String>,
    pub aas_token: Option<String>,
    pub signed_in_at: Option<String>,
    pub signin_window_until_ms: Option<i64>,
    pub signin_email: Option<String>,
    pub last_error: Option<String>,
    pub last_ok_at: Option<String>,
}

impl PlaySettings {
    pub fn signed_in(&self) -> bool {
        self.email.is_some() && self.aas_token.is_some()
    }

    /// The "Sign in using a phone" window is open right now.
    pub fn signin_window_open(&self, now_ms: i64) -> bool {
        self.signin_window_until_ms
            .is_some_and(|until| now_ms < until)
    }
}

pub async fn settings(state: &AppState) -> PlaySettings {
    sqlx::query_as::<_, PlaySettings>("SELECT * FROM play_settings WHERE id = 1")
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

/// Runs one gpapi call to completion on a blocking-pool thread. gpapi's futures aren't `Send`
/// (they hold its non-`Send` `Box<dyn Error>` across awaits), so they can't be awaited directly
/// inside axum handlers or the spawned hourly sync - but `Handle::block_on` has no `Send`
/// requirement, and the future is only ever built inside the blocking thread. Its output must be
/// `Send`, which is why every error is flattened to a `String` in there.
async fn run_gpapi<T, F, Fut>(make_future: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, String>>,
{
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || handle.block_on(make_future()))
        .await
        .map_err(|e| format!("Google Play call crashed: {e}"))?
}

/// An error and every cause under it ("error sending request for url (...): connection closed
/// before message completed: ..."), so a failure on the Box says what actually went wrong.
fn describe(error: &(dyn std::error::Error + 'static)) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(inner) = cause {
        let inner_text = inner.to_string();
        if !text.contains(&inner_text) {
            text.push_str(": ");
            text.push_str(&inner_text);
        }
        cause = inner.source();
    }
    text
}

/// One logged-in Play session shared by every caller, so the hourly update check and the admin
/// pages don't each do a full checkin + login. Dropped on sign-out and whenever a call fails.
static SESSION: Mutex<Option<(Arc<Gpapi>, Instant)>> = Mutex::const_new(None);

/// Logs in (checkin, device config upload, AUTH token, terms of service) with the stored AAS
/// token unless a fresh enough session already exists. Records the outcome on `play_settings`
/// so the settings page can say whether Play is working.
async fn session(state: &AppState) -> Result<Arc<Gpapi>, String> {
    let mut guard = SESSION.lock().await;
    if let Some((api, at)) = guard.as_ref() {
        if at.elapsed() < SESSION_MAX_AGE {
            return Ok(api.clone());
        }
    }
    *guard = None;

    let settings = settings(state).await;
    let (Some(email), Some(aas_token)) = (settings.email, settings.aas_token) else {
        return Err("Not signed in to Google Play yet - see Settings → Google Play.".to_string());
    };
    let result = login(email, aas_token).await;
    record_outcome(state, result.as_ref().err()).await;
    let api = Arc::new(result?);
    *guard = Some((api.clone(), Instant::now()));
    Ok(api)
}

async fn login(email: String, aas_token: String) -> Result<Gpapi, String> {
    run_gpapi(move || async move {
        let mut api = Gpapi::new(DEVICE_PROFILE, email.as_str());
        api.set_aas_token(aas_token.as_str());
        let first = api
            .login()
            .await
            .map_err(|e| (describe(&e), e.kind_is_tos()));
        match first {
            Ok(()) => Ok(api),
            // A fresh account has to accept Play's terms once before anything else works.
            Err((_, true)) => {
                api.accept_tos().await.map_err(|e| describe(e.as_ref()))?;
                api.login().await.map_err(|e| describe(&e))?;
                Ok(api)
            }
            Err((message, false)) => Err(format!("Google Play sign-in failed: {message}")),
        }
    })
    .await
}

trait TosCheck {
    fn kind_is_tos(&self) -> bool;
}

impl TosCheck for gpapi::error::Error {
    fn kind_is_tos(&self) -> bool {
        matches!(self.kind(), GpapiErrorKind::TermsOfService)
    }
}

async fn record_outcome(state: &AppState, error: Option<&String>) {
    let query = match error {
        Some(_) => "UPDATE play_settings SET last_error = ? WHERE id = 1",
        None => {
            "UPDATE play_settings SET last_error = ?, last_ok_at = datetime('now') WHERE id = 1"
        }
    };
    sqlx::query(query).bind(error).execute(&state.db).await.ok();
}

/// Any failed Play call might mean the session went stale - start over next time.
async fn drop_session() {
    *SESSION.lock().await = None;
}

/// Swaps a one-time `oauth_token` (the cookie Google's EmbeddedSetup sign-in page sets) for a
/// long-lived AAS token, checks it actually logs in, then stores it. Used by both the phone
/// sign-in (`device_api::play_signin`) and the manual fallback on the settings page.
pub async fn sign_in(state: &AppState, email: &str, oauth_token: &str) -> Result<(), String> {
    let email = email.trim();
    let oauth_token = oauth_token.trim();
    if email.is_empty() || oauth_token.is_empty() {
        return Err("Both the account's email and the sign-in code are needed.".to_string());
    }
    let (owned_email, owned_code) = (email.to_string(), oauth_token.to_string());
    let aas_token = run_gpapi(move || async move {
        let mut api = Gpapi::new(DEVICE_PROFILE, owned_email.as_str());
        api.request_aas_token(owned_code.as_str())
            .await
            .map_err(|e| {
                format!(
                    "Google didn't accept the sign-in code ({}). Codes only work once - sign \
                     in again for a new one.",
                    describe(&e)
                )
            })?;
        api.get_aas_token()
            .map(str::to_string)
            .ok_or_else(|| "Google didn't return a token".to_string())
    })
    .await?;
    // Proves the token works before replacing whatever was stored.
    login(email.to_string(), aas_token.clone()).await?;

    sqlx::query(
        "UPDATE play_settings SET email = ?, aas_token = ?, signed_in_at = datetime('now'), \
         signin_window_until_ms = NULL, signin_email = NULL, last_error = NULL, \
         last_ok_at = datetime('now') WHERE id = 1",
    )
    .bind(email)
    .bind(&aas_token)
    .execute(&state.db)
    .await
    .map_err(|e| e.to_string())?;
    drop_session().await;
    Ok(())
}

pub async fn sign_out(state: &AppState) {
    sqlx::query(
        "UPDATE play_settings SET email = NULL, aas_token = NULL, signed_in_at = NULL, \
         signin_window_until_ms = NULL, last_error = NULL WHERE id = 1",
    )
    .execute(&state.db)
    .await
    .ok();
    drop_session().await;
}

/// Logs in from scratch (ignoring any cached session) - the settings page's "Test" button.
pub async fn test(state: &AppState) -> Result<(), String> {
    drop_session().await;
    session(state).await.map(|_| ())
}

/// What the "Add from Google Play" preview and the update check need to know about an app.
pub struct PlayApp {
    pub package_name: String,
    pub title: String,
    pub developer: String,
    pub version_code: i64,
    pub version_name: String,
    pub icon_url: Option<String>,
    pub download_size: Option<i64>,
}

/// Search cards often omit version and download metadata. Fetch full details
/// for the selected package before accepting a request, not for every card.
pub struct SearchApp {
    pub description: &'static str,
    pub badge: &'static str,
    pub icon_url: Option<String>,
    pub package_name: String,
    pub title: String,
    pub developer: String,
}

// These are editorial starting points, not Play rankings or blanket installation approvals.
// Resolve live listings for this account/region; never fabricate prices, ratings or availability.
pub const STORE_TOPICS: &[(&str, &str, &str)] = &[
    ("learning", "Learning", "educational apps science math"),
    ("games", "Games & puzzles", "puzzle games logic"),
    ("creative", "Art & music", "drawing animation music making"),
    ("reading", "Reading", "books audiobooks reading library"),
];

// Editorial listings can be browsed before linking a Play account. They describe
// apps, not Play availability, approved releases, or an entitlement to install.
pub fn parent_picks(topic: &str, query: &str) -> Vec<SearchApp> {
    let picks = [
        ("learning", "🔭", "Stellarium Mobile", "org.stellarium.mobile", "Explore constellations and planets in a sky map."),
        ("games", "♞", "lichess", "org.lichess.mobileapp", "Practice chess tactics and play a game."),
        ("creative", "🎨", "Sketchbook", "com.adsk.sketchbook", "Draw and paint with pencils, brushes and layers."),
        ("reading", "📚", "Libby", "com.overdrive.mobile.android.libby", "Borrow ebooks and audiobooks with a participating library card."),
        ("learning", "🧮", "Khan Academy", "org.khanacademy.android", "Study math and science with lessons and practice."),
        ("games", "🧩", "PBS KIDS Games", "org.pbskids.gamesapp", "Explore educational games with PBS KIDS characters."),
        ("creative", "🖌", "Krita", "org.krita", "Create illustrations and digital paintings on a tablet."),
        ("reading", "🌐", "Kiwix", "org.kiwix.kiwixmobile", "Download encyclopedias and reference books to read offline."),
        ("learning", "📐", "GeoGebra Calculator Suite", "org.geogebra.android.calculator.suite", "Graph functions and experiment with geometry."),
        ("games", "🟦", "Simon Tatham’s Puzzles", "name.boyle.chris.sgtpuzzles", "Try a collection of single-player logic puzzles."),
        ("creative", "🎹", "Walk Band", "com.gamestar.pianoperfect", "Experiment with virtual instruments and record music."),
        ("reading", "📖", "Read Along", "com.google.android.apps.seekh", "Practice reading stories aloud."),
    ];
    let query = query.trim().to_lowercase();
    picks.into_iter().filter(|(category, _, title, package, description)| {
        (topic.is_empty() || *category == topic)
            && format!("{category} {title} {package} {description}").to_lowercase().contains(&query)
    }).map(|(_, badge, title, package, description)| SearchApp {
        description, badge, title: title.into(), package_name: package.into(),
        developer: String::new(), icon_url: None,
    }).collect()
}

pub async fn browse(state: &AppState, topic: &str) -> Result<Vec<SearchApp>, String> {
    if !topic.is_empty() {
        let (_, _, query) = STORE_TOPICS.iter().find(|(id, _, _)| *id == topic)
            .ok_or("Unknown discovery collection")?;
        return search(state, query).await;
    }
    const PICKS: &[&str] = &[
        "org.pbskids.gamesapp", "org.khanacademy.android", "com.google.android.apps.seekh",
        "org.geogebra.android.calculator.suite", "org.videolan.vlc", "org.stellarium.mobile",
        "com.overdrive.mobile.android.libby", "org.krita", "com.adsk.sketchbook",
        "org.kiwix.kiwixmobile", "com.google.android.apps.artsandculture", "org.lichess.mobileapp",
    ];
    static BROWSE_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);
    let slot = BROWSE_SLOTS.try_acquire().map_err(|_| "Store is busy. Try again shortly.")?;
    let api = session(state).await?;
    run_gpapi(move || async move {
        let _slot = slot;
        let reply = api.bulk_details(PICKS).await.map_err(|_| "Could not load featured apps.".to_owned())?;
        let items = reply.ok_or("Google Play returned no listings.")?.entry.into_iter().filter_map(|entry| entry.item).collect();
        Ok(search_cards(items).into_iter().filter(|app| PICKS.contains(&app.package_name.as_str())).collect())
    }).await
}

pub async fn search(state: &AppState, query: &str) -> Result<Vec<SearchApp>, String> {
    static SEARCH_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3);
    let slot = SEARCH_SLOTS
        .try_acquire()
        .map_err(|_| "Play search is busy. Try again shortly.")?;
    let api = session(state).await?;
    let query = query.to_owned();
    run_gpapi(move || async move {
        let _slot = slot;
        let items = api
            .search_apps(&query)
            .await
            .map_err(|_| "Google Play search is unavailable.".to_owned())?;
        Ok(search_cards(items))
    })
    .await
}

fn search_cards(mut items: Vec<googleplay_protobuf::Item>) -> Vec<SearchApp> {
    let mut cards = Vec::new();
    let mut seen = std::collections::HashSet::new();
    items.reverse();
    while let Some(item) = items.pop() {
        items.extend(item.sub_item.into_iter().rev());
        let app = item.details.and_then(|details| details.app_details);
        if app.is_none() && item.r#type != Some(1) {
            continue;
        }
        let Some(package_name) = app
            .as_ref()
            .and_then(|a| a.package_name.as_ref())
            .or(item.id.as_ref())
            .and_then(|id| parse_package(id))
        else {
            continue;
        };
        if !seen.insert(package_name.clone()) {
            continue;
        }
        cards.push(SearchApp {
            description: "",
            badge: "▦",
            icon_url: item.image.iter().find(|i| i.image_type == Some(4))
                .and_then(|i| i.image_url.clone()).filter(|url| url.starts_with("https://")),
            title: item
                .title
                .or_else(|| app.as_ref().and_then(|a| a.title.clone()))
                .unwrap_or_else(|| package_name.clone()),
            developer: item
                .creator
                .or_else(|| app.and_then(|a| a.developer_name))
                .unwrap_or_default(),
            package_name,
        });
        if cards.len() == 30 {
            break;
        }
    }
    cards
}

async fn details_once(
    state: &AppState,
    package_name: &str,
) -> Result<Option<googleplay_protobuf::DetailsResponse>, String> {
    let api = session(state).await?;
    let package = package_name.to_string();
    run_gpapi(move || async move {
        api.details(package.as_str())
            .await
            .map_err(|e| describe(e.as_ref()))
    })
    .await
}

/// The current Play listing for `package_name`, or an error a parent can read. A failed call is
/// retried once with a brand-new session (fresh login) before giving up.
pub async fn lookup(state: &AppState, package_name: &str) -> Result<PlayApp, String> {
    let response = match details_once(state, package_name).await {
        Ok(r) => r,
        Err(first) => {
            tracing::warn!("Google Play lookup of {package_name} failed, retrying: {first}");
            drop_session().await;
            match details_once(state, package_name).await {
                Ok(r) => r,
                Err(e) => {
                    drop_session().await;
                    return Err(format!("Google Play lookup failed: {e}"));
                }
            }
        }
    };

    let item = response
        .and_then(|r| r.item)
        // Google also answers an empty response when it rejects the sign-in, so say so.
        .ok_or_else(|| {
            format!(
                "Google Play returned nothing for {package_name}: it isn't on Google Play, isn't \
                 available in this country, or the server's Google sign-in stopped working \
                 (press Test on Settings → Google Play)."
            )
        })?;
    let app = item
        .details
        .as_ref()
        .and_then(|d| d.app_details.as_ref())
        .ok_or_else(|| format!("{package_name} isn't an Android app on Google Play."))?;
    let version_code = app
        .version_code
        .ok_or_else(|| format!("Google Play has no installable version of {package_name}."))?;
    // Image type 4 is the app icon in Play's listing data (same as Aurora Store reads it).
    let icon_url = item
        .image
        .iter()
        .find(|i| i.image_type == Some(4))
        .and_then(|i| i.image_url.clone());

    Ok(PlayApp {
        package_name: package_name.to_string(),
        title: item
            .title
            .clone()
            .or_else(|| app.title.clone())
            .unwrap_or_else(|| package_name.to_string()),
        developer: item
            .creator
            .clone()
            .or_else(|| app.developer_name.clone())
            .unwrap_or_default(),
        version_code,
        version_name: app
            .version_string
            .clone()
            .unwrap_or_else(|| version_code.to_string()),
        icon_url,
        download_size: app.info_download_size,
    })
}

/// gpapi's `get_download_info` result: main APK URL, split (name, URL)s, additional files, dex
/// metadata URL.
type DownloadInfo = (
    Option<String>,
    Vec<(Option<String>, Option<String>)>,
    Vec<(Option<String>, Option<String>)>,
    Option<String>,
);

async fn download_info_once(
    state: &AppState,
    package_name: &str,
    version_code: i64,
) -> Result<DownloadInfo, String> {
    let api = session(state).await?;
    let package = package_name.to_string();
    run_gpapi(move || async move {
        api.get_download_info(package.as_str(), Some(version_code))
            .await
            .map_err(|e| describe(&e))
    })
    .await
}

/// Where to download one Play release from.
pub struct PlayFiles {
    pub main_url: String,
    /// The extra "split" APKs Play delivers alongside the main one (`(name, url)`), installed
    /// together with it in one session - e.g. `config.arm64_v8a`, `config.xxhdpi`, `config.en`.
    pub splits: Vec<(String, String)>,
    /// Extra data files (OBB) some games need - not supported.
    pub has_additional_files: bool,
}

/// Download links for one release - retried once with a fresh session, like [lookup].
pub async fn files(
    state: &AppState,
    package_name: &str,
    version_code: i64,
) -> Result<PlayFiles, String> {
    let info = match download_info_once(state, package_name, version_code).await {
        Ok(info) => info,
        Err(first) => {
            tracing::warn!(
                "Google Play download info for {package_name} failed, retrying: {first}"
            );
            drop_session().await;
            match download_info_once(state, package_name, version_code).await {
                Ok(info) => info,
                Err(e) => {
                    drop_session().await;
                    return Err(format!("Google Play wouldn't provide a download: {e}"));
                }
            }
        }
    };
    let (main_url, splits, additional, _dex_metadata) = info;
    Ok(PlayFiles {
        main_url: main_url.ok_or("Google Play didn't provide a download link")?,
        splits: splits
            .into_iter()
            .filter_map(|(name, url)| Some((name?, url?)))
            .collect(),
        has_additional_files: !additional.is_empty(),
    })
}

/// Accepts a Play Store link (`https://play.google.com/store/apps/details?id=com.example&hl=en`)
/// or a bare package name, and returns the package name if it looks like a real one.
pub fn parse_package(input: &str) -> Option<String> {
    let input = input.trim();
    let candidate = match input.split_once("id=") {
        Some((_, rest)) if input.contains("play.google.com") => {
            rest.split(['&', '#']).next().unwrap_or("")
        }
        _ => input,
    };
    let valid_segment = |s: &str| {
        s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    let segments: Vec<&str> = candidate.split('.').collect();
    (segments.len() >= 2 && segments.iter().all(|s| valid_segment(s)))
        .then(|| candidate.to_string())
}

#[cfg(test)]
mod tests {
    use super::parse_package;

    #[test]
    fn search_returns_unique_apps_from_nested_shelves_in_play_order() {
        use googleplay_protobuf::Item;
        let card = |id: &str, kind: i32| Item {
            id: Some(id.into()),
            r#type: Some(kind),
            title: Some("A title".into()),
            creator: Some("A publisher".into()),
            ..Default::default()
        };
        let cards = super::search_cards(vec![Item {
            sub_item: vec![
                card("com.example.draw", 1),
                card("book.example", 5),
                card("com.example.draw", 1),
                card("invalid", 1),
                card("org.example.art", 1),
            ],
            ..Default::default()
        }]);
        assert_eq!(
            cards
                .iter()
                .map(|c| c.package_name.as_str())
                .collect::<Vec<_>>(),
            ["com.example.draw", "org.example.art"]
        );
        assert_eq!(cards[0].developer, "A publisher");
    }

    #[test]
    fn parses_links_and_package_names() {
        assert_eq!(
            parse_package(
                "https://play.google.com/store/apps/details?id=com.disney.disneyplus&hl=en_US"
            ),
            Some("com.disney.disneyplus".to_string())
        );
        assert_eq!(
            parse_package("  com.example.app_2 "),
            Some("com.example.app_2".to_string())
        );
        assert_eq!(parse_package("disney plus"), None);
        assert_eq!(parse_package("com"), None);
        assert_eq!(parse_package("com..app"), None);
        assert_eq!(parse_package("1com.app"), None);
    }
}
