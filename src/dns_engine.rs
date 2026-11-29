//! Compiles the blocklist feeds/custom domains that every device's own
//! on-device DNS filter (the launcher's `KidVpnService`) resolves its
//! effective per-device list from - see `handlers::device_api::dns_blocklist`.
//!
//! This module used to also run a live, in-process DNS server
//! (`hickory-server`) that devices queried directly, either over plain port
//! 53 (via a Tailscale-exit-node + iptables redirect) or DNS-over-TLS (via
//! Android's Private DNS locked to this Pi's hostname). That approach hit a
//! hard Android limitation - Private DNS strict-mode bootstrap resolution
//! structurally cannot resolve a Tailscale MagicDNS hostname - and was
//! replaced by on-device filtering entirely (see this repo's CLAUDE.md for
//! the full migration writeup). This server's job shrank to just what's
//! below: distributing the compiled list, and ingesting a log of what got
//! blocked (`handlers::dns_filter::show_dns_log`).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::AppState;
use crate::models::{DnsBlocklist, DnsCustomDomain};

/// One curated feed's downloaded, normalized domain set - kept separate per
/// feed (rather than flattened into one big domain->category map) so a
/// device-level override can enable a feed the *global* default has off
/// (impossible if we'd only ever downloaded globally-enabled feeds).
pub struct CompiledList {
    pub blocklist_id: i64,
    pub category: String,
    pub domains: HashSet<String>,
}

struct ValidatedFeedUrl {
    url: reqwest::Url,
    host: String,
    addresses: Vec<SocketAddr>,
}

/// The server's compiled view of "what could a device's on-device filter
/// block" - every defined blocklist feed's domains (regardless of that
/// feed's *global* enabled flag - see [CompiledList]'s doc comment), plus
/// global (device_id IS NULL) custom block domains, minus global custom
/// allow domains. A specific device's actual effective list is resolved from
/// this cheaply at request time (global `enabled` flags + this device's
/// `device_blocklist_overrides`/scoped `dns_custom_domains`, applied on top)
/// - see `handlers::device_api::dns_blocklist` - rather than precomputed per
/// device, since this base rarely changes and per-device overrides are
/// small.
pub struct CompiledBlocklist {
    pub lists: Vec<CompiledList>,
    /// Global (device_id IS NULL) custom block/allow domains, already
    /// lowercased/normalized - kept separate from `lists` since they're not
    /// tied to a `blocklist_id` and always apply regardless of any per-device
    /// blocklist-feed override.
    pub global_custom_block: HashSet<String>,
    pub global_custom_allow: HashSet<String>,
    /// Stable content hash (independent of any device's overrides) - part of
    /// `PolicyResponse.dns_filter_version`'s input, so a client can tell
    /// "did the global list change" without re-fetching the whole thing.
    pub content_hash: String,
}

pub type SharedCompiledBlocklist = Arc<RwLock<CompiledBlocklist>>;

pub fn empty_compiled_blocklist() -> SharedCompiledBlocklist {
    Arc::new(RwLock::new(CompiledBlocklist {
        lists: Vec::new(),
        global_custom_block: HashSet::new(),
        global_custom_allow: HashSet::new(),
        content_hash: String::new(),
    }))
}

/// Downloads/normalizes every *defined* blocklist feed (not just
/// globally-enabled ones - see [CompiledList]) plus global custom domains,
/// and swaps the result into `shared` - called after every
/// settings/blocklist/custom-domain change and on the same hourly refresh as
/// before (see `handlers::dns_filter::run_blocklist_refresh`). If every feed
/// fails to download this cycle (e.g. a total network outage), skips the
/// swap and keeps whatever was compiled last time rather than blanking every
/// device's filter out to nothing - same "log and keep going" instinct used
/// elsewhere in this codebase (e.g. `tracked_apps::sync_one_app`).
pub async fn compile_blocklist(state: &AppState, shared: &SharedCompiledBlocklist) {
    let blocklists = match sqlx::query_as::<_, DnsBlocklist>("SELECT * FROM dns_blocklists")
        .fetch_all(&state.db)
        .await
    {
        Ok(value) => value,
        Err(error) => {
            tracing::error!(
                "cannot read DNS blocklist configuration; keeping last valid snapshot: {error}"
            );
            return;
        }
    };

    let custom = match sqlx::query_as::<_, DnsCustomDomain>(
        "SELECT * FROM dns_custom_domains WHERE device_id IS NULL",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(value) => value,
        Err(error) => {
            tracing::error!("cannot read DNS custom domains; keeping last valid snapshot: {error}");
            return;
        }
    };

    let global_custom_allow: HashSet<String> = custom
        .iter()
        .filter(|d| d.list_type == "allow")
        .filter_map(|d| normalize_domain(&d.domain))
        .collect();
    let global_custom_block: HashSet<String> = custom
        .iter()
        .filter(|d| d.list_type == "block")
        .filter_map(|d| normalize_domain(&d.domain))
        .filter(|d| !global_custom_allow.contains(d))
        .collect();

    let previous: HashMap<i64, CompiledList> = {
        let current = shared.read().await;
        current
            .lists
            .iter()
            .map(|list| {
                (
                    list.blocklist_id,
                    CompiledList {
                        blocklist_id: list.blocklist_id,
                        category: list.category.clone(),
                        domains: list.domains.clone(),
                    },
                )
            })
            .collect()
    };
    let mut lists = Vec::new();

    for list in &blocklists {
        let result = async {
            let validated = validate_feed_url_for_fetch(&list.url).await?;
            let client = reqwest::Client::builder()
                .user_agent("kid-phone-server (self-hosted, dns filter)")
                .timeout(std::time::Duration::from_secs(30))
                // A feed is a configured security boundary. Following a redirect would
                // turn a reviewed public URL into an unreviewed internal request.
                .redirect(reqwest::redirect::Policy::none())
                // Pin the connection to the addresses inspected above. The URL
                // hostname remains intact for HTTPS certificate validation/SNI.
                .resolve_to_addrs(&validated.host, &validated.addresses)
                .build()
                .map_err(|error| error.to_string())?;
            let response = client
                .get(validated.url.clone())
                .send()
                .await
                .map_err(|error| error.to_string())?;
            if !response.status().is_success() {
                return Err(format!("HTTP {}", response.status()));
            }
            let body = read_bounded_response(response).await?;
            parse_feed(&body, &global_custom_allow)
        }
        .await;

        match result {
            Ok(domains) => lists.push(CompiledList {
                blocklist_id: list.id,
                category: list.name.clone(),
                domains,
            }),
            Err(error) => {
                tracing::warn!(
                    "DNS blocklist '{}' refresh failed ({error}); retaining its last validated data",
                    list.name
                );
                if let Some(old) = previous.get(&list.id) {
                    lists.push(CompiledList {
                        blocklist_id: list.id,
                        category: list.name.clone(),
                        domains: old.domains.clone(),
                    });
                }
            }
        }
    }

    if lists.iter().all(|l| l.domains.is_empty()) && !blocklists.is_empty() {
        tracing::error!(
            "DNS blocklist compile produced zero domains across every feed - keeping previous compiled list"
        );
        return;
    }

    let content_hash = {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        let mut list_ids: Vec<i64> = lists.iter().map(|l| l.blocklist_id).collect();
        list_ids.sort();
        for id in list_ids {
            let list = lists.iter().find(|l| l.blocklist_id == id).unwrap();
            let mut sorted: Vec<&String> = list.domains.iter().collect();
            sorted.sort();
            hasher.update(format!("list:{id}\n").as_bytes());
            for d in sorted {
                hasher.update(d.as_bytes());
                hasher.update(b"\n");
            }
        }
        let mut sorted_block: Vec<&String> = global_custom_block.iter().collect();
        sorted_block.sort();
        for d in sorted_block {
            hasher.update(d.as_bytes());
            hasher.update(b"\n");
        }
        hex::encode(hasher.finalize())
    };

    *shared.write().await = CompiledBlocklist {
        lists,
        global_custom_block,
        global_custom_allow,
        content_hash,
    };
}

const MAX_FEED_BYTES: usize = 16 * 1024 * 1024;
const MAX_DOMAINS_PER_FEED: usize = 500_000;

/// Reads a response incrementally so a peer cannot make the process buffer an
/// arbitrarily large body before its configured feed limit is checked.
async fn read_bounded_response(mut response: reqwest::Response) -> Result<Vec<u8>, String> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_FEED_BYTES as u64)
    {
        return Err(format!("body exceeds {MAX_FEED_BYTES} bytes"));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
        if chunk.len() > MAX_FEED_BYTES.saturating_sub(body.len()) {
            return Err(format!("body exceeds {MAX_FEED_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Reject configuration that can turn the downloader into an internal-network
/// request. This public validation entry point retains its simple result for
/// callers that only need validation. Fetches use the resolved addresses from
/// the same validation pass (via `validate_feed_url_for_fetch`) rather than
/// performing a second DNS lookup at connection time.
pub async fn validate_feed_url(raw: &str) -> Result<(), String> {
    validate_feed_url_for_fetch(raw).await.map(|_| ())
}

async fn validate_feed_url_for_fetch(raw: &str) -> Result<ValidatedFeedUrl, String> {
    let url = reqwest::Url::parse(raw).map_err(|error| format!("invalid URL: {error}"))?;
    if url.scheme() != "https" {
        return Err("only HTTPS feed URLs are accepted".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("feed URL must not contain credentials".to_string());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "feed URL has no host".to_string())?;
    if host.eq_ignore_ascii_case("localhost") || host.ends_with(".localhost") {
        return Err("localhost is not a permitted feed destination".to_string());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_private_ip(ip) {
            return Err("private or metadata address is not permitted".to_string());
        }
        return Ok(ValidatedFeedUrl {
            url,
            host: host.to_string(),
            addresses: vec![SocketAddr::new(ip, port)],
        });
    }
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|error| format!("cannot resolve feed host: {error}"))?
        .collect();
    if addresses.is_empty() {
        return Err("feed host resolved to no addresses".to_string());
    }
    for address in &addresses {
        if is_private_ip(address.ip()) {
            return Err("feed host resolves to a private or metadata address".to_string());
        }
    }
    Ok(ValidatedFeedUrl {
        url,
        host: host.to_string(),
        addresses,
    })
}

fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 0 || b == 168 || (b == 0 && c == 2) || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            ip.is_loopback()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_unicast_link_local()
                || ip.is_unique_local()
                || ip.to_ipv4_mapped().is_some()
                || segments[..6].iter().all(|segment| *segment == 0)
                || (segments[0] == 0x0100 && segments[1] == 0)
                || (segments[0] == 0x2001 && matches!(segments[1], 0x0002 | 0x0db8))
        }
    }
}

fn parse_feed(body: &[u8], global_allow: &HashSet<String>) -> Result<HashSet<String>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "feed is not UTF-8 text".to_string())?;
    let mut domains = HashSet::new();
    for line in text.lines() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        let domain = match entry.split_once(char::is_whitespace) {
            Some((ip, domain)) if ip.trim() == "0.0.0.0" || ip.trim() == "127.0.0.1" => {
                domain.trim()
            }
            Some(_) => continue,
            None => entry,
        };
        let Some(domain) = normalize_domain(domain) else {
            continue;
        };
        if !global_allow.contains(&domain) {
            domains.insert(domain);
            if domains.len() > MAX_DOMAINS_PER_FEED {
                return Err(format!("more than {MAX_DOMAINS_PER_FEED} domains"));
            }
        }
    }
    Ok(domains)
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || domain.contains("..") || !domain.contains('.') {
        return None;
    }
    if domain.split('.').any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return None;
    }
    Some(domain)
}

#[cfg(test)]
mod tests {
    use super::{normalize_domain, parse_feed};
    use std::collections::HashSet;

    #[test]
    fn parser_rejects_malformed_entries_and_preserves_valid_empty_feed() {
        let domains = parse_feed(
            b"# comment\n0.0.0.0 Ads.Example.COM.\ninvalid\n127.0.0.1 tracker.example.net\n",
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(domains.len(), 2);
        assert!(domains.contains("ads.example.com"));
        assert!(domains.contains("tracker.example.net"));
        assert!(
            parse_feed(b"# intentionally empty\n", &HashSet::new())
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn domain_normalization_is_strict() {
        assert_eq!(
            normalize_domain(" Child.Example.com. "),
            Some("child.example.com".into())
        );
        assert_eq!(normalize_domain("example..com"), None);
        assert_eq!(normalize_domain("-bad.example"), None);
        assert_eq!(normalize_domain("localhost"), None);
    }
}
