//! Experimental, read-only Play website lookup. Never forward the long-lived
//! AAS credential, follow redirects, or return raw account data to the UI.
use crate::AppState;
use serde_json::Value;
use std::time::Duration;

const URL: &str = "https://play.google.com/_/PlayStoreUi/data/batchexecute?rpcids=d5TsKd&source-path=%2Fstore%2Fapps%2Fdetails&hl=en&rt=c";
const UNKNOWN: &str = "Unrecognized Google Play device lookup response. Access is unverified.";
const AUTH: &str = "Google Play did not authenticate the device lookup (RPC 16). The download account may still work for APKs.";

pub async fn probe(state: &AppState) -> Result<usize, String> {
    let api = super::session(state)
        .await
        .map_err(|_| "Could not establish a Play session. Run Test connection first.")?;
    let token = api
        .get_auth_token()
        .filter(|s| !s.is_empty())
        .ok_or("No active Play access token.")?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|_| "Could not initialize Google Play lookup.")?;
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("f.req", r#"[[["d5TsKd","[]",null,"generic"]]]"#)
        .finish();
    let mut response = client
        .post(URL)
        .bearer_auth(token)
        .header("Origin", "https://play.google.com")
        .header("X-Same-Domain", "1")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|_| "Could not reach Google Play for device lookup.")?;
    if !response.status().is_success() {
        return Err(format!(
            "Google Play device lookup returned HTTP {}.",
            response.status().as_u16()
        ));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "Incomplete Google Play response.")?
    {
        if bytes.len() + chunk.len() > 512 * 1024 {
            return Err(UNKNOWN.into());
        }
        bytes.extend_from_slice(&chunk);
    }
    parse(std::str::from_utf8(&bytes).map_err(|_| UNKNOWN)?)
}

fn parse(body: &str) -> Result<usize, String> {
    // batchexecute sends an XSSI prefix, length lines and JSON batches.
    let mut result = None;
    for line in body.strip_prefix(")]}'\n").ok_or(UNKNOWN)?.lines() {
        if line.is_empty() || line.parse::<usize>().is_ok() {
            continue;
        }
        let rows: Vec<Value> = serde_json::from_str(line).map_err(|_| UNKNOWN)?;
        for row in rows {
            if row[0] != "wrb.fr" || row[1] != "d5TsKd" {
                continue;
            }
            if !row[5].is_null() {
                return Err(match row[5][0].as_u64() {
                    Some(16) => AUTH.into(),
                    Some(code) => format!("Google Play device lookup failed (RPC {code})."),
                    None => UNKNOWN.into(),
                });
            }
            let payload: Value =
                serde_json::from_str(row[2].as_str().ok_or(UNKNOWN)?).map_err(|_| UNKNOWN)?;
            let entries = payload[0].as_array().ok_or(UNKNOWN)?;
            if result.is_some()
                || !entries
                    .iter()
                    .all(|v| v.as_array().is_some_and(|a| !a.is_empty()))
            {
                return Err(UNKNOWN.into());
            }
            result = Some(entries.len());
        }
    }
    result.ok_or_else(|| UNKNOWN.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_success_can_still_be_unauthenticated() {
        let body =
            ")]}'\n\n105\n[[\"wrb.fr\",\"d5TsKd\",null,null,null,[16],\"generic\"],[\"di\",13]]\n";
        assert_eq!(parse(body).unwrap_err(), AUTH);
    }

    #[test]
    fn counts_only_the_lookup_payload() {
        let body = ")]}'\n[[\"wrb.fr\",\"other\",null],[\"wrb.fr\",\"d5TsKd\",\"[[[1],[2]]]\"]]\n[[\"e\",4]]\n";
        assert_eq!(parse(body), Ok(2));
        assert_eq!(parse(&body.replace("[[1],[2]]", "[]")), Ok(0));
    }

    #[test]
    fn malformed_or_unrelated_responses_never_expose_account_data() {
        for body in [
            "<html>private</html>",
            ")]}'\n[[\"wrb.fr\",\"other\",\"[[]]\"]]",
            ")]}'\n[[\"wrb.fr\",\"d5TsKd\",\"private\"]]",
            ")]}'\n[[\"wrb.fr\",\"d5TsKd\",null]]",
        ] {
            assert_eq!(parse(body).unwrap_err(), UNKNOWN);
        }
    }
}
