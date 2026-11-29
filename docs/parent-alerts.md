# Parent alerts

## Event protocol

Device request:

```json
{
  "events": [{
    "event_id": "2bde882b-ae1e-4dcd-b5e3-332a2bd17742",
    "event_type": "app_launch_denied",
    "observed_at": "2026-11-29T13:01:00Z",
    "policy_revision": 14,
    "payload": {"package_name": "org.example.game", "reason": "not_allowed"}
  }]
}
```

Committed/replay response:

```json
{"accepted_event_ids":["2bde882b-ae1e-4dcd-b5e3-332a2bd17742"],"rejected_events":[]}
```

Permanent per-item quarantine response:

```json
{"accepted_event_ids":[],"rejected_events":[{"event_id":"same-id","reason_code":"invalid_event","retryable":false}]}
```

Server-owned request events use deterministic IDs
`request-<app_requests.id>-app_request_created` and
`request-<app_requests.id>-app_request_decided`, source `server`, and payload
`{"request_id":<id>,"package_name":"..."}`. A child must not submit these
event types.

## Implemented

- Migration `0040_parent_events.sql` for durable inbox
  records, per-admin browser subscriptions, and one unique outbox job per
  event/subscription.
- Authenticated `/api/devices/events` ingestion with server-derived device ID
  and receipt time, bounded batches/payloads, stable per-device deduplication,
  conflict quarantine, and no ACK before the transaction commits.
- App request creation and decision append their single logical server event in
  the existing business transaction; no child duplicate can create them.
- Minimal service-worker push display/click behavior: generic text, stable
  tag, `waitUntil`, same-origin numeric inbox destination, and no fetch cache.
- Browser helper only exposes an explicit-gesture, secure-context subscription
  flow; it does not prompt on load.
- Parent alert settings provide session-bound CSRF tokens, subscription/revoke
  endpoints scoped to the current admin, browser status, and account-switch
  replacement rather than a shared token.
- Subscription endpoints are restricted to configured exact HTTPS hosts, reject
  credentials/non-443 ports/oversized keys and private, loopback, link-local,
  multicast or unique-local DNS results. Empty allowlist fails closed.
- The durable worker claims leases, recovers abandoned leases, expires TTLs,
  suppresses unsent work following a supervised restore, and has SQLite-tested
  status transitions for accepted, retryable, failed and 404/410-retired jobs.
- `web-push` 0.11 constructs RFC 8188 encrypted generic payloads and VAPID
  signatures from a protected key file. Payloads contain only `event_ref`.
- Self-selection is now a separate parent-curated
  `tracked_apps.self_selection_enabled` capability; old `family_catalog`
  inventory is preserved but not silently permissioned.

## Configuration and verification

- Delivery uses `web_push::request_builder::build_request::<Vec<u8>>` from
  `web-push` 0.11, then copies its method/headers/body into an isolated
  `reqwest` 0.13 client. The client pins DNS using `resolve_to_addrs`, retains
  the reviewed hostname in the HTTPS URL for SNI/certificate validation, and
  disables redirects, system proxies, cookies, connection reuse and internal
  retries. It has bounded connect/read/total timeouts. No management
  credentials are configured or sent. A missing VAPID key/public key/subject
  or allowlist leaves jobs disabled as `configuration_missing`.
  Required settings are `WEB_PUSH_VAPID_PRIVATE_KEY_PATH`,
  `WEB_PUSH_VAPID_PUBLIC_KEY`, `WEB_PUSH_VAPID_SUBJECT` (a `mailto:` or HTTPS
  contact), and comma-separated exact `WEB_PUSH_ALLOWED_HOSTS`.
- Plain-Pi external-helper restores do not currently create the persistent
  recovery marker; supervised/Box restores do. The helper must write
  `data/push_recovery_required` before replacing SQLite.
- The parent inbox uses the authenticated device identity. An event's
  reported policy revision is advisory.
- Browser and device hardware qualification, especially iOS Home Screen
  behavior and closed/locked delivery, is NOT RUN.

## Validation

No Cargo build, check, test, device/emulator, network provider, or live alert
was run, per task constraints. Static validation performed: Rust formatting,
Node syntax checks, JSON parsing, and the full ordered migration set against
an in-memory SQLite database. Rust tests are included but NOT RUN.
