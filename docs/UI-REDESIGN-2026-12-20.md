# Family product redesign — implementation and qualification

## Status

An incremental UI redesign is implemented in both repositories. **This is not a
deployment-ready claim of completion of the entire brief.** Browser qualification
is recorded below; the changed Android screens still need an approved, correctly
signed build and on-device visual/workflow qualification.

Sources: the user's nine-part redesign brief and both repositories' `CLAUDE.md`.
Askama, Rust handlers, authentication, enrollment, signing, migrations and existing
device authority remain in place. No new frontend framework or schema migration
was introduced. No push, release, deployment or APK installation was performed.

## Ownership and coordination

Work was divided into three non-overlapping implementation lanes, with an
integration/overview lane:

| Lane | Changed areas |
| --- | --- |
| Parent shell | `templates/partials/{head,app_header}.html`, `templates/device_detail.html`, `static/style.css`, `static/product-ui.js`, Android parent's `ConsoleActivity.kt` |
| Child home | `ui/HomeActivity.kt`, `ui/minimalist/{HomeAppearance,MinimalistHomeAdapter}.kt`, home layouts and `home_product_*` resources |
| App experiences | Catalog/store/request/detail templates, `static/{store-product.css,catalog-product.js}`, `TrackedApp` artwork projection, request artwork projection, `ui/discover/`, Discover layouts/resources |
| Integration | `handlers/devices.rs` overview projection and tests, `devices_list.html`, `family-overview.css`, browser checks, theme/filter/picker correctness fixes and this report |

The other agent's manifests, boot/network/firewall/VPN/enforcement changes and
tests were not edited or reverted. A file-ownership coordination notice was queued
to its existing session. Neither emulator was manipulated. Its existing server on
port 43100 and its data were not used for this review.

## Implemented

### Parent

- Five primary destinations: **Home, Apps, Store, Inbox, Settings**.
  Schedules, Locate and Filters remain available as secondary destinations.
- Family overview: recent device presence, explicit stale/missing status,
  pending requests, unread alert count, current reported lock state, schedule
  inheritance, filter intent and available app-group usage.
- Existing authenticated lock/unlock actions directly from device cards;
  **Allow 30 min** is a temporary unlock override, not an increase to app-group
  daily budgets. Offline cards explain deferred delivery.
- Device sections: **Overview, Applications, Controls, Activity, Advanced**.
  Selection survives saves; existing anchors open the appropriate section.
- Compliance results, connection diagnostics, offline PIN and filter exceptions
  are kept out of ordinary overview workflows.
- Application artwork where persisted Play metadata exists; explicit fallbacks
  otherwise. Search/state filtering in the catalog; search and installed,
  available, blocked and installing filters per device.
- App management groups secondary actions under **Manage app**. Technical
  package names are collapsed. Usage pause is explicitly distinguished from
  removing an app: existing app-group Pause keeps apps installed, whereas the
  existing access/removal workflow may request an uninstall.
- Store categories, responsive cards, saved apps, family catalog and request
  inbox remain connected to their existing handlers. Release review/security
  approval behavior was not changed.
- System/light/dark appearance, consistent cards, responsive spacing,
  keyboard focus treatment, reduced-motion handling, browser theme colors and
  accessible hidden states.
- Native parent wrapper gets matching initial loading and system-bar colors.
  The web appearance preference remains web-owned; native bars currently follow
  the system rather than subsequent manual web theme selections.

### Child

- Default 72dp app icons, selectable 64/72/80dp sizes, readable labels and
  font-aware grid density. Existing persistent drag ordering is retained.
- Visual dock with Apps, Store and Appearance. Parent settings remain PIN-gated
  but are moved out of the everyday dock into Appearance/header long-press.
- Built-in gradient wallpapers, accent palette, light/dark presentation and
  layout preferences without opening Android Settings.
- Android's scoped image-only photo picker, persisted per-URI access, bounded
  off-main-thread image decoding, confirmation preview and horizontal crop focus.
  Picker results wait for readiness to be re-established after activity resume;
preview/save do not relax lock/readiness policy.
- Discover uses a recyclable, font-aware `RecyclerView` grid, large actual artwork
  where available, categories, child-facing source buttons, request history,
  offline fallback and request/loading feedback.
- Accepted install requests no longer wait for a full sync/download before
  giving feedback and restoring browsing. The existing sync remains responsible
  for installation and all authority checks.

## Design system

Parent colors are defined through `--color-*` semantic tokens in `style.css`.
Primary solid buttons use `#6254dd`; dark-mode links use a lighter accent while
retaining a contrasting solid button fill. Surfaces, borders and muted text have
explicit light/dark values. Cards use 18–22px radii; desktop content is bounded
around 1120px. Primary navigation targets are at least 52px high. Body typography
uses the platform system font stack. Family/store CSS is feature-scoped.

Child resources use `home_product_*` and `discover_product_*` names. Home icon
sizes and minimum tile dimensions are centralized in `home_product_dimens.xml`.
Wallpaper/arrangement preferences remain presentation-only in `home_appearance`;
the existing launcher theme preference is reused for light/dark color styling.

## Validation and evidence

Local evidence directory: `/tmp/opencode/kids-ui-review/`.
Review screenshots are also collected under
`/code/kids_mdm/device-reports/ui-redesign-20261220/`.

Before screenshots come from the pre-redesign compiled Askama templates and
original tracked static assets. After screenshots come from the rebuilt server
and current static assets. Both use synthetic family data in an isolated database,
not production data. These are browser screenshots, not Android mockups.

- Rust: final `cargo test` with Android build-tools on `PATH`: **99 passed**
  (the concurrent agent added tests during integration).
  This includes three new overview tests for stale evidence, missing telemetry,
  escaping and device/day-scoped usage. `cargo build` also passed.
- Launcher: `:app:compileDebugKotlin :app:testDebugUnitTest` passed using JDK 17
  (**72 unit tests, no failures or skips**).
- Parent wrapper: `:app:compileDebugKotlin` passed using JDK 17.
- Both `lintDebug` tasks completed, **not a clean launcher lint report**:
  launcher lint reports 5 errors, 1 fatal and 156 warnings with non-blocking
  configuration. Fatal/error locations are outside this UI workstream
  (`LocateCommands`, `QuickControls`, Wi-Fi row, manifest and the other agent's
  debug network-security configuration). The parent report has 11 warnings.
  The network configuration finding was sent to its owning agent without editing it.
- Browser: **50 screen configurations**: overview, device, catalog, store and
  requests at 320px/390px/768px/1440px plus 200% root font size, in light/dark.
  No horizontal document overflow or JavaScript page errors.
- Browser interactions: five navigation destinations, section switching,
  unchanged successful form payloads with/without enhancement, real
  authenticated 30-minute unlock handler, catalog no-results filtering,
  computed light/dark backgrounds, deep links and persisted manual appearance.
- JavaScript syntax and whitespace checks passed.
- Temporary graph indexes were initialized outside the repositories and
  `gographify status` verified freshness for both. No graph/MCP configuration
  was changed.

Visual inspection found and corrected bugs not detected by compilation:
default system-dark styling was being overridden by later light tokens;
author CSS made `hidden` catalog cards remain visible; large text overflowed the
header; wallpaper bounds decoding incorrectly treated its expected null result
as failure; photo results were discarded before async readiness returned.
Integration also caught concurrently added enforcement evidence squeezing mobile
app names into one-letter columns. The evidence was preserved in expandable
device-report details, and app rows now use a bounded grid layout.

## Deliberately unfinished / not visually qualified

1. **Battery and total screen-time telemetry:** the current API does not report
   either. The overview says battery **Not reported** and labels partial usage
   **app groups**, not total screen time. Adding telemetry needs coordinated
   client/API/storage work.
2. **Android visual acceptance:** no before/after Android screenshot comparison
   for this build. Android 16 portrait/landscape, small/large tablets, large fonts,
   themes, drag persistence, photo cropping and installs/requests still need
   actual screen inspection. Repository rules prohibit local APK installation;
   no release/push was made to get around that rule.
3. **Photo picker under mandatory kiosk policy:** scoped picker UI/API is
   implemented, but the current enforcement layer restricts starting external
   activities. Picker availability must be qualified under the actual device
   policy. No Settings/file-manager exemption or temporary policy bypass was
   added to make it appear functional.
4. **Unified app detail:** permission/network/schedule actions are discoverable,
   but their full editors still use existing dedicated screens. This is not yet
   the requested single-screen editor with complete inherited/effective controls.
5. **Retry failed installations:** real reasons/progress remain intact; there is
   no new force-retry protocol. Uninstall/reinstall is not offered as a fake retry.
6. **Artwork coverage:** persisted Play artwork is used, but OS-only installed
   apps do not currently report icons. Unsigned-in curated fallback collections
   show category art rather than pretending to have fetched Play artwork.
7. **Native parent:** compiled only. WebView rendering, manual-theme/system-bar
   synchronization and native back/notification flows require device review.
8. **Security/usability behavior:** reviewed but not relaxed in this wave.
   Current source masks normal notification access and limits native Wi-Fi/
   Bluetooth configuration; safe in-launcher Quick Controls remain the intended
   access. Recents is conditional on the effective lock-task feature calculation.
   Locked mode remains tighter. Broader notification/recents/radio access needs a
   deliberate configurable policy design and enforcement-agent coordination.

The existing mandatory controls on installation, Settings, account/security
administration, VPN and reset were not loosened. Passing UI builds/tests is not
proof that these controls work on every Android/OEM build.

## Reproduction and rollback

Browser harness/fixture/scripts and logs are in `/tmp/opencode/kids-ui-review/`;
their fixture database is separate from repository `data/`.
Android check logs are `/tmp/opencode/kids-ui-{launcher,parent}-check.log`;
Rust results are `/tmp/opencode/kids-ui-server-tests.log`.

Changes are uncommitted and no schema migration was added. To roll back, review
and reverse **only the UI-owned changes listed above**, including new feature
assets. Do not reset entire repositories or discard the concurrent network work.
