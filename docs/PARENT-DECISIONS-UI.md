# Parent decisions UI pass

Implemented:
- Shared request cards directly on Home, Inbox and Requests.
- 72px artwork/fallback, app/child/developer, localized request time.
- Preferred installation source from the other agent's exact
  `google_play`/`mdm_server` model, editable before approval.
- Approve/Decline without leaving the page, pending/error feedback, no claim of
  installation merely because approval succeeded.
- Requests / Important alerts / History; unread alert counts, existing CSRF
  mark-all-read action, friendly event titles, existing grouped failure episodes.
  Technical event payloads are only in History's Advanced disclosure.
- Routine application links/buttons are no longer behind nested Manage menus.
  Direct internet Allow/Block uses the existing authenticated network handler.
  Uninstall is explicitly named; use/time controls link to existing app groups.

Validation: `cargo build`, 104 Rust tests, JavaScript syntax and whitespace checks.
Actual mobile renders: 12 screens at 390px in light/dark, no horizontal overflow
or JavaScript errors. Screenshots:
`device-reports/parent-decisions-20261220/` in the workspace root.
The approval handler was verified with authenticated HTTP. Browser inline
approval was not qualified because the isolated fixture's browser origin does
not match its configured canonical origin; no authentication/origin protections
were relaxed to work around this.

Remaining: age ratings, rich descriptions, screenshots and declared permission
previews are not in the request metadata projection; the UI says rating
unavailable and links to the existing app detail route. Truly independent
one-tap usage blocking requires the coordinated policy model; this UI does not
pretend uninstall is a usage-pause action. Device-side Play completion and actual
installation are owned by the installation-source agent, not this UI pass.

Server version prepared: 0.27.10 (intended server tag v0.27.10); parent APK version
unchanged because no native parent code changed. Nothing committed, tagged,
pushed, published or deployed. This is not full release qualification.
