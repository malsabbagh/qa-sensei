# `browser-journey/1` Isolated Browser Journey Profile

`browser-journey/1` (`qasensei_v2/profiles/browser_journey.py`) verifies a real
end-to-end note save, reload, service replacement, and fresh-context reopen
journey with visual and behavioral evidence while preserving QA-Sensei v2's
pure-stdlib base wheel (`dependencies = []`).

## Optional Playwright / Chromium Installation

The profile probes Playwright non-destructively with
`importlib.util.find_spec("playwright")`. It never downloads or installs
browsers automatically. When Playwright is absent, `PROFILE_DESCRIPTOR` reports
`installed: false`, `available: false`, and
`missing_prerequisites: ["playwright_not_installed"]`.

Real browser execution requires Playwright 1.48 or later for context-wide
WebSocket routing. To opt in on the first qualification target (`linux/amd64`):

```bash
python3 -m pip install 'playwright>=1.48'
python3 -m playwright install chromium
```

For offline unit tests and CI without browser binaries, use `FakeBrowserDriver`
or the pure-stdlib `HttpJourneyDriver` (for real loopback HTTP services). To
run the opt-in real Playwright test:

```bash
QA_SENSEI_REAL_BROWSER=1 python3 -m unittest discover -s tests -p 'test_browser_journey.py' -v
```

## Action Allowlist and Forbidden Inputs

Only these actions are permitted:

- `navigate`, `fill`, `submit_once`, `assert_visible_text`, `capture_id`
- `reload`, `reopen_route`, `replace_service`, `close_context`, `open_clean_context`

`validate_journey_actions()` rejects arbitrary JavaScript (`js`, `eval`,
`script`, `expression`, `function`), shell execution (`command`, `cmd`,
`shell`, `exec`, `subprocess`), user-supplied origins (`origin`, `base_url`,
`host`), browser extensions, persistent profiles (`user_data_dir`,
`persistent_profile`, `profile_dir`), and product-supplied absolute URLs
(`http://`, `https://`, `file://`, `ws://`, `wss://`, `data:`, `javascript:`,
`blob:`, `//`).

## Origin and Network Containment

`OriginGuard` derives the sole allowed origin from a verified #20
`ServiceHandle` (`http://127.0.0.1:<port>`). Before every phase, the runner
re-verifies `verify_handle_contract(...)` against the expected run ID,
operation ID, subject digest, image digest, platform, scope, active status,
and minimum generation.

Containment rules enforced on every request:

- Exact `http://127.0.0.1:<port>` match (alternate hosts, ports, and schemes
  including `https://`, `file://`, `ws://`, and `wss://` are blocked).
- Declared relative routes and HTTP methods only (`GET`, `HEAD`, `POST`).
- Subresources (images, scripts, stylesheets, iframes), WebSockets, popups,
  and service workers are blocked in `PlaywrightChromiumDriver`.
- Chromium installs WebSocket routing before page creation and applies the
  origin guard to every routed handshake. Chromium's proxy configuration also
  refuses WebSocket connections from browser workers.
- Redirects (`3xx`) are inspected with `max_redirects=0` before fulfillment so
  off-origin hops are aborted before leaving loopback.
- Violation counts and coarse reason codes are recorded without logging raw
  URLs, query strings, headers, or cookies.

## Six-Step Journey

1. **Arrange** — Start or accept a verified handle, verify `handle` contract,
   open fresh clean context 1 bound to `handle["origin"]`, and confirm healthy
   absent state.
2. **Save** — Navigate, fill the frozen note text, and call `submit_once`
   **exactly once** (zero mutating retries). A lost acknowledgement becomes
   `blocked` (`uncertain_submit`) without resubmitting. Assert exact `"Saved"`
   confirmation and a validated nonempty stable ID. Capture
   `save_confirmation` PNG if `captures_dir` is provided.
3. **Reload** — Reload and reopen via the declared relative route, asserting
   exact text and same ID. Story checks with `include_replace=False` finish
   here.
4. **Replace** — Close context 1 and dispose its temporary profile, invoke
   `lifecycle.replace_service(old_handle, ...)` once, and enforce
   `verify_replacement_transition(old_handle, new_handle)` (invalidated prior
   handle, generation `+ 1`, new `app_instance_id`, identical
   `datastore_instance_id`/`datastore_start_identity`/`volume_id`, valid loopback
   origin — a changed port is accepted, same port with unchanged instance or
   changed datastore is refused).
5. **Reopen** — Open fresh clean context 2 bound solely to the replacement
   origin and navigate directly by captured ID without resubmission or
   reseeding. Emit `{"found": true, "same_id": true, "text": ...}` or healthy
   missing `{"found": false, "same_id": false, "text": null}`. Transport errors
   leave `observed: {}` and return `blocked`. Capture `reopen_lookup` PNG if
   `captures_dir` is provided.
6. **Settle** — Always runs in `finally:`. Closes contexts, driver, and
   temporary profiles, then calls `lifecycle.teardown(...)`. Browser and
   service cleanup results are recorded independently as settled effects or
   `unresolved-obligation` records; witnessed failures are preserved alongside
   unresolved cleanup.

## Capture Sanitization and Limits

Optional screenshots are written only to the sibling `captures_dir` (never
inside the evidence bundle) and validated for:

- PNG signature and `IHDR` header.
- At most `8` captures per run, `16 MiB` per file, and `64 MiB` total.
- SHA-256 digest and byte size matching `validate_v2("capture", ...)`.
- Sanitized metadata only (`capture_id`, `role`, `rel_path`, `media_type`,
  `size`, `sha256`, `optional`) — zero credentials, cookies, headers,
  environment dumps, or local absolute paths.

Logs and reason strings scrub bearer tokens, API keys, cookies, passwords,
absolute local paths, and any configured secret markers via
`sanitize_bytes` and `_sanitize_text`.
