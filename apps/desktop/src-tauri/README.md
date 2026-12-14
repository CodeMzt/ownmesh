# OwnMesh desktop shell (`apps/desktop/src-tauri`)

Real Tauri 2 shell over the OwnMesh trusted core crates (`ownmesh-trust`, `ownmesh-rfb`,
`ownmesh-ssh`, `ownmesh-journal`). Scope: M3 foundation — trusted Rust core, validated IPC
command surface, Rust-owned admin HTTP session, signed inventory/host-policy verification,
in-process SSH + Rust-terminated VncAuth + loopback WebSocket RFB bridge, local root
registry and encrypted journal integration, logging redaction, CSP and navigation guard.

Everything in this directory is new. The only change outside it is adding `"src-tauri"` to
`apps/desktop/Cargo.toml` workspace members (plus the resulting `Cargo.lock` update).
`apps/web` and `third_party/novnc` were not modified.

```text
src-tauri/
  Cargo.toml                  package ownmesh-desktop, lib ownmesh_desktop_lib (rlib)
  build.rs                    tauri_build::build() only (no compiled deployment identity)
  tauri.conf.json             productName OwnMesh, identifier app.ownmesh.desktop, CSP, window, bundle
  capabilities/default.json   main window, permissions: ["core:default"] only
  icons/                      generated from design/brand/shots/app-icon-light-1024.png
  scripts/generate-icons.ps1  reproducible icon generator (PNG 32/128/256/512 + icon.ico)
  src/
    main.rs                   binary entry -> ownmesh_desktop_lib::run()
    lib.rs                    module wiring, Tauri builder, navigation allowlist, setup
    commands.rs               #[tauri::command] wrappers (thin, no business logic)
    core.rs                   AppCore: instance/trust/inventory/host policy/session/remote/journal
    http.rs                   hardened reqwest client, handshake-time TLS pin verifier, RFC 9457 problem parsing
    remote.rs                 RemoteManager: SSH connect, VncAuth, bridge lifecycle, credentials, cadence
    vault.rs                  SecretVault trait, Windows Credential Manager backend, fail-closed Linux, signer/credential providers
    logging.rs                tracing redaction layer + size-rotated app-data log file
    validate.rs               input validation + hard limits
    error.rs                  CommandError { code, message, retryable, details } + mappings
  tests/                      integration tests (HTTP, TLS pins, SSH+RFB E2E, journal, session)
```

## Environment and build

Requirements: Rust 1.80+ (verified with 1.100.1 on the Windows GNU toolchain), a MinGW-w64
`windres`/`ar`/`gcc` on `PATH` for Tauri's Windows resources, Node.js 22+ only for building
`apps/web`, and WebView2 at runtime. Point the toolchain environment variables at your own
installation before building:

```powershell
# Use placeholder paths that match your machine / CI image.
$env:RUSTUP_HOME = '<rustup-home>'
$env:CARGO_HOME  = '<cargo-home>'
$env:PATH        = '<cargo-home>\bin;<mingw64>\bin;' + $env:PATH
cd apps\desktop

cargo check -p ownmesh-desktop
cargo build -p ownmesh-desktop -j 1        # debug binary: target\debug\ownmesh-desktop.exe
cargo test  -p ownmesh-desktop -j 1        # 33 tests (unit + integration)
cargo test  --workspace -j 1               # core crates (78) + desktop shell (33)
```

Notes:

* `-j 1` is recommended on low-memory machines: linking several test binaries that pull Tauri
  in parallel can exhaust the Windows commit limit (`os error 1455`). Serial builds are stable.
* The GNU toolchain was used here (no MSVC build tools available). Only the Windows GNU
  target has been exercised; Linux packaging/builds are untested.
* `[lib] crate-type = ["rlib"]`. The Tauri template's `staticlib`/`cdylib` were dropped for
  this desktop-only build because emitting them on the Windows GNU toolchain broke rlib
  resolution for the binary/tests. Mobile artifacts are out of scope.
* `reqwest` is built with `default-features = false, features = ["rustls-tls-native-roots", "json"]`
  (no system proxy feature, no OpenSSL); TLS is `rustls 0.23` with the `ring` provider chosen
  explicitly (`builder_with_provider`), because several rustls providers are in the graph.

### Frontend bundle dependency

`tauri.conf.json` sets `"frontendDist": "../../web/dist"` (relative to `src-tauri/`, i.e.
`apps/web/dist`). The web console is built separately in `apps/web` (`npm run build`);
nothing from `dist` is copied into `src-tauri`. If `apps/web/dist` is missing, regenerate it
first or `tauri_build` / `generate_context!` will fail. `beforeBuildCommand` and
`beforeDevCommand` are intentionally empty so this build never mutates `apps/web`.

### Dev run

`cargo tauri dev` requires the Tauri CLI (`cargo install tauri-cli --version "^2"`; not
installed in this environment). The dev URL is `http://localhost:5173`, so start the web dev
server in `apps/web` (`npm run dev`) first. Without the CLI, `cargo run -p ownmesh-desktop`
launches the debug binary using the embedded `apps/web/dist` bundle. No installer was
produced here (`cargo tauri build` / NSIS / WiX / `.deb` packaging was not run).

## Verified results in this environment

Environment: Windows x86_64, Rust/Cargo 1.100.1 GNU toolchain, Tauri 2.13.1 / tauri-build
2.8.1, Tauri bundled `apps/web/dist` (`frontendDist: "../../web/dist"`).

| Command | Result |
|---|---|
| `cargo check -p ownmesh-desktop -j 1` | **passed**, exit 0, 0 warnings from `ownmesh-desktop` (only the upstream `russh 0.54.5` future-incompat notice) |
| `cargo test -p ownmesh-desktop -j 1` | **33 passed, 0 failed**: 16 unit (error mapping, validation, logging redaction, cookies/problems, JSON conversion, TLS pin handshake, navigation allowlist, vault) + 7 `core_flows` + 2 `session_api` + 1 `http_hardening` + 2 `journal_roots` + 5 `remote_flow`; 0 tests in `main.rs` |
| `cargo build -p ownmesh-desktop -j 1` | **passed**, exit 0 (cold build 5m45s with `-j 1`; incremental 40s). Produced `target/debug/ownmesh-desktop.exe` (debug symbols, ~386 MB). One non-fatal GNU `ld` warning: `.rsrc merge failure: multiple non-default manifests` |
| `cargo test --workspace -j 1` | **111 passed, 0 failed**, exit 0: 78 core (`ownmesh-trust` 20+4+12, `ownmesh-rfb` 16+8, `ownmesh-ssh` 6+6, `ownmesh-journal` 6) + 33 desktop shell |
| GUI smoke launch (debug exe, manual) | process stayed alive; a main window titled `OwnMesh · 自有组网` was created, WebView2 initialised its `EBWebView` profile under the Tauri app-local data dir, and the redacted log file contained `INFO ownmesh_desktop_lib: OwnMesh desktop started code="app_started" version="1.0.0"`. The process was then stopped. Page rendering/CSP console behaviour inside the WebView was **not** automatically asserted |

`remote_flow` runs the real stack in-process: signed inventory → `remote_connect` →
`russh` SSH to a fake host-agent server on loopback (Ed25519 host key pinned from the target
certificate, publickey auth with the P-256 signer, `ownmesh-rfb` subsystem) →
`remote_start_rfb` → Rust VncAuth (DES) → loopback WebSocket bridge → raw WS client with
`Origin: http://tauri.localhost` doing the downstream None-security RFB handshake → canonical
`SetPixelFormat`/`SetEncodings`/`FramebufferUpdateRequest` forwarded → KeyEvent rejected and
bridge closed on a view-only session → `remote_quality` → unrelated inventory refresh keeps
the session → grant downgrade closes the bridge and ends the session. `http_hardening` runs
against a real loopback HTTP server with `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` pointed at an
unreachable port and asserts direct connectivity plus no redirect following. The TLS pin unit
test runs a real `tokio-rustls` server with an `rcgen` certificate and asserts a matching pin
completes the request while a wrong pin fails in the handshake with `TLS_PIN_MISMATCH`.

Not verified here (honest gaps): WebView page rendering/interactive IPC with the production
CSP, installer bundling (`cargo tauri build`, NSIS/WiX/deb), live Windows Credential Manager
round-trip (tests use `MemoryVault`/`UnavailableVault`; no real secret was written to the
user vault), Linux WebKitGTK build, real host-agent / TightVNC / TigerVNC servers, and the
patched noVNC talking through this bridge inside the packaged app. The non-fatal GNU `ld`
manifest-merge warning above means the embedded Windows manifest should be re-checked (or the
build moved to MSVC) before release packaging.

## Tauri configuration

* `productName: OwnMesh`, `identifier: app.ownmesh.desktop`, version `1.0.0`.
* Main window: label `main`, title `OwnMesh · 自有组网`, 1280×820, min 840×580 (design 06
  §5.4), centered, resizable, `backgroundColor: "#0F0F10"` (dark canvas behind the WebView
  to avoid a white flash; the web UI paints `#FAF9F6` light / `#0F0F10` dark itself),
  `dragDropEnabled: false`, `onNewWindow: { "action": "deny" }`.
* `withGlobalTauri: false`; `assetProtocol.enable: false`.
* Capability `default`: window `main`, `permissions: ["core:default"]`. No shell, HTTP, FS,
  dialog, process, updater or store plugins are present.
* Navigation guard plugin (`ownmesh-navigation-guard`): a WebView may only navigate to
  `http://tauri.localhost`, `https://tauri.localhost`, `tauri://localhost`, or (debug builds
  only) `http://localhost:5173` / `http://127.0.0.1:5173`. Everything else — external
  https, `file:`, `javascript:`, `data:`, the RFB ws URL — is denied.
* Bundle icons: `icons/32x32.png`, `icons/128x128.png`, `icons/128x128@2x.png`,
  `icons/icon.ico` (uncompressed 32-bpp DIB entries 16/24/32/48/64/128/256), `icons/icon.png`
  (512). All generated from `design/brand/shots/app-icon-light-1024.png`; `icon.icns` is not
  produced (macOS is not a supported product target).
* `build.rs` only calls `tauri_build::build()` — no admin domain, overlay CIDR, peer list or
  authority key is compiled in. Deployment identity arrives only through a verified bundle.

### CSP (production, `app.security.csp`)

```text
default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
img-src 'self' data: blob:; font-src 'self';
connect-src 'self' ipc: http://ipc.localhost ws://127.0.0.1:*;
object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

* `connect-src` is limited to self, Tauri IPC and the loopback RFB bridge; no remote origin,
  no wildcard host, no `unsafe-eval`.
* `'unsafe-inline'` in `style-src` is the documented exception for React inline style
  attributes (design 08 §6) and Tauri's own style handling; no inline script is allowed by
  the CSP declaration. Tauri CSP processing stays enabled
  (`dangerousDisableAssetCspModification: false`), so Tauri adds hashes for the bundled
  `index.html` pre-paint script; `script-src` never includes `'unsafe-inline'`/`'unsafe-eval'`.
* `devCsp` adds only `http://localhost:5173` / `ws://localhost:5173` for the Vite dev server
  in addition to the same loopback-RFB and IPC allowances; it is used only in dev mode.

## Command surface

All commands return `Result<T, CommandError>`; arguments are snake_case
(`#[tauri::command(rename_all = "snake_case")]`). `invoke('name', { arg })`.

```ts
type CommandError = { code: string; message: string; retryable: boolean; details?: unknown };
type ApiOutcome = {
  status: number; ok: boolean; body: unknown | null;
  problem: { code: string; title?: string; status?: number; detail?: string;
             retryable: boolean; retry_after_s?: number; recovery?: string; request_id?: string } | null;
  session_expired: boolean;
};
```

| Tauri command | Conceptual (08 §9.3) | Arguments | Behaviour |
|---|---|---|---|
| `instance_current` | `current_instance/status` | — | Non-secret instance view, session view, verified-inventory summary, host-pin summary, fail-closed latch. |
| `session_state` | `session.state` | — | Session flags (`authenticated`, `fresh`, `fresh_until`, `auth_method`, `device`) + active remote session summaries. Never cookies/CSRF. |
| `trust_status` | `trust.status` | — | Persisted trust state (per-kid status, high-water marks, accepted certificates), fail-closed state, host pins. |
| `trust_reset` | `trust.reset` | `confirm` | Requires `confirm: true`; clears the fail-closed latch + verified snapshot, closes remote sessions. |
| `bootstrap_inspect` | `bundle.inspect` | `bundle_json`, `locator?` | Verifies schema, canonical JSON, signature under included active/retiring key, expiry, `s`/`b`/`f` locator binding, full fingerprint. Returns `BundleSummary` (never token/membership key/subscription URL). Persists nothing. |
| `bootstrap_parse_locator` | — | `locator` | Strict locator parse (≤512 bytes, canonical percent-encoding, dev-only loopback http gated). |
| `bootstrap_lookup` | `bundle.fetch` | `locator` | Non-consuming `GET <s>/api/v1/bootstrap/<b>` (no cookie/token/body, no redirect, ≤8 KiB, 404 → `BUNDLE_FETCH_FAILED`), then full verification against the locator. Persists nothing; explicit user action required. |
| `bundle_apply_trust` | partial `bundle.apply` | `bundle_json`, `confirm`, `locator?`, `replace_existing?` | Trust-seed only: verifies bundle, seeds authority `TrustState`, stores subscription URL/token in the OS vault, initializes managed-host pins on first boot, persists `<app-data>/instance.json` atomically. Does **not** consume `/sub`, join overlay, switch profiles or configure networking (`network_profile_applied: false`). |
| `inventory_fetch_verified` | `inventory.get_verified` | — | `GET /api/v1/inventory` through the Rust admin session, `ownmesh_trust::verify_inventory` under persisted trust state with current time, atomic high-water persistence, returns verified targets/grants/certificates. Rejects with fail-closed latch on rollback/equivocation/unknown-key/stale-cert; closes remote sessions on relevant change. |
| `inventory_verify` | — | `envelope_json` | Same verification/persistence without HTTP. |
| `host_policy_verify` | managed-host policy | `envelope_json`, `expected_nonce` | `ownmesh_trust::verify_host_policy` under persisted pre-existing pins bound to this device id, nonce, in-memory last `policy_revision` and signed TTL ≤300 s; persists updated pins atomically **before** returning grants. |
| `host_policy_fetch_verified` | managed-host policy | `nonce` | `GET <internal_origin>/internal/v1/host-policy?nonce=<32hex>` (no cookies) → verify → persist pins. |
| `host_policy_status` | — | — | Pin summary + last applied policy metadata. |
| `auth_login` | `auth.login` | `password`, `code?` | `POST /api/v1/session`; captures `mesh_admin_session` cookie + CSRF into Rust memory; body returned with `csrf` stripped. Password is one-shot/zeroized; never logged. |
| `auth_step_up` | `auth.step_up` | `password`, `code?` | `POST /api/v1/session/step-up`; returns `ApiOutcome`. `403 step_up_failed`/`429 rate_limited` pass through with session, cookie, CSRF and `fresh_until` preserved. Only `401 session_invalid` clears the Rust session; emits `auth-state-expired`. |
| `auth_logout` | `auth.logout` | — | Best-effort `DELETE /api/v1/session` (cookie+CSRF+Origin+JSON), unconditional local clear, closes all remote sessions/bridges, emits `auth-state-changed`. |
| `api_request` | `api.request` | `request: { method, path, body?, idempotency_key? }` | Allowlisted admin API proxy (see routes). Rust injects `Origin`, `Cookie`, `X-CSRF-Token`, `Content-Type: application/json`, `Idempotency-Key`; strips `csrf`; `401` clears session (`session_expired: true`), `403 fresh_login_required`/`403 step_up_failed`/`429` never do. |
| `remote_prepare` | `remote.prepare` | `target_id`, `mode` (`view`/`control`) | Verifies inventory not expired, target not revoked, grant, certificate validity and address binding; returns effective mode/clipboard and plan (no network). |
| `remote_connect` | `remote.connect` | `target_id`, `mode` | Opens in-process `russh` connection to the certificate's host-agent address on `:22380` (host key pinned to `ssh_host_fingerprint`, publickey-only with the vault signer, `ownmesh-rfb` subsystem), at most one session. No shell/PTY/forwarding/arbitrary exec. |
| `remote_start_rfb` | `remote.start_rfb` | `session_id` | Resolves the VNC credential inside Rust (vault), terminates RFB 3.8/VncAuth upstream (selects only VncAuth type 2), starts the ephemeral loopback WebSocket bridge and returns `{ session_id, ws_url, port, token_ttl_seconds: 30, single_use: true, continuous_updates: false }`. `ws_url` carries the 256-bit single-use token; it is the only capability returned to the WebView and is redacted from Debug/logs. |
| `remote_disconnect` | `remote.disconnect` | `session_id` | Closes bridge, drops RFB channel, disconnects SSH, emits `remote-session-ended`. |
| `remote_quality` | `remote.quality` | `session_id`, `preset` (`smooth`/`balanced`/`low`) | Records requested update cadence (60/30/15 per second); never Continuous Updates. Auto is resolved client-side. |
| `remote_forget_password` | `remote.forget_password` | `target_id` | Deletes the stored credential for the verified target/host-key/signer binding from the OS vault. |
| `files_register_root` | (native picker replacement, see gaps) | `path` | Validates an existing absolute folder path, registers an opaque `root_<32hex>` in `<app-data>/roots.json`; returns `{ root_id, display_name }` (never the full path). |
| `files_list_roots` / `files_remove_root` / `files_reselect_root` | `files.reselect_root` | `root_id`, `new_path?` | Manage the root registry (display names only). |
| `journal_scan` | journals | — | Scans `<app-data>/transfers-v1/*.json`; returns summaries + count of quarantined corrupt entries (no names/paths). |
| `journal_cleanup` | journals | — | Removes journals older than 7 days. |
| `journal_validate_for_resume` | `files.reselect_root` resume check | `journal_id` | Requires vault-held AEAD key; decrypts locators, resolves opaque roots, verifies binding hash/size/mtime/prefix digest; returns `ready`/`needs_reselect`/`restart_required` (no paths). `needs_reselect` is persisted on the record. |
| `app_version`, `prefs_get`, `prefs_set`, `diagnostics_summary` | `app.version`, `prefs.*`, `diagnostics.copy` | — | Non-secret prefs (≤16 KiB, secret-looking keys rejected); redacted diagnostics JSON suitable for copy/support. |
| `files_connect`, `files_list`, `files_enqueue`, `files_control`, `files_manage`, `files_set_rate_limit`, `files_pick_local_folder`, `files_disconnect`, `remote_send_clipboard`, `remote_read_clipboard`, `remote_reset_password`, `remote_set_capture`, `updater_check`, `network_status`, `network_refresh` | files/transfer/clipboard/rotate/updater/network | declared | Always return structured `NOT_IMPLEMENTED` (`{ code: "NOT_IMPLEMENTED", details: { feature } }`); never fake success. |

### Allowlisted `api_request` routes

`GET /api/v1/session`, `DELETE /api/v1/session`, `GET /api/v1/overview`,
`GET|POST /api/v1/devices`, `GET|PATCH|DELETE /api/v1/devices/{device}`,
`POST /api/v1/devices/{device}/actions` (body `action` must be one of `enroll`, `disable`,
`enable`, `revoke`, `reset-enrollment`, `rotate-token`, `rotate-credential`,
`enroll-target`, `rotate-host-key`, `issue-certificate`, `recheck`, `set-egress`, `rename`),
`GET /api/v1/access`, `PUT|DELETE /api/v1/access/rules/{source}/{target}`,
`GET /api/v1/capabilities`, `GET /api/v1/sessions`, `DELETE /api/v1/sessions/{id}`,
`GET /api/v1/trusted-devices`, `DELETE /api/v1/trusted-devices/{id}`,
`GET /api/v1/restore/status`.

Paths must start with `/api/v1/`, ≤512 bytes, no `?`, `#`, `%`, `//`, backslash, whitespace or
control characters; dynamic segments are `[A-Za-z0-9_.-]{1,128}` (no `.`/`..`). Bodies are
JSON objects ≤64 KiB (≤4 KiB for access rules, ≤16 KiB for device PATCH); `GET`/`DELETE`
carry no body. `/api/v1/session` creation/step-up and `/api/v1/inventory` are intentionally
**not** in the generic proxy (use the dedicated commands, which verify signatures or keep
credentials in Rust).

### Events emitted

`auth-state-expired` (`{ reason: "session_invalid" }`), `auth-state-changed`
(`{ authenticated: false }`), `remote-session-ended` (`{ session_id, reason }`).

## Security model

* **No deployment identity in the binary.** Instance origins come only from a verified
  signed bootstrap bundle; `instance.json` stores non-secret metadata (origins, device,
  status-bearing authority trust state, bootstrap id, fingerprint).
* **Secrets only in the OS vault or Rust memory.** Vault keys: `instance/subscription_token`,
  `instance/subscription_url` (contains the token), `journal/aead_key_v1`,
  `signer/p256_seed/<device_id>`, `vnc/credential/<target_id>/<binding-hash>`. Windows uses
  Credential Manager generic credentials (`OwnMesh.Desktop.Vault/<key>`, per-user). Linux
  Secret Service is not wired and every operation fails closed with `VAULT_UNAVAILABLE`; there
  is no plaintext fallback. Session cookie and CSRF live only in Rust process memory.
* **Admin HTTP client.** Fixed origin from instance config (never accepted from the
  WebView), environment/system proxies disabled (`no_proxy()` and reqwest built without
  `system-proxy`), redirects never followed, system trust store via rustls native roots,
  connect timeout 8 s / total 20 s, body and response caps, one connection per request
  (`pool_max_idle_per_host(0)`). Operator certificate pins
  (`OWNMESH_DESKTOP_TLS_PINS_SHA256`, lowercase hex SHA-256 of the server certificate DER)
  are enforced inside the TLS handshake by a custom `ServerCertVerifier` that runs WebPKI
  validation first and then checks the end-entity certificate against the pins — before any
  HTTP request bytes are sent. Pins require `https://`.
* **Step-up / 401 dispatch.** `403 fresh_login_required`, `403 step_up_failed` and
  `429 rate_limited` are returned as structured `ApiOutcome`s/dialog-local errors and never
  clear the session. Only a 401 (or `session_invalid`) clears cookie/CSRF/fresh state and
  emits `auth-state-expired`.
* **Remote desktop (ADR-0009).** The WebView sends only `target_id` + `mode`; there is no
  command that accepts a password, passphrase, VNC credential, bridge token or SSH key
  material from the WebView. Rust verifies inventory/target certificate/grant/address, pins
  the SSH host key to the certificate fingerprint before authentication (no TOFU,
  known_hosts, ssh-agent or external `ssh.exe`), opens only the `ownmesh-rfb` subsystem via
  `ownmesh-ssh`, derives/uses the 8-byte VNC credential from the vault provider, zeroizes it,
  terminates VncAuth in Rust, and only then starts the loopback bridge
  (`BridgeConfig::for_tauri()` origins: `http://tauri.localhost`, `https://tauri.localhost`,
  `tauri://localhost`). The bridge binds `127.0.0.1:0`, requires the single-use 256-bit token
  within 30 s, validates `Host`/`Origin`, admits one client, and enforces the RFB validator
  (canonical pixel format, encoding allowlist, grant-gated input/clipboard, no Continuous
  Updates). Effective bridge policy is capped at the session's accepted mode, so a view-only
  session started under a control grant rejects input. Logout, trust fail-closed,
  trust reset, bundle re-import, client disconnect and relevant inventory changes (grant
  downgrade/removal, revocation, address/host-key/certificate change) close the bridge and
  SSH session immediately. Unrelated refresh (expiry-only / same relevant content) does not
  interrupt.
* **Host policy (managed-host role).** Host-policy pins live in
  `<app-data>/host-agent/policy-keys.json` (+ `.initialized` marker), initialized from the
  bundle only on genuine first boot for `device.kind == "target"`; after initialization a
  missing/corrupt file fails closed (`PIN_STATE_MISSING`/`PIN_STATE_CORRUPT`). Verification
  requires a signature under a persisted pre-existing pin, binds nonce/target id/signed TTL,
  rejects revision rollback using the in-memory last-applied revision, and persists
  learned/retired pins atomically before grants are returned. The signed policy itself is
  never persisted.
* **Trust fail-closed.** Inventory verification failures mapped to `TRUST_ROLLBACK`,
  `TRUST_EQUIVOCATION`, `TRUST_KEY_UNKNOWN` or `CERT_REVISION_STALE` set a latch: the
  verified snapshot is cleared, active remote sessions are closed, and further inventory
  verification/remote connections return `TRUST_FAIL_CLOSED` until operator recovery
  (`trust_reset { confirm: true }` or re-importing a bundle with `replace_existing: true`).
  Persisted high-water marks are never advanced by failed documents.
* **Input validation and limits.** Bundle ≤8192 B, locator ≤512 B, inventory ≤512 KiB,
  host-policy envelope ≤256 KiB, password ≤1024 B, TOTP code ≤16 chars, root path ≤4096 B,
  prefs ≤16 KiB, API body limits above, response caps 1 MiB (API) / 256 KiB (host policy) /
  8 KiB (bootstrap). All failures are structured errors; malformed input never panics and raw
  payload details are not echoed (only stable `reason`/`field`/`kid` codes).
* **Logging.** Application code never logs command arguments/results, URLs, cookies,
  clipboard content, file paths, passwords or credentials. `logging::init_logging` writes to
  the Tauri app-log directory with size rotation (2 MiB × 3 files, stderr fallback) and pipes
  every line through `redact_text`: `token=`/bridge URLs, `Cookie`/`Set-Cookie`/
  `Authorization`/`X-CSRF-Token`/`X-OwnMesh-Bootstrap` headers, sensitive JSON fields
  (`password`, `passphrase`, `code`, `csrf`, `*token*`, `*secret*`, `membership_key`, ...),
  `/sub/<token>`, `/usage/<token>`, `/api/v1/bootstrap/<id>` and locator queries.

## Frontend integration (desktop adapter)

`apps/web` was not modified. In a Tauri 2 WebView the IPC primitive is
`window.__TAURI_INTERNALS__.invoke(command, args)` (or `invoke` from `@tauri-apps/api/core`
once added to `apps/web`). The desktop-only adapter can expose only these validated
commands, for example:

```ts
// Planned M3 frontend adapter (documented here; not added to apps/web by this task).
const call = <T>(cmd: string, args?: Record<string, unknown>) =>
  (window as any).__TAURI_INTERNALS__.invoke(cmd, args ?? {}) as Promise<T>;

(window as any).__OWNMESH_DESKTOP__ = {
  version: 1,
  isDesktop: true,
  currentInstance: () => call('instance_current'),
  sessionState: () => call('session_state'),
  bootstrapInspect: (bundle_json: string, locator?: string) =>
    call('bootstrap_inspect', { bundle_json, locator }),
  bootstrapLookup: (locator: string) => call('bootstrap_lookup', { locator }),
  inventoryFetchVerified: () => call('inventory_fetch_verified'),
  authLogin: (password: string, code?: string) => call('auth_login', { password, code }),
  authStepUp: (password: string, code?: string) => call('auth_step_up', { password, code }),
  apiRequest: (request: { method: string; path: string; body?: unknown; idempotency_key?: string }) =>
    call('api_request', { request }),
  remotePrepare: (target_id: string, mode: 'view' | 'control') =>
    call('remote_prepare', { target_id, mode }),
  remoteConnect: (target_id: string, mode: 'view' | 'control') =>
    call('remote_connect', { target_id, mode }),
  remoteStartRfb: (session_id: string) => call('remote_start_rfb', { session_id }),
  remoteDisconnect: (session_id: string) => call('remote_disconnect', { session_id }),
  remoteQuality: (session_id: string, preset: 'smooth' | 'balanced' | 'low') =>
    call('remote_quality', { session_id, preset }),
  // ...same pattern for files_*, journal_*, auth_logout, trust_status, etc.
};
```

Integration notes for M3:

* Map `ApiOutcome.problem.code` / `CommandError.code` to the localized copy already used by
  the web console. On `session_expired: true` or the `auth-state-expired` event, return to
  sign-in; on `step_up_failed`/`rate_limited`/`fresh_login_required`, keep drafts and open
  the step-up dialog.
* Desktop-only routes (Remote, Files, local network status) remain frontend work; the
  remote viewport must load only the bundled patched noVNC from
  `apps/desktop/third_party/novnc/dist` and connect it with `None` security to the
  `ws_url` returned by `remote_start_rfb` (never passing credentials). The noVNC bundle is
  not yet injected into `apps/web/dist`.
* List bootstrap origins/summary fields are already sanitised for direct display.

## Remaining work / not implemented in this milestone

1. **Native password prompt + credential enrollment.** ADR-0009 requires a Tauri/Rust-owned
   native password dialog. Not implemented. Production `remote_start_rfb` therefore resolves
   credentials only from the OS vault (`VaultCredentialProvider`); with no stored entry it
   returns `CREDENTIAL_REQUIRED`. There is intentionally no WebView credential input path.
   No command currently writes a VNC credential or the device P-256 seed into the vault
   (provisioning/registration UI is part of the onboarding work below).
2. **Full `bundle.apply` onboarding.** `/sub/{token}` consumption with
   `X-OwnMesh-Bootstrap`, join→final profile fetch/validation, sing-box/network service
   control, `profile.state`, `onboarding.retry_final`, `network.status`/`network.refresh`
   and reauth flows are not implemented (`bundle_apply_trust` only seeds trust + vault
   secrets). Custom `control_ca` trust from a bundle is not wired; system roots and operator
   certificate pins are used instead.
3. **Windows CNG non-exportable signer.** `VaultSignerProvider` unseals a 32-byte P-256 seed
   from the OS vault into zeroized memory and uses `SoftwareP256Signer`; the CNG handle
   backend in `ownmesh-ssh` remains unwired. Linux Secret Service vault/signer are unwired
   (fail closed).
4. **Files / transfer / clipboard / password rotation.** `ownmesh-transfer` RPC, SFTP/file-op
   flows, transfer queue, rate limiting, Tauri Channels for progress, native folder picker,
   OS clipboard adapter and the password-ticket (`rotate-password`) flow are declared but
   return `NOT_IMPLEMENTED`. Root registry + journal scan/cleanup/resume validation are real.
5. **Background trust refresh and lease loop.** No SSE/polling subscription; inventory must
   be refreshed via commands. `LeaseTracker` / monotonic lease refresh for the managed-host
   role is not wired into the desktop shell (host-policy verification is on-demand and
   stateless between calls apart from in-memory last revision); policy-lease expiry therefore
   does not yet close desktop-side sessions (the host agent remains authoritative). The
   client-side `inventory.subscribe_updates` event and relevant-diff events are not emitted.
6. **Shell features.** Tray icon/menu, close-to-tray confirmation, single-instance plugin,
   native dialogs, OS sleep/lock hooks, input capture/focus hooks, updater (`updater_check`
   returns `NOT_IMPLEMENTED`), reconnect state machine and remote route UI are not
   implemented. Closing the window exits the app.
7. **Bridge pacing.** `remote_quality` records the requested cadence and the patched noVNC
   performs 60/30/15 request pacing; the Rust bridge validates every client message but does
   not itself throttle request rates.
8. **Packaging and real-environment verification.** No installer, no WebView2 launch test,
   no real Windows Credential Manager test, no Linux build/test, and no real host-agent /
   TightVNC / TigerVNC / packaged-noVNC E2E. These require the Windows/Linux release
   pipeline and are tracked as BLOCKED for release gates, not waived.
