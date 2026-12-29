# OwnMesh desktop shell (`apps/desktop/src-tauri`)

Real Tauri 2 shell over the OwnMesh trusted core crates (`ownmesh-trust`, `ownmesh-rfb`,
`ownmesh-ssh`, `ownmesh-journal`). Scope: M3 foundation — trusted Rust core, validated IPC
command surface, Rust-owned admin HTTP session, signed inventory/host-policy verification,
in-process SSH + Rust-terminated VncAuth + loopback WebSocket RFB bridge, local root
registry and encrypted journal integration, logging redaction, CSP and navigation guard.

The renderer is built in `apps/desktop`. It reuses web console components
and bundles the pinned, locally patched noVNC client.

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
    core/onboarding.rs        first-device native bundle picker, confirm & Headscale join flow
    core/onboarding/service.rs  Tailscale CLI status/join (Windows named pipe, Linux /dev/stdin)
    core/device_key.rs        post-login P-256 admin/SSH key provisioning & pairing registration
    core/remote_ops.rs        clipboard, capture state, native password prompt, reset stub
    http.rs                   hardened reqwest client, handshake-time TLS pin verifier, RFC 9457 problem parsing
    remote.rs                 RemoteManager: SSH connect, VncAuth, bridge lifecycle, credentials, cadence
    vault.rs                  SecretVault trait, Windows Credential Manager, signer/credential providers
    vault/linux.rs            Linux Secret Service backend (safe libsecret 0.9, no plaintext fallback)
    logging.rs                tracing redaction layer + size-rotated app-data log file
    validate.rs               input validation + hard limits
    error.rs                  CommandError { code, message, retryable, details } + mappings
  tests/                      integration tests (HTTP, TLS pins, SSH+RFB E2E, journal, session)
```

## Environment and build

On Windows the current tests use Rust 1.100.1 GNU, MinGW-w64, Node.js 22+
and WebView2. The Linux build requires GTK 3, WebKitGTK 4.1, and `libsecret-1-dev`
development packages (runtime `.deb` depends on `libsecret-1-0`). Set toolchain paths
for your environment.

```powershell
# Use placeholder paths that match your machine / CI image.
$env:RUSTUP_HOME = '<rustup-home>'
$env:CARGO_HOME  = '<cargo-home>'
$env:PATH        = '<cargo-home>\bin;<mingw64>\bin;' + $env:PATH
cd apps\desktop

npm --prefix ../web ci
npm --prefix ../web run prebuild
npm ci
npm run build
cargo check --locked -p ownmesh-desktop
cargo build --locked -p ownmesh-desktop -j 1
cargo test --locked --workspace -j 1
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

`tauri.conf.json` uses `../dist`, the dedicated desktop Vite build.
`cargo tauri dev` starts `npm run dev` on port 5173.
`cargo tauri build` invokes `npm run build`. Both require the Web assets
and JS dependencies from the preceding setup steps.

## Verification

See [desktop test commands and results](../README.md#building-and-testing)
for the Rust suite, opt-in Go peer, Linux headless TigerVNC fixture,
renderer checks and release gaps. The headless browser test runs against
the desktop distribution with simulated IPC and an isolated RFB server.
It does not exercise a packaged native WebView.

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
user vault), Linux WebKitGTK build, TightVNC / TigerVNC servers, and the
patched noVNC talking through this bridge inside the packaged app.
An earlier Windows debug build produced a non-fatal GNU `ld` manifest-merge
warning. Recheck the embedded Windows manifest before packaging.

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
  (`dangerousDisableAssetCspModification: false`). Production `script-src`
  omits both `'unsafe-inline'` and `'unsafe-eval'`.
* Development mode adds HTTP and WebSocket access to the Vite server on
  localhost port 5173 and permits inline development scripts. Use only
  the trusted local dev server for a debug WebView.

## Command surface

All commands return `Result<T, CommandError>`; arguments are snake_case
(`#[tauri::command(rename_all = "snake_case")]`). `invoke('name', { arg })`.

```ts
type CommandError = { code: string; message: string; retryable: boolean; details?: unknown };
type ApiOutcome = {
  idempotent_replayed: boolean;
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
| `first_device_pick` / `first_device_cancel` / `first_device_confirm` / `first_device_status` / `first_device_resume` | first-run onboarding | native picker / `fingerprint` | Native file chooser + fingerprint confirmation for an unconfigured client/target using an unused Tailscale service (`NETWORK_IN_USE` if already bound). Windows uses `C:\Program Files\Tailscale\tailscale.exe` (PID-verified named pipe); Linux uses `/usr/bin/tailscale` (`/dev/stdin`, caller must be authorized to run the CLI). Passes `--accept-dns=false --accept-routes=false`; no auto-migration, old-account changes, or egress takeover. |
| `device_key_needed` / `device_key_register` | pairing | read only / `action` | The check returns `null`, `first`, `login`, `ssh` or `both`. Registration requires an explicit click and a fresh session. Rust rechecks the selected scope against this source’s current key IDs and preserves the other key on a one-key repair. A conflict or unconfirmed result requires review in Security. |
| `inventory_fetch_verified` | `inventory.get_verified` | — | `GET /api/v1/inventory` through the Rust admin session, `ownmesh_trust::verify_inventory` under persisted trust state with current time, atomic high-water persistence, returns verified targets/grants/certificates. Rejects with fail-closed latch on rollback/equivocation/unknown-key/stale-cert; closes remote sessions on relevant change. |
| `inventory_verify` | — | `envelope_json` | Same verification and persistence without HTTP. IPC requires a current login. |
| `save_device_bundle` | — | `target_id`, `action`, `idempotency_key` | Native dialog and private output for `enroll` and `rotate-token`. Returns only a delivery receipt or a sanitized problem. |
| `host_policy_verify` | managed-host policy | `envelope_json`, `expected_nonce` | `ownmesh_trust::verify_host_policy` under persisted pre-existing pins bound to this device id, nonce, in-memory last `policy_revision` and signed TTL ≤300 s; persists updated pins atomically **before** returning grants. |
| `host_policy_fetch_verified` | managed-host policy | `nonce` | `GET <internal_origin>/internal/v1/host-policy?nonce=<32hex>` (no cookies) → verify → persist pins. |
| `host_policy_status` | — | — | Pin summary + last applied policy metadata. |
| `auth_login` | `auth.login` | `password`, `code?` | `POST /api/v1/session`; captures `mesh_admin_session` cookie + CSRF into Rust memory; body returned with `csrf` stripped. Password is one-shot/zeroized; never logged. |
| `auth_step_up` | `auth.step_up` | `password`, `code?` | `POST /api/v1/session/step-up`; returns `ApiOutcome`. `403 step_up_failed`/`429 rate_limited` pass through with session, cookie, CSRF and `fresh_until` preserved. Only `401 session_invalid` clears the Rust session; emits `auth-state-expired`. |
| `auth_logout` | `auth.logout` | — | Best-effort `DELETE /api/v1/session` (cookie+CSRF+Origin+JSON), unconditional local clear, closes all remote sessions/bridges, emits `auth-state-changed`. |
| `api_request` | `api.request` | `request: { method, path, body?, idempotency_key? }` | Allowlisted admin API proxy (see routes). Rust injects `Origin`, `Cookie`, `X-CSRF-Token`, `Content-Type: application/json`, `Idempotency-Key`; strips `csrf`; `401` clears session (`session_expired: true`), `403 fresh_login_required`/`403 step_up_failed`/`429` never do. |
| `remote_prepare` | `remote.prepare` | `target_id`, `mode` (`view`/`control`) | Verifies inventory not expired, target not revoked, grant, certificate validity and address binding; returns effective mode/clipboard and plan (no network). |
| `remote_connect` | `remote.connect` | `target_id`, `mode` | Opens in-process `russh` connection to the certificate's host-agent address on `:22380` (host key pinned to `ssh_host_fingerprint`, publickey-only with the vault signer, `ownmesh-rfb` subsystem), at most one session. No shell/PTY/forwarding/arbitrary exec. |
| `remote_start_rfb` | `remote.start_rfb` | `session_id`, `attempt_id?` | Uses the matching single-use native prompt result or, when the ID is omitted, the saved credential. Rust performs the RFB handshake and starts the loopback bridge. Returns `{ session_id, ws_url, port, token_ttl_seconds: 30, single_use: true, continuous_updates: false }`. The URL contains a single-use token and is redacted from logs. |
| `remote_disconnect` | `remote.disconnect` | `session_id` | Closes bridge, drops RFB channel, disconnects SSH, emits `remote-session-ended`. |
| `remote_quality` | `remote.quality` | `session_id`, `preset` (`smooth`/`balanced`/`low`) | Records requested update cadence (60/30/15 per second); never Continuous Updates. Auto is resolved client-side. |
| `remote_forget_password` | `remote.forget_password` | `target_id` | Deletes the stored credential for the verified target/host-key/signer binding from the OS vault. |
| `remote_store_password` | `remote.store_password` | `target_id`, `remember?` | Opens the native dialog and verifies the binding again when it closes. Returns `{ target_id, attempt_id }` with a null ID on cancellation. Persistence requires `remember: true` and a successful RFB handshake. |
| `remote_cancel_password` | Local cancellation | `attempt_id` | Discards only the matching pending attempt. Safe after cancellation or completion. |
| `files_pick_local_folder` | `files.pick_local_folder` | Optional existing `root_id` to reselect | Native chooser on the main thread. Returns `null` on cancellation or `{ selection_id, display_name }` on confirmation. |
| `files_register_root` / `files_reselect_root` | Local folder registration | `selection_id` and, for replacement only, the original `root_id` | Redeems a one-use native selection within 120 s. Returns `{ root_id, display_name }`. Absolute paths stay in Rust. |
| `files_list_roots` / `files_remove_root` | Local roots | `root_id` for removal | Manage the local root registry using opaque IDs. |
| `files_connect` | `files.connect` | `target_id` | Requires verified inventory, a current target certificate, files read or write and the device signer. Returns `{ session_id, target_id, remote_root_id, read_only: true }`. |
| `files_list` | `files.list` | `session_id`, `root_id`, `path` | Use the session's `remote_root_id`. Empty path or `.` selects its root. Returns up to 4,096 entries with name, directory flag, optional decimal size and modification time. |
| `files_disconnect` | `files.disconnect` | `session_id` | Ends the SFTP session and invalidates its remote root. |
| `journal_scan` | journals | — | Scans `<app-data>/transfers-v1/*.json`; returns summaries + count of quarantined corrupt entries (no names/paths). |
| `journal_cleanup` | journals | — | Removes journals older than 7 days. |
| `journal_validate_for_resume` | `files.reselect_root` resume check | `journal_id` | Requires vault-held AEAD key; decrypts locators, resolves opaque roots, verifies binding hash/size/mtime/prefix digest; returns `ready`/`needs_reselect`/`restart_required` (no paths). `needs_reselect` is persisted on the record. |
| `app_version`, `prefs_get`, `prefs_set`, `diagnostics_summary` | `app.version`, `prefs.*`, `diagnostics.copy` | — | Non-secret prefs (≤16 KiB, secret-looking keys rejected); redacted diagnostics JSON suitable for copy/support. |
| `files_enqueue`, `files_control`, `files_manage`, `files_set_rate_limit`, `remote_send_clipboard`, `remote_read_clipboard`, `remote_reset_password`, `remote_set_capture`, `updater_check`, `network_status`, `network_refresh` | transfer/clipboard/rotate/updater/network | declared | Always return structured `NOT_IMPLEMENTED` (`{ code: "NOT_IMPLEMENTED", details: { feature } }`). |

### Allowlisted `api_request` routes

Only the three device writes defined by the contract accept an
`Idempotency-Key`: `POST /api/v1/devices`, `DELETE /api/v1/devices/{device}`
and `POST /api/v1/devices/{device}/actions`. They require one URL-safe key of
8–128 characters (`^[A-Za-z0-9_-]{8,128}$`). Rust and `bridge.ts` reject a
missing or invalid key, or a key on any other proxied request, before sending
any HTTP request; callers cannot assume undocumented replay protection.
The proxy forwards the exact key, preserves the `Idempotent-Replayed`
response marker, and returns only the documented problem fields (`code`,
`retryable`, `retry_after_s`, `recovery`) to the WebView. Replayed responses
never carry an enrollment secret body.

The three device writes require a non-empty JSON object success body
(`201`/`200`/`202`). An empty `200`, a `204`, malformed JSON or a non-object
2xx is reported as `unavailable` with `retryable: true` and never as a
success, so the renderer keeps the same idempotency key instead of issuing a
new request. Other endpoints keep their valid empty `204` success contract.

`GET /api/v1/session`, `DELETE /api/v1/session`, `GET /api/v1/overview`,
`GET|POST /api/v1/devices`, `GET|PATCH|DELETE /api/v1/devices/{device}`,
`POST /api/v1/devices/{device}/actions` (body `action` must be one of `disable`,
`enable`, `revoke`, `reset-enrollment`, `rotate-credential`,
`enroll-target`, `rotate-host-key`, `issue-certificate`, `recheck`, `set-egress`, `rename`),
`GET /api/v1/access`, `PUT|DELETE /api/v1/access/rules/{source}/{target}`,
`GET /api/v1/capabilities`, `GET /api/v1/sessions`, `DELETE /api/v1/sessions/{id}`,
`GET /api/v1/trusted-devices`, `DELETE /api/v1/trusted-devices/{id}`,
`GET /api/v1/restore/status`.

`GET /api/v1/traffic` accepts `range=live` alone or `range=5m|24h|7d|30d`
with optional `source=hy2|socks` then `device`.
`GET /api/v1/devices/{device}/host-agent-config` accepts `platform=linux|windows`
then `files_root` in canonical form encoding (1–512 characters), optionally followed by
`&resolve_internal=1`. The encoded request path is limited to 6,400 bytes.
The control plane validates the host folder.
Other paths must start with `/api/v1/`, ≤512 bytes, no `?`, `#`, `%`, `//`, backslash, whitespace or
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
  `instance/subscription_url` (contains the token), `instance/membership_key`,
  `journal/aead_key_v1`, `signer/p256_seed/<device_id>`,
  `signer/admin_p256_seed/<device_id>`, `signer/ssh_registration/<device_id>`,
  `vnc/credential/<target_id>/<binding-hash>`. Windows uses Credential Manager generic
  credentials (`OwnMesh.Desktop.Vault/<key>`, per-user). Linux uses `vault/linux.rs`
  built on safe `libsecret` 0.9 (build: `libsecret-1-dev`, runtime: `libsecret-1-0`; no
  `secret-tool` CLI, no `unsafe`, no plaintext fallback; locked/unavailable states fail
  closed with `VAULT_UNAVAILABLE`). Session cookie and CSRF live only in Rust process
  memory.
* **Admin HTTP client.** Fixed origin from instance config (never accepted from the
  WebView), environment/system proxies disabled (`no_proxy()` and reqwest built without
  `system-proxy`), redirects never followed, system trust store via rustls native roots,
  connect timeout 8 s / total 20 s, body and response caps. An unpinned client keeps
  at most one idle connection per origin for 20 seconds to cover startup and polling.
  With operator pins each request still uses a fresh connection. Certificate pins
  (`OWNMESH_DESKTOP_TLS_PINS_SHA256`, lowercase hex SHA-256 of the server certificate DER)
  are enforced inside the TLS handshake by a custom `ServerCertVerifier` that runs WebPKI
  validation first and then checks the end-entity certificate against the pins — before any
  HTTP request bytes are sent. Pins require `https://`.
* **Step-up / 401 dispatch.** `403 fresh_login_required`, `403 step_up_failed` and
  `429 rate_limited` are returned as structured `ApiOutcome`s/dialog-local errors and never
  clear the session. Only a 401 (or `session_invalid`) clears cookie/CSRF/fresh state and
  emits `auth-state-expired`.
* **Desktop password handling.** Windows uses `CredUIPromptForCredentialsW` with
  `CREDUI_FLAGS_DO_NOT_PERSIST`. Linux uses a native GTK dialog. The WebView
  sends `target_id` and a `remember` flag that defaults to false. Rust keeps
  the derived credential in zeroizing memory. Only an explicit request to
  remember also retains the passphrase until the handshake finishes.
  The renderer passes the opaque `attempt_id` to `remote_start_rfb` once.
  An expired or mismatched ID fails without falling back to the vault.
  Pending attempts expire after 45 seconds. Cancellation, loss of authorization
  and disconnect also discard them. The renderer cancels unused attempts if
  the native dialog returns after navigation or SSH fails before RFB starts.
  A successful RFB handshake and active authorization are required before saving.
  An explicit RFB rejection clears only the matching stored credential.
  Transport failures and authentication throttling preserve it.
  `remote_forget_password` removes the saved copy on this computer.
* **Remote desktop (ADR-0009).** Rust verifies the inventory, target certificate,
  grant and address. It pins the SSH host key to the certificate fingerprint
  before authentication and opens only the `ownmesh-rfb` subsystem via
  `ownmesh-ssh`. VncAuth runs in Rust before the loopback bridge starts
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

The dedicated Vite entry in `../src/main.tsx` mounts the shared console
for provisioned instances. `bridge.ts` relies on typed IPC and a small
list of management routes. The WebView never receives session cookies,
CSRF, VNC passwords or subscription credentials. Login and step-up pass
the entered password to Rust once. Local logout clears pending access and
closes bridges before attempting the best-effort server request. A stale
reply cannot resurrect verified inventory for a previous session.

For Enroll and Rotate token, `save_device_bundle` asks the user to choose
a **new** local JSON file in a native dialog. It reserves a private,
exclusive handle before submitting the action. The generic API proxy
rejects these actions. On success Rust verifies the signed bundle against
its locator, expected device, purpose and configured instance before saving.
The renderer receives only a delivery status. A cancelled chooser does
not issue a request. If the server acknowledges a previous issuance
without returning the secret (`Idempotent-Replayed: true` or
`replay_secret_omitted: true`, even when the response also carries an
unexpected bundle, or when the replay header accompanies a malformed body),
Rust drops and deletes the reserved output and returns only
`delivery: "replayed"` with `idempotent_replayed: true`. It never writes,
returns or exposes a bundle from this path. The UI reports that the original
request completed and offers an explicit replacement; the next Enroll or
Rotate token action uses a fresh key and invalidates the previous open
bundle/preauth. If a 2xx response is empty, malformed, not an envelope, or
does not verify against the expected device, purpose, instance and current
session, Rust cannot confirm whether the server committed a one-time
issuance: it deletes the reserved output and returns `delivery: "unknown"`,
never `saved` or `delivery_failed`. The UI retains the same idempotency key,
so a retry receives the same-key replay receipt instead of silently issuing
a new preauth/bundle. Only after the signed bundle has been fully verified
but the local private write fails does Rust return `delivery:
"delivery_failed"`; the UI then requests an explicit replacement with a
fresh key. A response that arrives after logout or a session change is
rejected as `unknown` and its output is removed. Keep the saved file private,
transfer it securely and delete it after import. Use a private directory on
Linux with kernel support for `openat2`, or a local Windows volume with
persistent ACLs.

### Device write retry keys

The renderer generates one key per unresolved write intent and keeps only
non-secret inputs in memory. A `403 fresh_login_required`, lost transport
response, `409 idempotency_in_progress` (retryable, `retry_after_s`), an empty
or malformed 2xx device-write response (proxy: HTTP 502 `unavailable`
retryable; native: `unknown`) or native `unknown` delivery keeps the same key
for the retry. A terminal `409 idempotency_conflict`, `404`, validation error,
valid JSON success response, verified local write failure (`delivery_failed`)
or replay releases the key so the next user action starts a new request.
Leaving the dialog, changing target/session or signing out clears unresolved
keys. Rust stores no keys and never retries HTTP requests itself. The server
scopes receipts to the admin caller, method/path/body digest (including
`If-Match`) and retains them for 24 h; an expired key is a new
request, not a replay. A lost key or a replay
acknowledgement is handled by an explicit replacement, never by silently
reusing a one-time credential.

`/remote` requests view-only access. The patched noVNC client receives
a single-use loopback URL after Rust completes VncAuth. The renderer
clears visible and offscreen frames on disconnect, withdrawal or hide.
`/files` displays a read-only SFTP listing tied to one approved target.
Both routes refresh signed inventory every 15 seconds while visible.

## Remaining work / not implemented in this milestone

1. **Native password prompt & device key registration (live verification pending).**
   `remote_store_password` (`core/remote_ops.rs`) and `device_key_register`
   (`core/device_key.rs`) are now wired without WebView credential IPC; live OS dialog,
   vault round-trips, and password-ticket rotation (`UNSUPPORTED`) still require
   verification/implementation.
2. **First-device onboarding boundaries.** `first_device_*` (`core/onboarding.rs`,
   `core/onboarding/service.rs`) joins Headscale using an unused local Tailscale service
   only (Windows `C:\Program Files\Tailscale\tailscale.exe`, Linux `/usr/bin/tailscale`
   with CLI authorization prerequisite; `--accept-dns=false --accept-routes=false`).
   Already-bound computers are rejected (`NETWORK_IN_USE`), with no auto-migration, no
   changes to old accounts, and no egress takeover. `reauth`, `proxy_only`, generic
   `network.status`/`network.refresh`, and custom `control_ca` trust remain unwired.
3. **OS vault & CNG signer.** `vault/linux.rs` implements the Linux Secret Service
   backend via `libsecret` 0.9 (not yet verified against a live keyring).
   `VaultSignerProvider` still unseals the 32-byte P-256 seed into zeroized memory; the
   `ownmesh-ssh` CNG/Secret Service non-exportable handle backends remain unwired.
4. **Files and controls.** File operations, streaming transfers, control and manual clipboard
   have handlers. Confirm picker and transfer behavior on installed platforms. Password
   rotation still returns `UNSUPPORTED`.

5. **Background trust refresh.** Visible remote and file routes poll.
   An SSE subscription, OS sleep/lock notifications and background
   managed-host lease refresh remain outstanding. Native file and RFB
   sessions are capped by the original signed authorization deadline.
6. **Shell features.** Tray, single-instance support, updater, automatic
   reconnect remain unavailable.
7. **Bridge pacing.** `remote_quality` records the requested cadence and the patched noVNC
   performs 60/30/15 request pacing; the Rust bridge validates every client message but does
   not itself throttle request rates.
8. **Installed acceptance.** Unsigned installers, Linux GUI tests with a test vault
   and the isolated TigerVNC run are component evidence. See the
   [DESKTOP path](../../../docs/reviews/release-readiness-v1.0.md) for installed tests.
