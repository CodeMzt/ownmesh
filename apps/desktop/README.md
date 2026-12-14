# OwnMesh desktop core (`apps/desktop`)

Rust workspace for the OwnMesh desktop trusted core (M0.5 / M3 foundation), the Tauri 2
desktop shell (`src-tauri/`), and the pinned patched noVNC package. Only files under
`apps/desktop/` are owned here; contract vectors and docs are read-only inputs.

```text
apps/desktop/
  Cargo.toml                 # workspace: trust, rfb, ssh, journal, src-tauri
  crates/
    trust/                   # ownmesh-trust: canonical JSON, signed trust documents, pins, lease
    rfb/                     # ownmesh-rfb: VncAuth, RFB policy, loopback WebSocket bridge
    ssh/                     # ownmesh-ssh: russh client, P256 signer trait, fixed channels
    journal/                 # ownmesh-journal: AEAD encrypted locator journal, root registry
  src-tauri/                 # ownmesh-desktop: Tauri 2 shell, IPC commands, admin HTTP session,
                             #   SSH/VncAuth/loopback RFB flow, fail-closed vault, CSP/logging
  third_party/novnc/         # pinned noVNC 1.7.0 + first-party narrow patch + build/tests
  README.md                  # this file
```

Still not present (tracked follow-ups, see "Not implemented here"): a packaged installer and
GUI/WebView verification, the full files/transfer/clipboard/rotate/updater commands, the
desktop remote/files routes in the WebView, live OS-vault backends, and the `apps/web`
desktop adapter / noVNC injection.

## Building and testing

Toolchain used (Rust 1.100.1 GNU on Windows, crates fetched from crates.io). Point the
environment variables at your own toolchain; `src-tauri/README.md` records the shell's own
build/test commands and verified results:

```powershell
$env:RUSTUP_HOME = '<path-to-rustup-home>'
$env:CARGO_HOME  = '<path-to-cargo-home>'
$env:PATH        = '<path-to-cargo-bin>;<path-to-mingw-bin>;' + $env:PATH
cd apps/desktop

# Core crates only (78 tests: 20+4+12 trust, 16+8 rfb, 6+6 ssh, 6 journal)
cargo test -p ownmesh-trust -p ownmesh-rfb -p ownmesh-ssh -p ownmesh-journal

# Individual crates
cargo test -p ownmesh-trust        # unit + pin_state + golden-vector integration tests
cargo test -p ownmesh-rfb          # unit + loopback WebSocket bridge integration tests
cargo test -p ownmesh-ssh          # unit + in-process russh server integration tests
cargo test -p ownmesh-journal      # unit + journal integration tests

# Tauri 2 shell (33 tests; needs a built apps/web/dist for the frontendDist context,
# see src-tauri/README.md; -j 1 avoids Windows commit-limit failures when linking Tauri
# test binaries in parallel)
cargo test -p ownmesh-desktop -j 1

# Whole workspace = core crates + Tauri shell (78 + 33 = 111 tests)
cargo test --workspace --locked -j 1

# Patched noVNC: deterministic pin/patch/build verification + Node behavior tests
cd third_party/novnc
node build.mjs --check
node --test tests/novnc-rfb.test.mjs
```

The four core crates were earlier also run with `cargo test --workspace --release` (78 passed).

`russh` is built with `default-features = false, features = ["ring"]` so no OpenSSL/AWS-LC
toolchain is required; the GNU toolchain compiles `ring`'s C sources. `[profile.dev.package."*"]
opt-level = 2` keeps 600k-iteration PBKDF2 and Ed25519/P-256 tests fast.

Integration tests read the shared golden vectors directly from
`contracts/protocol/vectors/{inventory,host-policy,desktop-password,bootstrap,target-certificate,test-keys}.json`.
They are owned by the M0 contracts agent and were **not modified**; vector files that grow
new cases are exercised automatically (e.g. the current 9 inventory vectors including
`verify_only_active_resurrection_rejected`). If those files are absent, trust vector tests
fail rather than pass vacuously.

## Crates and implemented capabilities

### `ownmesh-trust` (`crates/trust`)

* `json` — strict `rfc8785-style-v1` canonical JSON: no floats/exponents, integers limited
  to ±(2^53−1) (plus a separate `parse_json_int64` for non-signed local records),
  NFC-independent code-point key ordering, minimal escaping, duplicate-key rejection, lone
  surrogate rejection. Exposes `Value`, `parse_json`, `to_canonical_string/bytes`, schema helpers.
* `encoding` — canonical unpadded base64url (strict, rejects padding/non-canonical trailing
  bits), lowercase hex, `kid` `[a-z0-9_-]{1,32}`, device id/name grammar, canonical UTC
  `YYYY-MM-DDTHH:MM:SSZ` parsing/formatting, canonical origin validation, strict RFC 3986
  percent-encoding.
* `crypto` — Ed25519 verification (`verify_strict`) with the registered prefixes
  `OwnMesh inventory v1\n`, `OwnMesh target-certificate v1\n`, `OwnMesh host policy v1\n`,
  `OwnMesh desktop password v1\n`; bootstrap signs canonical JSON without prefix and
  fingerprints with `OwnMesh bootstrap v1\n`. SHA-256 helpers and test-key signing helpers.
* `envelope` — `{payload:<object>, signatures:[{kid,signature}]}` parsing with exact-field,
  `kid` grammar, 64-byte signature, and duplicate-`kid` checks.
* `keys` — immutable `KeyBinding`, status-bearing `AuthorityKey`, and the forward-only
  authority status state machine (`next→active`, `active→retiring`, `active|retiring→verify_only`,
  any→`retired`; `verify_only`/`retired` are permanent tombstones; only `active`/`retiring`
  sign inventory; `active`/`retiring`/`verify_only` verify target certificates).
* `inventory` — verifies signed inventories against **pre-existing** trust only:
  witness-only signatures never derive or expand trust; at least one valid signature from
  a pre-existing eligible signer is required; unseen keys may be learned directly only
  from a payload authenticated by such a signer (G3-02 catch-up); every announced
  `active`/`retiring` key must sign (mandatory multi-signing); per-subject high-water
  `sequence`/`revision`/`content_digest` rules (rollback, equal-sequence conflict,
  equal-revision digest mismatch, revision-without-content-change, exact replay idempotency,
  stale/missing signer checks); target certificate embedding verified under
  `active`/`retiring`/`verify_only` keys with per-target monotonic `revision` or identical
  replay; atomic state advance and strict persisted-state round-trip. `content_digest` is
  `SHA-256(canonical(payload − {sequence, issued_at, expires}))`.
* `target_cert` — canonical target certificate parse/verify, `SHA256:<base64>` host
  fingerprint binding, revision monotonic helpers.
* `bootstrap` — strict bundle schema/unknown-field/conditional-field validation, origin
  distinctness, subscription URL/token binding, ≤8192-byte cap, ≤900 s lifetime, 20-minute
  validation window, audit-only metadata/min-version handling, signature under an included
  `active`/`retiring` authority key (no prefix), full fingerprint + display summary,
  canonical locator build/parse with frozen error codes, and `verify_bundle_for_locator`
  binding `s`/`b`/`f`.
* `host_policy` — unified pinned-key acceptance rule shared with tickets: ≥1 valid Ed25519
  signature under a persisted pre-existing current pin; unknown/unpinned witnesses ignored;
  duplicate `kid`/unknown fields/invalid encodings/pinned-kid invalid signature/no pinned
  signature fail closed; signed duration `0 < expires_at − issued_at ≤ host_policy_ttl_s ≤ 300`;
  nonce/target/issued_at skew/expiry/policy_revision rollback checks; new keys learned and
  removed keys retired (tombstoned) only from the verified payload.
* `desktop_password` — ticket response verification under pinned password-ticket keys
  (same rule; ticket envelopes never add/change pins), 30–120 s lifetime, target/source/
  peer-set/challenge/expiry checks, top-level `expires_at == payload.expires`, plus an
  in-memory single-use `TicketReplayGuard`.
* `pin_state` — durable host `policy-keys.json`:
  Linux `/var/lib/ownmesh/host-agent/policy-keys.json`, Windows
  `%ProgramData%\OwnMesh\host-agent\policy-keys.json`; testable path helpers for both;
  schema v1 with immutable key bindings, current/retired tombstones, display-only
  `last_verified_policy_revision` (no grants/peers/leases); temp + fsync + atomic rename
  (+ directory fsync on Unix; `0600`/`0700` modes on Unix); first-boot initialization only
  when neither state file nor `.initialized` marker exists; missing state after
  initialization, corrupt JSON, unknown fields, duplicate keys, bad bindings, or wrong
  schema fail closed and never fall back to stale installation pins; retired kids can never
  be re-announced; binding conflicts rejected.
* `lease` — `MonotonicClock` trait: Windows `GetTickCount64`, Linux `CLOCK_BOOTTIME`
  (both suspend-inclusive), non-suspend-inclusive fallback flagged; `LeaseTracker` with
  `begin_fetch()` before the request, deadline = `fetch_start + signed duration`, signed
  duration validation (default 120 s, max 300 s), `policy_revision` rollback rejection,
  `on_expire`/`on_policy_change` callbacks, `ensure_valid`/`on_resume`/`on_refresh_failed`,
  and fail-closed expiry that never extends from receipt time, wall-clock skew, delays, or
  failed refreshes. Tests cover ±300 s skew, delayed response, suspend-past-expiry, clock
  steps, refresh failure, and revision changes.

Error taxonomy: `TrustError::reason_code()` returns stable snake-case reasons aligned with
the golden vectors (`duplicate_kid`, `no_pre_existing_eligible_signer`,
`key_status_resurrection`, `no_pinned_signature`, …); `TrustError::stable_code()` maps to
the desktop-facing `ErrorCode` enum (`TRUST_ROLLBACK`, `TRUST_EQUIVOCATION`,
`TRUST_KEY_UNKNOWN`, `CERT_REVISION_STALE`, `BUNDLE_INVALID`, `PIN_STATE_CORRUPT`, …).

### `ownmesh-rfb` (`crates/rfb`)

* `credential` — VncAuth credential derivation per `03` §6.2 (exact 8-byte printable ASCII
  pass-through; otherwise `base64url_nopad(PBKDF2-HMAC-SHA256(passphrase,
  "ownmesh/desktop/v1/"||target_id, 600000, dkLen=6))`), implemented with `hmac`+`sha2`;
  DES-ECB VncAuth challenge response with classic VNC bit-reversed key bytes via `des`;
  `Credential` zeroizes on drop and `Debug` prints `Credential([REDACTED])`. Tests check
  PBKDF2 against Node `crypto.pbkdf2Sync` reference values and DES responses against
  noVNC 1.7.0's `core/crypto/des.js` (4 challenge/response vectors).
* `protocol` — fixed canonical `PixelFormat` (32 bpp, depth 24, LE, true-colour, maxima 255,
  shifts 16/8/0), exact 20-byte `SetPixelFormat` validator (zero padding, canonical-only),
  encoding allowlist `[0,1,5,7,-223,-308,-312]` (+ optional `0xc0a1e5ce` extended clipboard
  only when `remote=control && clipboard=true` and enabled), strict incremental RFB 3.8
  post-auth client-message validator (`SetPixelFormat`, `SetEncodings`,
  `FramebufferUpdateRequest` bounds, grant-gated `KeyEvent`/`PointerEvent`/`ClientCutText`
  incl. UTF-8/NUL/64 KiB limits, `ClientFence`, always-rejected `EnableContinuousUpdates`
  (150), unknown messages), `ServerInit` parser with dimension/pixel/name bounds, and
  `QualityPreset`/`RequestPacer` (60/30/15 requested updates/s; achieved FPS separate).
* `auth` — upstream RFB 3.8 handshake terminated in Rust: version must be `RFB 003.008\n`
  (no downgrade), select only VncAuth (2) even if server also offers None (1),
  challenge/response, `SecurityResult` 0/1/2 mapping, `ClientInit(shared=0)`, validated
  `ServerInit`; async over `AsyncRead+AsyncWrite`. Downstream bridge-side handshake offers
  only `None` security and requires `shared=0`.
* `bridge` — binds `127.0.0.1:0` (ephemeral loopback), 256-bit CSPRNG token as URL query
  `ws://127.0.0.1:<port>/rfb?token=<43 chars>` with 30 s redemption window, constant-time
  comparison + canonical encoding check, atomic single-use consumption only after all
  checks pass; strict `Host` == `127.0.0.1:<port>` and exact `Origin` allowlist (defaults
  `http://tauri.localhost`, `https://tauri.localhost`, `tauri://localhost`; wildcards
  rejected); single client (listener dropped immediately on admission; later connections
  refused), rejects wrong/missing headers, wrong token, extra query, wrong path with
  generic HTTP 403 (no CORS, no token echo); `BridgeUrl` Debug/Display redact the token and
  `redact_bridge_tokens` sanitizes logs; after upgrade it performs the RFB None-security
  handshake, sends upstream `ServerInit`, validates every client message before forwarding,
  relays server bytes unchanged, and closes immediately on client disconnect, upstream EOF,
  policy violation/protocol error (WS close 1008/1002), or `BridgeSession::close()`
  (policy change, revocation, lease expiry, navigation, session end).

### `ownmesh-ssh` (`crates/ssh`)

* `signer` — `DeviceSigner` trait (P-256 only) with SSH wire string/mpint encoding;
  `SoftwareP256Signer` (deterministic RFC 6979 P-256 ECDSA test signer; zeroized seed;
  produces OpenSSH public key line, 32-byte X-coordinate base64url matching host-policy
  grant `public_key`, and SSH signature blob `string(alg)||string(mpint r||mpint s)`).
* `platform` — `VaultSignerBackend` trait + `OsVaultSigner<B>` wrapper; `MemoryVaultBackend`
  for tests; platform cfg modules `windows_cng::WindowsCngBackend` (planned NCrypt handle
  non-exportable signing) and `linux_secret_service::LinuxSecretServiceBackend` (planned
  Secret Service → zeroized memory). Native OS-vault calls are **not wired** yet and fail
  closed with `VaultUnavailable`; no code path writes temporary key files.
* `channels` — strict allowlist: subsystems `ownmesh-rfb`, `sftp`, `ownmesh-transfer`; fixed
  exec commands `file-op`, `clipboard-stdio`, `rotate-password` (no arguments). No shell,
  PTY, X11, agent forwarding, remote forwarding, direct-tcpip, or arbitrary exec API exists.
  **Host-agent alignment note:** the exact fixed-exec request names live in
  `crates/ssh/src/channels.rs` (`EXEC_FILE_OP`, `EXEC_CLIPBOARD_STDIO`,
  `EXEC_ROTATE_PASSWORD`); if `services/host-agent` uses different literal names, update
  these constants (single place).
* `client` — `russh` 0.54 client: host key pinned to the target certificate
  `ssh_host_fingerprint` (`HostKeyMismatch` before authentication on mismatch; no TOFU /
  known_hosts fallback), publickey-only auth through `russh::Signer` adapter over
  `DeviceSigner` (returns buffer + `string signature` as russh requires; signature blob
  annotated per RFC 4252/RFC 5656), `SshClientConfig::from_target_certificate` refuses hosts
  not present in the signed certificate addresses, `open_channel` re-validates the
  allowlist, waits for request success/failure with timeout, `authorize_grant` matches a
  verified host-policy grant's P-256 `public_key` against the local signer and exposes
  remote/files/clipboard helpers.

### `ownmesh-journal` (`crates/journal`)

* AEAD-encrypted locators (`local_rel_path_enc`, `remote_rel_path_enc`): AES-256-GCM with
  96-bit CSPRNG nonce and AAD `OwnMesh transfer journal v1\n<journal_id>\n<root_id>\n<field>`,
  unpadded base64url; key only via `VaultKeyProvider` (test-only `MemoryVaultKeyProvider`).
* `Binding` canonical-JSON hash = `journal_id = binding_hash`; strict `JournalRecord`
  matching `contracts/protocol/transfer-journal.schema.json` (all 21 fields, optional
  `transfer_id`/`local_temp_name` direction rules, contiguous `chunk_ranges`,
  `bytes_committed`, `prefix_sha256`, `state`, `updated_at`, int64 `source_mtime_ns`).
  No plaintext paths, filenames, host temp names, or root folder paths in the record.
* `RootRegistry` (opaque root id → folder path, kept outside journals); `validate_for_resume`
  resolves roots/decrypts/recomputes binding hash and verifies source size, mtime, and
  prefix digest: missing root / undecryptable path / binding mismatch → `NeedsReselect`
  (record marked `needs_reselect`); wrong file/source change/prefix mismatch →
  `RestartRequired` (never appends to a wrong file); match → `Ready { offset }`.
* `JournalStore` at `transfers-v1/<journal_id>.json` with atomic writes, strict loads,
  `scan()` returning valid journals plus quarantined corrupt entries, and 7-day TTL cleanup.

### Patched noVNC (`third_party/novnc`)

See `third_party/novnc/README.md` for pin hashes, patch scope, reproduction commands and
the 17 Node tests. Summary: pinned upstream v1.7.0 archive (SHA-256 verified) + narrow
patch touching `core/rfb.js`, `core/display.js`, new `core/ownmesh.js`; canonical
`SetPixelFormat`/RGB decoding, guard encoding allowlist with clipboard-only text extension,
Continuous Updates removed/disabled, 60/30/15 request pacing, `shared=0` default, clipboard
gating, token redaction from logs; deterministic `node build.mjs --check` and
`node --test tests/novnc-rfb.test.mjs` pass.

## Test results (this environment)

* `cargo test --workspace --locked -j 1` — **111 passed, 0 failed** (debug profile,
  2026-12-14).
  - Core crates **78 passed**: `ownmesh-trust` 20 unit + 4 `pin_state` + 12 `vectors`;
    `ownmesh-rfb` 16 unit + 8 `bridge` integration; `ownmesh-ssh` 6 unit + 6 `local_server`
    integration (real in-process russh server on loopback with host-key mismatch, wrong key,
    software signer, OS-vault architecture, fixed channel requests, data echo, signed policy
    grant key match); `ownmesh-journal` 6 integration tests. The four core crates also passed
    **78 / 78** under `cargo test --workspace --release` earlier.
  - Tauri 2 shell (`ownmesh-desktop`, `src-tauri/`) **33 passed**: 16 unit + 7 `core_flows` +
    1 `http_hardening` + 2 `journal_roots` + 5 `remote_flow` + 2 `session_api`.
    `src-tauri/README.md` records the same 33 shell tests and the 111-test workspace run.
* `node build.mjs --check` — passed (archive/patch/patched-tree/dist hashes match the pin).
* `node --test tests/novnc-rfb.test.mjs` — **17 passed, 0 failed**, including the real
  patched `Display`/`RawDecoder` RGB pipeline and real patched `RFB` class wire outputs.
* Vector coverage: all 9 inventory vectors (accepted + rejected expectations including
  K0-only catch-up, mandatory multi-signing, witness-only rejection, tombstone
  non-resurrection, retired→active rejection, verify-only→active rejection), all 8
  host-policy vectors, 5 desktop-password vectors, 2 target-certificate vectors, 2
  bootstrap bundles + valid/invalid locator vectors, plus extra mutation tests.

## Not implemented here / honest gaps

* **Tauri 2 shell / packaged app**: the shell exists under `src-tauri/` and its 33 tests run
  here (validated IPC command surface, Rust-owned admin HTTP session, verified inventory and
  host-policy handling, in-process SSH + Rust VncAuth + loopback RFB bridge, CSP/navigation
  guard, logging redaction, fail-closed vault modules). Not yet done: launching the GUI/WebView
  with the production CSP, installer bundling (NSIS/WiX/`.deb`), Windows Authenticode, Linux
  WebKitGTK build, native password dialog, tray/single-instance/updater, live OS-vault
  round-trips, and a real host-agent + TightVNC/TigerVNC + packaged-noVNC end-to-end run.
* **OS vault live backends**: Windows CNG non-exportable P-256 signing and Linux Secret
  Service keyring integration are architecture/trait + fail-closed cfg modules only. No
  light/real-vault test was run on this machine; no temporary key files are written.
* **Real host-agent + real VNC E2E**: the `ownmesh-rfb` bridge was exercised against an
  in-process fake RFB backend (including real VncAuth + None-security handshake), and SSH
  was exercised against an in-process russh server; connecting to the real Go host-agent
  `:22380`, the real host RFB policy guard, real TightVNC/TigerVNC servers, and running
  the packaged patched noVNC inside a release Tauri WebView with production CSP remain
  integration gates for the lead/M3. `ownmesh-transfer`/SFTP/file-op protocol payloads are
  not implemented in the Rust crates yet (only channel allowlist + opening).
* **Transport wiring**: the SSH channel from `ownmesh-ssh` to the `ownmesh-rfb` bridge is
  glued only by the `src-tauri` remote manager (`RemoteManager`); the core crates keep
  `RfbStream` generic over any `AsyncRead+AsyncWrite`. Pacing in the Rust bridge relies on the
  patched noVNC request cadence + validator; the host guard remains authoritative.
* **Admin HTTP client, trust-state persistence, root registry and journal scan/cleanup** are
  implemented in `src-tauri` (`http.rs`, `core.rs`, `remote.rs`). OS clipboard integration,
  transfer/SFTP/file-op payloads, the password-ticket rotation helper, updater and the
  remote/files WebView UI are not implemented (`NOT_IMPLEMENTED` commands fail closed).
* **Windows ACL restriction** of `%ProgramData%\OwnMesh\host-agent\policy-keys.json` is an
  installer/service concern; the Rust code writes with temp+fsync+rename and sets
  `0600`/`0700` on Unix only.
* **Host-agent exec names** need to be reconciled with the parallel host-agent work (see
  `channels.rs` note above).
* Real Windows CNG/Linux Secret Service tests, Tauri packaging (`package-windows.ps1`,
  `build-linux.sh`), and Windows code signing are out of scope for this run.

## Security notes

* No credential (passphrase, derived 8-byte VNC credential, bridge token) is exposed
  through `Debug`, error messages, URLs in logs, or the bridge’s rejection responses.
  `Credential`, `JournalKey`, TLS session keys/seed buffers and passphrase copies use
  `zeroize::Zeroizing`; the WebView-facing API of this workspace only ever produces the
  ephemeral loopback bridge URL with its single-use token for the patched noVNC.
* Host key verification is pinned and fail-closed before authentication; no system
  OpenSSH/ssh-agent/temp key files are used.
* Trust documents are rejected atomically; failed verification never advances high-water
  marks or pins. Signature lists are witness-only; trust comes only from pre-existing
  trusted state (inventory) or persisted pins (host policy/tickets).
* Journal metadata never contains plaintext path components or host temp basenames; root
  registry values stay outside journal records.
