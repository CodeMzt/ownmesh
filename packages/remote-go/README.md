# packages/remote-go — shared Go remote engine

Module `ownmesh/remote-go` (Go 1.24.5). Shared protocol/security core for the
HarmonyOS and Android remote clients, and the reference pieces reused by the
separate `services/host-agent` (per 03 §8, 04, 09, 12, ADR-0006, G3-02/G3-03/G3-05).
All files are `SPDX-License-Identifier: GPL-3.0-or-later`.

This package contains the Go engine and C ABI. Android builds compile the JNI facade
into the same shared object. VPN, platform UI and host-agent code live separately.

## Layout

| Path | Contents |
|---|---|
| `pkg/remote` | Public Go API: engine core aliases, trust/bundle/locator/inventory/host-policy/lease verification, VncAuth helpers |
| `internal/trust` | Canonical JSON (`rfc8785-style-v1`), strict base64url, Ed25519 envelopes, target certificates, signed inventory trust state machine (G3-02 catch-up, tombstones), bootstrap bundle/fingerprint/locator, host-policy & password-ticket verification with persisted pins, monotonic lease, atomic `policy-keys.json` store |
| `internal/vnc` | Desktop credential derivation (03 §6.2: PBKDF2-HMAC-SHA256 600,000, 6 bytes → 8 base64url chars; 8 printable ASCII passthrough) and VncAuth DES challenge-response (`crypto/des`, VNC key bit reversal) |
| `internal/rfb` | RFB 3.8 client core: handshake, engine-terminated VncAuth, canonical `SetPixelFormat`, allowlisted `SetEncodings`, Raw/CopyRect/Hextile/Tight decoders, pixel conversion, DesktopSize/ExtendedDesktopSize, Fence, clipboard gating, extended text clipboard, request pacing |
| `internal/transfer` | `ownmesh-transfer` v1 framed binary RPC client (begin/resume/write/commit/abort/status), upload/resume helpers with chunk/offset/hash validation |
| `internal/files` | Read-only SFTP v3 directory listing with optional batch compression, path policy, AES-256-GCM journal locator cipher, strict journal schema, root registry interface, `needs_reselect` logic, atomic journal store/GC/quarantine, client-local and host temp naming boundaries |
| `internal/keystore` | Platform keystore interfaces (`SSHKey` P-256 signing callback, `CredentialVault`, `AEADKeyProvider`) |
| `internal/sshclient` | `x/crypto/ssh` client with keystore-backed P-256 signing, pinned host-key verification, publickey-only auth, allowlisted subsystems/fixed exec; real loopback SSH tests |
| `internal/transport` | Engine core behind C ABI/JNI: versioned JSON envelopes, max-4 handle+generation sessions, frame snapshot polling/copy, callbacks, panic recovery, borrowed-fd duplication (`F_DUPFD_CLOEXEC` / `DuplicateHandle`) |
| `internal/vectors` | Locates `<repo>/contracts/protocol/vectors` (vectors are consumed in place, never copied) |
| `include/ownmesh.h` | C ABI v1 header (`mesh_version`, `mesh_open`, `mesh_call`, `mesh_set_callback`, `mesh_poll_frame`, `mesh_copy_frame`, `mesh_close`, `mesh_free`, `mesh_engine_destroy`) |
| `cabi/` | cgo `c-shared` export (`main_cgo.go`), non-cgo stub, `build-linux.sh` |
| `jni/` | JNI C shim, reference Kotlin facade, fd-ownership contract |

## Implemented behaviour

### Trust (`internal/trust`)
- Canonical JSON profile: sorted keys, minimal escaping (no HTML escaping),
  integers only within ±(2^53−1), duplicate keys / floats / lone surrogates /
  invalid UTF-8 rejected. A separate `ParseJSONInt64`/`EncodeCanonicalInt64`
  variant (full signed 64-bit integers) exists **only** for non-signed
  `ownmesh-transfer` control frames and journals.
- Envelopes `{payload, signatures}` with strict field/duplicate-kid checks,
  unpadded canonical base64url, Ed25519 verification, registered prefixes
  (`OwnMesh inventory v1\n`, `OwnMesh target-certificate v1\n`,
  `OwnMesh host policy v1\n`, `OwnMesh desktop password v1\n`,
  `OwnMesh bootstrap v1\n`).
- Inventory: pre-existing `active`/`retiring` signer authentication only;
  witness-only signatures (next/verify_only/retired/payload-introduced keys,
  valid or invalid) ignored; G3-02 authenticated catch-up (unseen kid as
  active/retiring/verify_only/next or unseen retired tombstone from a payload
  authenticated by a pre-existing eligible signer); forward-only status
  machine; `verify_only|retired → active|next|retiring` rejected as
  `key_status_resurrection`; immutable key bindings; per-subject
  sequence/revision/content-digest rollback rules; replay handling; target
  certificate checks under active/retiring/verify_only keys with per-target
  strict revision ordering.
- Bootstrap: strict schema/semantic validation (origins, token, membership key
  conditional rules, DNS rules, metadata), signature under included
  active/retiring key, canonical signed bytes, 8 KiB cap, full fingerprint
  (`OwnMesh bootstrap v1\n` over the complete signed bundle), fingerprint
  display, strict locator parser/builder with every contract error code.
- Host policy: pre-existing persisted pinned signer rule, unknown/unpinned
  witnesses ignored, pinned-invalid/duplicate-kid/unknown-field failures,
  signed-duration validation (0 < duration ≤ TTL ≤ 300 s), monotonic lease
  `deadline = fetch_start + (expires_at − issued_at)` with injected monotonic
  clock (wall clock never used), policy_revision rollback protection, key
  announcements → updated pins (new keys learned, absent keys permanently
  retired, resurrection rejected). Password tickets use the same acceptance
  rule and never mutate pins.
- Pin state (`policy-keys.json` model): public bindings/status/tombstones only;
  `SavePinStateAtomic` temp+fsync+rename(+dir fsync best effort); missing file
  is distinguishable (`os.ErrNotExist`) from corrupt state (fail closed).

### VncAuth & RFB (`internal/vnc`, `internal/rfb`)
- VncAuth DES response verified against independent published vectors
  (John the Ripper / nmap nselib vectors and os-autoinst zero-challenge vector).
- Credential handling: provider returns the 8-byte credential inside the
  engine; it is zeroized after the DES response. Errors never include
  credential/provider details.
- Version negotiation accepts only `RFB 003.008\n` (no 3.3/3.7 downgrade).
  Security must include VncAuth (2); None (1) is rejected even if offered.
- `SetPixelFormat` is exactly 20 bytes: 32 bpp, depth 24, little-endian,
  true-colour, maxima 255, shifts **16/8/0**, zero padding; non-zero padding or
  any other format is rejected (`ValidateSetPixelFormatMessage`).
- `SetEncodings` is exactly Raw(0), CopyRect(1), Hextile(5), Tight(7),
  DesktopSize(−223), ExtendedDesktopSize(−308), Fence(−312); the UltraVNC/TigerVNC
  extended clipboard pseudo-encoding `0xC0A1E5CE` is appended **only** when
  clipboard is granted and the text extension is enabled. Continuous Updates
  (−313), ZRLE/TRLE, Tight JPEG/PNG, QualityLevel/CompressLevel, LastRect and
  unknown encodings are never offered and are rejected if a server selects
  them. `EnableContinuousUpdates` is never sent.
- Decoders: Raw (canonical 4-byte LE pixels → RGBA), CopyRect (overlap-safe),
  Hextile (16×16 clipped tiles, raw/background/foreground/subrects, coloured and
  non-coloured), Tight basic filters 0 copy (raw/compressed), 1 palette
  (2-colour 1-bit and ≤256-colour 8-bit), 2 gradient (clamped predictor), fill
  compression, and 4 persistent zlib streams (Z_SYNC_FLUSH segments, reset bits,
  incremental stream continuity). Tight JPEG/PNG subencodings and filters 3/4
  (inside the guard range 0–4 but without a defined Tight decoding) fail closed
  with stable codes. Pixel RGB mapping is tested for shifts 16/8/0.
- Limits: dimensions 1–8192, pixels ≤ 9,000,000, title ≤ 4096 stored with
  discard beyond it and a 64 KiB hard read cap, 64 MiB per-update byte budget,
  ≤ 4096 rects/update, ≤ 64 screens, Fence payload ≤ 64 bytes. Update budget,
  bounds and rectangle checks run before allocation.
- Events: DesktopSize and ExtendedDesktopSize resize the framebuffer and pause
  input until an explicitly requested full frame completes; Fence replies to
  server requests with Request cleared; Bell; ServerCutText and extended
  clipboard are consumed always but surfaced only with `remote=control &&
  clipboard=true` (max 64 KiB, valid UTF-8, no NUL, zlib inflation bounded).
- Input/clipboard gating: view-only grants deny KeyEvent/PointerEvent/
  ClientCutText; clipboard=false denies cut text; pointer coordinates must be
  inside the framebuffer.
- Pacing: Smooth/Balanced/Low request 60/30/15 updates/s; Auto uses latency and
  queue-depth hysteresis; achieved FPS is not claimed.

### Transfer & files
- `ownmesh-transfer` v1 frames: 8-byte big-endian header, version 1, types
  request(1)/response(2)/data(3), reserved=0, control JSON ≤ 16384 bytes, data
  ≤ 65536 bytes, fixed chunk size 65536. Request ids start at 1 and strictly
  increase; one request outstanding; write is followed by exactly one data
  frame. Client rejects invalid ids/temp paths/principals locally and never
  sends a temp path or principal.
- `Upload` streams `begin → write… → commit`, checks every `bytes_committed`,
  rejects short/long sources, compares host SHA-256 readback with the local
  digest. `ResumeUpload` calls `resume`, rehashes the local prefix, compares
  the host `prefix_sha256`, continues at the host-observed offset and verifies
  the full digest at commit. Host temp names never appear in client requests or
  journals.
- Journal: canonical binding hash = journal id, AES-256-GCM locator ciphertexts
  with AAD binding journal id + root id + field (random 96-bit nonce, unpadded
  base64url), strict schema parsing (unknown fields, duplicate keys, plaintext
  path fields, floats, host temp names rejected), contiguous `chunk_ranges`,
  `source_mtime_ns` as int64, atomic store with fsync, quarantine of
  unparseable/misnamed records, 7-day GC, optional 4 MiB flush cadence.
- `RestoreJournal`/`ReselectJournal`: missing/expired root grants or
  undecryptable locators → `needs_reselect`; resume only when recomputed
  binding hash, source size/mtime and prefix SHA-256 all match; wrong
  selection/file → `binding_mismatch`/`prefix_mismatch` and never appends.
- Path policy: relative normalized paths, 2048-byte/240-byte limits, Windows
  reserved/invalid names (all platforms), `:`, trailing dot/space, controls,
  `.ssh`, `.ownmesh-part-*`, `.ownmesh-trash*`, `SafeJoin`. Client-local temp
  names use `.ownmesh-dl-*`; cleanup refuses host-internal names and traversal.
  Host-owned `.ownmesh-part-<uuid>` naming helpers are provided for the host.

### SSH client (`internal/sshclient`)
- Publickey-only via `keystore.SSHKey` P-256 signing callback; DER or P1363
  signatures are validated (r,s ∈ [1, N−1]) and converted to the SSH
  `ecdsa-sha2-nistp256` signature blob. Signature conversion and both encodings
  are verified end-to-end against an `x/crypto/ssh` loopback server.
- Pinned host-key verification (`SHA256:` constant-time fingerprint compare)
  with a narrow host-key algorithm allowlist (`ecdsa-sha2-nistp256` default,
  `ssh-ed25519` only when explicitly configured). Wrong host key fails before
  user authentication; wrong device key fails with `ssh_auth_failed`; no
  password/keyboard-interactive/agent/TOFU paths exist.
- `Dial` accepts only `<literal overlay IP>:22380`. Channel surface is limited
  to `OpenSubsystem("sftp" | "ownmesh-rfb" | "ownmesh-transfer")` and
  `ExecFixed("file-op" | "clipboard" | "password-rotation")`. Shell, arbitrary
  exec, direct-tcpip/forwarding, agent/X11 requests are not exposed and are
  rejected by the loopback server fixture.

The SSH idle timer restarts when the server sends handshake data. The caller's
overall deadline still applies. After authentication a static desktop can
stay open while its peer answers a single outstanding SSH probe. The first
frame must still arrive within its own deadline. Directory reads reuse one
idle SFTP channel per session and binding. If the reused channel breaks or
stays silent before the first reply, that read can restart once. After a
partial reply only a broken stream allows the restart. A write or a
rejected request never takes this path.

When VERSION advertises `listdir@ownmesh.test` with value `1`, mobile
clients request a listing by path in one SFTP v3 EXTENDED request. The
first request sends the extension name and a nonempty relative path
(`.` for root). A continuation sends the name, an empty path and the
previous cursor. Each field is an SFTP string. EXTENDED_REPLY contains
the request ID, cursor string, one codec byte (0 plain, 1 zlib) and the NAME
body starting with its entry count. Each page is independently decodable.
An empty cursor marks the final page. STATUS EOF may finish a listing
ending on a page boundary. The server checks authorization per request
and releases the directory at completion or disconnect. Packet and entry
limits apply after decompression. Without that exact capability pair the
client uses standard OPENDIR, READDIR and CLOSE.

### C ABI / JNI core (`internal/transport`, `pkg/remote`, `cabi`, `jni`)
- Versioned request envelope `{"v":1,"op":...,"params":{...}}`; result always
  carries `ok`, stable `code`, optional `result`; max request 64 KiB; max 4
  active sessions; handle = generation|slot; use-after-close/stale/engine
  destroyed fail closed; handler panics recovered into `internal_error`.
- Built-in ops: `ping`, `version`, `fd.hash`, `notify`; adapters register
  further ops through `RegisterOp`.
- Mobile clients with a saved desktop password call `rfb.prepare` on a fresh
  handle with the `rfb.open` SSH parameters and no password. This authenticates
  the pinned host and opens its RFB subsystem. Only after success and a fresh
  grant check may the client read the matching credential. Within eight seconds
  call `rfb.open` once on that handle with the same parameters and the password.
  An endpoint or grant change, close or timeout discards the connection.
  Manual entry can still use `rfb.open` directly.
- Frame snapshots: whole-frame atomic publish, `poll(since_sequence)` metadata
  with dirty rects, `copy(sequence, buffer)` bounded copy, `buffer_too_small`
  reports required size.
- FD ownership: every supplied fd is borrowed for one call, duplicated via
  `F_DUPFD_CLOEXEC` (Unix) / `DuplicateHandle` (Windows), validated as a
  regular file, and only the engine duplicate is closed — on success, handler
  error and panic. Tests cover real OS fds (original remains open and usable),
  pipes (rejected as non-regular), simulated dup failure, read failure, and
  repeated calls without leaking duplicates. Caller always closes its original
  fd; the JNI/Kotlin facade documents `detachFd()` + `finally` close.
- Callbacks are registered per session, run outside engine locks (re-entrant
  `Call` from a callback is tested), recover panics, and are rejected after
  close/destroy.

## Tests (real, offline, loopback only)

`go test ./...` (Go 1.24.5, Windows amd64) — **all packages pass**:

- `internal/trust`: consumes `contracts/protocol/vectors/{inventory,host-policy,desktop-password,bootstrap,target-certificate,test-keys}.json` in place: exact canonical bytes/signing inputs/digests, all shared inventory vectors, all 8 host-policy vectors, all 5 ticket vectors, both bundle vectors, all 3 valid + 22 invalid locators, both target certificate vectors; plus negative/tamper/rollback/lease/pin-store tests.
- `internal/vnc`: independent VncAuth DES vectors, zero-challenge vector, PBKDF2 derivation vectors cross-checked with Python `hashlib.pbkdf2_hmac`, passphrase/peer rejections (600k-iteration tests take ~2 s).
- `internal/rfb`: exact canonical wire bytes, allowlist, hostile pixel formats/encodings, Raw/CopyRect/Hextile/Tight (fill, copy, persistent zlib streams, reset, palette 2-colour and 8-bit, gradient), RGB shifts, resize/fence/clipboard gating, pacing, malformed/truncated/oversized frames, synthetic TightVNC/TigerVNC-style session.
- `internal/transfer`: real loopback TCP fake host over 64 KiB chunks, resume after disconnect, wrong-source prefix rejection, cross-principal denial, offset/size/source changes, abort/commit idempotence, destination-exists races, corrupt host digest, cancellation, crafted malformed responses, exact canonical `begin` wire payload.
- `internal/files`: schema-shape check against `contracts/protocol/transfer-journal.schema.json`, no-plaintext canary checks, AAD field/root/journal binding, strict parse rejections, restore/reselect flows, store atomicity/quarantine/GC.
- `internal/sshclient`: loopback `x/crypto/ssh` server (ephemeral loopback ports; no real host access) for all allowlisted subsystems/fixed execs, wrong host key, unauthorized key, DER/P1363, Ed25519 host key policy, raw-client rejection of shell/direct-tcpip/forwarding, dial config validation.
- `internal/transport`: engine limits/handles/callbacks/frames/panic recovery/destroy concurrency, real-OS fd ownership (Windows tested), simulated fd failure/panic lifecycle.
- `pkg/remote`: public API smoke (engine + bundle vector + locator + VncAuth).

Other verification:
- `go vet ./...`: pass. `gofmt -l .`: clean.
- `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...`: pass.
- `go test -race ./...`: **not run here** — `-race` requires cgo, and this machine has no C compiler (`gcc`/`clang` absent).
- Android NDK r28, Go 1.24.5, `-buildmode=c-shared` produced arm64-v8a and x86_64
  `libmeshremote.so` with the C ABI and the Android-only `cabi/jni_android.c` bridge.
  See [the Android build and ART checks](../../apps/android/README.md#native-builds-and-verification).
- Android builds also export `nativeVerifyEd25519` via the same bridge. It accepts
  a 32-byte public key, 1 byte to 1 MiB of canonical input and a 64-byte signature,
  returning 1 for a valid signature, 0 for rejection and -1 for an internal failure.
  This primitive opens no session and retains no buffers. The Android trust layer
  verifies signer eligibility, freshness, identity bindings and inventory sequencing.
- JNI stores listener references in a bounded registry keyed by the complete session
  handle. A callback retains a local reference before releasing the registry lock.
  Clear, replacement and close release global references automatically. ART tests
  cover reentrant close, invalid handles, non-BMP text and descriptor ownership.

## Not implemented / out of scope here

- Real mobile VPN integration: sing-box/`libbox`/`singbox_harmony`, Android `VpnService`, HarmonyOS VPN extension, profile fetch/validation, subscription refresh — separate native/app work.
- Platform SSH signer adapters for HUKS, Android Keystore and desktop vaults.
- The SFTP server, mutation handlers, desktop password-rotation helper and
  host-side RFB policy live in `services/host-agent`. The mobile directory
  client in `internal/files` reads listings. File uploads use `ownmesh-transfer`.
- RFB Tight filters 3/4 have no defined wire decoding in the Tight spec and fail closed (`unsupported_tight_filter`); Tight JPEG/PNG are rejected by policy.
- Interop tests against real TightVNC/TigerVNC servers and real devices/emulators (synthetic TightVNC/TigerVNC-style frames are tested instead).
- G2/G3 cross-language runners (Rust/Kotlin/ArkTS/TS) for new vectors; this module consumes the existing contracts vectors.
- Desktop Rust/noVNC bridge and patched noVNC (separate desktop workstream).

## Build

```sh
# from packages/remote-go
go test ./...                     # pure Go, no cgo needed
go vet ./...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build ./...

# C ABI shared library (requires a C compiler)
sh cabi/build-linux.sh            # Linux; set CC/OUT as needed

# Android / HarmonyOS cross builds: see comments in cabi/build-linux.sh
```

The module depends only on `golang.org/x/crypto v0.36.0` (SSH) and
`golang.org/x/sys v0.31.0` (fd duplication); see `go.mod`/`go.sum`.
