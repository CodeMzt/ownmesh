# OwnMesh Guards (`packages/guards`, `ownmesh_guards`)

Optional, administrator-installed egress safety rails for OwnMesh (design: `docs/design/15-guards.md`,
decisions `G1-20`, roadmap WS9/M5). Guards are **not installed or enabled by default**, never modify
routes or DNS, and are **not a defense against a local administrator or kernel compromise**.
This package implements the core planners, signed recovery grant verification, expiry supervisor,
Linux nftables rendering/apply runner, Windows WFP plan generation, CLI, and unit tests.

> **Verification status is deliberately split:** all unit tests in this package pass locally, but
> **no real kernel enforcement was executed** (no Linux host/root/nftables in this environment, and
> Windows WFP native backend/kernel tests are not run). Everything not executed is marked
> **BLOCKED** below; unit tests and generated plans are not M5 kernel evidence.

---

## 1. Layout

```text
packages/guards/
├── pyproject.toml / requirements*.txt
├── README.md
├── src/ownmesh_guards/
│   ├── canonical.py       # strict JSON (no duplicate keys), canonical JSON, fingerprint, derived key id
│   ├── config.py          # contract schema copy + semantic validation, Windows path/ADS/reparse checks
│   ├── models.py          # GuardPolicy, RescueEndpoint, RecoveryWindow, recovery mark
│   ├── grants.py          # Ed25519 keygen/sign/verify for "OwnMesh guard recovery v1\n" grants
│   ├── nonce_store.py     # locked atomic single-use nonce + active recovery window state
│   ├── filelock.py        # cross-process advisory lock (fcntl / msvcrt)
│   ├── privileges.py      # administrator/root check for explicit --apply
│   ├── audit.py           # append-only JSONL audit log (no secrets)
│   ├── nftables.py        # nftables rulesets, structural lint, nft --check/-f runner, conntrack helpers
│   ├── windows_wfp.py     # persistent install / removal / dynamic recovery / teardown WFP plans
│   ├── recovery.py        # recovery plans, expiry supervisor, Linux adapter, blocked Windows adapter
│   ├── planner.py         # baseline/cleanup/status plan builders, interface probes, file outputs
│   ├── cli.py, __main__.py# python -m ownmesh_guards
│   └── schemas/guard-policy.schema.json  # byte-identical copy of contracts/config/guard-policy.schema.json
├── scripts/
│   ├── verify_wfp_persistence.ps1   # read-only WFP persistence checklist script (NOT EXECUTED here)
│   └── verify_nft_namespace.sh      # privileged Linux namespace test skeleton (NOT EXECUTED here; exits 1)
├── packaging/systemd/ownmesh-guard.service  # optional Linux boot persistence unit (not enabled by default)
└── tests/                 # 189 pytest tests (genuine unit tests, no fake nft/WFP binaries)
```

The bundle root directory is `packages/guards/` (design shorthand `package/guards`), following
`docs/design/01-system-architecture.md` §6.

## 2. Install and run tests

```bash
cd packages/guards
python -m venv .venv
# Linux/macOS: .venv/bin/python ; Windows: .venv\Scripts\python.exe
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest -q
```

Dependencies: `cryptography>=42,<52`, `jsonschema>=4.22,<5`; tests also need `pytest>=8,<10`.
The dev environment used Python 3.12 and a package-local
`.venv`.

Latest local result: **189 passed** (ruff clean). Tests generate ephemeral Ed25519 keys with the OS
CSPRNG; no production key material is stored in the repository. Unit tests do **not** invoke a real
`nft`, `conntrack`, or WFP API; command runners and adapters are injected at the unit boundary.

## 3. Security model and non-goals

* **Threat model:** accidental egress leaks when the OwnMesh proxy/overlay is down, and misuse of an
  installed policy by a non-admin user. The policy file, state files, and binaries must be
  administrator-owned (`/etc/ownmesh/guard-policy.json`, `/var/lib/ownmesh/guards` on Linux;
  `%ProgramData%\OwnMesh\guard-policy.json`, `%ProgramData%\OwnMesh\guards` on Windows; files `0600`).
* **Non-goals / explicit limits:**
  * NOT protection against a local administrator, root, or kernel compromise (they can remove or
    alter the guard, read state, or change routes).
  * No route/DNS modification. DNS is intentionally **not** exempted; applications using the system
    resolver fail closed while the tunnel is down unless the traffic uses an allowed interface.
  * Linux guards the **entire UID** (browser, background tasks). Unrelated UIDs return from the
    guard chain before any accept/drop rule and are unaffected.
  * Windows guards the configured **executable paths** (applied via `FWPM_CONDITION_ALE_APP_ID`);
    other executables are unaffected. Connections established **before** baseline install are not
    terminated by `ALE_AUTH_CONNECT` filters; the operator must reconnect protected applications.
  * UDP has no connection state: removing an allow blocks new flows; residual state is bounded by OS
    timeouts and reported. No instantaneous UDP teardown is claimed.
  * IPv6 is rendered symmetrically where the platform supports it. Windows IPv6 TCP TCB teardown has
    no verified public `SetTcpEntry` equivalent; the plan records a fail-closed packet-layer block
    fallback and marks kernel verification required.
  * The rescue endpoint is **never allowed by default**; only a valid signed, ≤300 s, single-use,
    policy-fingerprint-bound grant can temporarily allow it.

## 4. Policy and fingerprint

Policy files validate against `contracts/config/guard-policy.schema.json` (bundled identical copy;
a test asserts byte equality). Unknown keys, duplicate JSON keys, floats, and missing fields are
rejected. Additional semantic checks:

* `rescue.subject` must be in `subjects`; `rescue.ip` must be a canonical unicast literal (not
  unspecified/multicast/loopback/reserved/zone-scoped); `rescue.port ∈ {22, 443, 63333}`.
* Linux: non-zero UID integers, interface names ≤15 chars; Windows: absolute executable paths and
  lowercase adapter GUIDs. Windows paths reject forward slashes, ADS colons, `.`/`..`, trailing
  dots/spaces, wildcard/device characters and reserved device names. Reparse-point and
  admin-ownership checks are host preflight requirements (require Windows + administrator) and are
  listed in the WFP plan preflight; they are not claimed as unit-tested filesystem checks.
* `recovery_key` is exactly 64 lowercase hex chars (raw 32-byte Ed25519 public key).
* **Policy fingerprint** = SHA-256 of canonical JSON (UTF-8, sorted keys by UTF-16 code units, no
  whitespace, integers only, no duplicate keys, no NaN/Infinity). Formatting/key order in the file
  does not affect the fingerprint.

## 5. Signed recovery grants

Grant JSON fields (exactly): `version, platform, device, policy_sha256, subject, ip, port,
issued_at, expires_at, nonce, signature`. Signature input:

```text
UTF8("OwnMesh guard recovery v1\n") + canonical_json(payload without signature)
```

* Ed25519, 64 raw bytes, **canonical unpadded base64url** (padding/non-canonical forms rejected).
* Validity `expires_at - issued_at` must be `1..300` seconds; timestamps are strict
  `YYYY-MM-DDTHH:MM:SSZ`; accepted only while `issued_at <= now < expires_at`.
* `nonce` is exactly 32 lowercase hex chars; consumed atomically once via the locked state file.
* Must match `platform`, `device`, exact policy fingerprint, configured rescue subject/IP/port.
* **Direction is fixed to outbound**; `direction`/`protocol` or any other extra field is rejected.
* **Key id / status:** guard recovery grants intentionally carry no `kid` or key-status field
  (`04-security-trust-model.md` §3.3 registers the exact payload). The key id is derived from the
  pinned key: `sha256(public_key)[:16]` hex (`key_id`). `verify_grant(..., expected_kid=...)` /
  `recover --key-id` rejects a mismatch (`grant_kid_mismatch`), and
  `verify_grant(..., key_status="verify_only"|"retired"|...)` rejects any non-`active` status
  (`grant_key_not_active`) even with a valid signature. Policy reinstall changes the fingerprint and
  invalidates outstanding grants.
* Dry-run verification never consumes the nonce. `recover --apply` consumes the nonce **before**
  installing the temporary allow; if installation fails the nonce stays burned (single-use) and the
  active-window marker is cleared, so a new grant is required.
* Offline key custody: `keygen --out recovery.key` writes a fresh OS-CSPRNG Ed25519 key as an
  unencrypted PKCS#8 PEM with mode `0600` and refuses to overwrite. It must be moved offline
  immediately; never store the private key on guarded hosts, the control plane, or CI. The tool does
  not generate any production key by itself, and no private key is committed to the repository.
  Rotation/revocation: generate a new key, update `recovery_key` in policy, reinstall (new
  fingerprint invalidates old grants); no online revocation channel.

## 6. Linux nftables design

Dedicated table `inet ownmesh_guard`, chain `output` (`type filter hook output priority filter;
policy accept`). Baseline for configured subjects:

```text
meta skuid != 1000 ... return          # other UIDs return immediately: unaffected
ip daddr <rescue> tcp/udp dport <port> drop   # explicit rescue default-deny, before any accept
oifname "lo" accept                    # only when allow_loopback is true
oifname "ownmesh0" accept              # each configured interface
ct direction reply accept              # reply direction ONLY; never a blanket state accept
counter drop                           # guarded subjects: default drop (rescue falls through here)
```

* **No `ct state established,related`** accept is ever rendered; `validate_ruleset_text` rejects
  `ct state`, `established`, `related`, `flush ruleset`, `flush table`, `iif*`, and any table other
  than `inet ownmesh_guard`. Tests assert the rendered text and plan explicitly.
* **Rescue default-deny:** for every guarded subject the rendered rules explicitly drop
  `tcp`/`udp` traffic to the configured rescue `ip:port` before loopback/interface/reply accepts;
  only temporary recovery allow rules (rendered before these drops while a valid grant is active)
  can match. The rescue endpoint therefore cannot be reached through the guard by routing it over
  an allowed interface.
* **Atomic update:** one `nft -f -` batch declares `table inet ownmesh_guard`, deletes only that
  table, and re-creates it. No global flush, no other tables touched. `apply --apply` runs
  `nft --check --file -` then `nft -f -`; `--check` failure prevents apply.
* **Recovery window:** adds `set recovery_allow { type ipv4_addr|ipv6_addr . inet_service; flags
  timeout; timeout <remaining floor>s; elements = { <rescue ip> . <port> } }` and two allow rules
  (`tcp` and `udp`) scoped to the granted subject with `ct mark set 0x4f...... accept`. The kernel
  set timeout is a fail-closed backstop if the supervisor dies before expiry.
* **Expiry teardown phases (supervisor):**
  1. atomically install a ruleset with the recovery allow removed and
     `ct mark <mark> drop` placed after the UID gate but **before** loopback/interface/reply
     accepts (blocks already-established marked flows even via allowed paths);
  2. final conntrack sweep, then `conntrack -D -m <mark>`; verify no marked entries remain (retry
     once). If deletion fails, the mark-drop guard is **kept active**, the active-window marker is
     not cleared, and the supervisor reports failure;
  3. restore the baseline ruleset, clear the active marker, and audit.
  UDP residual is bounded by conntrack timeouts if marked entries cannot be deleted immediately; no
  instant UDP close is claimed.
* Runtime rules are **not persistent across reboot** unless the operator installs and enables
  `packaging/systemd/ownmesh-guard.service` (not enabled by default; reload is idempotent).
* **Pinned nftables syntax caveat:** unit tests validate text/structure and command sequencing only.
  `ct direction reply`, concatenated timeout sets, and `ct mark` expressions were **not** executed
  against a real kernel here. Verify with `nft --check --file -` on the pinned Linux nftables version
  in the self-hosted M5 job before relying on them.

## 7. Windows WFP design (plan data; native backend not shipped unverified)

Windows output is a declarative JSON plan (`wfp` key). Key distinctions (unit-tested as data):

* **Persistent baseline** (`windows-wfp-persistent-install`): non-dynamic engine session
  (`FwpmEngineOpen0` flags 0), provider and sublayer with `FWPM_PROVIDER_FLAG_PERSISTENT` /
  `FWPM_SUBLAYER_FLAG_PERSISTENT`, and ALE_AUTH_CONNECT_V4/V6 filters scoped by
  `FWPM_CONDITION_ALE_APP_ID`. Permits for loopback (`127.0.0.0/8`, `::1/128`) and configured
  adapter LUIDs (`FWPM_CONDITION_IP_LOCAL_INTERFACE`) carry weight `0x2000`; the per-app block
  catch-all carries weight `0x1000`. Explicit per-subject rescue block filters
  (`app-id + remote address + remote port`, weight `0x2800`) outrank loopback/interface permits,
  so the rescue endpoint is blocked even if it routes via an allowed interface; recovery permits
  (dynamic session, weight `0x5000`) outrank the rescue block only while a valid grant is active.
  All objects are added in one transaction: `FwpmTransactionBegin0` → `FwpmProviderAdd0` →
  `FwpmSublayerAdd0` → `FwpmGetAppIdFromFileName0` → `FwpmFilterAdd0`×N → `FwpmTransactionCommit0`;
  any failure runs `FwpmTransactionAbort0` and leaves previous persistent rules active. After commit
  the plan requires query-back verification (`FwpmProviderGetByKey0`, `FwpmSublayerGetByKey0`,
  `FwpmFilterCreateEnumHandle0` + `FwpmFilterEnum0`). Objects survive installer exit, supervisor
  stop/crash and reboot; the persistence checklist and `scripts/verify_wfp_persistence.ps1` describe
  the expected verification (script NOT EXECUTED here).
* **Removal plan** (`windows-wfp-remove`): enumerates filters by the OwnMesh provider key inside a
  transaction, deletes them by id, then deletes only the OwnMesh sublayer/provider keys; never
  touches other providers.
* **Recovery** (`windows-wfp-recovery-dynamic`): a **dynamic** session (`FWPM_SESSION_FLAG_DYNAMIC`)
  holds only temporary permit filters for granted subject → rescue IP:port (TCP + UDP), weight
  `0x3000` in the OwnMesh sublayer; no persistent objects are created. Closing the handle, process
  exit, or expiry removes them automatically. The expiry supervisor holds the handle, polls TCP
  connections via `GetExtendedTcpTable` filtered by subject executable + remote IP/port, and at
  expiry closes the session first, performs a final sweep, then tears tracked IPv4 connections down
  with `SetTcpEntry` + `MIB_TCPROW{dwState=MIB_TCP_STATE_DELETE_TCB (12)}`. IPv6 has no verified
  public equivalent; the plan records a dynamic packet-layer block fallback and
  `verification_required: true`. MIB_TCPROW port encoding must be confirmed on the Windows kernel
  runner. UDP residual is reported, not claimed as instantly closed.
* **Explicitly BLOCKED in this package build:** `apply --apply`, `cleanup --apply`, and
  `recover --apply` on `--platform windows` return stable errors
  (`wfp_native_apply_unverified` / `wfp_native_recovery_unverified`) before changing anything or
  consuming a nonce. Reason: implementing a ctypes WFP binding that has never run against the real
  Windows Filtering Platform would be untested security-critical FFI; the option was to ship a plan
  and mark the native backend honestly. `plan`, `status` (offline parts), `recover` dry-run,
  `sign`, and `keygen` work on Windows.

## 8. CLI (`python -m ownmesh_guards`)

All commands are dry-run/read-only unless `--apply` is given. `--apply` requires administrator/root
(exit code 3 `privilege_required`). Output is human-readable, or JSON with `--json` (errors become
`{"ok": false, "error": {"code", "message", "hint", "details"}}`). Stable error codes are defined in
`ownmesh_guards/errors.py`. `--now YYYY-MM-DDTHH:MM:SSZ` overrides the verification clock for tests;
`--state-dir`/`--audit-log` override state locations.

```bash
# Baseline plan (no system change); writes plan JSON and nft ruleset when asked
python -m ownmesh_guards plan policy.json --platform linux --out plan.json --rules-out guard.nft
python -m ownmesh_guards plan policy.json --platform windows --json

# Apply persistent guard (dry-run by default; explicit --apply requires admin/root)
python -m ownmesh_guards apply policy.json --apply

# Status: policy, interface existence, installed-state probe, active/expired recovery window
python -m ownmesh_guards status policy.json --json

# Offline admin: key generation (PKCS#8 PEM, 0600, never overwrites) and grant signing
python -m ownmesh_guards keygen --out recovery.key
python -m ownmesh_guards sign policy.json recovery.key grant.json \
  --subject 1000 --ip 100.64.0.10 --port 22 --seconds 120

# Verify a grant and print the recovery plan (dry-run never consumes the nonce)
python -m ownmesh_guards recover grant.json policy.json --json
# Apply: admin/root, consumes nonce, installs temporary allow, supervises expiry (blocking)
python -m ownmesh_guards recover grant.json policy.json --apply

# Remove only OwnMesh guard table/objects (dry-run by default)
python -m ownmesh_guards cleanup policy.json --apply
```

* `status` on Linux probes `/sys/class/net/<iface>` (override for tests with hidden `--sysfs-root`);
  a missing interface prints status and exits non-zero with `interface_missing`; `install` refuses
  with `interface_missing` and makes no change. On Windows the adapter-GUID probe is not implemented
  offline/unverified: it is reported as `unavailable_unverified` and does not pretend to know.
* `status` installed-rule probe on Linux runs read-only `nft -j list table inet ownmesh_guard` only
  if `nft` exists; otherwise `unknown`. Windows reports `unknown` with a pointer to the checklist.
* `sign` refuses overwrite without `--force`, refuses a wrong offline key
  (`grant_signing_key_mismatch`), and validates subject/ip/port/seconds against the policy.
* State files: `<state-dir>/recovery-state.json` (single-use nonces + active window; 0600, atomic
  temp+fsync+rename under an exclusive cross-process lock; corrupt state fails closed as
  `nonce_store_corrupt`), `<state-dir>/audit.jsonl` (JSONL, locked+fsynced, secret fields stripped).
  Defaults: `/etc/ownmesh/guard-policy.json` + `/var/lib/ownmesh/guards` (Linux),
  `%ProgramData%\OwnMesh\guard-policy.json` + `%ProgramData%\OwnMesh\guards` (Windows);
  `OWNMESH_GUARDS_STATE_DIR` overrides the state directory. Dry-run/plan/sign with no explicit
  `--state-dir`/`--audit-log` do not create system directories; audit is reported as not written.

## 9. Verification status (M5 evidence, honest)

| Check | Status in this environment | Evidence / required runner |
|---|---|---|
| Unit tests (`pytest`) | **PASS** — 189 passed | `packages/guards/tests/` (policy/schema/canonical/fingerprint, nft rendering & structural lint, grant verify negative matrix, nonce locking/replay/concurrency across processes, supervisor expiry order/teardown, Windows plan structure, CLI dry-run/sign/status/apply gating, planner/privilege helpers) |
| Ruff lint | **PASS** | `ruff check src tests` |
| Real `nft --check` / ruleset load | **BLOCKED** — not executed | No Linux/nft kernel here. Run on pinned nftables version; check `ct direction reply`, timeout set, `ct mark` syntax. |
| Linux namespace kernel tests (blocked direct connect, allowed loopback/interface, reply-only not exempting established outbound, UID isolation, recovery set timeout, connection kept past expiry closed, UDP residual, atomic rollback, no persistence without unit) | **BLOCKED** — not executed | Privileged self-hosted Linux runner. Skeleton `scripts/verify_nft_namespace.sh` is unverified and intentionally exits 1 with TODOs. |
| Windows WFP kernel tests (transactional persistent apply/rollback, survives installer exit/service stop/reboot, blocked without interface, rescue denied by default, dynamic recovery teardown on handle close/process exit, TCP kept past expiry closed, UDP residual, removal leaves other providers) | **BLOCKED** — not executed; native backend not shipped | Privileged self-hosted Windows runner; use plan JSON + `scripts/verify_wfp_persistence.ps1` (not executed here). |
| Windows admin/privilege denial path | Unit-tested via injected admin flag | Real WFP API was never called; no host firewall was modified. |
| systemd unit reload/boot persistence | **BLOCKED** — file provided, not executed | Validate on target Linux distribution. |
| Production offline key generation/custody | Not performed (by design) | Tests use ephemeral keys; `keygen` exists for the administrator's offline machine. |

Commands to collect missing evidence on proper runners:

* **Linux (disposable VM/netns, root):** run `scripts/verify_nft_namespace.sh` after replacing its
  TODOs with real connect(2) probes and a test-signed grant; record `nft --version`,
  `uname -r`, outputs, and cleanup.
* **Windows (admin, disposable VM with fixture executable and test tunnel):**
  `plan policy.json --out plan.json`; implement/run the native transactional backend against plan
  JSON; run `scripts/verify_wfp_persistence.ps1 -PlanJson plan.json` after installer exit,
  supervisor stop, and reboot; run the fixture connectivity matrix and recovery expiry test;
  record results in the M5 acceptance ledger.

No kernel/WFP pass is claimed anywhere in this package. Unit tests never use a fake `nft`/`conntrack`
binary or a fake WFP to claim success; command runners are injected only to test our command order,
failure handling, and expiry logic.

Environment observed while running these tests (for honesty about "no privileges"): Windows host,
`ownmesh_guards.privileges.is_admin() == False`, and neither `nft` nor `conntrack` is present on
`PATH`; the Windows WFP native backend is not shipped in this build regardless of elevation.
