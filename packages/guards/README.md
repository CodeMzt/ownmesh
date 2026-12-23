# OwnMesh Guards (`packages/guards`, `ownmesh_guards`)

Optional, administrator-installed egress safety rails for OwnMesh (design: `docs/design/15-guards.md`,
decisions `G1-20`, roadmap WS9/M5). Guards are **not installed or enabled by default**, never modify
routes or DNS, and are **not a defense against a local administrator or kernel compromise**.
This package implements the core planners, signed recovery grant verification, expiry supervisor,
Linux nftables rendering/apply runner, Windows WFP plan generation, CLI, and unit tests.

> **Verification status is deliberately split:** isolated Linux Docker guard probes are separate
> from unit tests, generated plans, and end-to-end tunnel/proxy validation. Unit tests and plans
> are not M5 kernel evidence.
>
> * **IPv4 supervisor precise TCP close:** passed on three isolated Linux environments: Ubuntu
>   `6.8.0-149-generic` / nftables `1.0.6`, Ubuntu `6.8.0-155-generic` / nftables `1.0.9`, and
>   GitHub-hosted CI commit `3d8fef1` on Linux `7.0.0-1018-aws` / nftables `1.0.6`
>   ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49556090998/job/152582926652)):
>   kernel-timeout data blocking at +0.25 s, followed by supervisor teardown (target held TCP fd
>   disconnected via `SOCK_DESTROY`, marked conntrack zero, baseline restored). The earlier
>   `9bbb381` run with the new probe is the socket-close negative control (blocked at +0.25 s, held
>   fd still open).
> * **IPv6 guards probe:** passed on isolated Ubuntu `6.8.0-155-generic` / nftables `1.0.9`
>   with an automatic private-ULA IPv6 peer (+0.25 s kernel-timeout blocking and +3.15 s
>   supervisor teardown, preserving unrelated connections), and passed in GitHub-hosted CI commit
>   `4143495` on Linux `7.0.0-1020-azure` / nftables `1.0.6`
>   ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49559704974/job/152596448013)):
>   IPv4 and IPv6 both passed (+0.25 s bidirectional kernel-timeout blocking, +3.17 s supervisor
>   target-TCP closure with unrelated/existing TCP preserved, zero marked-entry residue).
>   Loopback controls remain IPv4. This is only the guards probe, **not** whole-tunnel/proxy IPv6
>   validation or real-host IPv6 outside the fixture.
> * Windows WFP native apply/removal/recovery, Linux reboot persistence, and crash/restart stale
>   recovery cleanup remain unverified or BLOCKED as detailed below.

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
│   ├── Dockerfile.nft               # test-only isolated Linux kernel-fixture build recipe (built and passed in CI)
│   ├── nft_probe.py                 # private peer/probe/client traffic fixture run inside the isolated containers
│   └── verify_nft_namespace.sh      # host-side launcher for the isolated Docker nftables kernel tests
├── packaging/systemd/ownmesh-guard.service  # optional Linux boot persistence unit (not enabled by default)
└── tests/                 # pytest unit tests (genuine unit tests, no fake nft/WFP binaries)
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

Run `pytest -q` for the current result. Tests generate ephemeral Ed25519 keys with the OS CSPRNG;
no production key material is stored in the repository. Unit tests do **not** invoke a real `nft`,
`conntrack`, or WFP API; command runners and adapters are injected at the unit boundary.

### Isolated Linux nftables kernel fixture

The kernel fixture is a separate, disposable Docker run, not part of `pytest`. It needs a Linux
host with a local Docker daemon; it never installs nftables on the host and the host launcher
never calls `nft`, `ip`, or host network-namespace tools. Build with `packages/guards` as context
(`.dockerignore` keeps `.venv`, caches, tests and host-only scripts out of the image):

```bash
cd packages/guards
docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .
# IPv4 guards probe, including kernel-timeout blocking and supervisor precise TCP close
bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test
# IPv6 guards probe using an automatic private-ULA peer on the isolated internal bridge
bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6
```

`Dockerfile.nft` uses `.dockerignore` to bound the build context, installs bookworm's default
`conntrack` and `nftables` packages, and installs the package requirements from
`requirements.txt`. It does not use a Debian snapshot service, does not hard-code an unverified
base-image digest, and is a test fixture rather than a release lock. CI builds and runs this
recipe on GitHub-hosted `ubuntu-24.04` only after unit tests on `push` to `main` or
`workflow_dispatch`; pull requests run unit tests only. Both kernel steps have bounded timeouts
and no failure-swallowing flags.

The IPv6 command requires a local Linux Docker daemon that can create an internal IPv6 bridge
network with a private ULA; otherwise the launcher exits with `BLOCKED` (status 2) before
creating containers. The IPv6 mode adds an IPv6 peer for the recovery/rescue guard checks;
loopback/interface controls in that run remain IPv4. Passing it proves only the guards probe
for that IPv6 peer, not full IPv6 behavior of the tunnel, proxy, or all application paths.

The launcher creates a unique internal bridge network and two disposable containers with
`--read-only`, `--cap-drop ALL`, `no-new-privileges`, a size-limited `/tmp` tmpfs, a PID limit,
no volumes/binds/volumes-from and no published ports. Only the probe container receives
`NET_ADMIN`, inside its own network namespace; the fixture asserts that it is PID 1, differs from
the host network namespace, has exactly `NET_ADMIN`, sees only `lo` plus the isolated bridge
interface, and has no default route. The launcher rejects local images declaring volumes,
verifies the created container settings, treats omitted/null/empty Docker 29 `Volumes`/`Binds`
fields as empty via map-index inspect templates, and removes the captured container and network
IDs on exit, signals or failures while preserving the failing status. It never passes privileged
mode, host networking or bind mounts.

Current verified IPv4 kernel scope (three Linux environments; §9 lists timings):
blocked direct TCP/UDP, allowed loopback/configured interface, UID isolation, reply/inbound
behavior, rescue default-deny, atomic rollback preserving an unrelated sentinel table,
recovery-window TCP/UDP, kernel-timeout data blocking, pre-supervisor held fd still open,
supervisor exact TCP socket close (`SOCK_DESTROY`) with explicit client fd disconnect, strict
marked-conntrack cleanup and baseline restoration; unrelated UID same-rescue TCP, same-UID
loopback TCP and same-UID same-rescue pre-existing TCP remain usable/open. The IPv6 guards-probe
acceptance (local Ubuntu `6.8.0-155-generic` and GitHub-hosted CI `4143495` run `49559704974` job
`152596448013`) is described in the status block and §9.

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
  * IPv6 is rendered symmetrically where the platform supports it. On Linux, the isolated guard
    probe accepted a private-ULA IPv6 peer locally and in CI (`4143495`, run `49559704974` job
    `152596448013`; guards probe only, not whole-tunnel/proxy IPv6; loopback controls remain IPv4).
    Windows IPv6 TCP TCB teardown has no verified public
    `SetTcpEntry` equivalent; the plan records a fail-closed packet-layer block fallback and marks
    kernel verification required.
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
  set timeout together with the rules' absolute `meta time < expires_epoch` guard is a fail-closed
  data-plane backstop if the supervisor is delayed, exits, or crashes before expiry.
* **Normal supervisor expiry vs early exit/crash:**
  * **Supervisor alive through expiry (normal path):** at `expires_at` (or policy change) it
    atomically installs the mark-drop ruleset, performs a reliable post-revoke final conntrack
    sweep, precisely closes only matching recovery-window TCP sockets, deletes marked conntrack
    entries, restores baseline, clears the active recovery marker, and writes completion audit.
  * **Supervisor process exits, crashes, or is killed before teardown:** the kernel timeout /
    `meta time` backstop blocks marked and new rescue traffic after expiry (fail-closed data
    plane), but it does **not** close existing application TCP sockets, delete marked conntrack
    entries, install the mark-drop guard, restore baseline, or clear the active recovery marker;
    no `recovery_teardown_complete` audit is written. There is no automatic stale-state cleanup on
    the next CLI run or across restart: the optional systemd unit only re-applies baseline at boot
    when enabled, and stale-recovery cleanup policy is intentionally unchanged in this round.
* **Precise close conditions (Linux supervisor path):**
  1. Before installing the allow, `snapshot(window)` records existing same-UID active TCP sockets
     to the rescue endpoint by kernel cookie via `NETLINK_SOCK_DIAG`; TIME_WAIT sockets are not
     active fds and are ignored. A snapshot or allow-install failure aborts before an allow is
     installed (nonce stays consumed; active marker is cleared).
  2. Revoke installs the mark-drop ruleset, then a final sweep runs
     `conntrack -L -f <window.family> -m <window.mark>`. Strict parsing rejects any incomplete or
     malformed non-empty record, derives the real record family from the original IPv4/IPv6
     addresses and requires it to equal `window.family`, and requires exactly one decimal `mark=`
     equal to the current window mark; family/mark/format errors fail closed and raw records are
     never included in errors. Teardown refuses to proceed without a successful post-revoke
     final sweep; historical tracked tuples alone are never sufficient.
  3. `close_marked()` matches only active TCP sockets in the same network namespace with the exact
     granted UID, rescue IP:port, full 4-tuple from the final marked conntrack entries, and exact
     kernel `inet_diag_sockid` (family/addresses/ports/interface index/cookie). Snapshot cookies
     are excluded; wildcard/zero cookies, duplicate inconsistent identities, and conflicting
     nonzero `SO_MARK` fail closed. Each target is destroyed with `SOCK_DESTROY` using the exact
     raw kernel sockid, then a fresh dump verifies those target cookie identities are gone
     (TIME_WAIT is not treated as a lingering active socket). This requires Linux
     `NETLINK_SOCK_DIAG`/`SOCK_DESTROY` and `CAP_NET_ADMIN` (the isolated probe runs with only
     `NET_ADMIN`); it does not use `ss` or iproute2.
  4. `conntrack -D -f <window.family> -m <window.mark>` runs after socket close and verifies no
     marked entries remain (retry once), then baseline is restored, the active marker is cleared,
     and completion is audited.
  If the final sweep, diagnostic/NETLINK invocation, `SOCK_DESTROY`, post-destroy verification, or
  marked conntrack deletion fails, or a target socket remains, the mark-drop ruleset is **kept
  active**, baseline is not restored, the active-window marker is not cleared, and the failure is
  reported in result/audit (including `stage=tcp_socket_close` where applicable); completion is
  not reported. UDP is not socket-destroyed; residual marked UDP conntrack is bounded/reported
  with no instant UDP close claimed. Precise close targets only recovery-window sockets: unrelated
  UID TCP to the same rescue endpoint, same-UID loopback TCP, and same-UID same-rescue TCP
  established before the window stay open. Same-UID connections opened during the window to the
  exact rescue endpoint are in whole-UID grant scope.
* **CLI cross-process operation lock:** Linux actual `recover --apply` takes an owner-exclusive
  advisory lock (`guard-operation.lock`, via the existing `exclusive_file_lock`) in the resolved
  state directory and holds it across preparation, the full supervisor run including
  revoke/teardown, and final return; `apply --apply` and `cleanup --apply` take the same lock. The
  lock file is separate from the nonce store's `recovery-state.json.lock`, so holding the
  operation lock while nonce operations take their own short lock cannot self-deadlock.
  Administrator/platform/policy/grant checks and dry-run paths precede/avoid locking; dry-run is
  read-only and never creates or takes the lock. A conflict returns the explicit
  `nonce_lock_timeout` error and refuses all changes; same-state-directory locking prevents an
  expiry/revoke/finish from overwriting rules installed by a new recovery.
  Lock scope is exactly the resolved CLI state directory (`--state-dir` >
  `OWNMESH_GUARDS_STATE_DIR` > default; the systemd unit binds `/var/lib/ownmesh/guards`). The
  lock does not serialize commands using different state directories, direct external `nft`
  changes, or state across reboot/process death; it does not guarantee stale recovery cleanup on
  restart and does not change that policy. Missing lock/state directories are created `0700`;
  existing directories are never chmodded. POSIX lock files are opened without following symlinks
  and must be single-link regular files owned by the current user; symlink, hardlink, non-regular,
  or foreign-owner lock paths fail closed with `lock_path_unsafe`, and lock-file permissions
  (`0600`) are managed using fd operations only.
* **Cleanup semantics:** `cleanup --apply` deletes only the guard table and clears the active
  marker while holding the operation lock. It does not close stale sockets or delete marked
  conntrack entries, and it does not make a running supervisor observe or reinstall rules on its
  next tick. If another guard mutation or active supervisor holds the same state-directory lock,
  cleanup is refused before changing anything; cross-directory or external changes are not
  serialized.
* Runtime rules are **not persistent across reboot** unless the operator installs and enables
  `packaging/systemd/ownmesh-guard.service` (not enabled by default; reload is idempotent; boot
  persistence remains BLOCKED/unverified and only applies baseline, not stale recovery cleanup).
* **Kernel verification scope:** the IPv4 guards probe (including supervisor precise TCP close)
  passed on three isolated Linux environments: Ubuntu `6.8.0-149-generic`/nftables `1.0.6`
  (+3.17 s teardown), Ubuntu `6.8.0-155-generic`/nftables `1.0.9` (+3.15 s), and GitHub-hosted
  CI commit `3d8fef1` on Linux `7.0.0-1018-aws`/nftables `1.0.6`
  ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49556090998/job/152582926652),
  +3.12 s). In these runs the first recovery `nft -f` was delayed 1.50 s; at signed expiry
  +0.25 s kernel timeout already blocked held/new TCP and UDP flows; the target held TCP fd was
  still open immediately before `supervisor.tick`; supervisor teardown then disconnected the
  target fd (`SOCK_DESTROY`), left zero marked conntrack entries, restored baseline, and preserved
  unrelated UID same-rescue TCP, same-UID loopback TCP, same-UID same-rescue pre-existing TCP,
  and the unrelated sentinel table. The earlier `9bbb381` baseline
  ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49546800600/job/152550094651)) proved
  data-plane blocking/conntrack cleanup only and, with the new probe, is the negative control
  (blocked at +0.25 s but held fd still open). The IPv6 guards probe passed with an isolated
  automatic private-ULA IPv6 peer on Ubuntu `6.8.0-155-generic`/nftables `1.0.9` (+0.25 s
  kernel-timeout blocking and +3.15 s supervisor teardown, preserving unrelated connections) and in
  GitHub-hosted CI commit `4143495` on Linux `7.0.0-1020-azure`/nftables `1.0.6`
  ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49559704974/job/152596448013), IPv4
  and IPv6 passed: +0.25 s bidirectional kernel-timeout blocking, +3.17 s supervisor target-TCP
  closure, unrelated/existing TCP preserved, zero marked-entry residue); loopback controls remain
  IPv4. That IPv6 result is guards-probe-only, not whole tunnel/proxy IPv6 validation. Real-host
  IPv6 (outside the fixture), reboot persistence, crash/restart stale cleanup, and Windows WFP
  kernel tests remain unverified/BLOCKED. Test networks/containers were released.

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
  temp+fsync+rename under an exclusive nonce-store lock; corrupt state fails closed as
  `nonce_store_corrupt`), `<state-dir>/audit.jsonl` (JSONL, locked+fsynced, secret fields stripped),
  and `<state-dir>/guard-operation.lock` (owner-exclusive CLI operation lock for Linux actual
  `recover --apply`, `apply --apply`, and `cleanup --apply`; separate from the nonce-store lock).
  `recover --apply` holds this lock for the entire supervisor lifetime; lock conflict returns
  `nonce_lock_timeout` and refuses changes; dry-run never takes or creates it. Existing state
  directories are never chmodded, missing ones are created `0700`, and POSIX lock files must be
  `0600` single-link regular files owned by the current user (symlink/hardlink/unsafe paths fail
  with `lock_path_unsafe`). The lock only covers commands resolving to the same state directory;
  it does not serialize different state directories, external `nft` changes, or provide
  cross-restart stale recovery cleanup.
  Defaults: `/etc/ownmesh/guard-policy.json` + `/var/lib/ownmesh/guards` (Linux),
  `%ProgramData%\OwnMesh\guard-policy.json` + `%ProgramData%\OwnMesh\guards` (Windows);
  `OWNMESH_GUARDS_STATE_DIR` overrides the state directory (the systemd unit binds the default
  `/var/lib/ownmesh/guards`). Dry-run/plan/sign with no explicit `--state-dir`/`--audit-log` do
  not create system directories or the operation lock; audit is reported as not written.

## 9. Verification status (M5 evidence, honest)

| Check | Status in this environment | Evidence / required runner |
|---|---|---|
| Unit tests (`pytest`) | **PASS** — 291 tests | `packages/guards/tests/` (policy/schema/canonical/fingerprint, nft rendering/structural lint/strict conntrack family+mark parsing, grant verify negative matrix, nonce locking/replay/concurrency across processes, supervisor expiry order/teardown, TCP diagnostic socket close, CLI operation-lock contention/release and dry-run safety, Windows plan structure, CLI dry-run/sign/status/apply gating, planner/privilege helpers, nft fixture checks) |
| Ruff lint | **PASS** | `ruff check src tests` |
| Real `nft --check` / ruleset load | **PASS** in isolated Linux fixture | Real nftables `1.0.6` and `1.0.9` loaded baseline, rollback and recovery rulesets in the isolated probe; `ct direction reply`, timeout sets and `ct mark` expressions executed against a real kernel. |
| Linux namespace kernel tests — basic enforcement and rollback | **PASS** on three isolated Linux environments | Ubuntu `6.8.0-149-generic`/nft `1.0.6`, Ubuntu `6.8.0-155-generic`/nft `1.0.9`, and CI commit `3d8fef1` on Linux `7.0.0-1018-aws`/nft `1.0.6` using `scripts/Dockerfile.nft`: blocked direct TCP/UDP, allowed loopback/configured interface, UID isolation, reply/inbound behavior, rescue default-deny, atomic rollback preserving unrelated sentinel table. |
| Linux namespace kernel tests — IPv4 recovery expiry, strict final sweep and precise supervisor TCP close | **PASS** on all three isolated Linux environments | Isolated probe with `NET_ADMIN`: 1.50 s delayed recovery install; +0.25 s kernel-timeout data blocking of held/new TCP and UDP before the supervisor; held target fd still `open` immediately before `supervisor.tick`; supervisor teardown uses strict marked-conntrack family/mark validation, exact `SOCK_DESTROY` cookie close, zero marked conntrack and baseline restoration; teardown at +3.17 s (`6.8.0-149-generic`/nft `1.0.6`), +3.15 s (`6.8.0-155-generic`/nft `1.0.9`), and +3.12 s (CI `3d8fef1`, Linux `7.0.0-1018-aws`/nft `1.0.6`, [CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49556090998/job/152582926652)); unrelated UID same-rescue, same-UID loopback, same-UID same-rescue pre-existing TCP and unrelated sentinel table preserved; old `9bbb381` with new probe is socket-close negative control (+0.25 s blocked, held fd still open). |
| Linux guards probe — IPv6 private-ULA peer | **PASS** on Ubuntu `6.8.0-155-generic`/nft `1.0.9` and GitHub-hosted CI `4143495` (Linux `7.0.0-1020-azure`/nft `1.0.6`) | Isolated automatic private-ULA IPv6 peer acceptance: +0.25 s kernel-timeout blocking and +3.15 s teardown on Ubuntu `6.8.0-155-generic`/nft `1.0.9`; CI commit `4143495` ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49559704974/job/152596448013)) passed IPv4+IPv6 (+0.25 s bidirectional blocking, +3.17 s supervisor target-TCP closure, zero marked-entry residue); unrelated connections preserved; loopback controls remain IPv4. This is only the guards probe, **not** whole-tunnel/proxy IPv6 validation. |
| Linux supervisor early exit/crash cleanup | **NOT IMPLEMENTED / unverified** | Kernel timeout blocks data plane at expiry, but forced close of existing TCP sockets, marked conntrack deletion, baseline restoration, active-marker clearing and cross-restart cleanup are not guaranteed; systemd boot only re-applies baseline when enabled; current stale-recovery cleanup policy is unchanged. |
| Linux CLI operation lock | **PASS** in offline unit tests; kernel runner not added | Same resolved state-directory `guard-operation.lock` serializes Linux actual `recover --apply` (through full supervisor run), `apply --apply`, and `cleanup --apply`; conflict returns explicit `nonce_lock_timeout` with no changes; dry-run read-only; POSIX lock paths reject symlinks/hardlinks/non-regular/foreign-owner files, new dirs `0700`, lock file `0600`, existing dirs untouched. Does not cover different state directories, external `nft` changes, or restart/crash cleanup. |
| `scripts/Dockerfile.nft` build and fixture run | **PASS** in GitHub-hosted CI | Recorded CI commit `4143495` passed IPv4 and IPv6 on Linux `7.0.0-1020-azure`/nft `1.0.6` (+0.25 s bidirectional blocking, +3.17 s supervisor target-TCP closure, zero marked-entry residue; [CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49559704974/job/152596448013)). Earlier CI commit `3d8fef1` built the Dockerfile and passed the IPv4 isolated fixture on Linux `7.0.0-1018-aws`/nft `1.0.6` (1.50 s delayed install, +0.25 s blocking, +3.12 s teardown; [CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49556090998/job/152582926652)); prior `9bbb381` ([CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49546800600/job/152550094651)) passed the baseline data-plane/conntrack fixture. |
| Windows WFP kernel tests (transactional persistent apply/rollback, survives installer exit/service stop/reboot, blocked without interface, rescue denied by default, dynamic recovery teardown on handle close/process exit, TCP kept past expiry closed, UDP residual, removal leaves other providers) | **BLOCKED** — not executed; native backend not shipped | Privileged self-hosted Windows runner; use plan JSON + `scripts/verify_wfp_persistence.ps1` (not executed here). |
| Windows admin/privilege denial path | Unit-tested via injected admin flag | Real WFP API was never called; no host firewall was modified. |
| systemd unit reload/boot persistence | **BLOCKED** — file provided, not executed | Validate on target Linux distribution. |
| Production offline key generation/custody | Not performed (by design) | Tests use ephemeral keys; `keygen` exists for the administrator's offline machine. |

Commands to reproduce evidence / collect remaining evidence:

* **Linux IPv4 and IPv6 guards probe (disposable Docker host):**
  ```bash
  cd packages/guards
  docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .
  bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test          # IPv4
  bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6     # IPv6 private-ULA peer
  ```
  The IPv6 mode needs a local Docker daemon able to create an internal IPv6 bridge with a private
  ULA (otherwise it exits 2 `BLOCKED`); loopback controls remain IPv4 and the probe covers only
  guards behavior, not the whole tunnel/proxy. Record `docker version`, `nft --version`, `uname -r`,
  full outputs/timings and verify no labeled containers or network remain. CI runs the IPv4 and IPv6
  guards fixture on push to `main` or `workflow_dispatch` after unit tests (recorded passing on
  `4143495`, run `49559704974` job `152596448013`); pull requests run unit tests only.
* **Windows (admin, disposable VM with fixture executable and test tunnel):**
  `plan policy.json --out plan.json`; implement/run the native transactional backend against plan
  JSON; run `scripts/verify_wfp_persistence.ps1 -PlanJson plan.json` after installer exit,
  supervisor stop, and reboot; run the fixture connectivity matrix and recovery expiry test;
  record results in the M5 acceptance ledger.
* **Remaining Linux evidence:** supervisor early-exit/crash behavior and stale recovery cleanup,
  systemd boot persistence, and real-host IPv6 beyond the isolated ULA guards probe.

Linux kernel evidence is limited to the isolated guards probe (IPv4 on three environments plus
GitHub-hosted CI `4143495`; IPv6 on Ubuntu `6.8.0-155-generic`/nft `1.0.9` and CI `4143495`
`7.0.0-1020-azure`/nft `1.0.6`); it does not prove whole-tunnel/proxy IPv6, Windows WFP, reboot
persistence, or crash/restart stale cleanup. Unit tests never use a fake
`nft`/`conntrack` binary or a fake WFP to claim success; command runners/adapters are injected
only to test command order, strict parsing, lock behavior, failure handling, and expiry logic.

Environment observed while running the unit tests (for honesty about "no privileges"): Windows
host, `ownmesh_guards.privileges.is_admin() == False`, and neither `nft` nor `conntrack` is
present on `PATH`; the Linux kernel evidence above came from separate isolated Docker runs on
Linux hosts and GitHub-hosted CI, not from this Windows workspace; `scripts/Dockerfile.nft` has
now been built and kernel-tested in that CI run. The Windows WFP native backend is not shipped
in this build regardless of elevation.
