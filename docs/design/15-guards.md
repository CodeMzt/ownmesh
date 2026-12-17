# 15 · Guards: Optional Egress Firewalling and Signed Recovery

Status: Draft for review · Scope: optional 1.x safety rail (packages/guards, WS9/M5)

Guards restrict outbound connections of selected applications (Windows) or users (Linux)
so that traffic cannot silently bypass the OwnMesh proxy/overlay when the tunnel is down.
They are **not installed or enabled by default**, never modify routes/DNS, and must be
prototyped in an isolated environment before use on a daily machine.

## 1. Goals and non-goals

- **Goals:** fail-closed egress for configured subjects; preserve loopback, selected overlay
  interfaces, and (on Linux) only the inbound-reply direction of tracked connections;
  explicit administrator install/remove; signed, short-lived, single-use recovery grants
  that are the only way to temporarily allow the preconfigured rescue endpoint (which is
  never allowed by default); clear verification commands and rollback.
- **Non-goals:** replacing a kill switch built into the VPN/proxy client; controlling DNS or
  system services; protecting against a local administrator or kernel compromise; routing
  traffic; hiding that existing connections (Windows) or unrelated UIDs may still use the
  network unless explicitly covered; cross-platform GUI management in 1.0.
- **Threat model:** accidental leaks when the proxy/tunnel is unavailable, and misuse of
  an installed guard policy by a non-admin user. The policy file and binary directories are
  administrator-owned; editing them requires admin rights.

## 2. Policy format

A single JSON policy file (validated against `contracts/config/guard-policy.schema.json`):

```json
{
  "version": 1,
  "platform": "linux",
  "device": "workstation-1",
  "subjects": [1000],
  "interfaces": ["ownmesh0", "tun0"],
  "allow_loopback": true,
  "rescue": { "subject": 1000, "ip": "100.64.0.10", "port": 22 },
  "recovery_key": "<64 lowercase hex: Ed25519 public key>",
  "mode": "block-except-allowed"
}
```

- **Windows:** `subjects` are absolute paths to executables; `interfaces` are lowercase
  adapter GUIDs without braces. Installers verify the executable path is admin-owned and
  not user-replaceable; paths with reparse points/ADS are rejected.
- **Linux:** `subjects` are UID/GID integers of ordinary users; `interfaces` are interface
  names; UID 0 is rejected. The guard protects the entire UID (including its browser and
  background tasks).
- **Default allow list:** only loopback and the listed overlay interfaces are allowed by
  default. The `rescue` block names a preconfigured destination that MAY be allowed **only**
  by a valid signed recovery grant (§4); it is NOT rendered as an allowed destination in
  the default rules, and `plan` MUST show it as blocked when no grant is active.
- Validation: unknown keys rejected; at least one subject; rescue subject included in
  subjects; rescue IP unicast literal, port ∈ {22, 443, 63333}; public key exactly 32
  bytes hex; loops/interfaces syntactically valid; policy fingerprint = SHA-256 of the
  RFC 8785 canonical JSON (UTF-8, sorted keys, no insignificant whitespace, no duplicate keys) which binds recovery grants.

## 3. Platform enforcement

### 3.1 Windows (WFP)

- **Persistent WFP objects:** install a persistent provider/sublayer `OwnMesh Guard` and
  ALE_AUTH_CONNECT_V4/V6 filters scoped to the configured executable paths (via app ID / file
  path conditions) using a WFP transaction (`FwpmTransactionBegin`/commit). The objects are
  **persistent**, not members of a dynamic session, so they remain effective after the
  installer process exits, after the guard service stops or crashes, and across reboot;
  installation verifies the persisted objects by querying them back. A dynamic session is
  reserved for recovery (§4) only.
- Default action for matched subjects: block outbound connect; permit loopback and the
  listed interface LUIDs/GUIDs only. The rescue endpoint is not permitted by default.
- Transactional install: provider/sublayer/filters are staged and committed atomically in
  one WFP transaction; if any step fails, the transaction aborts, the previous rules remain
  active, and the command returns non-zero with the failing step.
- Existing connections established before activation are not terminated (documented);
  the operator reconnects protected applications after install. Re-check adapter GUIDs
  after network adapter recreate; `plan`/`status` report mismatches.
- Removal deletes only the OwnMesh provider/sublayer/filters; it never clears other
  provider filters.
- **Recovery enforcement is dynamic:** `recover` opens a dynamic WFP session containing only
  the temporary allow filter for the granted subject→IP:port. The session handle is held by
  the expiry supervisor; closing the handle, process exit, or expiry causes WFP to remove the
  dynamic objects automatically. The supervisor also tracks TCP connections established
  during the window by 5-tuple and forcibly closes them at `expires_at` using `SetTcpEntry`
  (IPv4) or the equivalent IPv6 MIB/5-tuple cleanup; UDP has no connection state, so the
  allow filter removal blocks new flows and any residual tracked UDP state is bounded by the
  documented OS state-table timeout and reported (no instantaneous UDP teardown is claimed).
- **Verification boundary:** the Windows WFP native apply/removal/recovery backend is not shipped
  or verified in this package build (CLI returns `wfp_native_apply_unverified` /
  `wfp_native_recovery_unverified` before changing state); the above is design/plan data and the
  Windows kernel tests remain a required BLOCKED gate, not evidence of implemented behavior.

### 3.2 Linux (nftables)

- Dedicated table `inet ownmesh_guard` with an output chain:
  - accept loopback (`oifname "lo"`), the listed interfaces (e.g. `ownmesh0`, `tun0`), and
    **reply traffic only** — accept only packets in the conntrack **reply** direction
    (`ct direction reply`; the exact syntax is verified against the pinned nftables version
    in tests, or an equivalent `ct status` expression that is proven to match reply
    direction only). A blanket `ct state established,related` accept MUST NOT be used,
    because it also exempts established outbound flows;
  - match `meta skuid` in configured UIDs; default drop for matching new connections until
    explicit allowed destinations (none by default; the rescue endpoint is not allowed by
    default);
  - other UIDs continue normally: rules are scoped to the configured UID match so unrelated
    UIDs are unaffected, and tests assert this explicitly.
- Install applies an atomic nftables ruleset transaction (`nft --check` then `nft -f` with
  `flush table` only inside the guard table; never flush global rulesets). The runtime table
  is not persistent across reboots unless the operator enables the provided systemd unit;
  unit reload is idempotent and no guard is enabled by default.
- `plan` output is smoke-checked with `nft --check --file -`; tests run in a dedicated
  network namespace when privileges allow, otherwise unit tests validate rendered rules.
- **Recovery window and expiry:** `recover` installs a temporary allow for subject→IP:port in the
  guard table (after grant verification, not from static policy) with a kernel timeout set and an
  absolute `meta time < expires_epoch` guard as a fail-closed data-plane backstop. The expiry
  supervisor tracks/flags marked connections and, while alive through `expires_at` (or policy
  change), runs the normal teardown:
  1. atomically install a mark-drop ruleset (`ct mark <mark> drop` before loopback/interface/reply
     accepts) so marked flows are blocked even via allowed paths;
  2. perform a reliable **post-revoke final conntrack sweep** with
     `conntrack -L -f <window.family> -m <window.mark>`. Parsing is strict: every non-empty line
     must be a complete TCP/UDP record, the record's real address family derived from its
     original IPv4/IPv6 addresses must equal `window.family`, and it must carry exactly one
     decimal `mark=` equal to the current window mark; malformed/incomplete/mismatched records
     fail closed without echoing raw records in errors. Teardown refuses to proceed without this
     final sweep; historical tracked tuples alone are never sufficient.
  3. `close_marked(window, final_entries)` precisely closes window TCP sockets only: before allow
     installation `snapshot(window)` records existing same-UID active TCP sockets to the rescue
     endpoint by kernel cookie via `NETLINK_SOCK_DIAG` (TIME_WAIT is not an active fd and is
     ignored; repeated snapshot is idempotent). Socket matching requires same namespace, exact
     granted UID, rescue IP:port, full 4-tuple from the final marked conntrack entries, and exact
     kernel `inet_diag_sockid` (family/addresses/ports/ifindex/cookie); snapshot cookies are
     excluded, wildcard/zero cookies, inconsistent duplicate identities and conflicting nonzero
     `SO_MARK` fail closed. Each target gets `SOCK_DESTROY` with the exact raw kernel sockid, then
     a fresh dump verifies target cookie identities are gone (TIME_WAIT after destroy is not a
     lingering active socket). This requires Linux `NETLINK_SOCK_DIAG`/`SOCK_DESTROY` and
     `CAP_NET_ADMIN` (probe uses only `NET_ADMIN`) and does not use `ss`/iproute2;
  4. `conntrack -D -f <window.family> -m <window.mark>`, verify no marked entries remain (retry
     once), restore baseline, clear the active recovery marker, and audit completion.
  If snapshot/allow installation fails, recovery aborts before an allow is installed (nonce stays
  consumed, active marker cleared). If final sweep/diagnostic/NETLINK/`SOCK_DESTROY`/post-destroy
  verification or marked conntrack deletion fails, or a target socket remains, the mark-drop
  ruleset is kept active, baseline is not restored, the active marker is not cleared, and the
  failure is reported in result/audit (including `stage=tcp_socket_close` when applicable) without
  reporting completion. UDP is not socket-destroyed; residual marked UDP conntrack is
  bounded/reported with no instant UDP close claimed. Precise close targets only recovery-window
  sockets: unrelated UID same-rescue, same-UID loopback, and same-UID same-rescue pre-existing TCP
  sockets stay open; same-UID sockets opened during the window to the exact rescue endpoint are in
  whole-UID grant scope.
- **Supervisor early exit/crash (different from normal expiry):** if the supervisor process exits,
  crashes, or is killed before teardown, the kernel timeout/`meta time` guard still blocks marked
  and new rescue traffic at expiry (fail-closed data plane), but it does **not** forcibly close
  existing application TCP sockets, delete marked conntrack entries, install the mark-drop guard,
  restore baseline, or clear the active recovery marker, and no completion audit is written.
  There is no automatic stale-state cleanup on the next CLI run or across restart; the optional
  systemd unit only re-applies baseline at boot when enabled. Stale-recovery cleanup policy is
  intentionally unchanged in this round.
- **CLI operation lock and cleanup:** Linux actual `recover --apply` takes an owner-exclusive
  cross-process lock (`<state-dir>/guard-operation.lock` via the existing `exclusive_file_lock`)
  and holds it across preparation, the entire supervisor run (including revoke/teardown), and
  final return; `apply --apply` and `cleanup --apply` take the same lock. The file is separate
  from the nonce-store lock (`recovery-state.json.lock`) so holding the operation lock while nonce
  operations take their short lock cannot self-deadlock. Admin/platform/policy/grant checks and
  dry-run paths precede or avoid locking; dry-run is read-only and never creates/takes the lock;
  lock conflict returns explicit `nonce_lock_timeout` and refuses all changes. Same-state-directory
  locking prevents an expiry/revoke/finish from overwriting a new recovery's rules. The lock domain
  is exactly the resolved CLI state directory (`--state-dir` > `OWNMESH_GUARDS_STATE_DIR` >
  default; the systemd unit binds `/var/lib/ownmesh/guards`); it does not serialize different
  state directories, external `nft` changes, or state across reboot/process death. Missing
  directories are created `0700`; existing directories are never chmodded. POSIX lock files are
  opened without following symlinks and must be single-link regular files owned by the current
  user (`0600` via fd operations); symlink/hardlink/non-regular/foreign-owner paths fail closed
  with `lock_path_unsafe`. `cleanup --apply` deletes only the guard table and clears the active
  marker under this lock; it does not close stale sockets/delete marked conntrack, does not make a
  running supervisor observe or reinstall rules on its next tick, and is refused without changes
  if the same state-directory lock is held.
- IPv4 and IPv6 are handled symmetrically where the platform supports them; DNS traffic is
  intentionally not exempted unless explicitly allowed, so applications using the system
  resolver will fail closed while the tunnel is down. Isolated Linux guards-probe evidence:
  IPv4 supervisor precise close passed on three Linux environments (two Ubuntu 6.8 images and CI
  commit `3d8fef1` on Linux `7.0.0-1018-aws`/nftables `1.0.6`: +0.25 s kernel-timeout block,
  +3.12 s teardown); the new worktree Ubuntu `6.8.0-155-generic`/nftables `1.0.9` run also
  accepted an automatic private-ULA IPv6 peer (+0.25 s block, +3.15 s teardown, unrelated
  connections preserved; loopback controls are IPv4; CI IPv6 pending). This IPv6 result covers
  only the guards probe, not whole-tunnel/proxy IPv6 validation.

## 4. Signed recovery grants

- Recovery is rare and time-boxed. The administrator keeps an Ed25519 signing private key
  offline (never on the guarded host). Its public key is embedded in the guard policy
  (`recovery_key`). The rescue endpoint is **never allowed by default**; it is temporarily
  allowed only while a valid signed recovery grant is active.
- Grant payload (RFC 8785 canonical JSON, UTF-8, sorted keys, no insignificant whitespace, no duplicate keys):

```json
{
  "version": 1,
  "platform": "linux",
  "device": "workstation-1",
  "policy_sha256": "<hex fingerprint of installed policy>",
  "subject": 1000,
  "ip": "100.64.0.10",
  "port": 22,
  "issued_at": "2026-01-01T00:00:00Z",
  "expires_at": "2026-01-01T00:05:00Z",
  "nonce": "<32 lowercase hex random>",
  "signature": "<base64url Ed25519 signature over 'OwnMesh guard recovery v1\\n' + canonical payload without signature>"
}
```

- Limits: validity ≤ 300 seconds; only the preconfigured rescue IP and one port from
  {22, 443, 63333} for one configured subject; no commands, paths, or arbitrary endpoints
  in the grant. Grant must match the exact installed policy fingerprint, platform, and
  device name. The signature prefix is `OwnMesh guard recovery v1` as registered in
  `04-security-trust-model.md` §3.3/§3.4 with golden vectors in
  `contracts/protocol/vectors/guard-recovery.json`.
- Application: `recover` verifies signature/fingerprint/time/nonce/device, atomically
  consumes the nonce (Windows named mutex/file under ProgramData; Linux kernel set element
  with timeout or locked file), installs a temporary allow rule for subject→IP:port only,
  and starts the expiry supervisor. While the supervisor is alive through `expires_at`, it
  removes the allow, performs the strict post-revoke final sweep and precise Linux TCP
  socket close described in §3.2 (Linux: snapshot/cookie-scoped `SOCK_DESTROY`, strict
  `conntrack -L/-D -f <family> -m <mark>`, mark-drop retention on failure), restores baseline
  and clears active state; replaying an already consumed nonce fails. Windows dynamic-session
  behavior is design/plan only in this package build. If the Linux supervisor exits or crashes
  before teardown, the kernel timeout still blocks traffic at expiry but TCP socket closure,
  marked conntrack deletion, baseline restoration, active-marker clearing and cross-restart
  cleanup are not guaranteed; the granted endpoint is not reachable through the guard outside
  an active grant window.
- An operator's independent out-of-band console/SSH path is outside the guard rules and may
  be documented separately; it is not an implicit guard allow. Within the guard, the signed
  grant is the only path that allows the rescue destination.

### 4.1 Key custody, rotation, and revocation

- The guard recovery key is an **offline administrator key**, distinct from all server keys
  (registered in `04-security-trust-model.md` §3.3/§3.4 with prefix `OwnMesh guard recovery v1`
  and golden vectors in `contracts/protocol/vectors/guard-recovery.json`). It is generated
  offline with `python -m ownmesh_guards keygen --out recovery.key` (PKCS#8 PEM, mode 0600)
  or an existing hardware-backed Ed25519 key; only the 32-byte public key appears in policy
  files. The private key MUST NOT be stored on guarded hosts, the control plane, or in CI.
- **Custody:** at initial launch the single maintainer holds the offline guard recovery key
  using a hardware token or encrypted offline store; the project does not claim dual
  custody before a second maintainer exists. Once a second maintainer is appointed,
  two-person custody of the offline key applies, consistent with `13-open-source-governance.md`
  §6 and ADR-0010. Each grant signature and key fingerprint is recorded in the local
  audit log.
- **Rotation:** generate a new keypair offline, update `recovery_key` in the policy file,
  and reinstall the policy on the host (`remove` + `install --apply`, or a documented
  transactional policy update); the old key stops authorizing grants once the new policy
  fingerprint is installed. Planned rotation is annual or on role change.
- **Revocation/compromise:** immediately reinstall a policy with a new `recovery_key`
  (which also changes `policy_sha256`, invalidating all outstanding grants), remove the
  old private key from offline storage, and rotate/restrict the independent rescue console
  credential. There is no online revocation channel by design.

## 5. CLI and operator workflows

```
python -m ownmesh_guards plan policy.json            # render + validate, no system change; rescue blocked by default
python -m ownmesh_guards status policy.json          # show active rules, recovery window, tracked connections, interface existence
python -m ownmesh_guards apply policy.json --apply   # admin-only; atomic baseline install (Linux)
python -m ownmesh_guards cleanup policy.json --apply # admin-only; remove only OwnMesh guard table/objects
python -m ownmesh_guards sign policy.json recovery.key grant.json --subject 1000 --ip 100.64.0.10 --port 22 --seconds 120
python -m ownmesh_guards recover grant.json --apply  # admin-only; single-use temporary allow + expiry supervisor
```

- Default (no `--apply`) is always dry-run/plan. Output is human-readable by default and
  JSON with `--json`. `plan` states explicitly that loopback/interfaces are allowed and that
  the rescue endpoint is blocked until a signed grant is applied. Dry-run never takes the
  CLI operation lock or creates its lock file.
- Linux actual `recover --apply` (including the whole supervisor run), `apply --apply`, and
  `cleanup --apply` require the explicit admin check first and then take the owner-exclusive
  `<state-dir>/guard-operation.lock` (§3.2). A lock conflict returns `nonce_lock_timeout` and
  changes nothing; the lock domain is only the resolved state directory, so different
  `--state-dir` / `OWNMESH_GUARDS_STATE_DIR` values and external commands are not serialized;
  the lock provides no crash/restart stale-state cleanup.
- Apply/cleanup require administrator/root; files installed under admin-owned directories
  (`/usr/local/lib/ownmesh/guards`, `/etc/ownmesh/guard-policy.json` on Linux;
  `%ProgramFiles%\OwnMesh\guards` and `%ProgramData%\OwnMesh\guard-policy.json` on Windows).
- Documentation (`docs/user-guide/guards.md`, EN + zh-CN) explains pre-flight isolation
  testing, verification commands, known limitations (Windows existing connections/DNS;
  Linux whole-UID scope), recovery expiry behavior, and emergency recovery; the UI never
  enables guards implicitly.

## 6. Failure behavior and safety

| Situation | Behavior |
|---|---|
| Tunnel/proxy disappears | Matching subjects cannot open new direct connections; UI/applications show network errors until proxy returns or a recovery grant is applied |
| Interface missing/renamed | Status fails with `interface_missing`; install refuses; existing rules remain unless removed; operator re-checks GUID/name |
| Policy invalid or fingerprint mismatch | No system change; non-zero exit with stable error code and hint |
| Install transaction fails | Previous rules remain (Windows persistent transaction rollback; Linux atomic table swap only after successful check) |
| Linux recovery supervisor exits/crashes before expiry | Kernel timeout and `meta time` guard block marked/new rescue traffic at expiry (fail-closed data plane), but existing application TCP sockets are **not** forcibly closed, marked conntrack entries are not deleted, mark-drop is not installed, baseline is not restored, the active recovery marker remains, and no completion audit is written; next CLI start/reboot/systemd does not automatically clean stale recovery state. Normal precise close is guaranteed only when the supervisor runs to teardown. |
| Windows installer process exits/crashes or guard service restarts | Persistent WFP provider/sublayer/filters are designed to remain effective and be verified by `status`; this package build ships no native WFP backend and Windows kernel verification remains BLOCKED/required. A recovery dynamic session ends and its temporary allow disappears by design (unverified). |
| Grant expired/replayed/wrong device | Recovery rejected; no rules added; audit-style local log entry (no secrets) |
| Recovery window expires with open connections (supervisor alive) | Supervisor removes the allow, strictly sweeps marked conntrack by real family and current mark, precisely closes matching window TCP sockets via exact-cookie `SOCK_DESTROY`, deletes marked conntrack, restores baseline and clears active state. On final-sweep/close/delete failure or lingering target, mark-drop remains active, baseline/active marker are preserved, structured failure is reported (including `stage=tcp_socket_close`), and completion is not reported; new flows are blocked and UDP residual is bounded/reported with no instant UDP close claim. |
| Concurrent Linux CLI mutation / cleanup | Same resolved state-directory operation lock refuses concurrent actual `recover --apply` (including while supervisor runs), `apply --apply`, and `cleanup --apply` with explicit `nonce_lock_timeout` and no changes. Cleanup does not make a running supervisor observe or reinstall rules on its next tick and does not clean stale crash leftovers; commands using different state directories or external `nft` changes are outside the lock. |
| Rescue endpoint without a grant | Blocked; the static policy never allows it |
| Policy reinstalled during recovery | Installed policy fingerprint changes; active grant no longer matches and the supervisor removes temporary state |
| Reboot | Windows persistent filters are designed to remain installed (native backend unverified/BLOCKED; recovery dynamic session gone); Linux runtime table clears unless systemd unit enabled. Boot/systemd only re-applies baseline and does **not** automatically clean a stale active recovery marker, marked conntrack, or leaked window sockets; cross-directory/restart cleanup is not guaranteed. |
| Uninstall | Removes only OwnMesh guard table/sublayer/provider and installed units; no system-wide reset |

## 7. Testing and acceptance

- **Unit:** policy schema/canonical fingerprint (rescue not in default allow list), Windows
  WFP filter layout/conditions (recorded as data) distinguishing persistent objects from
  dynamic recovery objects, nftables rule rendering for IPv4/IPv6/UID/interface cases
  including reply-only `ct direction reply` and non-matching UID isolation, strict conntrack
  parsing (complete TCP/UDP records, real IPv4/IPv6 address family equal to window family,
  exactly one current `mark=`, malformed/mismatch fail closed without raw-record errors), TCP
  diagnostic snapshot/cookie/TIME_WAIT/`SOCK_DESTROY` matching, CLI operation-lock contention/
  exception release/admin precedence/dry-run purity/POSIX symlink-hardlink-owner-nlink checks
  without chmodding existing directories, grant signature/expiry/nonce/fingerprint/device
  mismatch, CLI argument validation.
- **Windows integration (self-hosted/CI, required gate):** transactional persistent apply/rollback with a
  fixture executable; verify persistent provider/sublayer/filters remain after the installer
  process exits, service stop, and reboot; connect blocked without interface and allowed
  through a test tunnel; rescue endpoint denied without a grant; recovery uses a dynamic
  session that tears down on handle close/process exit/expiry; a TCP connection opened during
  recovery is forcibly closed at expiry; UDP residual bounded as documented; removal leaves
  unrelated provider filters.
- **Linux namespace test (privileged self-hosted/nightly, required gate):** in a user+net namespace, verify
  blocked direct connect, allowed traffic via a test interface/tunnel, **inbound reply
  acceptance only via reply direction while established outbound flows are not exempted**,
  UID isolation (other UIDs unaffected), recovery set timeout, a TCP connection kept open
  past the recovery window is closed by the expiry supervisor, new flows are blocked after
  expiry, UDP residual bound, atomic rollback, and no persistence without the systemd unit.
  The probe must distinguish normal supervisor expiry (strict final sweep by real family/current
  mark, precise cookie-scoped close, conntrack cleanup, baseline restore) from early supervisor
  exit/crash (kernel timeout still blocks data plane, but no forced socket close, marked
  conntrack cleanup, baseline restore, active-marker clear or cross-restart cleanup is claimed).
  IPv4 and IPv6 guards-probe modes are required where supported; the IPv6 fixture uses an
  automatic private-ULA peer while loopback controls remain IPv4, and covers the guards probe
  only, not whole-tunnel/proxy IPv6.
- **Isolated fixture reproduction commands:**
  ```bash
  cd packages/guards
  docker build --file scripts/Dockerfile.nft --tag ownmesh-guards-nft:test .
  bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test          # IPv4
  bash scripts/verify_nft_namespace.sh ownmesh-guards-nft:test ipv6     # IPv6 private-ULA peer
  ```
  IPv6 mode requires a local Linux Docker daemon able to create an internal IPv6 bridge with a
  private ULA; otherwise the launcher exits `BLOCKED` (status 2). CI runs the IPv4 recipe on
  push to `main` or `workflow_dispatch`; CI IPv6 remains pending.
- **Evidence boundary:** isolated IPv4 guards-probe precise close passed on three Linux
  environments (Ubuntu `6.8.0-149-generic`/nftables `1.0.6`, Ubuntu
  `6.8.0-155-generic`/nftables `1.0.9`, and CI commit `3d8fef1` on Linux
  `7.0.0-1018-aws`/nftables `1.0.6`: +0.25 s kernel-timeout blocking, +3.12 s teardown;
  [CI job](https://github.com/CodeMzt/ownmesh/actions/runs/49556090998/job/152582926652)).
  The new worktree Ubuntu `6.8.0-155-generic`/nftables `1.0.9` run accepted an automatic
  private-ULA IPv6 peer for the guards probe (+0.25 s block, +3.15 s teardown, unrelated
  connections preserved; loopback controls IPv4; CI IPv6 pending). This is guards-probe
  evidence only, not whole-tunnel/proxy IPv6, Windows WFP, reboot persistence, or early-exit/
  crash stale cleanup; Windows WFP tests and Linux supervisor-crash/restart-cleanup evidence
  remain required/BLOCKED gates and must not be reported as passed.
- **Acceptance:** guards unit tests required on PR; kernel/namespace/WFP tests nightly or
  manual release checklist (`10-deployment-and-operations.md` D-26); documentation explains
  untested environments honestly. Guards are not enabled on the developer's daily machine
  during tests.
