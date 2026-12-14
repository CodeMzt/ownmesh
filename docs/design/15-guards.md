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
- **Recovery expiry:** `recover` installs a temporary allow for subject→IP:port in the guard
  table (setup after verifying the grant, not from the static policy). The expiry supervisor
  tracks TCP connections opened during the window and marks them (`ct mark`/set membership);
  at `expires_at` it removes the allow rule and forcibly tears down marked connections
  (`conntrack -D` with mark/filter, or an nft rule that drops marked conntrack entries),
  polling for connections that were established while the grant was active. UDP is
  connectionless: removing the allow rule blocks new flows; tracked UDP conntrack entries
  MAY be marked and dropped for a short interval, with the residual upper bound (conntrack
  timeout) documented and measured — no instant UDP close is claimed.
- IPv4 and IPv6 are handled symmetrically where the platform supports them; DNS traffic is
  intentionally not exempted unless explicitly allowed, so applications using the system
  resolver will fail closed while the tunnel is down.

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
  and starts the expiry supervisor. At `expires_at` the supervisor removes the allow, closes
  TCP connections established in the window (Windows dynamic session closed and 5-tuple
  teardown via `SetTcpEntry`/equivalent; Linux conntrack mark delete/drop and nft allow
  removal), and releases all dynamic/set state. Replaying an already consumed nonce fails.
  The granted endpoint is not reachable through the guard outside an active grant window.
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
python -m ownmesh_guards install policy.json --apply # admin-only; transactional persistent install
python -m ownmesh_guards remove --apply              # admin-only; remove only OwnMesh guard objects/rules
python -m ownmesh_guards sign policy.json recovery.key grant.json --subject 1000 --ip 100.64.0.10 --port 22 --seconds 120
python -m ownmesh_guards recover grant.json --apply  # admin-only; single-use temporary allow + expiry supervisor
```

- Default (no `--apply`) is always dry-run/plan. Output is human-readable by default and
  JSON with `--json`. `plan` states explicitly that loopback/interfaces are allowed and that
  the rescue endpoint is blocked until a signed grant is applied.
- Install/remove require administrator/root; files installed under admin-owned directories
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
| Installer process exits/crashes or guard service restarts | Windows persistent provider/sublayer/filters remain effective and are verified by `status`; Linux table persists per its unit/policy; a recovery dynamic session ends and its temporary allow disappears (fail closed) |
| Grant expired/replayed/wrong device | Recovery rejected; no rules added; audit-style local log entry (no secrets) |
| Recovery window expires with open connections | Supervisor removes the allow rule and forcibly closes tracked TCP connections established in the window; new flows are blocked; UDP conntrack residual is bounded and documented |
| Rescue endpoint without a grant | Blocked; the static policy never allows it |
| Policy reinstalled during recovery | Installed policy fingerprint changes; active grant no longer matches and the supervisor removes temporary state |
| Reboot | Windows persistent filters remain installed (recovery dynamic session is gone, fail closed); Linux runtime table clears unless systemd unit enabled; docs state this clearly |
| Uninstall | Removes only OwnMesh guard table/sublayer/provider and installed units; no system-wide reset |

## 7. Testing and acceptance

- **Unit:** policy schema/canonical fingerprint (rescue not in default allow list), Windows
  WFP filter layout/conditions (recorded as data) distinguishing persistent objects from
  dynamic recovery objects, nftables rule rendering for IPv4/IPv6/UID/interface cases
  including reply-only `ct direction reply` and non-matching UID isolation, grant
  signature/expiry/nonce/fingerprint/device mismatch, CLI argument validation.
- **Windows integration (self-hosted/CI):** transactional persistent apply/rollback with a
  fixture executable; verify persistent provider/sublayer/filters remain after the installer
  process exits, service stop, and reboot; connect blocked without interface and allowed
  through a test tunnel; rescue endpoint denied without a grant; recovery uses a dynamic
  session that tears down on handle close/process exit/expiry; a TCP connection opened during
  recovery is forcibly closed at expiry; UDP residual bounded as documented; removal leaves
  unrelated provider filters.
- **Linux namespace test (privileged self-hosted/nightly):** in a user+net namespace, verify
  blocked direct connect, allowed traffic via a test interface/tunnel, **inbound reply
  acceptance only via reply direction while established outbound flows are not exempted**,
  UID isolation (other UIDs unaffected), recovery set timeout, a TCP connection kept open
  past the recovery window is closed by the expiry supervisor, new flows are blocked after
  expiry, UDP residual bound, atomic rollback, and no persistence without the systemd unit.
- **Acceptance:** guards unit tests required on PR; kernel/namespace/WFP tests nightly or
  manual release checklist (`10-deployment-and-operations.md` D-26); documentation explains
  untested environments honestly. Guards are not enabled on the developer's daily machine
  during tests.
