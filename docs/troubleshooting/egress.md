# Egress troubleshooting

English · [简体中文](../zh-CN/troubleshooting/egress.md)

Covers the optional egress node: lifecycle `pending → active → degraded`, registration, TLS
pins, authentication denies, firewall policy, metrics/traffic, and split reachability. Design
references: [design 10 §1.4, §4.3, §4.5, §5.6](../design/10-deployment-and-operations.md),
[design 03 §3, §5](../design/03-network-tunnels-traffic.md),
[design 04 §3.2, §7.6](../design/04-security-trust-model.md);
acceptance IDs G2-07, G2-09, G3-04, G3-06, UX-09.

> **Current status (2026-12).** `egress-ctl` and `egress-proxy` use real Hysteria 2.14.0/GOST
> 3.3.3 binaries in reproducible production images (R9). A single-host public deployment with
> real device subscription/HY2 auth, per-UID firewall/nftables, cross-UID UDS checks, and
> restart retests is recorded in [R11](../reviews/r11-public-hy2-evidence.md); an isolated-KVM
> split reboot/outage run with the firewall verifier socket and `nft` table active is recorded
> in [R12](../reviews/r12-split-reboot-evidence.md). The control plane includes the egress
> collector and records `active`/`degraded` transitions (R12 finding 5 notes boot-time churn;
> traffic.py semantics were intentionally not changed). `meshctl egress join-token`, `egress
> adopt`, and the split `meshctl egress join` bundle/identity flow are implemented; `meshctl
> egress register|status` remain explicit placeholders (exit 4). Production split host
> networking, split external HY2/SOCKS, split ACME/DNS, renewal, and signed release remain
> open; R13 records a single-host production Let's Encrypt DNS-01 certificate
> ([R13](../reviews/r13-public-acme-evidence.md)).

## Egress stays `pending` / clients show "Connected · Overlay only"

**Design behaviour (not an error):** a clean control node with `features.egress=true` starts
with `egress.phase=pending`. Pending profiles omit the egress outbound and SOCKS endpoint and
carry `egress_available:false` with a stable ETag; the collector is idle. Clients apply the
final profile overlay-only and show "Connected · Overlay only" without a fake exit; they pick
up the exit after a profile refresh once egress becomes active. The transition to `active`
requires an authenticated registration from `egress-ctl`:

- an egress node joined the overlay and its adopted overlay address(es) were validated inside
  `mesh.cidrs` and matched the Headscale node;
- both `egress-proxy` and `egress-ctl` are running (single-host uses the `egress` Compose
  profile; split uses two hosts);
- `POST /internal/v1/egress/register` carries the exact key set (`join_token`, `node_id`,
  `addresses{ipv4,ipv6?}`, `metrics_port`, `spki_sha256`, `certificate_pem`, `transport`), a
  valid one-time join token (stored only as a hash; single-use), the egress service token, and
  the pin/certificate of the metrics key pair with IP SANs covering the declared addresses;
- control atomically stores the single endpoint/pin, sets `egress.phase=active`, bumps
  `subscription_rev`, re-renders/invalidates profiles, and starts collection.

**Likely causes of a persistent pending state**

- Egress services were never started, or the egress node was not joined/adopted.
- Join token missing/expired/consumed, service token mismatch or not readable, address mismatch
  with the Headscale node, or the metrics certificate/pin mismatch.
- Registration call cannot reach control (single-host loopback `127.0.0.1:8002`; split overlay
  `https://internal.<domain>` TCP 443) — check the egress-ctl narrow allowlist, DNS resolver 53
  for UID 10003, overlay and CA/`ca_file`/`server_name`.
- Current-tree limitations: production split host-network/systemd acceptance and split external
  HY2/SOCKS paths are not yet recorded; R13 provides single-host public ACME DNS-01 production
  certificate evidence, while split ACME/DNS and renewal remain untested (R12 used internal CA);
  use the implemented `meshctl egress join` bundle/identity flow rather than the retired
  bootstrap `--join` design sketch.

**Safe diagnosis**

1. `meshctl config validate --strict --config <deployment.toml> --profile single-host|control|egress`
   (rendering/egress-plan self-checks; also renders `egress/firewall.nft` and
   `firewall-matrix.json`). `meshctl doctor --config ... --state-root ... --security` checks
   egress pin expiry and runtime directory modes; it cannot check real listeners or containers.
2. Inspect egress-ctl/egress-proxy/control logs (JSON lines, credentials redacted) for
   registration attempts and outcomes. Use `egress-ctl --print-firewall-plan nft|iptables` to
   inspect the rendered plan (rendering only, not installed).
3. Check listeners/ownership on the host (`ss -lunpt`): `egress-proxy` owns `0.0.0.0:443/udp`
   (HY2) and the adopted overlay `:21080/tcp`/`21100-21199/udp`; `egress-ctl` owns adopted
   overlay `:9100/tcp` and `/run/ownmesh/egress` sockets; `control.sock` lives in
   `/run/ownmesh/egress/proxy` owned by UID 10002.
4. Confirm `egress_registration` phase in the control database via read-only inspection
   (`meshctl egress status` remains an exit-4 placeholder). Never hand-write a metrics URL or
   pin.

**Fix**

- Start both egress services, join the egress node, and let `egress-ctl` register with a fresh
  one-time join token; re-run registration idempotently on failure. For split, ensure the
  control node's `internal.<domain>` vhost proxies `/internal/v1/egress/{auth,register,tls}`
   and `/internal/v1/host-policy` from overlay sources to `app.sock`. A restart with an active,
  matching registration skips re-registration and does not consume a second join token; if the
  metrics key pair was regenerated, a fresh authenticated registration with a new join token is
  required (a regenerated HY2 key only re-runs pin staging). Do not invent placeholder
  endpoints. References: `services/egress-agent/README.md` §4.3, `services/control-plane` egress
  tests, G2-07.

## Egress authentication always denies / proxy clients cannot connect

**How denial looks:** HY2 auth goes through the command helper → `auth.sock` `POST /auth/hy2`
(`device_id:credential` split at the first `:`); SOCKS5 auth goes through GOST's gRPC plugin on
`gost-auth.sock` (`service == "ownmesh-socks5"`). `egress-ctl` calls control `POST
/internal/v1/egress/auth` with the service bearer token. Every failure (unknown, disabled,
revoked, rotated, quarantined device, wrong password/epoch, timeout, 401/429/5xx, malformed
response, unreachable control) becomes `200 {"ok":false}` — fail closed, no oracle, nothing
cached. Revocation/epoch changes take effect on the next authentication.

**Likely causes**

- Device is disabled/revoked/reset, its subscription is stale, or the credential epoch changed
  (master-key rotation, `rotate-credential`, revocation); the client must refresh its profile
  with its durable token or import a reauth bundle.
- Egress service token mismatch (control verify copy vs `egress-ctl` present copy differ, or
  rotation is half-applied), or the egress service token is missing/unreadable (`0400`
  `10003:10003`); `egress-proxy` should never hold tokens.
- `egress-ctl` cannot reach control's egress-auth endpoint: single-host loopback
  `127.0.0.1:8002`/`[::1]:8002`, or split `https://internal.<domain>` TCP 443 with the configured
  public DNS resolver (port 53) and optional CA; firewall allowlist for UID 10003 must include
  loopback 8002 or overlay 443 plus resolver 53, and loopback `127.0.0.1:21090`/`21091`.
- UDS permissions/peer-UID mismatch: `/run/ownmesh/egress` `0750` `10003:ownmesh-egress`,
  sockets `0660`; ctl accepts only peer UID 10002 (SO_PEERCRED fails closed on non-Linux or
  lookup failure); `control.sock` in `/run/ownmesh/egress/proxy` `0750`
  `10002:ownmesh-egress`, proxy accepts only UID 10003.
- Egress phase not `active`, registration incomplete, or device/address mismatch.
- Real binaries/config mismatch: `egress-proxy` requires the HY2 `auth.type: command` helper
  and GOST `ownmesh-auther` gRPC plugin; the renderer refuses configs that lack them. R11/R12
  exercised the real images and helpers; compare the rendered config against the deployed
  digests and logs when diagnosing a new environment.

**Safe diagnosis**

1. Compare the client subscription's egress endpoint/pins and device credential epoch with the
   control-side registration; check the device status in the console.
2. egress-ctl logs record protocol + outcome (allow/deny) and device id/epoch on allow; they
   never log credentials or usernames. Control logs record `/internal/v1/egress/auth` outcomes
   (status 200 `{ok:false}` vs `{ok:true}`). Do not enable debug logging of request bodies.
3. Check token file modes/paths and that `egress-proxy` mounts no token files; check
   `stats-auth.json` (`0640` `10003:ownmesh-egress`) and that loopback stats listeners
   `127.0.0.1:21090`/`21091` are bound by UID 10002.
4. Test network reachability from the egress-ctl context only through its allowlist; do not
   use the proxy to reach control/loopback/private/metadata destinations to "test".

**Fix**

- Refresh the client subscription or re-issue a reauth bundle/rotate credential as appropriate;
  re-run registration idempotently; repair token file permissions/ownership or token rotation
  (design `meshctl egress rotate-token` is not implemented; writes go only to the control verify
  copy and the `egress-ctl` copy — never `egress-proxy`); fix firewall allowlist rules for UID
  10003 and the UDS runtime directory. Never widen the `egress-proxy` matrix.
- References: `services/egress-agent/README.md` §4.1/§4.2, `services/control-plane` `egress.py`
  tests, G3-04, design 10 §5.6.

## TLS pin failures (HY2 or metrics)

**Likely causes**

- Client profile is stale after an egress TLS rotation: a new HY2 pin was staged, but the
  client has not refreshed its subscription (drain requires at least `profiles.refresh_interval`,
  default 1 h, or explicit operator confirmation; then `egress-ctl` atomically replaces the
  cert/key, signals `egress-proxy` over `control.sock`, and retires the old pin). Old clients
  that have not refreshed fail closed; there is no trust-anyway.
- Failure during staging/propagation/replacement/reload: `egress-ctl` restores the old pair,
  re-issues reload for it, and compensates the new pin; the old pin stays active. A retire
  failure leaves the old pin in `state.tls.pending_retire` and is retried on later ticks/restart.
- Metrics pin mismatch: the metrics key pair was regenerated (key rotation changes the SPKI
  pin) and control still records the old pin; same-key certificate renewal keeps the pin, but a
  new metrics key needs a fresh authenticated registration with a new join token.
- `egress-tls/hy2` key not readable by `egress-proxy` (needs `0440`, group `ownmesh-egress`), so
  reload/handshake fails; or a wrong/expired certificate installed relative to the rendered pin.
- Real binaries and `control.sock`/gRPC-UDS integration were exercised by R11/R12; if logs show
  reload failures on `control.sock`, check directory ownership and peer UID checks against the
  rendered UID/GID matrix.

**Safe diagnosis**

- Compare the SPKI pins in the current rendered egress config / bootstrap `pins.json` and
  control-side staged pins with the pins in the client subscription profile. Check
  `meshctl doctor --config ... --state-root ...` for egress pin expiry; check the agent logs for
  TLS manager events and reload errors; verify `egress-tls/hy2` and `metrics` modes/ownership
  and the `ownmesh-egress` group membership.
- Check clock/NTP and that the client VPN engine implements SPKI pinning as rendered; do not
  bypass pin validation.

**Fix**

- Client: refresh the subscription (`Refresh now`/next sync) or reconnect; if the instance
  uses the current skeleton where `meshctl keys rotate egress-tls` only writes a plan (exit 4),
  do not expect a CLI rotation to complete; actual renewal/key rotation is owned by `egress-ctl`
  (pinned-self-signed, 365-day certs, renew before expiry; public Caddy ACME is covered by R13,
  while `egress-ctl`'s own metrics TLS remains pinned-self-signed). Re-register with a fresh
  join token only when a new metrics key was generated.
- Operator: fix the `ownmesh-egress` group / `hy2` key mode; ensure only `egress-ctl` writes
  `egress-tls`; never bypass pin validation or install a mismatched pair. References:
  `services/egress-agent/README.md` §4.4, UX-09, G2-09, design 10 §4.3.

## Firewall blocks or private/control targets fail (expected) / proxy cannot reach the Internet

**Expected:** per-UID rules are mandatory. `egress-proxy` (UID 10002) may reach public Internet
destinations only and denies loopback, RFC1918, link-local, CGNAT/overlay, multicast, metadata
(`169.254.169.254`, `169.254.0.0/16`), host-local destinations, and SMTP `25/465/587`. It has no
loopback outbound exception (it reaches `egress-ctl` only through UDS, and its loopback stats
listeners are inbound only). `egress-ctl` (UID 10003) may reach only the configured DNS resolver
:53, loopback `127.0.0.1:21090`/`21091`, and either loopback `127.0.0.1:8002`/`[::1]:8002`
(single-host) or overlay `internal.<domain>` TCP 443 (split), plus local UDS.

**Likely causes of real failures**

- Generated rules were never installed/enforced: the services cannot inspect the host ruleset
  and do not fail startup when rules are missing (known M0.5 gap). `meshctl bootstrap`/upgrade
  must install and record them; verify manually.
- The `ownmesh-egress` group is missing/wrong, `hy2/` key mode is not `0440`, or
  `/run/ownmesh/egress/proxy` was not created by bootstrap (`0750` `10002:ownmesh-egress`).
- `egress-ctl` cannot resolve/reach control: missing DNS 53 rule for UID 10003, wrong public
  resolver rejected by validation (host stub/private resolvers are rejected; loopback metrics
  bind allowed only with test flag), or missing overlay 443 rule in split.
- `egress-proxy` has no GOST-native destination ACL; the per-UID firewall is the enforcement
  layer for SOCKS/relay destinations, so a missing firewall makes proxy behaviour unsafe/non-
  deterministic rather than "working".
- HY2 ACL rules and host firewall both reject private/non-public targets; public Internet
  failures usually mean DNS/egress interface/UDP blockage, not a target ACL bug.

**Safe diagnosis and fix**

- Inspect the rendered `egress/firewall.nft`/`firewall-matrix.json` and compare with installed
  rules; run `egress-ctl --print-firewall-plan nft|iptables` for review only (it installs
  nothing). Check `ss -lunpt`, process UIDs, and directory/socket modes. Confirm `egress-ctl`
  configuration: `overlay_ipv4` inside `overlay_prefixes`, `metrics_bind` equals the adopted
  overlay IP (never wildcard/RFC1918/public), `control.base_url` loopback http for single-host or
  `https://internal.<domain>` for split with matching `egress.profile`, `egress.transport`
  (`both|hy2|socks5`; default `both`).
- Install/fix the rules and ownership. Never add loopback/private/overlay/metadata exceptions,
  never set `allow_private_targets=true` (rejected anyway), and never bypass the narrow allowlist
  for `egress-ctl`. References: `services/egress-agent/README.md` §4.7/§7, G3-04, design 10 §4.5.

## Metrics, health, or traffic errors / egress `degraded`

- `egress-ctl` serves `https://<adopted-overlay-address>:<metrics_port>` with `/healthz` (no
  token, liveness), `/metrics` (Prometheus text, Bearer `egress.metrics_token`, constant-time
  comparison, `no-store`), and `/traffic` (same bearer; JSON sampler document `{at, generation,
  clock, cycle, counters, earlier[]}`; `503 {"error":"no_samples_yet"}` before the first complete
  tick). Other paths 404; non-GET/HEAD 405. TLS uses the metrics P-256 pair (pin from
  registration); no pprof by default.
- **Collector behavior:** the control plane polls `/traffic` through the egress collector and
  records `active`↔`degraded` transitions (R12 T1 observed degraded within 40 s after
  `egress-ctl` stopped and active within 40 s after restart; the boot-time transition adds a
  `subscription_rev` pair, R12 finding 5, intentionally left unchanged). If `/usage` returns
  `503 traffic_unavailable`, check collector readiness, registration phase, metrics URL/pin,
  and whether any samples have been committed.
- **Likely causes of health/metrics errors:** listener bound to the wrong address (must be the
  adopted overlay IP, never `0.0.0.0`/public), stale/mismatched metrics pin, wrong/missing
  metrics bearer token, collector lag, or stats polling gaps.
- **Stats pipeline:** `egress-proxy` binds HY2 trafficStats `127.0.0.1:21090` and GOST
  API/metrics `127.0.0.1:21091` with independent random secrets; `egress-ctl` polls both every
  `stats.sample_interval_ms` (default 2 s, aligned); a sample is recorded only if both answer
  (failure leaves a gap, no zero-fill). `stats-auth.json` is generated by ctl (`0640`
  `10003:ownmesh-egress`), reused while ports match; proxy waits for it (`stats_auth_wait_s`)
  and refuses mismatching listeners. `proxy-stats.sock` is an optional auxiliary NDJSON push
  channel, not the sole stats source.
- **Diagnosis:** `ss -lunpt` ownership/binding, logs for bind errors or stats poll failures,
  token file contents compared by digest (never print tokens), pin comparison, clock and
  generation reset after reboot/regeneration. The control-plane `/metrics` is loopback
  `127.0.0.1:8003` only and is never exposed through Caddy.
- **Fix:** bind the adopted overlay address, fix the metrics token/pin, restart/re-register
  when the metrics key was regenerated. Gaps stay gaps; never zero-fill or invent samples.
  References: `services/egress-agent/README.md` §4.5/§4.6, `internal/stats`, design 03 §5,
  design 10 §5.6.

## Split egress cannot reach `internal.<domain>` / UDP 443 conflict

- **Split reachability:** `egress-ctl` in split mode uses `control.base_url =
  https://internal.<domain>` with optional `ca_file`/`server_name`. On the egress host,
  `internal.<domain>` **must resolve to the control node's adopted overlay IP** (for example
  `100.64.0.1` / its `fd7a:115c:a1e0::` address), **not** the control underlay IP; use the
  matching resolver and `--control-overlay-ip` values for the firewall verifier. Container
  `/etc/hosts` is snapshotted when the container is created: after changing the host
  `/etc/hosts` or resolver mapping, **recreate** the affected containers (`docker compose ...
  up -d --force-recreate <service>`); a plain restart can keep the old snapshot.
  `/etc/ownmesh` is reserved for **backup keys only** (`backup-signing-*`,
  `backup-encryption.key*`); any operator file there (for example `admin-password`, config,
  token, or scratch file) makes `meshctl bootstrap` reject the tree with `BOOT013`. Store
  operator files outside `/etc/ownmesh`. Caddy's overlay-only
  `internal.<domain>` vhost must proxy only `/internal/v1/egress/{auth,register,tls}` and
  `/internal/v1/host-policy` to `app.sock`; the internal name must have **no** public DNS
  record. R12 records an isolated-KVM split reboot/outage run with internal CA; production
  split host-network/systemd and split external HY2/SOCKS remain open.
- **UDP 443 conflict:** Caddy owns TCP 443 only (`protocols h1 h2`, `admin off`, no HTTP/3/QUIC,
  no UDP 443). `egress-proxy` owns public UDP 443 (default `0.0.0.0:443/udp`). A conflict means
  another process or a Caddy h3/UDP listener owns UDP 443; check `ss -lunp` and Caddy config
  self-checks, remove the other listener, and never enable HTTP/3 or Caddy UDP 443.
- **Single-host vs split mismatch:** the loopback `egress_auth_url` is rejected for split
  profiles (`CFG034`); `egress.profile` must agree with the control origin style
  (`single-host` ↔ loopback http, `split` ↔ https). References: design 10 §1.4, §4.1, §4.5,
  G3-06, G2-07.
