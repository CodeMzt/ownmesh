# Overlay and onboarding troubleshooting

English · [简体中文](../zh-CN/troubleshooting/overlay-and-onboarding.md)

Covers VPN connection, two-phase join/final onboarding, bundle validation, and trust-change
fail-closed states. Design references: [design 07 §2.2, §2.5, §3.9](../design/07-ux-and-interaction.md),
[design 04 §4](../design/04-security-trust-model.md), [design 10 §4.4, §5.6](../design/10-deployment-and-operations.md),
[design 09](../design/09-mobile-harmony-android.md); acceptance IDs UX-02, UX-09, UX-12, UX-15,
UX-16 and M0.5 exit criteria 1–2 (design 14 §2).

## VPN will not connect / device never appears on the overlay

**Likely causes**

- The device is not enrolled or the bundle is expired, already consumed, or was issued for a
  different device; the join profile was never consumed with `X-OwnMesh-Bootstrap`.
- Wrong Headscale endpoint: the join profile's `control_url` must equal the bundle's
  `headscale_url` (`https://hs.<domain>`) and never the admin origin.
- The device cannot resolve or reach `hs.<domain>`, the HTTPS handshake fails, or its clock is wrong.
- Headscale rejected the one-time membership key, or the node exists but the final profile was
  never fetched/applied.
- A client build without networking support cannot install the profile.

**Safe diagnosis**

1. Check the client's reported step (locator review → fetch → confirm → join → final →
   connected) and the exact error code. Use **Copy diagnostics**; do not share the bundle.
2. From the device network, check DNS and TLS over TCP 443 for `https://hs.<domain>` and verify
   the clock. A 404 at the root shows that TLS completed. Check enrollment separately.
3. Look at the profile: `phase=join` must carry the `tailscale` endpoint `control_url =
   https://hs.<domain>` and a route-less link-only TUN (`169.254.0.0/16`, no global/overlay/
   default routes). If it references `admin.<domain>`, stop: that is a configuration/issuance
   bug, do not continue.
4. Operator: verify `config validate --strict` (correct `instance.headscale_host`, overlay
   prefixes), Headscale `127.0.0.1:8080/health`, Headscale logs, and that `hs` vhost exposes
   only the rendered Headscale allowlist. Check the control-plane audit/logs for the bundle
   lookup/fetch and node adoption. Use `meshctl doctor --config <deployment.toml> --state-root
   <root>` for local config/state checks (it cannot check real listeners, DNS, or containers).
5. Confirm that the new node appears in Headscale and the client can reach the overlay session API.

**Fix**

- Request a fresh bundle and import it; if the bundle is already consumed, it cannot be reused
  (`bootstrap_consumed`) — ask for a new bundle (Enroll for `pending`, Rotate token for active).
- Fix DNS/ports/NTP. For a missing/invalid Headscale node on a disabled overlay device, the
  operator runs **Reset enrollment** (Fresh) → `pending` → **Enroll** (new bundle); never
  Enroll a disabled device.
- Never bypass fingerprint, signature, or TLS pin checks; there is no "trust anyway" path.

## Devices appear online but screen or file access is slow

- Check the actual pair. A client can reach its control node directly and still use a relay
  for another computer. On a host using system Tailscale, run `tailscale ping` to the other
  device's overlay address during a directory read. Check whether replies use DERP or a direct
  path. An isolated desktop client runs a separate engine from the machine's system network.
- If every reply uses a relay, check the host and cloud firewalls for the embedded DERP
  server's `ports.stun_udp` (default UDP 3478, skip when zero). `NET005` flags an unverified
  ingress requirement. Check for a mapped address from an external client as well as a local listener.
- [STUN](https://headscale.net/stable/ref/derp/) helps discover addresses. Keep
  [DERP](https://tailscale.com/docs/reference/connection-types) available when the networks
  prevent a direct path. Keep SSH and VNC private.

## Join profile stuck / final profile never arrives

**Likely causes**

- The join profile fetched, the node registered, but the client is still polling the
  subscription for `phase=final` (poll budget up to 60 s with backoff); transient network
  failure, Headscale node not yet adopted, or the operator's control plane is still
  pending/not running.
- The bundle was consumed by the first `/sub` fetch, and a manual re-import of the same bundle
  returns `409 bootstrap_consumed`; retry must keep polling with the durable token.
- The device is not `active` after adoption, or its final profile cannot be validated (see the
  next section), so the client keeps the previous profile. Egress pending
  (`egress_available:false`) is **not** a stuck final profile: the final profile arrived as
  overlay-only; the exit appears after a later refresh.
- A subscription `404` means the device was disabled: polling stops by design.

**Safe diagnosis**

1. Distinguish the states in the client: "Waiting for the final profile" (final not yet
   fetched) vs "Connected · Overlay only" (final applied without egress) vs "This device is
   disabled" (`404`).
2. Retry from the client; it continues polling with the stored token and never re-consumes the
   bundle. Confirm with the operator that the node appears in Headscale with an adopted
   address inside the configured prefixes.
3. Inspect the subscription response shape via the client's diagnostics or the control-plane
   portal tests; do not print or share the full subscription URL/token.
4. Operator: check control-plane logs (bundle lifecycle, portal lookup, inventory) and the
   registered public bootstrap lookup allowlist:
   `GET <portal>/api/v1/bootstrap/<32 lowercase hex>` only on the public `mesh` vhost, never
   admin/internal/ops/hs/egress.

**Fix**

- Client: use **Try again**; if it reports `409 bootstrap_consumed`, ask the operator for a
  fresh bundle. Do not clear app data or reset high-water marks manually.
- Operator: enable the device and issue a reauth bundle if it was disabled; verify the overlay
  prefixes (`/16`–`/24` inside `100.64.0.0/10`; `/48`–`/64` inside `fd7a:115c:a1e0::/48`) and
  real Headscale integration status. If egress is pending, see [Egress](egress.md).

## Profile validation errors (join or final)

**Likely causes**

- Join profile: `control_url` differs from `headscale_url`; routes/addresses overlap overlay,
  managed, egress, or LAN ranges; a default route exists; TUN addresses are outside
  `169.254.0.0/16`; insecure options are present; missing persistent `state_directory`.
- Final profile: adopted IPv4/IPv6 outside the supported prefixes or not matching the
  Headscale-adopted addresses; a different state directory/node identity; invalid or missing
  TLS pins/egress outbound validation; conflicting addresses.
- A tampered or truncated profile from a proxy/cache, or a client build using different
  overlay prefixes.

**Safe diagnosis**

- The client names the failing step and offers Retry/Details without exposing raw prefix
  internals. Capture the error code and step (Copy diagnostics), and compare the operator's
  deployment overlay CIDRs and generated subscription templates with the client's configured
  limits.
- Verify the control node is running with valid rendered config and that infrastructure
  addresses were adopted from Headscale. Do not hand-configure them.

**Fix**

- Retry with a freshly fetched profile. If it persists, the operator must fix the overlay CIDR
  configuration, adopt the real Headscale addresses, and re-render templates; clients fail
  closed and keep the previous valid profile in the meantime. Never hand-edit profiles or
  skip validation.

## Bootstrap and locator errors

| Error | Meaning and likely cause | What to do |
|---|---|---|
| `bootstrap_invalid` | Local locator validation or bundle validation failed: wrong scheme/host/path, missing/extra/reordered `s`,`b`,`f`, non-canonical percent-encoding, uppercase hex, truncated fingerprint, legacy `ownmesh://join/v1?b=...` link, > 512-byte locator, > 8 KiB manual input, schema/unknown field, origin/`subscription_url` mismatch, `bootstrap_id` mismatch, expired bundle or bad signature, or full fingerprint mismatch | Nothing was stored. Ask the operator for a new bundle. On fingerprint mismatch the client shows "Fingerprint mismatch — do not continue" — stop |
| `bootstrap_fetch_failed` | Locator fetch network/TLS/redirect/non-200/`429`/content-type/oversize, or the uniform lookup `404` | Check connectivity and retry explicitly (re-confirm the fetch). For lookup 404 use the neutral message: bundle unavailable — ask for a new bundle. No automatic retry loop |
| `409 bootstrap_consumed` | The one-time bundle was already consumed by an earlier `/sub` request | "Bundle already used — ask the operator to issue a new bundle." Re-import cannot help |
| Lookup `404` | Uniform for unknown, expired, consumed, superseded, revoked, disabled, or erased bundles and malformed paths — intentionally indistinguishable | Ask the operator for a new bundle; do not try to distinguish the state |
| Subscription `/sub` `404` | Device disabled, revoked, or token mistyped | Disabled: enable + reauth bundle, or Reset enrollment if Enable returns the recovery error. Revoked: terminal; enroll a new device |

**Operator-side checks:** verify the console's bundle screen is still within its 15-minute
lifetime and shows the same fingerprint the client displays; check the exact bootstrap lookup
route (`GET` only, 32 lowercase hex) on the public portal vhost; confirm the device is `pending`
or `active` (a disabled device gets uniform 404). Never log or share the bootstrap ID or bundle
bytes; never regenerate stored bytes by hand. Design/evidence: [design 10 §2.5](../design/10-deployment-and-operations.md),
[`contracts/bootstrap/locator.md`](../../contracts/bootstrap/locator.md),
control-plane tests `test_bootstrap_portal.py` and `test_trust_edges.py`, UX-02/UX-16.

## Fingerprint mismatch, trust-anchor mismatch, or "Server trust changed"

**Likely causes**

- The locator/fingerprint was copied incorrectly, the bundle was re-issued (different signed
  bytes), or a wrong portal origin was used (locator `s` must equal the bundle's
  `portal_origin`).
- The device is talking to a different/misconfigured instance, a wrong certificate/CA, or the
  instance was restored and reconciled; unknown authority keys, a rolled-back revision/sequence,
  or equivocation fails closed.
- Mobile/desktop clients fail closed on `trust_anchor_mismatch` (origin, headscale_url,
  certificate, or SSH host key mismatch). There is no trust-anyway path.

**Safe diagnosis**

- Compare the full fingerprint (64 lowercase hex; summary as 8 groups of 4 uppercase hex) and
  portal host between the console and the client. On an already-enrolled device a new bundle
  requires destructive re-bootstrap confirmation and keeps old trust until the new state is
  fully stored.
- If the message says the server trust changed or the instance was restored, the operator
  must finish `meshctl restore --quarantine` and re-enroll devices/hosts; clients cannot reset
  local high-water marks themselves.

**Fix**

- Import a freshly issued bundle over a local channel after confirming the fingerprint. Remove
  stale saved locators; do not edit trust files, do not disable TLS validation, and do not use
  hosts-file workarounds. If the admin hostname changed, trusted-device keys must be
  re-registered after password sign-in. References: UX-15, UX-16, [design 04 §4](../design/04-security-trust-model.md),
  [design 07 §3.9](../design/07-ux-and-interaction.md).

## Mobile VPN drops, stalls, or cannot start (Android / HarmonyOS)

**On a paired phone, start with the step that failed.** In the HarmonyOS trial build with VPN support, use these cues.

- A profile timeout means that the phone has not received a usable profile. Cancel and retry. If the service explicitly refuses the request, check the device's enrollment and access.
- While the network is loading, the tunnel may already be running. Wait for the management check or choose **Cancel**. Leave the exit off and keep the existing pairing.
- If the management check times out, reconnect to the mesh. If it persists, give the operator the time and the on-screen message. Compare the profile request, node presence and session request in that time window. Even a successful server response may not reach the phone in full. Keep subscription URLs, credentials and raw logs private.

**Likely causes**

- VPN consent was denied or revoked, the OS stopped the process, the network changed or this package lacks a VPN engine.
- Subscription `404` (device disabled) stops reconnect attempts by design.

**Safe diagnosis and fix**

- Check the Network screen's step labels and diagnostics; allow VPN permission and open system
  settings if it was denied; exempt the app from battery optimization on Android; reconnect
  after network changes ("Continue control" is required after reconnecting remote sessions).
- After process reclaim the app shows "Connection interrupted" with Reconnect; it does not
  silently loop (at most 3 auto attempts in 5 min only if automatic reconnect was enabled).
- For `404`, follow the disabled-device guidance: operator Enable + reauth bundle, or Reset
  enrollment when Enable returns `recovery:"reset-enrollment"`.
- For `native_not_linked` or `vpn_kernel_not_linked`, check the [build variant](../development/building.md) before retrying enrollment.
  References: UX-09, [design 07 §2.5](../design/07-ux-and-interaction.md), [design 09](../design/09-mobile-harmony-android.md).
