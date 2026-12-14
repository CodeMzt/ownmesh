# First run: import a bundle, join, and sign in

English · [简体中文](../zh-CN/user-guide/first-run.md)

This page walks through the designed first-run flow: receiving a bootstrap bundle, confirming
its fingerprint, applying the two-phase overlay profile (join → final), signing in, and adding
more devices or a managed host. It follows [design 07 §2](../design/07-ux-and-interaction.md),
[design 10 §2.5](../design/10-deployment-and-operations.md), and
[`contracts/bootstrap/locator.md`](../../contracts/bootstrap/locator.md).

> **Status.** The validation rules, locators, bundle schema, and server-side bundle lifecycle
> are implemented and tested in the contracts and control-plane test suites. Native clients
> (desktop, Android, HarmonyOS) are not packaged yet and the control plane currently uses a
> fake Headscale adapter, so a complete join → final run against a real deployment has **not**
> been verified. See [milestones and evidence](../development/milestones-and-evidence.md).

## 1. What the operator gives you

The operator issues a **bootstrap bundle** for one device. It is a small signed JSON document
(≤ 8 KiB) delivered in one of two ways:

| Delivery | What it is | Rules |
|---|---|---|
| Short locator (deep link / QR) | `ownmesh://join/v1?s=<portal_origin>&b=<bootstrap_id>&f=<fingerprint>` | ASCII, ≤ 512 bytes, only `s`, `b`, `f` in that order. QR codes are generated **only** for `enroll` bundles and contain only the locator — never the bundle, token, or membership key |
| Full bundle JSON | Paste or file import | ≤ 8 KiB; manual import never contacts the network |

- A bundle is **single-use** and short-lived (≤ 15 minutes). The status bar or console shows
  the expiry countdown.
- A bundle is a **credential**. Transfer it locally (show the QR on the console screen, or copy
  the JSON through a local channel). Do not send it through chat, email, or logs.
- `enroll` bundles are for new devices (or a device returned to `pending` by Reset
  enrollment). `reauth` bundles replace the subscription token of an already-enrolled device
  and carry no membership key; locators for reauth are delivered without a QR.

## 2. Review the locator and fetch the bundle

1. Open the locator (scan the QR or follow the deep link) or paste/import the JSON.
2. For a locator, the client validates it **locally**, before any network request: scheme
   `ownmesh`, host `join`, path `/v1`, exactly `s`, `b`, `f` in order, canonical
   percent-encoding, canonical HTTPS portal origin, `b` = 32 lowercase hex, `f` = 64 lowercase
   hex. Anything else — legacy `ownmesh://join/v1?b=...` links, extra parameters, uppercase
   hex, truncated fingerprints, > 512 bytes — fails with `bootstrap_invalid` and fetches
   nothing.
3. The review screen shows the portal host (from `s`) and the fingerprint summary: the first
   16 bytes of `f` as eight groups of four uppercase hex digits, with the full 64-hex `f`
   copyable. **Compare this code with the one shown in the administration console on the
   server side before fetching.**
4. Press **Fetch bundle** (获取 bundle). Nothing is requested before this explicit action. The
   client requests only `GET <s>/api/v1/bootstrap/<b>` over the protected physical-network
   socket, with redirects off and no cookies, token, or request body. A non-200, redirect,
   `429`, wrong content type, or body over 8 KiB is `bootstrap_fetch_failed`.
5. A uniform **404** has one neutral message: "Bundle unavailable — it may have expired, been
   used, or been replaced. Ask the operator for a new bundle." The server never reveals
   whether the bundle expired, was consumed, was superseded, or the device is disabled. There
   is no automatic retry loop; ask for a new bundle.
6. Transient failures (network, TLS, `429`) offer **Try again**, which re-runs the confirmed
   fetch explicitly.

Manual JSON import never fetches. Input over 8 KiB is rejected before parsing as
`bootstrap_invalid`. A failed locator, fetch, or validation never clears an existing
enrollment.

## 3. Confirm the full bundle fingerprint

After fetch or manual import, the client validates the bundle (strict schema, signature under
an included `active`/`retiring` authority key, portal/origin binding, 15-minute lifetime, 8 KiB
cap) and shows a confirmation screen with:

- the full bundle fingerprint (plus the summary) and the authority key fingerprint,
- the portal host and origin host, device name and ID, expiry, and purpose (`New device` /
  `Re-authorize this device`),
- the Headscale host (`hs.<domain>`) when the device joins the overlay,
- the trust anchors (and `control_ca` when the instance uses an internal CA).

Compare the full fingerprint with the console before pressing **Continue**. If it does not
match, the client shows **"Fingerprint mismatch — do not continue"** and stores nothing. There
is no "trust anyway" option. The primary actions are **Continue** and **Cancel**; nothing is
stored before Continue.

On an already-enrolled device, importing a new bundle is a destructive re-bootstrap: you must
confirm it (and unlock the app) and the old trust is replaced only after the new state is fully
stored. A failed check keeps the old enrollment intact.

## 4. Apply: join → final

An `enroll` bundle on an overlay device is applied in two phases. After Continue, the
remaining steps run automatically; they pause only on an error or a required decision.

1. **Join profile.** The client fetches `phase=join` from `<s>/sub/<token>` with the header
   `X-OwnMesh-Bootstrap: <bootstrap_id>`. This first request consumes the bundle atomically
   (the earlier lookup did not). The join profile contains `control_url = https://hs.<domain>`,
   the one-time membership key, a persistent state directory, and a route-less bootstrap TUN
   with link-only addresses from `169.254.0.0/16` and no global, overlay, or default routes.
2. **Register the node.** The local VPN starts with the join profile, registers the node with
   Headscale, and receives the addresses Headscale assigns.
3. **Final profile.** The client polls the subscription with the durable token (ETag aware,
   backoff, up to 60 s) until `phase=final`. The final profile must carry the adopted
   IPv4/IPv6 addresses inside the configured overlay prefix, the full overlay/egress routes,
   the TLS pins, and the same state directory — no second node identity. It is validated and
   swapped in atomically.
4. **Egress pending.** If egress setup is not complete, the final profile carries
   `egress_available: false`. The client shows "Connected · Overlay only" and no exit; this is
   normal, not an error. A later profile refresh adds the exit with no reconnect or new
   identity.
5. **Pending / retry.** If the final profile is not ready yet, the client shows "Waiting for
   the network to pick up this device" with Retry. Retry keeps polling with the durable token
   and never asks you to import the bundle again. If you try to reuse an already-consumed
   bundle, the server answers `409 bootstrap_consumed`: "Bundle already used — ask the
   operator to issue a new bundle."
6. **Disabled device.** If the subscription returns `404`, the device is disabled: polling
   stops and the client explains that the operator must enable it and issue a reauthorization
   bundle. If enable reports `409 device_state_invalid` with `recovery: "reset-enrollment"`,
   the operator must use **Reset enrollment** (Fresh) and issue a new `enroll` bundle.

Proxy-only devices receive a final profile in one phase. A `reauth` bundle performs no join:
the client replaces the stored token and refreshes the existing final profile.

## 5. Sign in to the admin console

1. Open `https://admin.<domain>/` from an enrolled, overlay-connected device. The name resolves
   only through the signed DNS rule to the control node's adopted overlay address; it must
   never have a public DNS record.
2. Enter the **admin password**, plus the **verification code** when TOTP is configured.
   TOTP is required whenever the server has an `admin.totp` seed; there is no toggle.
3. **Trust this device** is offered only after a fresh password + verification-code sign-in. It
   registers a non-extractable device key (P-256) and explains that anyone with access to this
   browser or device profile can use it.
4. Later visits offer **Sign in with this device** as the primary action. A trusted-device
   session is never Fresh: browsing works, but the first sensitive action opens the step-up
   dialog.
5. **Step-up (Fresh verification).** Sensitive actions require a Fresh session. When the
   session is not Fresh, the server answers `403 fresh_login_required`; the client keeps the
   draft and asks for the admin password and verification code (if configured). Success retries
   the action once. Wrong credentials or a replayed code return `403 step_up_failed` inline;
   rate limiting returns `429 rate_limited` inline; neither signs you out. Only an actually
   invalid or expired session (`401 session_invalid`) returns to sign-in.
6. **Trusted devices** (Security → Trusted devices) list the registered keys with label, kind,
   created, and last used. Revoking a key requires Fresh and ends the sessions it authorized.
   You can also end other active sessions from Security.

A password login requires an active enrolled source device: a browser on a non-overlay host
cannot reach the console at all.

## 6. Add a device

Devices → **Add device** requires a Fresh session.

| Field | Rule |
|---|---|
| Name | 2–32 lowercase letters, digits, or hyphens; immutable identifier used in confirmations |
| Kind | Phone, Tablet, Computer, Server, or Proxy only |
| Display title | 1–48 printable characters; can be renamed later |
| Platform | Shown in lists and diagnostics |

Creating the device shows a **one-time bundle screen** with the copyable locator, an
enrollment-only QR (locator only), and the full bundle JSON (≤ 8 KiB) with an expiry
countdown. Closing the screen warns that the bundle will not be shown again; the console never
shows it later. A saved locator can re-fetch the same issued bytes and fingerprint until the
bundle is consumed, expires, or is superseded, but it never consumes the bundle — the first
`/sub` request does. The subscription token is never shown in device rows, logs, or
diagnostics.

## 7. Add a managed host

A **managed host** is a computer whose remote desktop and files are served by the shared
`host-agent` (Windows or Linux). Its capability comes from an active `targets` row, not from
the device kind alone; a dual-role computer can both control others and be a host.

1. On the managed host, install the signed `host-agent` package (not available as a package
   yet; developers can build it from `services/host-agent`). The agent generates its Ed25519
   SSH host key on first start and never uses system OpenSSH, `authorized_keys`, or
   `direct-tcpip`.
2. Read the host-key fingerprint out of band with `host-agent -print-fingerprint` and compare
   it with what the host prints or shows locally.
3. In the console, on an active device with `kind` client or target, choose **Enroll managed
   host**, enter the platform, transport, and the verified `SHA256:...` host-key fingerprint.
   The action is Fresh and calls `enroll-target`; the server pins the fingerprint and returns a
   signed target certificate with a monotonic `revision` and a 32-hex `certificate_id`.
4. Verify raw VNC is reachable only from the agent (loopback) and never from the LAN or
   overlay. The agent exposes only allowlisted channels (`sftp`, `ownmesh-transfer`,
   `ownmesh-rfb`, and fixed exec commands) and enforces the host policy lease itself.
5. **Rotate host key** issues a higher certificate revision, revokes the old certificate, and
   closes affected sessions within the policy-lease bound. Clients accept only a strictly newer
   certificate revision for a target.
6. The agent persists only public policy pins (`policy-keys.json`) and its host key locally;
   grants, peers, and leases live in memory. After any agent restart it cannot accept SSH
   until it obtains a fresh verified policy lease.

## Current gaps you may hit

- Web browsers cannot install VPN profiles; the web console only works on a device that is
  already on the overlay.
- No verified release client exists yet: the desktop Tauri 2 shell is not packaged, Android
  debug builds lack the native VPN/remote engines, and HarmonyOS's native bridge/kernel is
  unlinked. The control plane's Headscale adapter is still a fake — so the complete join →
  final sequence cannot be run end to end on a real server in this tree.
- Desktop remote desktop and files are described in
  [Remote desktop and files](remote-desktop-and-files.md); real end-to-end client wiring is not
  finished.
