# First run: import a bundle, join, and sign in

English · [简体中文](../zh-CN/user-guide/first-run.md)

This page walks through the designed first-run flow: receiving a bootstrap bundle, confirming
its fingerprint, applying the two-phase overlay profile (join → final), signing in, and adding
more devices or a managed host. It follows [design 07 §2](../design/07-ux-and-interaction.md),
[design 10 §2.5](../design/10-deployment-and-operations.md), and
[`contracts/bootstrap/locator.md`](../../contracts/bootstrap/locator.md).

> **Before importing on Windows or Linux.** `meshctl device add` issues the first bundle as
> **Access device** (`client`). Desktop packages with the built-in engine connect that device
> inside OwnMesh only. You can manage the instance and access other computers from the app.
> To receive connections too, use **Managed host** (`target`) for each new host under
> **Devices → Add device** from an enrolled device. Check your
> [trial build](../development/milestones-and-evidence.md) and keep your existing network available.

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

1. On desktop, choose **Import setup bundle**, select the signed JSON file and go to section 3.
   Keep `host-agent.json` for the host program. On devices that support locators, scan the QR
   or open the deep link.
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

After the client checks the signature, origin and expiry, compare the full fingerprint with
the operator's copy. On desktop, check the device name, ID, type, instance, admin and portal
addresses and connection mode before **Confirm import**. Cancel if anything differs.

An enrolled app-only desktop profile cannot switch to system networking by importing another
bundle. Keep the existing identity. For a new host, use an unconfigured desktop environment
with an unused system Tailscale service.

## 4. Apply: join → final

An `enroll` bundle on an overlay device is applied in two phases. After confirmation, the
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
4. **Egress.** Desktop enrollment keeps the current default route. The profile's
   `egress_available` flag indicates whether an exit is available.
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

1. On desktop, sign in through OwnMesh. To open `https://admin.<domain>/` in a browser,
   the system must reach the mesh and privately resolve the admin hostname to the control
   node's mesh address. Never publish that name in public DNS.
2. Enter the **admin password**, plus the **verification code** when TOTP is configured.
   TOTP is required whenever the server has an `admin.totp` seed; there is no toggle.
3. In your own browser, open **Security → Trusted devices**, choose **Register this browser as a trusted device**, enter a label and click **Register this browser**. Reauthenticate when prompted. Anyone who can use this browser profile can use its private key to sign in. Avoid registering a shared browser.
4. You can now sign in with the device key. Sensitive actions still require verification. Similar labels can belong to different browsers or to the native app. Check **This browser**, the key’s purpose and its last use before revoking it.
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
| Kind | Access device, Managed host, Infrastructure, or Proxy only |
| Display title | 1–48 printable characters; can be renamed later |
| Platform | Shown in lists and diagnostics |

Save the setup file when prompted in the desktop app. In a browser, the **one-time bundle
screen** offers a copyable locator, an enrollment-only QR (locator only), and the full bundle JSON (≤ 8 KiB) with an expiry
countdown. Closing the screen warns that the bundle will not be shown again; the console never
shows it later. A saved locator can re-fetch the same issued bytes and fingerprint until the
bundle is consumed, expires, or is superseded, but it never consumes the bundle — the first
`/sub` request does. The subscription token is never shown in device rows, logs, or
diagnostics.

## 7. Add a managed host

1. If this computer already has a **system mesh address on this instance**, go to step 2,
   even for an Access device. The host agent cannot listen on an app-only address. For a
   new host, start the unused system Tailscale service (Linux requires operator access)
   and import its **Managed host** bundle in OwnMesh.
2. In **Devices → Set up remote access**, select the computer, its platform and a dedicated shared folder. Download `host-agent.json`. Keep the config and the program outside the share.
3. Use the matching Windows or Linux host package. Follow its [installation guide](../../services/host-agent/INSTALL.md) and run the wizard’s fingerprint command on that computer. Check the fingerprint there and paste the entire `ssh_host_fingerprint=` line back into the wizard. Reauthenticate to confirm. Never copy the private key. Current development packages are unsigned and intended only for isolated trials.
4. Start the agent as the desktop user. Once it reports `policy_applied`, grant the source
   device access to this computer under **Permissions**. Try **Files** first. Remote desktop
   also needs a loopback-only VNC server as described in the guide.
5. After reboot, start the agent again and wait for a fresh policy. Keep the state directory on upgrade. Use **Replace host key** only after independently verifying a key change.

**On a source computer**, sign in with the admin password and choose **Pair this computer**
in **Remote desktop** or **Files** if prompted. Pairing registers a login key and a separate key for remote desktop and files. Both can have the same label. To stop access to one computer, remove that directional grant in **Permissions**. Revoking the remote desktop and file key affects other connections from this device too. Signing in again cannot restore that key. To resume access, [replace the missing key](remote-desktop-and-files.md#replace-a-missing-device-key) in the original app.

**For two-way control**, set up both computers as hosts and pair each one. In **Permissions**,
save separate control grants for A → B and B → A. See [Remote desktop and files](remote-desktop-and-files.md).
