# OwnMesh protocol state machines (v1 summary)

This file summarizes the normative state machines defined in the design set. Where this
summary and a design section differ, the design section wins. Machine-readable constants
are in [`limits.json`](limits.json), [`errors.json`](errors.json), and
[`actions.json`](actions.json).

## 1. Device lifecycle (02 §7.1, §7.2, 04 §5.5)

| State | Entry | Allowed actions |
|---|---|---|
| `pending` | Create device, or `reset-enrollment` from `disabled` | `enroll`, `recheck`, `rename`, `revoke` |
| `active` | Activation verified: overlay node addresses adopted inside `mesh.cidrs` and unique; `proxy_only` activated on enroll-bundle consumption | `recheck`, `rename`, `disable`, `revoke`, `set-egress`, `rotate-token`, `rotate-credential`, `enroll-target`, `issue-certificate`, `rotate-host-key` |
| `disabled` | `disable` from `active` | `enable`, `reset-enrollment` (overlay kinds whose node is missing/invalid; never `proxy_only`, never `revoked`), `recheck`, `rename`, `revoke`, `rotate-token` |
| `revoked` | `revoke` from `pending`, `active`, or `disabled`; terminal | `rename` only (display title); purged after retention |

- `pending → active` for overlay devices happens only in the inventory reconciler after
  Headscale-assigned addresses pass in-prefix and uniqueness checks. Conflicts keep the
  device `pending` with an audited `address_conflict`.
- `enable`: `proxy_only` and overlay devices with a valid existing Headscale node return to
  `active` (clients then need a `reauth` bundle from `rotate-token`). A missing/invalid
  overlay node returns `409 device_state_invalid` with `recovery = "reset-enrollment"`.
- `reset-enrollment` returns metadata only; the operator then calls `enroll` from `pending`.
- Source eligibility: active `kind ∈ {client, target}`. Target eligibility: active device with
  an active `targets` row and `kind ∈ {client, target}`. `infrastructure` and `proxy_only`
  are never sources or targets.

## 2. Bootstrap bundle lifecycle (02 §4.3, §7.2; 04 §4.1; G3-01)

| State | Trigger | Sealed blob | Public lookup `GET /api/v1/bootstrap/{id}` |
|---|---|---|---|
| `issued` | `enroll` / `rotate-token` creates, signs, seals, and commits the row + blob in one transaction | present (`erased_at IS NULL`) | `200` canonical signed bytes only if unexpired, `bundle_key_epoch` current, owning device `pending` or `active`; otherwise uniform `404` |
| `consumed` | First `GET /sub/{token}` with matching `X-OwnMesh-Bootstrap` | atomically erased (`erased_at`, ciphertext/nonce NULL, membership key cleared) | uniform `404` |
| superseded | New bundle/token reset/enrollment reset | atomically erased | uniform `404` |
| expired | Expiry reaper or expiry check | erased by reaper; unexpired predicate fails immediately at `expires_at` | uniform `404` |
| erased | Revoke, reset-enrollment, restore-quarantine reconciliation, master-key rotation | blob NULL, audit metadata retained | uniform `404` |

- The lookup is read-only and non-consuming. `disabled` devices return uniform `404` while
  disabled and their blob may remain until expiry; `revoke`/`reset-enrollment` erase it.
- Rotation of the instance master key supersedes/erases all outstanding issued blobs from
  the old epoch in the same transaction. Authority-key rotation while a bundle is issued
  does not change its bytes or fingerprint.
- Replaying a consumed bundle id on `/sub/{token}` returns `409 bootstrap_consumed`; a
  missing/invalid header returns `403 bootstrap_required`/`bootstrap_invalid`. After
  consumption the durable token alone authorizes refresh.

## 3. Signed inventory trust state (02 §4.6, 04 §3.3/§4.4, ADR-0011, G3-02)

Per subject, persist the trusted key bindings and counters. Processing a candidate envelope
`{payload, signatures}`:

1. **Shape:** object envelope; `payload` is an object (not base64); no unknown fields;
   no duplicate `kid`s; canonical unpadded base64url; every signature `kid` binding must be
   known from persisted trust state or from the payload. Unknown/invalid shapes fail closed.
2. **Pre-existing eligible signer:** require at least one valid Ed25519 signature under a key
   in the client's **pre-existing persisted trust state** with status `active` or `retiring`
   at the time of signing. `next`, `verify_only`, `retired`, unknown, or witness-only
   signatures never authenticate, whether valid or invalid, and never expand trust.
   Reject before any key-state update if no such signature verifies.
3. **Payload rules:** `subject_device_id` equals the local device; not expired
   (`expires > now`), `issued_at <= now + 300 s`, within the 20-minute validation window;
   integer `sequence >= 1`, `revision >= 0`; no duplicate `authority_keys` kids.
4. **Monotonic counters:** reject lower `sequence`; equal `sequence` with different
   canonical signed bytes; lower `revision`; equal `revision` with a different
   `content_digest`; or higher `revision` with `sequence` not higher than the persisted
   highest. A higher sequence at the same revision is valid only when `content_digest`
   matches (expiry-only refresh).
5. **Key transitions (only after the payload verifies under a pre-existing eligible signer):**
   - A previously unseen `kid` may be introduced by the verified payload directly as
     `active`, `retiring`, `verify_only`, or `next`, or recorded as an unseen `retired`
     tombstone. This is authenticated catch-up for a client that missed announcements.
   - For an already-seen `kid`, only forward transitions are allowed:
     `next → active`, `active → retiring`, `active|retiring → verify_only`, and any → `retired`.
   - Reject `verify_only|retired → active|next|retiring`, reuse of a tombstoned `kid`, and
     any change to a seen key's public key, purpose, or validity. `verify_only` and `retired`
     are permanent tombstones. Reject unknown kids introduced only by witnesses.
   - `next` cannot sign inventory until promoted to `active`. `verify_only` verifies only
     unexpired target certificates. `retired` verifies nothing.
6. **Server issuance invariant:** every `active` and every `retiring` authority key MUST
   sign each inventory envelope during overlap. `signatures` is a witness list only.
7. **Certificates:** verify each target certificate under `active`, `retiring`, or
   `verify_only` keys for unexpired certificates; never `next` or `retired`. Enforce
   `target_id`, addresses, transport, SSH host fingerprint, validity, strict per-target
   `revision`, and 32-hex `certificate_id`.

`content_digest = SHA-256(canonical_json(payload without {sequence, issued_at, expires}))`.
Expiry-only refresh changes sequence/timestamps and keeps the same digest. A content or
key-set change increments `inventory_rev`; issuance bumps only that subject's `sequence`.
Vectors: [`vectors/inventory.json`](vectors/inventory.json).

## 4. Host-policy verification and monotonic lease (04 §5.6, G3-03)

- Response envelope `{payload, signatures}`; payload has **no `kid`**; active host-policy key
  signs every response and, during overlap, every `retiring` key also signs.
- Host accepts at least one valid signature under a key in its **persisted pre-existing pin
  set** for that purpose. Unknown/unpinned witness signatures are ignored. Malformed
  encodings, duplicate `kid`s, unknown envelope/payload fields, invalid key objects, a known
  pinned `kid` with a non-verifying signature, or payload/pin mismatches fail closed.
- Validate nonce, `target_id`/`target`, timestamps, signed duration
  `0 < expires_at - issued_at <= 300 s`, monotonic `policy_revision`, peers/grants.
- Record `fetch_start` on a suspend-inclusive monotonic clock before the request (Linux
  `CLOCK_BOOTTIME`; Windows `GetTickCount64`) and set
  `lease_deadline = fetch_start + (expires_at - issued_at)`. Wall-clock time never extends
  the lease.
- Persist authenticated pin bindings/status/tombstones atomically in `policy-keys.json`
  before applying authorization. Grants, peers, and lease deadlines are memory-only; after
  restart the agent fetches a fresh nonce-bearing policy and denies SSH until verified.
- Password tickets use the same acceptance rule with the pinned password-ticket set and
  never add or change pins. Vectors: [`vectors/host-policy.json`](vectors/host-policy.json),
  [`vectors/desktop-password.json`](vectors/desktop-password.json).

## 5. Egress phase (10 §1.4, 02 §7.6)

```text
pending --verified authenticated registration--> active
active  --health/auth/metrics/listener failure--> degraded
degraded --recovery and verification--------> active
active|degraded --node/address/pin invalidated--> pending
```

- Clean control start with `features.egress=true` is `pending`; profiles omit egress
  outbounds/SOCKS and carry `egress_available:false` with a stable ETag; no collector polls.
- `active` and `degraded` keep the last verified endpoint/pin and `egress_available:true`.
- Registration failure leaves `pending` (or the prior registration intact) and is safely
  retryable. Restart preserves `active`/`degraded`.
- TLS renewal: stage new HY2/metrics SPKI pins → bump `subscription_rev` and re-render →
  wait ≥ `profiles.refresh_interval` or operator confirmation → atomically replace pairs →
  signal `egress-proxy` reload over `/run/ownmesh/egress/proxy/control.sock` (peer UID
  10003) → retire old pins. Any failure keeps the old pair active.

## 6. Mobile VPN kernel (03 §4.1) and transfer (03 §7.5)

VPN states: `idle → preparing → connecting → connected ⇄ reconnecting`; `preparing`,
`connecting`, `connected`, and `reconnecting` can move to `failed` or `stopped`; `failed`
and `stopped` are terminal until a user/system-consented retry. One active VPN per device,
one private lease file, atomic versioned status document fresh within 10 s.

Transfer client states: `queued → running → verifying → committing → completed`, with
`paused`, `cancelling`, `failed`, `resumable`, `needs_reselect`, and `cancelled` branches as
defined in 03 §7.5. Cancellation during `verifying` or before the commit rename completes
MUST prevent commit; failed commit removes the temp and never touches the destination.
