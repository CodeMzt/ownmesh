# GPT-6-Astra xhigh Round 2 · Resolution map

Status: Applied before round 3 · Authoritative decisions: `gpt-2-decisions.md`

The Round 2 review reported 15 findings (2 Blocker, 11 Major, 2 Minor) and verified G1 as
14 Resolved / 10 Partially. All G2 findings are resolved below; the Round 2 suggestions were
also folded into the M0.5 vertical-slice and release evidence.

| ID | Status | Resolution evidence |
|---|---|---|
| G2-01 | Resolved | Signed `authority_keys[].status ∈ {active,next,retiring,verify_only,retired}` in bundles/inventory/well-known (`02 §4.6/§7.2`, `04 §3.3/§4.4`); client trust derives only from pre-existing trusted signers; signature lists are witness-only and appended retired/verify-only signatures (valid or invalid) never expand trust; forward-only state machine with immutable key binding and equivocation rejection; `next→active` only under pre-existing active/retiring signature (03/04/08/09/ADR-0011, vectors/tests in 12) |
| G2-02 | Resolved | Caddy runs `admin off` in all profiles; no `127.0.0.1:2019`/configuration API; changes validated, atomically written, restarted; health via HTTPS vhosts/`meshctl status`; container-level negative test from Headscale/egress containers (01/02/03/04/10/12, ADR-0004) |
| G2-03 | Resolved | One wire encoding: JSON object `{payload:<object>, signatures:[{kid,signature}]}` and Ed25519 over ASCII prefix + RFC 8785(payload object) for inventory, host-policy (payload has no `kid`), and desktop-password ticket response `{ticket:{payload:{v:1,source_id,target_id,challenge,expires,issued_at},signatures},expires_at}`; `bootstrap_id` 32 lowercase hex everywhere; single `content_digest` formula excluding `sequence/issued_at/expires`; exact-byte vectors across Python/Rust/Go/Kotlin/ArkTS/TS (02/03/04/08/09/10/13/ADR-0011, 12) |
| G2-04 | Resolved | Host lease = `fetch_start` (suspend-inclusive monotonic clock) + signed duration `expires_at − issued_at` (≤300 s), never receipt time/wall clock; skew/backward step/delay/suspend/refresh failure evaluate and close at the monotonic deadline; platforms without suspend-inclusive clock close on resume; tests at ±300 s, backward step, delay, partition, suspend (03/04/10/12, ADR-0011) |
| G2-05 | Resolved | Public `hs.<domain>` allowlist contains only the pinned Headscale version's node-control/Noise/DERP HTTP routes; `/headscale.v1.HeadscaleService/*`, management/metrics/debug/swagger/API/unknown paths return 404; 50443 is loopback/operator-private or disabled; control uses loopback 8080 HTTP (01/02/03/04/10/12, ADR-0004) |
| G2-06 | Resolved | Phase-specific validation: join TUN is route-less link-only `169.254.0.0/16`; final TUN/overlay is required to use Headscale-adopted addresses inside supported prefixes and is not rejected as overlapping overlay; IPv4 prefix within `100.64.0.0/10` (/16–/24), IPv6 within `fd7a:115c:a1e0::/48` (/48–/64; `fd00:64::/48` rejected); config templates/validation/order tests updated (02/03/04/09/10/12/13, ADR-0004/0011) |
| G2-07 | Resolved | `egress.phase pending|active|degraded` persisted in `egress_registration`; clean control starts pending without egress URL/pin; profiles carry `egress_available:false` with no egress outbound; egress registers adopted address/SPKI/metrics port with one-time join token at `POST /internal/v1/egress/register`, control activates atomically and bumps `subscription_rev`; single-host uses one server overlay identity (co-located egress), split uses two infrastructure identities (01/02/03/04/10/12/14, ADR-0004) |
| G2-08 | Resolved | Backups are orchestrated by the host-side `meshctl backup` helper (root/operator, explicit volume access; split composite under one `backup_id`), not the API; ops-loopback `POST /ops/v1/maintenance/freeze|thaw` with bearer `ops.token` drains writers/pauses SSE, returns revision/high-water, auto-expires on timeout/restart; helper checkpoints/SQLite-backs up control DB, quiesces Headscale (stop/backup; no concurrent registration), snapshots per-service secrets and egress TLS; manifest hashes/sizes ciphertext, signed by host-side `/etc/ownmesh/backup-signing-<kid>.key`; API audit archives use separate read-only `signing/audit-archive-<kid>.key` (02/04/10/12, ADR-0010) |
| G2-09 | Resolved | Per-service identity/mount matrix: control `10001:10001` (+ rw control-data/auth-secrets/socket dir), Caddy `20001:20001` + `ownmesh-http` (its own DNS secret), Headscale `20002`, egress `10002` (writable `egress-tls` key/cert dir, no private key to API), overlay `20003`, backup helper root/operator with host-side key; blanket 10001 rules removed. Egress TLS renewal stages new pin via `POST /internal/v1/egress/tls`, adds to subscription pin set/bumps `subscription_rev`, drains ≥ refresh interval/operator confirmation, reloads atomically, then retires old pin; failures keep old pair (01/02/04/10/12, ADR-0004/0010) |
| G2-10 | Resolved | Fresh `reset-enrollment` action from disabled overlay devices with invalid/missing node: clears tokens/keys/certs/grants/sessions/addresses, enqueues Headscale delete/egress kick/host revoke, sets pending; UI/CLI then enrolls from pending. `enable`: proxy-only works without Headscale; valid overlay node activates; invalid node returns `409 device_state_invalid` with `recovery:"reset-enrollment"`; revoked is terminal; no impossible Enroll affordance (02/04/07/09/10/12) |
| G2-11 | Resolved | Host agent exposes allowlisted `ownmesh-transfer` subsystem; clients never send `.ownmesh-part-*`/`.ownmesh-trash*` paths and raw SFTP/file-op deny internal names. Begin/resume/write/commit/abort/status are bound to the authenticated principal/device, root, destination, and source metadata; host allocates opaque `transfer_id` and random temp, persists minimal records with expiry/cleanup; commit closes, host read-back verifies SHA-256, and atomically renames no-replace; downloads use client-local temp + encrypted locator (03/04/08/09/10/12, ADR-0006) |
| G2-12 | Resolved | RFB guard allowlists SetPixelFormat(0) for view/control only in the exact canonical 20-byte format (32 bpp, depth 24, little-endian, true-colour, RGB max 255, shifts 16/8/0, zero padding); any other format closes the relay. Complete handshake→SetPixelFormat→SetEncodings→first-frame vectors with real noVNC/mobile decoders plus hostile cases (03/04/08/09/12, ADR-0009) |
| G2-13 | Resolved | Valid-session step-up failures return `403 step_up_failed` (generic, login-rate-limited) or `429 rate_limited`, never 401; only invalid/expired sessions return `401 session_invalid`. Clients dispatch by endpoint+stable code, keep the dialog/session/CSRF basis/drafts on failure, and only expire on `401 session_invalid` (02/04/07/08/09/12) |
| G2-14 | Resolved | `soak-24h` runs on a dedicated self-hosted Linux runner/VM labeled `soak` (or externally supervised VM) for a continuous 24 h with durable evidence upload and cleanup/credential rotation; GitHub-hosted 6 h cap acknowledged (hosted only dispatches/collects); missing runner/evidence is BLOCKED and multiple fresh 6 h runs do not substitute (11/12/13/14) |
| G2-15 | Resolved | ADR-0007 distinguishes deterministic CI gates (including lab LCP from 11) from hardware-sensitive Track metrics; 09 mobile signing cites the launch single-maintainer / second-maintainer dual-custody rule instead of restating unqualified dual control; release checklist uses one classification/custody rule (08/09/12/13, ADR-0007/0010) |

## Additional self-review hardening applied before round 3

- **Compact bootstrap locator (QR capacity).** The full bundle with four origins and keys
  approached/exceeded the old 2048-byte deep-link limit and cannot fit a high-error-correction
  QR. QR/deep links now carry only
  `ownmesh://join/v1?s=<percent-encoded canonical portal_origin>&b=<32-hex bootstrap_id>&f=<64-hex full bundle fingerprint>`
  (≤512 bytes, single Q/H QR, no bundle/token in QR). After explicit user confirmation of
  the portal host/fingerprint the client fetches the signed bundle from the new public,
  non-consuming, no-store endpoint `GET /api/v1/bootstrap/{bootstrap_id}` on the portal vhost
  only (uniform 404 for unavailable bundles, rate-limited, log-redacted, ≤8 KiB), verifies
  signature/fingerprint/origin/id binding, then completes the normal full-field confirmation.
  Manual paste/file fallback remains full bundle JSON ≤8 KiB with no fetch. Updated in
  01/02/04/07/09/10/12/13 and ADR-0003/0011 with tests.
- **Host-policy active-signature invariant clarified.** The control plane MUST include the
  active key (dual-signed active+previous during overlap), while hosts verify at least one
  valid signature under a currently pinned key and do not attempt local active-vs-previous
  classification (no status field on host-policy keys); updated 04/08.

## Exit gate for implementation

The M0.5 vertical-slice gate in `14-delivery-roadmap.md` now includes the six Round 1
focused examples plus the Round 2 examples (retired-key signature append/promotion,
clock-skew lease, expiry-only refresh digest/session preservation, adjacent-container Caddy
admin denial, proxy-only enable / invalid-node reset-enrollment, SetPixelFormat + host
transfer upload/resume) and clean split startup, backup helper/freeze/quiesce, egress
pending→register, per-service UID/TLS renewal, and locator bootstrap flows.
