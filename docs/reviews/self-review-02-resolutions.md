# Self-review 02 · Resolution record

Status: Resolved before GPT-6-Astra xhigh round 1 · Date: 2026-12

> **Amendment (after GPT-6-Astra xhigh round 1):** The external review verified this
> record and found that several mechanisms were incomplete or introduced blockers despite
> the local resolutions above (notably per-subject inventory issuance, host-side RFB and
> forwarding enforcement, bootstrap origin/address lifecycle, Compose listener matrix,
> restore rollback protection, fresh-auth enforcement, and rotation continuity). The
> authoritative follow-up decisions are in `gpt-1-decisions.md`; documents are updated from
> that file and the GPT report `gpt-6-astra-xhigh-round-1.md`. This record is retained as
> the self-review-02 history, not as the final design state.

All findings in `self-review-02.md` were addressed in the owning documents. The
canonical decisions from `self-review-01-decisions.md` remain in force, with the
clarifications below.

| ID | Status | Resolution summary |
|---|---|---|
| R2-01 | Resolved | Inventory sequence now increments on **every issuance** (including expiry refresh) and on any target/grant/certificate/revocation/availability/key-set change; no same-sequence re-sign; `ETag "seq-<sequence>"` identifies exact immutable bytes; clients persist per-subject highest sequence and reject lower or equal-with-different-bytes (`02 §4.6`, `04 §4.4`, ADR-0011). |
| R2-02 | Resolved | Canonical key object `{kid,purpose,public_key,not_before,not_after}` used everywhere; host-policy responses include signed `host_policy_keys` and `password_ticket_keys` announcement arrays verified under a currently pinned key; hosts update pin sets only after signature verification; inventory/bundle key lists share the same schema (`02 §7.5`, `04 §3.2/§3.3/§5.7`, `08 §10`). |
| R2-03 | Resolved | Authority rotation uses the verified signed inventory as the only announcement channel (signed by a trusted, unexpired key); bundle uses `authority_keys` array; `authority-rotation v1` removed; key-set changes bump sequence (`02 §4.6`, `04 §3.3/§4.4`, ADR-0011). |
| R2-04 | Resolved | Password-ticket signed bytes now `OwnMesh desktop password v1\n{source_id}\n{target_id}\n{challenge}\n{expires}`; hosts verify immutable target/source IDs (`02 §7.4`, `04 §3.3/§5.7`). |
| R2-05 | Resolved | Compose template renders `server.bind=0.0.0.0`, `server.internal_bind=0.0.0.0`, `behind_proxy=true`, and private-network `trusted_proxies`; ports 8000/8001 are never host-published; direct/dev runs keep loopback (`02 §3.1`, `10 §3.4`, ADR-0004). |
| R2-06 | Resolved | ADR-0004 updated: default wildcard DNS-01 certificate (CT hides overlay-only names); internal-CA alternative; per-name DNS-01 for overlay-only names not supported. |
| R2-07 | Resolved | ADR-0004 and 00 aligned to containers-only server roles in 1.x; native managed-host services remain; legacy systemd server units unsupported. |
| R2-08 | Resolved | Console target enrollment/rotation maps to `enroll-target` / `rotate-host-key` actions with transport + out-of-band-verified `SHA256:` host fingerprint, certificate issuance, revoke/close ≤30 s, and audit (`02 §7.2`, `04 §5.8`, `07 §3.5`). |
| R2-09 | Resolved | Mobile 1.x uses full-tunnel only on Android/HarmonyOS, with routing decisions in validated sing-box rules; no per-app include/exclude or `allowBypass`; protected physical-network sockets only for bootstrap/subscription/profile refresh (`03 §4.2`, `09 §5.2`). |
| R2-10 | Resolved | Per workspace: at most one active upload + one active download (total ≤2), bounded FIFO queue 32; rate limit paces payload streaming only; verification readback/hash runs at native speed (not throttled) with upload readback bandwidth documented (`03 §7.4`, `08 §9.3`, `07 §3.7`). |
| R2-11 | Resolved | One journal schema in `contracts/protocol/transfer-journal.schema.json`: `journal_id` from RFC 8785 binding hash, `temp_name`, 64 KiB chunk ranges, `prefix_sha256`, no filenames/credentials; 03 and 08 reference it. |
| R2-12 | Resolved | Desktop app-data stores only non-secret trust metadata; subscription token, device key, VNC credentials only in OS vault; session cookie/CSRF only in memory; vault unavailable = fail closed (`08 §9.2`, `04 §4.6`). |
| R2-13 | Resolved | Web API client uses `redirect: "error"` on every control/bootstrap/subscription request, matching Rust/Go no-redirect rules (`08 §4.1`, `04 §4.1`). |
| R2-14 | Resolved | Device projection includes `presentation:{title,model,order,account?}`, `can_change_egress`; rename edits `display_title` 1–48 printable chars; immutable identifier `name` 2–32 lowercase slug set at creation (`02 §4.2`, `07 §3.2`, `05 §5.4`). |
| R2-15 | Resolved | 1.x RFB remains lossless-only; HUD presets are client-side update-cadence pacing (Smooth ≤60/s, Balanced ≤30/s, Low bandwidth ≤15/s, Auto hysteresis) without resolution/encoding changes; lossy codecs post-1.0 (`03 §6.7`, `07 §3.6`). |
| R2-16 | Resolved | Managed-host services added as explicit M2 deliverables/exit criteria and M3 integration/revocation checks in the roadmap (`14 §M2/M3`). |
| R2-17 | Resolved | Personal toolchain path removed from 08; guards examples use `100.64.0.x`; personal-data scan scope covers `docs/design` and ADRs. |
| R2-18 | Resolved | 1.0 cut-line added: must/should/post-1.0 buckets; command palette moved to 1.0.x enhancement; resourcing and scope-freeze rules recorded (`14 §1.1`, `06 §8.7`, `07 §1.3`). |
| R2-19 | Resolved | Magic DNS suffix canonical: independent `.internal` name, default `mesh.internal`, never under the operator's public domain or product name (`05 §2.5`, `10 §3.1`). |
| R2-20 | Resolved | Terminology normalized: Managed host=受管主机, Grant/Permission=权限/权限, Trusted device=可信设备, Quota cycle=配额周期; "Billing cycle" removed from UI except as an avoid-term in glossary. |
| R2-21 | Resolved | Restore/decrypt drill frequency is quarterly everywhere (`13 §5`, `04 §6.3`, `10 §5.2`). |
| R2-22 | Resolved | CLI transport enum `linux-ssh|exchange`; backup restore canonical `meshctl backup restore --file <archive>` with alias `meshctl restore --file`; legacy `--from` not contractual (`10 §2.3/§5.2`). |
| R2-23 | Resolved | 03 states no legacy verifier grace; migration reissues egress credentials on epoch 1 and removes old plaintext passwords. |
| R2-24 | Resolved | 02 server budgets aligned to 11 (cached read 30/80 ms design target, 50/100 ms CI gate; `/sub` target 30 ms gate 50 ms, cache miss 250 ms; traffic 24 h 80 ms / 30 d 150 ms; idle RSS 220 MiB; regression thresholds per 11). |
| R2-25 | Resolved | i18n catalog paths aligned to `apps/web/src/i18n/catalogs/*.json`; brand sheet PNG exists; 01 repository layout includes `design/brand`, `design/demo`, `security/`, `TRADEMARK.md`, `SUPPORT.md`, `REUSE.toml`; `rfb-*` typo fixed; E2E widths unified to 320/345/390/768/840/1240/1440. |
| R2-26 | Resolved | Web live traffic uses a `fetch` streaming SSE parser with explicit `Last-Event-ID`, backoff, and reset handling; native `EventSource` is not used (`08 §4.3`). |
| R2-27 | Resolved | Guard recovery key registered in 04 §3.2/§3.3 (`OwnMesh guard recovery v1`, RFC 8785 canonical payload, golden vector path); offline custody, rotation, and revocation documented in `15 §4.1`; hosts/CI never hold the private key. |
| R2-28 | Resolved | UX open questions removed: diagnostics exclude addresses/names/paths; window-close/tray behavior fixed; pending-approval branch removed (network-enrollment waiting state only, matching 02 state machine). |
| R2-29 | Resolved | File mutations specified in `03 §7.1`: mkdir, atomic no-replace rename/move, single-file copy, trash/restore via `.ownmesh-trash/` hidden with metadata; fixed host operations, write grant, path policy; clients never supply shell/paths for trash internals. |
| R2-30 | Resolved | Normative design language described in OwnMesh terms across 05/06/07/08/09/ADR-0008; legacy personal names removed; external product names no longer used as design direction. |
| R2-31 | Resolved | Development flag uses `development.insecure_http` / `MESH__DEVELOPMENT__INSECURE_HTTP`; Clash SPKI pin text points to rendered subscription/egress certificate; 03 §10 converted to resolved decisions + implementation follow-ups. |

Additional follow-ups recorded: target certificates default validity 180 days with unique 128-bit serial and auto-reissue under 30 days remaining (`02 §7.2`, `04 §5.8`); `docs/zh-CN/` mirrors are a 1.0 release gate in `13`/`14` (translation in progress after external review).
