# GPT-6-Astra xhigh Round 1 · Resolution map

Status: Applied before round 2 · Authoritative details: `gpt-1-decisions.md`

Every finding in `gpt-6-astra-xhigh-round-1.md` is resolved by the architecture-level
changes and finding table in `gpt-1-decisions.md`. The owning documents were rewritten as
follows:

| ID | Status | Primary evidence after revision |
|---|---|---|
| G1-01 | Resolved | `02 §4.6` (per-subject revision+sequence, `{payload,signatures}`, ETag `rev-<r>-seq-<s>`, no cross-subject invalidation, digest/relevant-diff rules); `04 §4.4/§5.2`; `08 §9.2`; `09 §2/§4`; `11` inventory budget; `14 M1`; ADR-0011 |
| G1-02 | Resolved | `03 §6` (host RFB guard enforcing view/control/clipboard at the host agent); `04 §4.7/§7.5`; `08 §9.3/§10`; `14 M0.5/M2`; `12` host-agent adversarial tests |
| G1-03 | Resolved | `01` container/flow model (`services/host-agent` in-process SSH; allowlisted channels only; no shell/forwarding/direct-tcpip); `03 §2.1/§6/§7`; `04 §7.5`; `08 §10`; ADR-0004 |
| G1-04 | Resolved | `03`/`04` policy lease (15 s poll, 120 s/300 s TTL; lease expiry closes all OwnMesh channels; empty-grant drain policy); no `authorized_keys`; `14` service health acceptance |
| G1-05 | Resolved | Four frozen origins (`headscale_url`, `origin`, `portal_origin`, `internal_origin`); non-circular server bootstrap state machine in `10 §2.4`; client join/final onboarding in `01 §4.1`, `03 §3`, `04 §4.3`, `09 §2`; `headscale_url` in bundle schema across `02/04/09/10/13` |
| G1-06 | Resolved | Headscale-authoritative addressing (adopt/validate/quarantine; no preallocation/fixed infra addresses); two-phase join/final profiles (`01/02/03/04/09/10/11/13/14`); infrastructure addresses discovered after join and rendered |
| G1-07 | Resolved | `10 §1/§4` host-network + Unix-socket matrix; `02 §2/§3` listener config (`socket_path`, `egress_auth_bind`, `ops_bind`); Caddy vhost/route table with Headscale gRPC allowlist; egress HTTPS metrics on overlay IP with pinned SPKI; ADR-0004; `12`/`13` listener acceptance |
| G1-08 | Resolved | `02 §5.1/§9` `synchronous=FULL`, durable-before-release, coordinated backup manifest and restore quarantine; `04 §3.4/§6.3`; `10 §5.2` `restore --quarantine` runbook; `12` power-loss/restore tests; `14 M0.5/M2` |
| G1-09 | Resolved | `02 §4.1/§4.2` operation-level Fresh table, step-up endpoint, `403 fresh_login_required`; `04 §5.4` (aligned: step-up from any existing authenticated session sets `fresh_until`; trusted-key-only never Fresh until step-up); `06`, `07 §2.6`, `08 §4.4`, `09 §2.4`; `12`/`14` tests |
| G1-10 | Resolved | Target certificate payload `{revision, certificate_id}` (monotonic safe-integer revision per target + 32-hex random ID) in `02 §4.6/§7.2`, `03 §6`, `04 §3.3/§5.8`, `09 §2.3`, `12` tests |
| G1-11 | Resolved | Dual-signed host-policy and inventory envelopes during overlap; certificate reissue under new authority before retiring old; verify-only authority retention until certificates expire; offline support windows and rotation runbook in `02/04/09/10/13/14`, ADR-0011 |
| G1-12 | Resolved | Dual-role eligibility (`client`/`target` both source-eligible; target requires active `targets` row + kind ∈ client/target; `enroll-target`/`rotate-host-key` on either); `00/02/04/07/08/13/14`, with bidirectional desktop tests |
| G1-13 | Resolved | `bootstrap_bundles` lifecycle, `purpose`, atomic first-profile consumption with `X-OwnMesh-Bootstrap`, 409 replay, reauth bundle, metadata-only `rotate-credential`, disable/enable/revoke semantics across `02/03/04/09/10/12/14` |
| G1-14 | Resolved | Mutable auth secrets volume vs read-only roots; atomic scrypt→Argon2id upgrade, digest reconciliation, 503 fail-closed on write error; `02 §3.3/§6`, `04 §3.4/§6`, `10 §1/§3`, `12` UID-10001 tests |
| G1-15 | Resolved | Desktop in-process `russh` + `Signer` (Windows CNG non-exportable, Linux Secret Service zeroized memory), no system OpenSSH/temp key files; host agent accepts P-256; `08 §9.1–9.3`, `03/04`, `10`, `14` |
| G1-16 | Resolved | Loopback WebSocket RFB bridge for noVNC (ephemeral port, single-use token, Host/Origin validation, single client, immediate close, CSP `ws://127.0.0.1:*` only, release WebView tests); `04 §4.7`, `08 §9.3/§9.4`, ADR-0009, `12` |
| G1-17 | Resolved | Journal schema with AEAD-encrypted locators/root IDs, root grants (desktop root registry, Android persistable SAF tree URI, Harmony picker grants), `needs_reselect` flow, bounded orphan cleanup; `03 §7.3`, `07`, `08 §9.3`, `09`, `12` |
| G1-18 | Resolved | Engine borrows + duplicates caller fds; caller closes own fd on all paths; Android JNI shim closes detached fd in `finally`; `03 §8`, `09`, `12` boundary tests |
| G1-19 | Resolved | `traffic_samples.covered_ms`, `traffic.min_bucket_coverage=0.90`, null for incomplete buckets, observed totals; `02 §3/§5/§6`, `03 §5`, `12` coverage tests |
| G1-20 | Resolved | Persistent WFP objects installed transactionally (dynamic session only for temporary recovery); nftables reply-only via conntrack reply direction; rescue endpoint only via signed grant; recovery expiry closes tracked TCP connections and bounds UDP residue; `15` + `12` + `14 M5` |
| G1-21 | Resolved | Launch governance: one founder maintainer, lazy consensus, single-maintainer offline hardware-token signing at launch, dual custody when second maintainer exists (no false dual-control claims); mandatory evidence = BLOCKED if missing; M0.5 vertical-slice gate before parallel clients; HarmonyOS HAP tag build mandatory; `13`, `14`, ADR-0010, `12` |
| G1-22 | Resolved | 11 is single performance ledger; `/sub` server target 30 ms / CI gate 50 ms / miss 250 ms; 02/09 reference 11; nightly 180-min + weekly 24-h soak jobs with 24-h soak + ledger as 1.0 RC gate; `11/12/13/14` |
| G1-23 | Resolved | 1.x never negotiates/enables Continuous Updates; quality presets pace incremental `FramebufferUpdateRequest` cadence (60/30/15 requested/s, achieved FPS labeled); `03`, `06`, `07`, `08`, `09`, `12` |
| G1-24 | Resolved | Parity at logical message key + placeholder level with locale-valid plural resources and zero/one/many EN/ZH fixtures; `08 §5`, `12`, `13`, ADR-0005 |

## Mandatory exit evidence (for round 2 and the pre-implementation M0.5 slice)

The six acceptance scenarios listed in `gpt-1-decisions.md` under “Mandatory exit
evidence” are adopted verbatim as the M0.5 vertical-slice gate (`14 §1.2/M0.5`) and the
release evidence list (`12 §7`, `13`). Round 2 should verify that these are now
implementable from the specified contracts (not that code exists yet).
