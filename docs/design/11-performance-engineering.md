# 11 · Performance Engineering

Status: Draft for review · Depends on: `01-system-architecture.md`, `03-network-tunnels-traffic.md`, `09-mobile-harmony-android.md`

Performance is a product requirement, not a cleanup phase. This document defines the
reference workloads, budgets, measurement methods, known baselines from the legacy
implementation, and the optimization backlog. Every budget has an owner layer and a way to
verify it; claims without a reproducible measurement are treated as hypotheses. This
document is the single source for performance budgets; deployment and configuration defaults
are owned by `10-deployment-and-operations.md`, test gates and traceability by
`12-quality-testing-release.md`, CI/release enforcement by `13-open-source-governance.md`,
and delivery milestones by `14-delivery-roadmap.md`.

**Single ledger (G1-22).** No other design document defines competing numeric performance
budgets or gate/track classifications. `02` §9, `03` §10, `09` §8.4, `10` §6, `12` §7 and
`13` §5 cite this document; a number or classification changes here first. Deterministic
budgets gate CI and release acceptance (including the lab LCP budget in §4.1); hardware-
sensitive budgets are tracked on named reference devices/hosts and reported per release,
and a regression above 10% requires an owner note (ADR-0007), while a CI gate failure blocks
merge/release. The 1.0 release requires a complete benchmark ledger and a continuous 24 h
soak result produced on the self-hosted/external soak environment required by §6.1 before
1.0 (G1-22, G2-14).

## 1. Principles

1. **Measure the user-visible path.** Frame rate, input-to-wire, first useful screen, and
   VPN process memory matter more than synthetic micro-benchmarks.
2. **Remove work before making it faster.** Stop unused polling, avoid duplicate copies,
   prevent unnecessary renders and process spawns; then optimize the remaining hot loops.
3. **Budgets are regression gates.** Bundle sizes, API latency, and memory limits run in CI
   where the environment is deterministic. Device-specific benchmarks are recorded on a
   named reference device, never blended across devices.
4. **Degrade gracefully.** Under CPU/memory/network pressure: drop animation first, reduce
   poll/SSE cadence, cap video quality, keep input and security decisions responsive.
5. **No fake efficiency.** Never send keep-alive traffic to hold background execution, never
   compress already-encoded video, never replace missing samples with zero.
6. **Security controls are measured, not exempt.** The host-agent RFB guard, policy lease,
   dual-signature verification, authenticated catch-up, sealed issued-bundle store,
   egress-proxy/egress-ctl split, patched noVNC wire/decode/pacing, Caddy h1/h2 + public
   HY2 `:443/udp` coexistence, join/final profile switch, `covered_ms` aggregation, and
   Fresh/restore paths have explicit scenarios (§4.5); where a control adds no direct user
   latency budget (Fresh presence check, restore quarantine), that is stated rather than
   assumed. Correctness and durability gates are never traded for a latency number.
7. **The ledger is closed.** A new metric, changed threshold, percentile, workload, or
   gate/track status is added or changed in this document (with ADR-0007 for a semantic
   change) before CI or another document consumes it. Waivers are recorded with an owner,
   rationale, and expiry in the release issue; CI gates are never waived by a document edit.

## 2. Reference workloads

| Workload | Parameters | What is measured |
|---|---|---|
| W1 Web cold/warm load | Empty cache; 4× CPU throttle for mobile profile; 1240×810 and 390×844 | Transfer bytes (raw/gzip), FCP, LCP, TBT/INP, CLS |
| W2 Web overview live | 8 devices (1 hub + 7 peers), 1 proxy source, 2 s samples for 60 s | Main-thread long tasks, React commits, SVG layout writes, memory |
| W3 Web traffic ranges | 150 / 1,440 / 168 / 720 points, range switching | Render/commit time, switching state latency |
| W4 Control API | 20 devices, 2 s sampling, 12 concurrent SSE streams, 10 RPS admin reads | p50/p95/p99, CPU, RSS, SQLite write time |
| W5 Traffic collector | 20 devices, 2 sources, 2 s interval, 30-day retention | Write amplification, DB size, sample age/staleness |
| W6 Desktop idle/start | Cold start on reference Windows and Ubuntu machines | Time to interactive, idle RSS/CPU, installer size |
| W7 Remote desktop | 1080p and 1440p text/productivity workload, LAN and 40 ms RTT | First frame, sustained fps, input-to-wire p95, CPU per stream |
| W8 File transfer | 1 GiB upload/download, 10 ms and 80 ms RTT, 10 MiB/s limit; host-owned `ownmesh-transfer` begin/resume/write/commit/abort and client-local download temp | Throughput, resume integrity, host readback/commit cost, CPU, memory, temp/journal cleanup |
| W9 HarmonyOS VPN | Cold connect, 10 min idle, screen off, network switch | VPN process RSS peak, battery proxy, reconnect time, frame jank |
| W10 Android VPN/UI | Cold start, VPN connect, Compose overview, remote session | Startup, PSS, jank, VPN reconnect, APK size |
| W11 Subscription and inventory issuance | 50 subjects polling inventory every 15 s for 60 min, cached/304/miss `/sub` mixes, one unrelated content change in another subject, expiry-only refresh at unchanged revision, egress pending→active transition | Per-subject sequences/issuance counts, `content_digest` stability on expiry refresh, 304 ratio, p95 latency, bytes, cache hit ratio, cross-subject invalidation count (must be 0), session churn (must be 0), egress render/ETag churn |
| W12 Host-agent RFB and transfer | Windows 11 and Ubuntu 24.04 managed hosts, 1080p view and control RFB flows at 30 fps including canonical SetPixelFormat, 15 s policy poll with monotonic lease, dual-signed envelopes, 10 concurrent channels, host-owned upload/resume | Guard-added input-to-wire latency, relay throughput vs loopback VNC baseline, SetPixelFormat validation cost, lease-refresh CPU/RSS and monotonic deadline handling, upload/readback cost, channel close time after revocation/lease expiry |
| W13 Join/final profile switch | Clean host: public join profile → Headscale registration → poll final profile → atomic switch; 20 runs at LAN and 80 ms RTT | Join→final elapsed p95, local validate/switch time, request count, failed switches |
| W14 Soak | Nightly ≤180 min short soak on a hosted runner; weekly continuous 24 h soak on the dedicated self-hosted Linux runner/VM labeled `soak` (or externally supervised VM), single-host and split Compose, 20 devices, 2 sources, synthetic perf probes every 5 min | RSS/WAL/disk growth, queue/fd/goroutine leaks, latency drift, durable metrics/logs/checksums/timestamps, final comparison with the ledger |
| W15 Traffic coverage | 20 devices, 2 sources, injected gaps inside minutes/hours, restart, retention pruning, 24 h/30 d queries | `covered_ms` correctness, null gap vertices, query p95 including coverage aggregation |
| W16 Egress split and shared public :443 | Single-host and split nodes with `egress-proxy` (10002) and `egress-ctl` (10003), Caddy `protocols h1 h2` (no HTTP/3, no UDP 443), public HY2 `0.0.0.0:443/udp`, SOCKS auth through the UDS peer-UID path, TLS renewal/reload, concurrent HTTPS h1/h2 | Per-auth UDS p95, proxy throughput vs the single-process baseline, per-process CPU/RSS/fd, socket ownership, TLS reload continuity, absence of HTTP/3 |
| W17 Issued bundle store | Issue → seal (AES-256-GCM) → durable commit → close console → public lookup → restart → lookup → consume/expire/master rotation erase, with cached/304 `/sub` traffic mixed | Sealing+commit p95, lookup decrypt+verify p95, WAL growth, ordinary `/sub` p95/304 unchanged, erased rows retaining audit metadata only |

Unless stated otherwise, measurements are median of 5 runs after one warm-up run, with
scripts and raw results stored under `tests/perf/results/<date>/`.

## 3. Legacy baseline (evidence for target setting)

These numbers come from the 2026-12 legacy implementation and are the starting point, not
a promise that the new implementation behaves identically.

| Area | Legacy observation | Implication |
|---|---|---|
| Web first load | 414.7 KiB raw / 127.7 KiB gzip; `desktop` chunk (29.2 KiB gzip JS + 4.4 KiB gzip CSS) loaded on Web because of a static import; index main 84.5 KiB gzip | Fix chunk boundary; target ≤ 110 KiB gzip JS for Web first load even after adding router/query/i18n |
| Static asset delivery | `Cache-Control: no-store`, no compression, HTTP/1.0 on control-plane front | Immutable hashed assets + gzip/brotli + keep-alive is the highest-ROI backend change |
| Control snapshot | 20 s cache; each miss started Python subprocesses, Headscale CLI, 4 `systemctl`, 2 curl probes, 2 tunneled stats calls; 12 s client timeout vs 35 s server timeout | Single-process cached service; handlers never synchronously depend on external probes |
| Subscription render | Re-rendered entire template + rule sets on every request, blocked on stats fetch up to 2 s | Versioned cache + ETag; no blocking stats in profile response |
| Traffic DB | 2 s sample expands to per-device/source row across 3 bucket widths; rewrites whole latest JSON | Batched single transaction; keep numeric latest snapshot or in-memory cache; bounded write amplification |
| Host timer | Every 30 s runs iptables inspection/restore and optionally fetches/rewrites `authorized_keys` | Signed host-policy lease verified on the 15 s (max 30 s) poll; renewal never rewrites state or churns channels; only grant/policy changes touch enforcement |
| Inventory issuance | Global sequence advanced and cached documents invalidated on every issuance; expiry refresh re-signed clients globally | Per-subject content revision plus issuance sequence; cached bytes/ETag reused until the subject's content or expiry changes; no global re-sign or cross-subject invalidation |
| Desktop | `opt-level="s"`, no LTO; noVNC JS decode in WebView; per-event JSON array IPC for input; 64 KiB transfer chunks; 64 KiB reread verification | Speed profile + LTO; batch pointer input; investigate native decode path; tune SFTP pipeline |
| HarmonyOS | VPN peak ~205 MiB RSS (down from ~310 MiB); Canvas full-layer redraw on selection/drag; Go scalar RFB decode with full-frame copies; sequential RCP requests | Keep memory budget; cache Canvas layers/animate transforms; dirty-rect blit + batched input; unified polling |
| Android | No legacy native app | Set budgets alongside architecture, not after implementation |

## 4. Budgets (release gates)

Budgets apply to the reference hardware defined in §7. "Gate" means CI fails; "Track"
means reported on every release and regression >10% requires justification. Defaults that
are configuration rather than budgets (inventory refresh 15 s and stale 45 s, subscription
refresh 1 h default with 15 min–24 h bounds, SSE heartbeat 15 s, `traffic.max_streams=12`,
overlay key overlap ≥7 days) are owned by `10-deployment-and-operations.md` §3.1 and
`02-control-plane-data-api.md` §3.1 (inventory and SSE defaults) and are cited here only
for gate context.

### 4.1 Web and desktop UI

| Metric | Budget | Gate/Track |
|---|---|---|
| Web first-load JS (gzip) | ≤ 110 KiB (excludes lazy noVNC/desktop chunks) | Gate (`size-limit`) |
| Web first-load CSS (gzip) | ≤ 16 KiB | Gate |
| Web entry must not contain `@tauri-apps` or remote/files routes or code | 0 occurrences and 0 remote/files chunks in the entry graph | Gate (build assertion + E2E) |
| LCP, mobile emulation 4× CPU | ≤ 2.0 s | Gate in Lighthouse CI lab (budget ±10%) |
| CLS | ≤ 0.05 | Gate |
| INP during island interaction | ≤ 100 ms p75 lab | Track |
| Live traffic tick (2 s) | No React commit of route shell; only rate components update; ≥ 55 fps during drag/focus animation on reference laptop | Gate via Playwright trace/profiler assertions |
| SVG geometry writes in steady state | 0 during traffic-only updates | Gate (existing assertion preserved) |
| Long tasks during normal navigation | ≤ 1 task > 50 ms per transition | Track |
| Initial mock data bundle (if any) excluded from production | 0 bytes | Gate |
| Desktop cold start to usable login/overview | ≤ 2.0 s (warm OS cache) | Track |
| Desktop idle RSS (no active session) | ≤ 180 MiB WebView + app | Track |
| Idle CPU | ≤ 1% average over 60 s | Track |

### 4.2 Control plane and data

| Metric | Budget | Gate/Track |
|---|---|---|
| Cached read endpoint p95/p99 (`session`, `devices`, `overview`, `access`, `capabilities`) | p95 ≤ 50 ms, p99 ≤ 100 ms CI gate; server-side target p95 ≤ 30 ms, p99 ≤ 80 ms on the reference VPS with 20 devices | Gate (bench fixture) |
| Cached-read conditional 304 | p95 ≤ 10 ms | Gate (bench fixture) |
| Uncached aggregate refresh CPU time | ≤ 150 ms; never blocks request for > 250 ms | Track |
| Traffic query p95 (`24h`, 1,440 points, 20 devices; includes `covered_ms` completeness) | ≤ 80 ms; 30-day single-device p95 ≤ 150 ms | Gate (fixture DB) |
| SSE end-to-end sample age / fan-out | sample age p95 ≤ 3.5 s after 2 s sampling; committed sample → clients p95 ≤ 500 ms; ≤ 1% dropped events at 12 streams × 2 s cadence | Track |
| SSE memory per stream / connection | queue memory ≤ 32 KiB per stream; ≤ 64 KiB per connection including buffers | Track |
| SSE concurrency and heartbeat | `traffic.max_streams` 12; heartbeat 15 s; queue depth 4; a slow consumer whose queue overflows is disconnected with a final `event: error` | Gate (integration) |
| Inventory refresh cadence | 15 s default, stale after 45 s (reference config, `02-control-plane-data-api.md` §3.1) | Track (reference config) |
| Subscription/node refresh | 1 h default, 15 min–24 h bounds (reference config, `10-deployment-and-operations.md` §3.1) | Track (reference config) |
| Static asset response | gzip/brotli; hashed assets `immutable`; `index.html` `no-cache`; HTTP/1.1 or HTTP/2 keep-alive; every Caddy server configures `protocols h1 h2` with HTTP/3/QUIC disabled (no Caddy UDP 443) | Gate (integration test) |
| Cache headers | Authenticated API and portal GETs `Cache-Control: private, no-cache` + strong ETag/304; secret-bearing, SSE, and error responses `no-store`; well-known `public, max-age=300` | Gate (integration test) |
| Public bootstrap bundle lookup (`GET /api/v1/bootstrap/{id}`) | Decrypt sealed ≤8 KiB bundle + verify SHA-256/byte length: server target p95 ≤ 20 ms; CI bench fixture gate p95 ≤ 50 ms; response `no-store`; ordinary `/sub` remains digest-only and keeps its existing cache budget | Gate (bench fixture) |
| Sealed bundle issuance | Seal (AES-256-GCM) and commit row+blob in the same durable transaction before returning the bundle/locator: server target p95 ≤ 50 ms; a served row cannot exist before its sealed blob is committed | Track (reference VPS); ordering Gate (`12`) |
| Subscription cached response (`/sub`) | server target p95 ≤ 30 ms; CI gate p95 ≤ 50 ms on the bench fixture; conditional 304 p95 ≤ 10 ms; cache miss p95 ≤ 250 ms | Gate (bench fixture) |
| Signed inventory cached response | server target p95 ≤ 30 ms; CI gate p95 ≤ 50 ms; conditional 304 p95 ≤ 10 ms; signing a fresh document (missing/expired row or content change) p95 ≤ 100 ms | Gate (bench fixture) |
| Inventory issuance isolation and bound | 60 min at 15 s polling with no content changes: ≤ 5 sequences per subject (initial + four 15 min TTL refreshes), ≥ 95% conditional requests served 304, and 0 issuances/invalidations for other subjects caused by one subject's refresh; a content change reissues each subject at most once per content revision; `content_digest` excludes `{sequence, issued_at, expires}` so expiry-only refreshes at the same revision keep the identical digest and never close sessions; issuance never emits a global invalidation | Gate (fixture) |
| Signed inventory document lifetime | `expires = issued_at + 15 min`; expired/missing rows are reissued with a strictly higher per-subject sequence (reference config, `02` §4.6) | Track (reference config) |
| DB size at 20 devices, 30-day retention | ≤ 250 MiB | Track |
| Collector batch write | ≤ 50 ms per 2 s tick, WAL checkpoint bounded | Track |
| Process RSS (control plane) | ≤ 220 MiB | Track |

### 4.3 Mobile applications

| Metric | Budget | Gate/Track |
|---|---|---|
| HarmonyOS VPN process RSS peak (initial connect, 10 min idle) | ≤ 210 MiB regression ceiling; target ≤ 190 MiB | Track on named device |
| HarmonyOS UI process jank (overview idle + single drag) | < 1% of frames > 16.7 ms on 60 Hz reference device; drag ≥ 55 fps | Track |
| Android VPN process peak PSS (same workload) | ≤ 210 MiB regression ceiling; target ≤ 190 MiB | Track on named device |
| Android cold start to interactive | ≤ 2.0 s on mid-range reference device | Track |
| Mobile island/frame rate | ≥ 55 fps P50 with janky frames < 2% on the named reference device; background/low-power modes drop to 30 fps | Track on named device |
| Remote 1080p frame rate on mobile | ≥ 30 fps P50 on Wi-Fi | Track on named device |
| Client-added pointer input batch | p95 ≤ 16 ms, p99 ≤ 33 ms | Track on named device |
| Glass-to-glass remote input latency (local managed host) | p95 ≤ 120 ms | Track on named device |
| Background battery | 8 h connected idle with screen off ≤ 2% total battery (target ≤ 1%); zero control-plane requests while backgrounded | Track on named device |
| App size (release, arm64 only) | HarmonyOS HAP ≤ 80 MiB; Android APK ≤ 65 MiB with target ≤ 50 MiB (native lib dominates) | Gate (size report) |
| Remote input-to-wire p95 (LAN) | ≤ 50 ms on desktop and mobile | Track |
| Remote first frame | ≤ 1.5 s on LAN, ≤ 3 s at 80 ms RTT | Track |
| File throughput | ≥ 70% of configured/unlimited path on ≥ 20 Mbps links; resume produces byte-identical SHA-256 | Track |
| Overlay warm rebind | ≤ 2 s to resume traffic over the new path when the underlying network changes while the overlay session stays warm | Track |
| VPN reconnect after network switch | ≤ 5 s to `connected` when the underlying network is available | Track |
| Remote in-session resume | ≤ 2 s from transport becoming available to resumed remote session, once connectivity is back | Track |

### 4.4 Build and engineering

| Metric | Budget |
|---|---|
| `docs` link/markdown checks | ≤ 60 s |
| Web CI (`npm ci`, lint, unit, build, size-limit) | ≤ 5 min on `ubuntu-24.04` |
| Python CI (ruff + pytest) | ≤ 4 min |
| Rust desktop CI per OS | ≤ 15 min with cargo cache |
| Go remote + host-agent CI | ≤ 5 min per OS with module cache |
| Nightly job (short soak + Compose + synthetic perf) | completes within 180 min on a GitHub-hosted runner |
| Continuous 24 h soak job (`soak-24h`) | runs ≥ 24 h continuously on the self-hosted Linux runner/VM labeled `soak` (or externally supervised VM); completes within a 27 h (1620 min) timeout, independent of nightly; GitHub-hosted workflows may only dispatch/collect, never host the 24 h workload (hosted job limit 6 h) |
| Soak evidence and cleanup | durable evidence uploaded (metrics, logs, SHA-256 checksums, start/end timestamps) and cleanup verified (stack destroyed/recycled, temporary credentials rotated, no residual containers/volumes); missing runner or evidence is BLOCKED, never replaced by multiple fresh 6 h stacks |
| 1.0 RC soak evidence | one complete continuous 24 h soak on the soak environment + benchmark ledger recorded before the 1.0 stable tag, not post-1.0 |
| Release artifact reproducibility | Same commit + toolchain + lockfiles produce identical hashes, or non-reproducible inputs are documented and the rebuild comparison is recorded in the release evidence |

### 4.5 Host-agent, trust-document, and lifecycle scenarios

These scenarios extend the ledger to the mechanisms added by the G1/G2/G3 decisions (G1-02 to
G1-19, G2-01, G2-03, G2-04, G2-07, G2-11, G2-12, G3-01 to G3-07). Hardware-sensitive rows are
tracked on a named reference host/device; policy behavior is a correctness gate in `12`.
Restore/quarantine and Fresh have no direct performance budget. G3 adds no competing budget
outside this ledger.

| Scenario | Budget | Gate/Track |
|---|---|---|
| Host-agent RFB guard | Guard parse/decision p99 ≤ 1 ms per client message and guard-added input-to-wire p95 ≤ 5 ms on the reference managed host; relay keeps ≥ 95% of the loopback VNC throughput baseline at 30 fps; canonical fixed 32-bpp SetPixelFormat is admitted for view/control, hostile pixel formats close the relay; view-only KeyEvent/PointerEvent/ClientCutText are rejected before forwarding and invalid messages close the channel; the packaged pinned-upstream + first-party-patch noVNC performs the same real trace (exact wire offers, correct RGB first frame, requested 60/30/15 pacing, no Continuous Updates) within these budgets | Track on named host; policy behavior Gate (loopback raw-client fixtures + real TightVNC/TigerVNC trace) |
| Policy lease and channel close | Poll every 15 s (max 30 s); TTL 120 s default / 300 s max; lease deadline = `fetch_start + (expires_at - issued_at)` on the suspend-inclusive monotonic clock (Linux `CLOCK_BOOTTIME`; Windows `GetTickCount64`, which includes sleep/hibernation; `QueryUnbiasedInterruptTime` excludes sleep and MUST NOT be used); never receipt time or wall-clock `expires_at`; platforms/APIs without a suspend-inclusive clock use the resume-close/refresh-before-I/O fallback; a verified renewal with unchanged grants performs 0 state/file writes and 0 channel churn and costs p95 ≤ 5 ms CPU; clock steps/suspend evaluate the monotonic deadline and close all channels immediately when expired; revocation, disable, or lease expiry closes all active channels/relays within 30 s when online and immediately at local expiry; new authentications are denied at expiry | Gate (fixture) for close deadlines and monotonic/suspend behavior; Track for CPU |
| Trust-document verification | Verifying an overlap host-policy or inventory envelope with 2 Ed25519 signatures p95 ≤ 2 ms in Rust and Go on reference hardware; JSON object envelopes are signed over the ASCII prefix concatenated with `RFC8785(payload_object)`; signed `authority_keys.status` parsing/eligibility checks add bounded work and retired/verify-only authority keys validate unexpired certificates with no signing cost; witness signatures never expand trust; G3-02 authenticated catch-up of a previously unseen kid from a payload verified by a pre-existing eligible signer adds no verification round trip (state persistence only on change), overlap MUST dual-sign adds at most one extra Ed25519 verification already covered by the 2-signature budget, and witness-only/unsigned introductions are rejected in O(1); G3-03 host verification accepts any persisted pre-existing pinned signer with no active/retiring classification work and durable pin writes occur only when pins change, never per poll | Track |
| Inventory refresh digest stability | Expiry-only refresh (higher `sequence`, same `revision`, changed `issued_at`/`expires`) keeps `content_digest` unchanged, serves the per-subject signed cache with no cross-subject invalidation, and never closes active client sessions; signing a fresh expiry-only document stays within the §4.2 fresh-signing p95 ≤ 100 ms budget | Gate (fixture) |
| Egress pending/active subscription render | While `egress.phase=pending`, profiles omit the egress outbound/SOCKS endpoint, carry `egress_available:false`, keep the overlay template ETag stable, and no collector polls egress metrics; on authenticated registration (address/pin stored, `phase=active`, `subscription_rev` bumped) only affected profiles re-render within the §4.2 `/sub` cache budget; no placeholder URL/address is ever rendered | Gate (fixture) |
| Host-owned file transfer | Host `ownmesh-transfer` begin/resume/write/commit/abort adds bounded per-chunk framing/state cost and host-side SHA-256 readback within the W8 file budget; raw SFTP/file-op path policy rejects hidden temp names with no data-path fallback; client-local download temp causes no host temp churn | Track on named host; policy behavior Gate (loopback raw-client fixtures) |
| Join/final profile switch | p95 ≤ 60 s from starting the join profile to the final profile applied on the reference network (registration + adoption + polling); local validation and atomic switch ≤ 2 s; an existing node reconnecting fetches the final profile directly in one request | Track on named device/network |
| Traffic `covered_ms` aggregation | stays within the §4.2 query gates (24 h p95 ≤ 80 ms) and the existing single collector batch (≤ 50 ms per tick); partially covered buckets return `null`; totals remain exact observed bytes; no additional public payload fields | Gate (fixture) |
| Sealed issued bundle store (G3-01) | Issuance seals ≤8 KiB canonical signed bytes with AES-256-GCM and commits row+blob in one durable transaction before the locator is returned, within the §4.2 issuance budget; public lookup decrypts and verifies SHA-256/length within the §4.2 lookup gate; ordinary `/sub` and service startup never decrypt bundle blobs (digest-only `/sub`, O(1) master-key load from read-only `master.key`, no blob scan at startup); erasure nulls ciphertext and retains audit metadata; master rotation erases old-epoch blobs in the same transaction; any lookup cache is keyed by `(bootstrap_id, master epoch)`, invalidated on erase/rotation, and never changes `no-store` headers; no extra secret file | Track; durability/erasure/cache-independence correctness Gate (`12`) |
| Egress-proxy/egress-ctl split (G3-04) | Per-request HY2 authentication through the command helper on `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and GOST authentication through the gRPC plugin on `/run/ownmesh/egress/gost-auth.sock` (peer-UID checked) add p95 ≤ 5 ms to authentication; local stats polling of loopback-only `127.0.0.1:21090`/`127.0.0.1:21091` with proxy-owned secrets runs in `egress-ctl` every 2 s off the data path; public proxy throughput stays ≥ 95% of the single-process baseline on the reference egress host; registration/TLS staging/renewal run only in `egress-ctl` off the data path; TLS reload keeps the old pair until pin drain and interrupts no established flow in tests; per-process RSS/fd/UDS backlog and firewall rule count are recorded; no control/metrics token exists in `egress-proxy` | Track on named egress host; isolation/ownership/firewall correctness Gate (`12`) |
| Caddy h1/h2 + public HY2 :443/udp (G3-06) | HTTPS is served over `protocols h1 h2` only (HTTP/3/QUIC disabled; Caddy opens no UDP 443); W16 measures h2 latency/throughput and simultaneous public HY2 authentication; HY2 public `0.0.0.0:443/udp` reachability is independent of the overlay identity; SOCKS/traffic/metrics stay overlay-only; no HTTP/3 performance claim or benchmark is made | Track (reference egress host); protocol/socket-ownership coexistence Gate (`12`) |
| Fresh, step-up, and restore quarantine | No direct latency budget: restore/quarantine is an operator offline path and adds no cost to normal requests; Fresh presence is an O(1) session-timestamp check, not a separate request-path p95; step-up reuses the login Argon2id path and rate limits and adds no separate performance gate; failed step-up/rate-limit responses stay local to the dialog (no global session teardown) | Correctness Gate (`12`); no separate perf gate |

## 5. Optimization strategy by layer

### 5.1 Control plane

- **Single process, no per-request subprocess.** Inventory refresh runs on a timer (default
  15 s, stale after 45 s per `02-control-plane-data-api.md` §3.1; injectable in tests) and
  caches a normalized snapshot with an ETag.
  External probes (Headscale API, egress stats, TLS) are async tasks with explicit timeouts
  and isolation; failures mark partial snapshots instead of delaying reads.
- **Per-subject inventory issuance (G1-01).** Signed inventory is cached per
  `(subject_device_id, sequence)`; the content `revision` drives invalidation and the
  per-subject issuance `sequence` identifies immutable signed bytes. `content_digest` is
  `SHA-256(RFC8785(payload_object minus {sequence, issued_at, expires}))`; an expiry-only
  refresh at the same revision advances only `sequence`/timestamps, keeps the digest
  unchanged, and preserves active sessions. A subject's TTL expiry or refresh signs only
  that subject; it never re-signs or invalidates other subjects and emits no global
  `invalidate`. Content changes bump the revision once, and each subject is reissued at
  most once per revision on its next request. Signed `authority_keys[].status` is part of
  the payload; verification checks eligibility without adding signing work for
  retired/verify-only keys. Signing is off the hot read path when a cached unexpired
  document exists; ETag/304 uses `"rev-<revision>-seq-<sequence>"`.
- **Durable before signed or published (G1-08).** Security mutations and the signed-inventory
  document/counter update commit with `journal_mode=WAL` and `synchronous=FULL` before any
  response, signature release, SSE event, or outbox side effect. This is a correctness
  default, not a tunable performance trade-off.
- **Issued bundle storage and lookup (G3-01).** Issuance creates the bundle, signs the
  canonical bytes, seals them with AES-256-GCM (key = HKDF-SHA256(instance master key, salt
  `OwnMesh bootstrap-store v1`, info `instance_id || "\n" || bootstrap_id`), 96-bit CSPRNG
  nonce, AAD bound to instance/bootstrap/device/purpose/expiry/SHA-256), inserts the row
  and sealed blob in the same `BEGIN IMMEDIATE` transaction, commits durably, and only then
  returns the bundle/locator. The sealed bytes are never regenerated. The public portal
  lookup decrypts with the current master epoch, verifies `bundle_sha256` and byte length,
  and returns stored bytes verbatim; it is `no-store`, never consumes/mutates, and only
  serves issued, unerased, unexpired bundles whose device is `pending`/`active` (uniform
  404 otherwise). Ordinary `/sub` remains digest-only and never decrypts bundle blobs, so
  its cache key, ETag/304 behavior, and §4.2 budgets are unchanged; startup loads the
  master key once (O(1), no blob scan) and adds no extra secret file. Erasure (consume/
  supersede/expiry/revoke/reset/restore quarantine) nulls ciphertext atomically and keeps
  audit metadata; master rotation erases all old-epoch blobs in the same transaction.
  Optional in-process lookup caching, if added, is keyed by `(bootstrap_id, bundle_key_epoch)`
  and invalidated on erasure/rotation; it never changes response headers or semantics.
  Backup includes sealed blobs and the master key; released restore quarantine erases all
  restored issued blobs (new epoch).
- **Bounded concurrency.** One background collector, one refresh scheduler, and an SSE hub
  using per-connection queues of depth 4. A slow consumer whose queue overflows is
  disconnected with a final `event: error` (never silently dropped, and never blocking the
  sampler). Request handlers use read-only DB connections and in-memory snapshots.
- **SQLite discipline.** WAL, `synchronous=FULL`, `busy_timeout=5000`, single writer for
  traffic batches, short transactions, prepared statements via SQLAlchemy. Retention delete
  runs in small time-boxed batches. Rollups only write changed buckets and carry
  `covered_ms` in the same batch (G1-19).
- **Caching.** ETag/If-None-Match on aggregate reads and subscriptions. Authenticated API and
  portal GETs use `Cache-Control: private, no-cache` with strong ETags and 304; secret-bearing
  responses (enroll bundle, tokens, session/CSRF-bearing `/session`, SSE, errors, internal
  endpoints) use `no-store`; `/api/v1/well-known/mesh` uses `public, max-age=300`. The
  subscription cache key is `(device_id, profile_kind, platform, template_version,
  policy_version, egress_pref, credential_epoch, pin_set, subscription_rev)`; signed
  inventory cache keys are per subject and sequence and are never evicted by another
  subject's issuance; `Vary` where relevant; never cache authenticated responses in shared
  proxies (`public, immutable` only for hashed static assets).
- **Static delivery.** Precompress `.br`/`.gz` at build time (plus on-the-fly fallback),
  strong ETags, keep-alive, immutable caching for hashed assets, `no-cache` for
  `index.html`, SPA fallback for non-asset routes.
- **Subscription rendering.** Compile templates once; render per device from precompiled
  policy fragments; skip unchanged output using content hash; refresh on the 1 h default
  cadence (`10-deployment-and-operations.md` §3.1). The two-phase profile renders a minimal
  join profile from public metadata and a final profile only after Headscale adoption; the
  final render is cached and reused once the node is active. Do not include live stats in
  the profile unless explicitly requested. While `egress.phase=pending`, profiles omit the
  egress outbound/SOCKS endpoint, carry `egress_available:false`, keep the ETag stable, and
  no collector polls egress metrics; authenticated egress registration atomically stores
  the address/pin, sets `phase=active`, bumps `subscription_rev`, and re-renders only the
  affected profiles (`03` profile set, G2-07).
- **Host policy lease (G2-04).** Responses are signed leases
  (`0 < expires_at - issued_at <= host_policy_ttl_s <= 300 s`, default 120 s), not cacheable
  ETag documents. Each nonce-bearing fetch anchors the deadline at
  `fetch_start + (expires_at - issued_at)` from the suspend-inclusive monotonic clock
  (Linux `CLOCK_BOOTTIME`; Windows `GetTickCount64`, not `QueryUnbiasedInterruptTime`);
  receipt time and wall-clock `expires_at` never extend the lease. Every poll verifies
  signatures under persisted pre-existing pinned host-policy keys and refreshes the deadline
  without rewriting host state when grants and pins are unchanged; pin updates are
  persisted atomically only when keys change, never per poll. Hosts fetch on the 15 s
  (max 30 s) cadence; clock steps or resume evaluate the monotonic deadline and close all
  channels when it is expired. Platforms/APIs without a suspend-inclusive clock close all
  channels on resume and require a successful refresh before accepting I/O (G3-07).

### 5.2 Web UI

- **Load only what the route needs.** Entry contains shell, auth, and core query/router.
  Traffic chart, security, island heavy visuals, and noVNC are code-split. Remote/files
  routes and `@tauri-apps/api` are registered only in the Tauri-target build via dynamic
  import; the Web build (`VITE_TARGET=web`) contains none of those routes or chunks.
- **State granularity.** TanStack Query owns server state; a live-traffic external store
  with selector subscriptions (`useSyncExternalStore`) feeds only components that consume
  rates. Route shell never re-renders on a 2 s tick. Device list rows are memoized by
  stable IDs; inventory polling compares per-subject sequence/revision before replacing
  data, and an unrelated subject's issuance never triggers a refetch or session churn.
- **Network discipline.** SSE primary on Web with exponential backoff reconnect + polling
  fallback; desktop polls via Tauri adapter with visibility pause; all query hooks pause
  when hidden and resume with revalidation; actions merge local results rather than
  refetching every aggregate. `invalidate` events are filtered to the caller's relevant
  resources; inventory refresh that only renews a sequence is not a UI invalidation.
- **Charting.** Canvas or SVG with precomputed paths; memoized scales; decimate only above
  2,000 visible points (reference ranges stay under 1,440); keyboard/touch tooltip without
  re-rendering the full subtree. Keep all ranges pure functions testable in Node.
- **CSS and rendering.** Tokens generate CSS variables; no runtime CSS-in-JS. Backdrop blur
  limited to navigation and floating layers (target ≤ 6 concurrent blurred surfaces).
  `content-visibility: auto` on long offscreen lists; file list windowed/virtualized past
  300 entries. Avoid permanent `will-change`; apply only during active animation.
- **Island geometry.** Layout computed from pure functions (`space.ts`) and written via
  direct DOM/reference updates during animation; React renders static structure only.
  Reuse SVG `<defs>` per theme, not per node. Preserve the "no geometry writes during
  traffic tick" test.

### 5.3 Desktop core (Rust/Tauri)

- Build release with `opt-level = 3`, `lto = "thin"` (or `fat` if build time is acceptable),
  `codegen-units = 1`, `strip = "symbols"`; measure startup and binary size after change.
- Remove redundant copies in RFB framing; keep bounded buffers. Rust MUST terminate VncAuth:
  native prompt/derivation/vault and the VncAuth handshake in Rust, then expose a
  loopback-only WebSocket RFB bridge for noVNC with a single-use 256-bit token (30 s
  redemption, redacted from logs), strict `Host`/`Origin` validation against Tauri app
  origins, a single client, and immediate close on disconnect/policy change; CSP
  `connect-src` allows only `'self' ipc: http://ipc.localhost ws://127.0.0.1:*` (G1-16,
  ADR-0009). No credential crosses IPC, logs, or WebView. This is a hard 1.0/M3 deliverable,
  not an optional later step. Desktop SSH uses in-process `russh` with a vault/CNG `Signer`,
  not system OpenSSH (G1-15), so no temp key files or agent bridging sit in the input path.
  Batch pointer input per frame (coalesce moves) and send raw binary IPC arrays instead of
  JSON integer arrays where Tauri channels allow.
- **Owned noVNC integration (G3-05).** The packaged app MUST use only a first-party narrow
  patch of a pinned noVNC release under `apps/desktop/third_party/novnc/` (exact upstream
  version pinned in `contracts/version.json`; MPL-2.0 notices, patch file, build script,
  and patched source published with the repo/release source bundle; upstream unmodified
  noVNC is not shipped). The patch only (a) emits the guard's canonical pixel format
  (32 bpp, depth 24, little-endian, true-colour, max 255, red/green/blue shifts 16/8/0,
  zero padding) with matching RGB decoding, (b) offers only guard-allowed encodings/
  pseudo-encodings (Raw, CopyRect, Hextile, Tight with filter types 0–4, DesktopSize,
  ExtendedDesktopSize, Fence, and text only when clipboard is granted; never Continuous
  Updates, Tight JPEG/PNG subencodings, QualityLevel/CompressLevel, ZRLE/TRLE, or unknown
  offers), and (c) never sends `EnableContinuousUpdates` and keeps request-based
  `FramebufferUpdateRequest` pacing for Smooth/Balanced/Low at 60/30/15 requested updates/s.
  VncAuth still terminates in Rust before the bridge; no credentials cross IPC. Performance
  acceptance (W12) runs the actual packaged noVNC through the Rust loopback WebSocket bridge
  and real host guard against real TightVNC/TigerVNC: exact wire offers, colored first-frame
  RGB correctness, decode/first-frame/sustained-fps within §4.3/§4.5 budgets, clipboard
  gating, and release-WebView behavior. Patch decode/format handling is benchmarked against
  the upstream baseline so the color fix adds no material decode regression; the pinned
  upstream version/patch and any later version bump are re-measured.
- Evaluate a native RFB decoder + surface presentation for Linux WebKitGTK if the patched
  packaged noVNC fails the 1080p frame-rate budget on the reference device; keep patched
  noVNC on WebView2 where it meets budget. Decision is data-driven and recorded as an ADR.
- File engine (G2-11): uploads use the allowlisted host-owned `ownmesh-transfer` subsystem
  (`begin`/`resume`/`write`/`commit`/`abort`) with opaque host-allocated `transfer_id`s and
  host temp files; clients never send `.ownmesh-part-*`/`.ownmesh-trash*` paths, and raw
  SFTP/file-op reject hidden or internal names. Downloads use client-local temp files in
  the user-selected root (encrypted locator registry); remote reads are regular files only.
  Bounded channels, framed RPC, rate limiter with token bucket instead of per-chunk sleep,
  journal `fsync` interval adaptive to progress (keep 4 MiB default), cleanup of stale
  client-local `.partial` and `transfers-v1` entries on startup. Host readback verification
  happens at native disk speed (not throttle-limited) because it is integrity checking, not
  transfer. Journal rows store encrypted locators and root ids (G1-17); resume verifies
  size/mtime, prefix and binding hashes once before continuing, and missing/expired grants
  move the entry to `needs_reselect` without blocking startup. Orphan cleanup touches only
  client-local temp names inside journal-referenced roots.
- Tray/service polling: event-driven where platform APIs exist (D-Bus/systemd watch on
  Linux, service notifications on Windows); fallback timer at ≥ 30 s, paused when no UI.

### 5.4 Mobile kernels and UI

- **Memory.** Keep the 80 MiB Go soft limit overlay with explicit GC on memory-pressure
  callbacks; single decode working buffer + published snapshot; avoid full-frame copies by
  writing dirty rectangles into the native window buffer (Harmony), using `ANativeWindow`
  / Surface on Android. Diagnose with `dumpsys meminfo`/HiDumper and Go heap profiles.
- **UI.** Device layer drawn offscreen or cached per node; selection/open transitions use
  transform/opacity animations instead of redrawing the layer; traffic layer runs on a
  vsync-like cadence capped at 60 fps (30 fps when low-power or background); no animations
  when hidden. `ForEach` keys exclude geometry coordinates; drag updates use offsets.
- **State/polling.** One polling coordinator per app, visible-screen aware with backoff;
  aggregate snapshot endpoint reduces round trips; compare inventory revisions before
  replacing state; a per-subject sequence refresh that leaves content unchanged replaces
  no UI state; ArkUI V2 / Compose snapshot state avoids deep-copying arrays.
- **Two-phase profiles.** Start with the minimal join profile (tailscale endpoint, one-time
  auth key, persistent state directory, route-less TUN) from the public portal, then poll
  with backoff for the final profile (≤ 60 s), validate it, and atomically switch without
  creating a new node identity. Existing nodes fetch the final profile directly.
- **Input path.** Coalesce pointer moves to frame cadence; batch key sequences; binary
  request framing on the engine channel where JSON serialization dominates. Keep queue
  bounds and drop/merge policy explicit to avoid latency buildup under poor networks.
- **Android VPN core.** `libbox` is built from a pinned sing-box source tag with fixed
  Go/NDK/gomobile toolchains in CI/release, with checksums, SBOM, and notices; there is no
  assumption of an official prebuilt AAR. Background file transfers pause after the current
  chunk and resume on return; there is no separate Android data-sync foreground service.
  Measure VPN PSS and cold start against the §4.3 ceiling/target after every toolchain or
  dependency bump.

### 5.5 Network path

- Prefer direct overlay connections and embedded DERP only when NAT traversal fails;
  document DERP bandwidth cost and relay guidance.
- Subscription refresh uses conditional requests on the 1 h default cadence; nodes restart
  only when the rendered config hash changes. Apply config validation before swap and keep
  last-good config.
- Traffic sampling stays O(devices + sources) per tick; avoid scanning historical
  connections. Counter sources must be monotonic within a generation; resets produce gaps.
- Host-agent routing and policy: the RFB guard parses post-auth client messages in-stream
  with bounded buffers and per-channel state; policy grants come from the cached verified
  lease and are checked per channel/message class, not re-fetched per message. Policy
  revision changes trigger immediate grant checks; lease renewal only extends expiry.
  Raw VNC stays loopback-only and is reached only by the agent service identity.
- Egress process split (G3-04): `egress-proxy` (UID 10002) runs only HY2/GOST with
  public-Internet-only outbound firewall/cgroup policy, loopback-only stats APIs
  `127.0.0.1:21090`/`:21091` protected by proxy-owned secrets (inbound listeners only, not
  a client outbound loopback exception), and no token; `egress-ctl` (UID 10003) runs the
  auth adapter, traffic/metrics/health (`/traffic`, `/metrics`, `/healthz`), registration/pin
  staging, and TLS renewal with the narrow allowlist (loopback `8002`, loopback stats
  `21090`/`21091`, overlay internal `:443`, resolver `:53`). Proxy auth goes through the
  command helper on `/run/ownmesh/egress/auth.sock` (`/auth/hy2`) and the GOST gRPC plugin
  on `/run/ownmesh/egress/gost-auth.sock` with peer-UID checks, and stats are polled from
  `127.0.0.1:21090`/`:21091` (optional `proxy-stats.sock` auxiliary/diagnostic only, not the
  sole stats source); measure the added UDS authentication p95 and per-process RSS/fd in
  §4.5/W16. TLS renewal reloads over UDS and keeps the old pair active on any failed
  staging; no control/metrics tokens exist in the proxy.
- Public `:443/udp` ownership (G3-06): every Caddy server explicitly configures
  `protocols h1 h2` (HTTP/2 over TLS, no HTTP/3/QUIC, no Caddy UDP 443). HY2 binds the
  public/wildcard configured UDP listener (`0.0.0.0:443/udp` default) in `egress-proxy`,
  independent of the adopted overlay address used by SOCKS (`21080/tcp`), the relay range
  (`21100-21199/udp`), and traffic/metrics/health (`9100/tcp`, `egress-ctl`; `/traffic`
  collector JSON at `egress.metrics_url`, `/metrics` Prometheus, `/healthz`). Benchmarks and
  baselines use h1/h2 only; no HTTP/3 performance assumption is made.
- Egress host uses fair queueing (CAKE) only when advised by deployment docs; defaults stay
  simple and measurable.

### 5.6 Remote quality pacing (G1-23)

1.x negotiates neither RFB Continuous Updates nor lossy codecs. Smooth/Balanced/Low presets
apply to all supported VNC servers by pacing successive incremental
`FramebufferUpdateRequest` messages and coalescing pointer motion at 60/30/15 requested
updates per second; Auto switches using latency/queue hysteresis. Achieved FPS may be lower
than the requested cadence and is labeled as requested cadence, not a guarantee. There is
no continuous-update throughput or flow-control performance assumption for 1.x; the engine
may parse the server message for safety, and continuous-mode flow control is an explicit
post-1.0 follow-up. The patched noVNC consumer (G3-05) emits only the canonical fixed
32-bpp `SetPixelFormat` and the guard-allowed `SetEncodings`/pseudo-encodings, never offers
or enables Continuous Updates, and follows this request-based pacing; its RGB decoding fix
is validated on real TightVNC/TigerVNC frames. Post-auth clients may send only the canonical
fixed 32-bpp `SetPixelFormat` (validated length/padding/format), `SetEncodings`,
`FramebufferUpdateRequest`, `Fence`, and gated input messages (G2-12); hostile pixel
formats are closed with constant per-message guard cost and do not affect pacing.

## 6. Profiling and benchmark harness

| Layer | Tools | Scenarios | Stored output |
|---|---|---|---|
| Web | Vite build `rollup-plugin-visualizer`, `size-limit`, Lighthouse CI, Playwright trace + `performance.measure`, React Profiler | W1–W3 | JSON summary + optional trace under `tests/perf/results` (CI artifact, git-ignored) |
| Control plane | pytest-benchmark or custom timing harness with seeded SQLite fixture; per-subject issuance counters; `py-spy` snapshots when investigating | W4–W5, W11, W14, W15 | JSON summary |
| Rust desktop | Criterion benches for protocol/codec/password paths, Ed25519 dual-signature verification, and RFB bridge token/Origin checks; packaged patched noVNC wire trace (exact SetPixelFormat/SetEncodings, RGB first frame, 60/30/15 pacing, no Continuous Updates) through the Rust bridge and real host guard against real TightVNC/TigerVNC; patch-reproducibility check against the pinned upstream tag (nightly/M0.5); manual cold-start/RSS script | W6–W8, W12–W13 | Markdown table + raw JSON + wire trace |
| Go engine and host agent | `go test -bench`, `-race`, fuzz corpus; loopback SSH/SFTP/RFB fixture with raw/malicious client corpus; policy-lease and dual-sign verification benches | W7–W8, W12–W13 | Benchmark output |
| HarmonyOS | DevEco profiler / HiDumper, HDC memory sampling, frame timing; named reference phone | W9 | CSV + notes in `docs/reviews/perf/` |
| Android | Macrobenchmark/Startup, Perfetto, `dumpsys meminfo`, Compose compiler metrics | W10 | JSON/CSV |
| Network | iperf3/curl timing in fixture environment; SST/SSE latency probes; egress-proxy/egress-ctl UDS auth latency, per-UID firewall rule evaluation, Caddy h1/h2 + public HY2 :443/udp coexistence | W4, W7, W8, W16 | JSON |
| Soak | Self-hosted Linux runner/VM labeled `soak` (or externally supervised VM) running the Compose single-host/split harness + synthetic perf probe loop; memory/disk/WAL/fd samplers; durable evidence upload (metrics, logs, checksums, timestamps) | W14 | JSON + ledger table under `tests/perf/results/<date>/soak/` (git-ignored), uploaded as durable CI artifact and linked from the release evidence |

Rules:

- Benchmarks must be deterministic enough for regression detection: seeded data, fixed
  timezone/clock injection, pinned toolchain versions, recorded machine specs.
- Flaky environment-sensitive benchmarks gate only on wide thresholds (±20%); tighter
  budgets live in deterministic unit/size tests.
- Every optimization PR includes before/after numbers on the same reference setup. If a
  number worsens, the PR explains the trade-off and updates budgets via an ADR if needed.
- A required benchmark whose runner, reference device, or build machine is unavailable is
  recorded as **BLOCKED evidence**, never as passed or waived (G1-21); scope reduction is an
  owner-recorded decision per `14-delivery-roadmap.md`. A non-reference machine may produce
  a tracking note but cannot substitute for a gate.

### 6.1 Soak schedule and release evidence

- **Nightly hosted job (≤ 180 min):** `soak-short`, a short soak + Compose acceptance
  (single-host and split) + synthetic performance probes on a GitHub-hosted runner. The job
  must finish within 180 min including setup; a timeout or unbounded growth fails the
  nightly gate.
- **Continuous 24 h job (`soak-24h`, G2-14):** runs on a dedicated self-hosted Linux
  runner/VM labeled `soak` (or an externally supervised VM), never on GitHub-hosted
  runners: GitHub-hosted jobs are capped at 6 h regardless of a requested timeout. A
  hosted workflow may only dispatch the soak and collect/verify uploaded artifacts. The
  workload runs continuously for ≥ 24 h on one stack (single-host and split) with synthetic
  perf probes and tracks RSS/WAL/disk growth, fd/goroutine/queue leaks, latency drift,
  per-subject inventory 304 ratio, digest/session stability on expiry-only refresh, and
  channel cleanup after monotonic lease expiry. Durable evidence — metrics, logs, SHA-256
  checksums, and start/end timestamps — is uploaded and retained with the release
  evidence; the job timeout is 1620 min (27 h). The runner or external VM is a trusted,
  dedicated environment and never runs untrusted fork PRs. A weekly failure is investigated
  before the next tag.
- **Cleanup (required after every 24 h run):** destroy or recycle the Compose stack and
  volumes, rotate temporary credentials/tokens, and verify no residual containers or
  volumes remain; the cleanup check is part of the uploaded evidence. A run whose evidence
  or cleanup is missing is failed, not passed.
- **Missing environment:** a missing `soak` runner/VM or missing durable evidence is
  **BLOCKED**, never waived and never replaced by several fresh 6 h runs on GitHub-hosted
  infrastructure (G2-14). Scope reduction is owner-recorded per `14-delivery-roadmap.md`.
- **1.0 RC gate:** one complete continuous 24 h soak on the soak environment plus the
  benchmark ledger compared with §4 is required before the 1.0 stable tag. This evidence is
  produced pre-1.0, not deferred to post-1.0 reporting (G1-22). A missing or failed 24 h
  soak blocks the RC; an approved scope reduction must be recorded by the owner in the
  release review.

## 7. Reference hardware and environments

| Environment | Minimum for budget verification |
|---|---|
| Web laptop | 4-core x86_64, 16 GiB RAM, Chromium-based 120+; mobile emulation 4× CPU throttle |
| Control VPS | 2 vCPU, 2 GiB RAM, SSD, Ubuntu 24.04, Docker Compose, 20-device fixture |
| Windows desktop | 4-core x86_64, 16 GiB RAM, Windows 11, WebView2 current stable |
| Linux desktop | 4-core x86_64, 8 GiB RAM, Ubuntu 24.04, X11 session, X0tigervnc |
| Managed host | Windows desktop profile with UltraVNC loopback + host-agent, or Linux desktop profile with X0tigervnc loopback + host-agent; overlay `:22380` only |
| HarmonyOS phone | API 24–26 device used for VPN background acceptance; record model/version per run |
| Android phone | Mid-range arm64 device, Android 12+ (emulator only for functional tests) |
| Network fixture | Local loopback + Linux `tc netem` 80 ms RTT for remote/file tests |
| Soak environment | Dedicated Linux x86_64/arm64 VM labeled `soak` (self-hosted runner or externally supervised), ≥ 4 vCPU, 8 GiB RAM, SSD, Docker Engine 27+/Compose v2.29+, trusted and reachable continuously for ≥ 27 h; GitHub-hosted runners are not valid for `soak-24h` |

When the exact hardware is unavailable, record what was used and mark the result "tracking",
never "passed". If the hardware, runner, or build machine is required for a release-gate
scenario, the result is **BLOCKED evidence** and blocks release until the environment is
provided or the owner records a scope reduction (G1-21, `14`).

## 8. Implementation order (highest return first)

1. Static asset caching/compression and Web chunk boundary (largest measured Web win).
2. Single-process control plane with cached snapshots, per-subject inventory issuance, and
   SSE hub (removes latency spikes and cross-subject re-signing).
3. Traffic schema/collector batching with `covered_ms` and gap-preserving rollups.
4. Route-level code splitting, Query/router data layer, live-traffic store isolation.
5. Subscription cache + ETag + conditional requests; per-subject inventory ETag/304 and
   content-change invalidation; sealed bundle store/public lookup (G3-01); trusted catch-up
   and host-policy signed lease verification with durable pins.
6. Host-agent RFB guard, lease/channel tracking, and dual-signature verification; owned
   patched noVNC integration with the real wire trace (G3-05); Tauri input batching and
   release-profile tuning; noVNC/patched-noVNC baseline on both WebViews.
7. Egress-proxy/egress-ctl split with per-UID firewall, UDS peer-UID auth, TLS renewal
   reload, Caddy `protocols h1 h2`, and public HY2 `:443/udp` ownership (G3-04/G3-06).
8. SFTP pipelining/token bucket/resume cleanup.
9. HarmonyOS Canvas/layer and state-update optimization; subscription/network polling merge.
10. Android baseline once MVP runs; apply the same engine wins before UI micro-optimizations.
11. Nightly short-soak, self-hosted 24 h soak runner harness (continuous workload, durable
    evidence, cleanup), and 24 h soak plus ledger before 1.0.
12. Continuous budget enforcement in CI and quarterly re-baselining.

## 9. Instrumentation and observability

- Control plane emits structured logs with `request_id`, `route`, `status`, `duration_ms`
  (no secrets). Metrics (Prometheus format) include HTTP histogram, collector batch
  duration, sample age, SSE clients, subscription cache hit ratio, per-subject inventory
  issuance counts/304 hits, traffic coverage, and DB size; `/healthz`
  (liveness) and `/readyz` (process servability only: config, DB writable/schema head,
  writer, signing keys; Headscale/egress dependencies are reported but never change
  200/503).
- Clients and host agents may display a local diagnostics screen (version, control origin,
  network state, last sync, latency, lease expiry, guard closes, active channels) with
  "copy diagnostics" that excludes tokens and clipboard contents. No telemetry is sent
  anywhere by default; host-agent counters stay local unless the operator copies them.
- Release notes include a performance summary table from the benchmark ledger, including
  the pre-1.0 continuous 24 h soak result from the self-hosted soak runner; regressions are
  explained with linked issues.
