# ADR-0007 · Performance budgets are release gates

Status: Accepted (2026-12)

## Context

Performance issues in the legacy stack are measurable (first-load chunk leakage, no asset
caching, process-per-request snapshots, polling that re-renders the whole tree, mobile VPN
memory pressure, full-frame canvas/RFB copies). Without explicit budgets they regress.

## Decision

- Adopt the budgets and reference workloads in `docs/design/11-performance-engineering.md`.
- **Deterministic CI gates (block merge):** bundle sizes, entry graph contents, cached API
  latency with seeded fixtures, SVG steady-state write count, i18n/token parity, and the
  **lab LCP budget in `11` §4.1** (Lighthouse CI lab, fixed mobile emulation and 4× CPU
  profile, threshold from `11`). These run in CI on deterministic runners and failing or
  missing evidence blocks merge.
- **Hardware-sensitive Track metrics (reported, not merge-blocking):** real-device mobile
  VPN RSS/PSS, remote achieved FPS, input latency, desktop cold start/idle RSS/CPU and
  other metrics classified `Track` in `11` are measured on named reference devices/
  environments and reported per release; regressions > 10% require an explicit trade-off
  note and owner approval. Lab LCP is a Gate, not a Track metric; hardware-sensitive
  results are never substituted for a missing deterministic gate.
- Optimization PRs include reproducible before/after measurements; raw results are stored
  as CI artifacts, not committed to Git.
- The G3-05 owned narrow patch of the pinned noVNC release changes only wire-format
  negotiation and decoding (canonical `SetPixelFormat` with shifts 16/8/0, restricted
  `SetEncodings`, no Continuous Updates, request pacing 60/30/15); it does not change the
  budgets, cadence presets, or gate classifications in `11-performance-engineering.md`.
  Remote achieved FPS and input latency remain Track metrics; the patched-noVNC
  integration is covered by the functional RFB/WebView tests in `12`, not by relaxing a
  performance gate.

## Consequences

- Some feature additions require trimming or code-splitting to stay within budgets.
- Baseline platform runners (including the deterministic Lighthouse CI lab) and at least
  one mobile reference device are part of release infrastructure; missing runner evidence
  is BLOCKED, not waived (`11`, `12`).
