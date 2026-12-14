# ADR-0008 · Visual and interaction direction: warm-orbit base with native layers and signal density

Status: Accepted (2026-12) · Deciders: project owner

## Context

Three interactive directions were designed and demonstrated: A "Calm Orbit" (refined
current warm-alabaster orbital island), B "Native Layers" (platform-native sidebar/grouped
lists/bottom sheets), and C "Signal Deck" (dense tables, transient ephemeral controls, and
command palette).
The owner selected A as the base with B's native mobile patterns and C's density and
keyboard efficiency.

## Decision

- **Identity (A):** warm alabaster / deep obsidian canvases, hairline borders, a crisp
  blue accent, calm editorial typography, restrained glass only on navigation and floating
  layers, orbital device island on Overview, centered capsule navigation on desktop Web and
  desktop app.
- **Mobile patterns (B):** large titles, bottom tab bar, inset grouped lists, bottom sheets
  and native inspector/sheet behavior on HarmonyOS and Android; compact grouped cards on
  narrow Web widths.
- **Density and efficiency (C):** devices/traffic/security screens use compact, scannable
  rows/tables with inline metric sparklines; desktop Web/desktop app support a command
  palette (`Ctrl/Cmd+K`) and `1–4` page shortcuts; solid content surfaces (no blur behind
  data) and reduced-motion behavior are the default.
- **Interaction invariants:** Fresh-sensitive actions use the shared step-up dialog
  (preserving drafts, busy/error states, no auto-dismiss), restore quarantine uses a
  persistent non-dismissible banner, and the remote HUD names requested update cadence
  separately from achieved FPS. 1.x does not negotiate RFB Continuous Updates; presets
  pace incremental update requests only, and the visual direction is independent of the
  host-agent/RFB transport implementation.
- Brand name is **OwnMesh** (自有组网); tokens, components, copy, and brand assets follow
  `05-brand-identity-and-voice.md` and `06-design-system.md`. The review demo lives under
  `design/demo/` as a historical design artifact, not shipped product code.

## Consequences

- Existing overview/device-island code and visual identity are retained and refined rather
  than replaced; shell changes are concentrated on mobile layouts and data pages.
- Web and desktop share one component library; mobile uses native toolkits with generated
  tokens and equivalent information hierarchy.
- Keyboard/command-palette features are progressive 1.x enhancement on pointer/touch
  devices, not a 1.0 release gate.
- Desktop transport and RFB bridge changes (in-process SSH to the host agent, loopback
  WebSocket bridge, requested-cadence pacing) do not alter the visual direction; remote
  surfaces keep the same chrome, with only connecting/first-frame copy and requested-vs-
  achieved cadence labels clarified.
