# ADR-0005 · Web/desktop frontend stack and bilingual i18n

Status: Accepted (2026-12)

## Context

The existing React 19 + Vite UI already matches the desired calm warm-orbit direction,
but lacks routing, server-state management, component boundaries, style constraints, and
i18n; the Web first load pulls Tauri-only code; server-state polling causes whole-tree
re-renders. The owner requires bilingual documentation and UI (English + Simplified
Chinese).

## Decision

- Keep **React 19 + Vite + TypeScript** for Web and the desktop embedded UI.
- Add **TanStack Router** (browser history on Web, hash/memory in Tauri) for deep links,
  back/forward, and route-level code splitting; add **TanStack Query** for server state,
  mutations, caching, and visibility-aware revalidation.
- Keep **CSS Modules + generated CSS custom properties** from `contracts/design/tokens.json`;
  no runtime CSS-in-JS and no global utility framework rewrite.
- Use accessible headless primitives (Radix UI or React Aria) for overlays/comboboxes
  where they replace fragile custom behavior; existing validated primitives migrate behind
  a UI-kit API.
- Use **i18next + react-i18next** with `en` and `zh-CN` catalogs, `Intl` formatters, persisted
  locale with system default, and no user-facing hard-coded strings. Parity is checked at
  the logical message-key + placeholder level with locale-valid plural forms (en
  `_one/_other`, zh `_other`); zero/one/many fixtures are tested. Shared glossary lives in
  `contracts/i18n`.
- Live traffic is isolated in an external store with selector subscriptions; SSE is primary
  on Web, polling via the Tauri adapter on desktop; `@tauri-apps/api` is dynamically
  imported only in the desktop adapter and never enters the Web entry graph.
- Stylelint and build assertions enforce token usage, no raw hex in feature CSS, and bundle
  budgets.

## Consequences

- Route-level loading states and mock fixtures replace ad-hoc `useState` page switching.
- Visual direction (A/B/C) is recorded in ADR-0008; tokens and component specs adapt to it.
- Bundle budget increases slightly for router/query/i18n but remains below 110 KiB gzip
  first-load JS after removing the desktop chunk from Web.
