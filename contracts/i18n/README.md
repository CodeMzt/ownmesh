# i18n contracts

This directory owns the machine-readable terminology glossary and the initial UI string
catalogs. Source: `docs/design/05-brand-identity-and-voice.md` §4–§5 and
`docs/design/06-design-system.md` §9.

| File | Purpose |
|---|---|
| [`glossary.json`](glossary.json) | Authoritative en / zh-CN terminology with concepts, usage notes, and forbidden alternatives (05 §4). |
| [`en.json`](en.json) | Initial English UI catalog. |
| [`zh-CN.json`](zh-CN.json) | Initial Simplified Chinese UI catalog. |

## Key structure

- Keys are flat, dotted, namespaced logical keys (`<namespace>.<key>`, for example
  `devices.revokeTitle`, `stepUp.title`, `errors.freshLoginRequired`, `bundle.fetchBundle`).
  Namespaces are the first segment (`nav`, `auth`, `devices`, `permissions`, `traffic`,
  `security`, `errors`, `stepUp`, `quarantine`, `bundle`, `onboarding`, `transfer`,
  `common`).
- Values are strings. Placeholders use single braces with identifier names:
  `{name}`, `{query}`, `{time}`, `{host}`, `{network}`, `{percent}`, `{count}`.
  Never positionally index placeholders, never use HTML, and never put untrusted markup in
  catalog values. Server errors map stable machine codes to localized copy by key; raw
  exception text is never shown.
- Every string in the design copy examples (05 §5.1–§5.7) that is needed for the initial
  shell is represented: navigation, sign-in, devices, permissions, traffic, security,
  common errors, empty/loading/stale states, step-up, restore quarantine, bundle lifecycle,
  onboarding, and transfer pause/resume.

## Plural rules and logical-key parity

The catalogs are checked at the **logical message-key + placeholder** level after
normalizing locale-valid plural suffixes (`06` §9, `12` §4):

- English plural messages use exactly `_one` and `_other` variants under the same logical
  key (for example `devices.count_one` / `devices.count_other` and
  `bundle.expiresInMinutes_one` / `bundle.expiresInMinutes_other`). Zero and many values use
  the `_other` form under CLDR English rules; all three fixtures must render.
- Simplified Chinese uses only `_other` for the same logical key (for example
  `devices.count_other`, `bundle.expiresInMinutes_other`). Chinese has no `_one` form here.
- A logical key present in one catalog MUST be present in the other. It is a parity error
  to have an English `_one` without `_other` (or vice versa), a `zh-CN` `_one`, or a
  plural suffix on only one language.
- Placeholder sets MUST be identical between English and zh-CN for every logical key,
  including across plural variants (counts use `{count}` in every form). Placeholders must
  not be empty, duplicated within a string, or differ by language.
- Both catalogs must be non-empty and must not contain untranslated accidental fallbacks
  for common UI verbs; release builds fail on missing keys rather than falling back to the
  other locale.

`tools/check_contracts.py` enforces all of the above mechanically.

## Terminology and forbidden terms

New strings must reuse the terms in `glossary.json`, which mirrors 05 §4 one-to-one. Each
entry has `concept`, `en`, `zh-CN`, `notes`, and `forbidden`. Examples:

- "远程桌面" (not generic remote-access labels), "文件权限" for file access,
  "剪贴板共享" only with control permission, "管理密码" (not 管理员口令), "验证码" (not
  动态口令 in primary UI), "可信设备", "出口" (not 代理节点), "配额周期" (not billing/plan
  cycle wording; 1.x has no billing), "服务受限" for degraded, "未签名版本" for unsigned
  builds.
- The brand "OwnMesh" is never translated. Legacy product names, domain placeholders other
  than `example.test`, real operator data, and real credentials must never appear in a
  catalog.
- Catalog values must not contain any `forbidden` term from the glossary. `check_contracts`
  fails on violations.

## Adding or changing strings

1. Check `glossary.json` first; add or amend a term only when the design glossary changes.
2. Add the same logical key to `en.json` and `zh-CN.json` in the same PR, with matching
   placeholders and plural forms. Keep namespace prefixes stable; do not rename keys without
   a migration of consumers.
3. Update `docs/design/05` if the canonical glossary changes, and mirror the change in
   `docs/zh-CN/design/05-…` within the translation window.
4. Run `.venv\Scripts\python.exe tools\check_contracts.py`.

The generated i18n key manifests for apps (Web, HarmonyOS, Android) are produced from these
catalogs in CI and must not diverge from them.
