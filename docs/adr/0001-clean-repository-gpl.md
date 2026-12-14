# ADR-0001 · Clean open-source repository under GPL-3.0-or-later

Status: Accepted (2026-12) · Deciders: project owner

## Context

The legacy `personal-network` repository mixes product code with the author's private
deployment: only 55 files were tracked while most mainline code was untracked, the four
existing commits contain personal domains and SSH aliases, and the HarmonyOS client embeds
GPL-3.0-or-later sing-box components. The owner wants an open-source tool that other
individuals can self-host, without breaking the private deployment.

## Decision

1. Create a **new repository** (`ownmesh`) with a fresh Git history containing only
   product source, deployment templates, synthetic fixtures, governance files, and docs.
2. License the **entire repository under GPL-3.0-or-later** (root `LICENSE`, SPDX headers,
   third-party notices, SBOM, corresponding source availability).
3. Keep the legacy repository as a private operator archive; migration notes describe how
   personal deployments move to generated configuration, but no live secrets, device
   inventories, acceptance records, or personal hostnames enter the new repository.
4. Preserve legacy application identifiers only as build-time overrides for existing
   installs; fresh deployments use documented defaults, not the author's identifier.

## Consequences

- No personal history needs to be rewritten or force-pushed in the legacy repository.
- All distributed binaries (server images, desktop installers, mobile packages) carry GPL
  obligations; release automation must attach notices, SBOM, and source references.
- The new repository can be initialized with one meaningful baseline commit and clean CI.
- Contributors must accept inbound=outbound licensing under GPL-3.0-or-later (DCO).
