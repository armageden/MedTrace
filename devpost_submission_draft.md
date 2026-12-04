# Codegeist 2026 — Devpost Submission Draft

> Copy-ready sections for Devpost. Every feature, module, UI label, and test count below reflects the verified repository state.

## Project Title
**MedTrace**

## Elevator Pitch
One Confluence edit revokes stale clinical sign-offs and blocks unsafe Jira releases — native IEC 62304 traceability, hash-chained audit, and Atlassian MCP.

## Category / Track
* **Primary Category:** Apps for Specialized Industries
* **Bonus Prize:** Best app with Atlassian MCP

## Demo Video
https://youtu.be/op_GYIPrf_M

## Inspiration
In regulated medical-device software engineering (IEC 62304, ISO 14971, FDA 21 CFR Part 11), editing a single clinical threshold in Confluence invalidates prior sign-offs and requires re-verifying downstream hazards, Jira work items, and verification tests. Take a real infusion-pump spec: when a single bolus-delivery threshold is edited, every approval signed against the old value is suddenly stale — and nothing in Jira stops that work from being closed. Yet engineering teams still maintain traceability matrices in static spreadsheets that drift out of date while developers transition Jira issues to **Done**. MedTrace turns Jira, Confluence, and Rovo into a live traceability and release-gate system built natively on Atlassian Forge.

## What it does
1. **Automatic drift revocation with transitive blast radius:** editing a Confluence requirement instantly revokes every stale approval across Confluence and Jira — without resurrecting invalidated sign-offs when the page is reverted — and maps exactly which downstream hazards, Jira issues, and verification tests are affected.
2. **A hard Jira release gate:** a workflow validator on the transition into **Done** succeeds only when spec linkage, passing test evidence, a valid electronic sign-off, and a declared software safety class are all in place; missing evidence, drifted approvals, unclassified safety issues, and failing tests block the release.
3. **Hosted Atlassian MCP remediation:** MedTrace exposes its tools over the `rovo:mcp` module at [https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99](https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99) (Atlassian OAuth 2.1), plus an in-Jira **Ask Rovo (`MedTrace Auditor`)** agent, so you can inspect hazard lineage, verify the compliance state, and create a linked Jira re-verification task — always under the invoking user's own permissions. The bundled agent skill at [mcp-server/skills/medtrace-regulatory-auditor/SKILL.md](https://github.com/armageden/MedTrace/blob/main/mcp-server/skills/medtrace-regulatory-auditor/SKILL.md) documents the full read → verify → re-verify workflow.
4. **Auditor-ready output:** the full 5-stage trace chain (ISO 14971 hazard ↔ Confluence spec ↔ Jira work item ↔ verification test ↔ electronic attestation), a hash-chained audit log filtered by the caller's permissions, printable reports, and formula-safe CSV / JSON dossier export.

## How we built it
* **Atlassian Forge backend (TypeScript, Node.js 22 runtime):** compliance rules and blast-radius traversal ([src/compliance-engine.ts](https://github.com/armageden/MedTrace/blob/main/src/compliance-engine.ts)), Confluence change triggers ([src/triggers.ts](https://github.com/armageden/MedTrace/blob/main/src/triggers.ts)), live paginated Jira/Confluence sync ([src/ingestion.ts](https://github.com/armageden/MedTrace/blob/main/src/ingestion.ts)), tenant-scoped Forge storage with optimistic concurrency control ([src/seeder-storage.ts](https://github.com/armageden/MedTrace/blob/main/src/seeder-storage.ts)), and a hash-chained audit ledger ([src/audit-log.ts](https://github.com/armageden/MedTrace/blob/main/src/audit-log.ts)).
* **React 18 + Vite custom UI** ([static/frontend](https://github.com/armageden/MedTrace/tree/main/static/frontend)): an interactive trace graph (`@xyflow/react`) with guided live onboarding, a one-click **Create Live Proof Chain** bootstrap that creates real Jira/Confluence artifacts, and non-blocking background sync.
* **Security and MCP surface:** per-user RBAC with permission-filtered results ([src/rbac.ts](https://github.com/armageden/MedTrace/blob/main/src/rbac.ts)), the `rovo:mcp` module and **Ask Rovo** action surface ([src/mcp-server.ts](https://github.com/armageden/MedTrace/blob/main/src/mcp-server.ts)) behind Atlassian OAuth 2.1, and an HMAC-signed webtrigger for CI release-gate checks ([src/webtrigger.ts](https://github.com/armageden/MedTrace/blob/main/src/webtrigger.ts)). The manifest declares no external backend-fetch permissions, so outbound fetches are disabled (`npm run lint:manifest` and approved `forge lint` pass) while authenticated MCP/CI webtrigger callers receive only the compliance results they request.

## Challenges we ran into
* **Dual-product Forge storage partitioning:** Forge isolates `@forge/kvs` partitions per installed product (`Jira` vs `Confluence`), so a Confluence page edit trigger needed cross-partition reconciliation and explicit fail-closed `initialized: false` handling instead of silently passing stale or empty Jira state.
* **Platform workflow-validator boundaries:** Atlassian restricts `jira:workflowValidator` modules to Company-managed Jira projects; in Team-managed (`next-gen`) projects, we had to detect project style explicitly, surface an honest inline notice, and keep `Test Human Gate` and the signed CI release gate working.
* **Hosted MCP auth and dual-product toggles:** External MCP clients (`rovo:mcp`) require RFC 9728 OAuth 2.1 domain allowlisting and both Jira and Confluence app toggles enabled on dual-product sites — disabling Confluence silently blocked external MCP tool fetching until we diagnosed and documented the requirement.
* **Fail-closed sync beyond page 1:** Partial JQL/Confluence pagination failures originally risked leaving incomplete suites appearing verified; we moved incomplete-sync rejection ahead of issue-scoped gate checks and added explicit resume-sync state.

## What we learned
* **Fail-closed defaults beat silent fallbacks in regulated workflows:** Refusing releases on uninitialized stores, incomplete syncs, or `DEMO` suites prevents false greens far better than auto-seeding mock records on first load.
* **Keep remediation human/permission-scoped:** Exposing read → verify → re-verify over `rovo:mcp` and **Ask Rovo** under the caller's own Atlassian OAuth 2.1 permissions preserves auditability — every re-verification task records who triggered it and the exact SHA-256 drift hash.

## Why you can trust the numbers
* Production installs are live on **3 Atlassian sites** (6 installations total across Jira + Confluence).
* **347 automated tests / 0 failures** (263 backend, plus 84 frontend tests across 9 React/Vitest files).
* The submission build is deployed as **v8.5.0 on Forge production (2026-12-01)**, with all six installations up-to-date.
* The hosted MCP endpoint (`rovo:mcp`) sits behind Atlassian OAuth 2.1, and the CI webtrigger is HMAC-SHA256 signed with single-use replay protection.
* **No external backend fetch:** [manifest.yml](https://github.com/armageden/MedTrace/blob/main/manifest.yml) declares no `permissions.external.fetch.backend` entries, so Forge code cannot initiate outbound backend requests; only authenticated MCP/CI webtrigger responses return requested compliance summaries to configured callers.

## Honest Scope & Boundaries
* **Assistive tooling, not formal QMS certification:** MedTrace enforces configured traceability and content-hash checks; it does not verify test execution authenticity, enforce dual-person QA sign-off, or replace a validated QMS or an official FDA eSTAR submission.
* **Tamper-evidence is software-level:** hash chaining and sealed electronic signatures provide tamper evidence inside Atlassian Cloud — not hardware WORM, HSM, or third-party PKI. A signed CI release-gate check complements the Jira workflow validator for automated/REST paths.
* **Fallback records:** Jira issues without native hazard or verification-test links appear as app-managed records labeled `App-Managed` in the UI until native Jira links are added; the judge walkthroughs below use real native artifacts instead.
* **Live proof bootstrap:** **Create Live Proof Chain** is explicit and non-idempotent, writes real evaluation artifacts (never fabricated evidence or approvals), and requires the one-time `write:page:confluence` installation consent plus suitable Jira/Confluence permissions — use an evaluation project/space. Binding the live **MedTrace IEC 62304 Safety Gate** workflow validator additionally requires a **Company-managed Jira project** (Create project -> Company-managed); in Team-managed (`next-gen`) projects MedTrace shows an inline notice, while `Test Human Gate` and the CI release gate still work. MedTrace is intentionally not enrolled in Runs on Atlassian because its signed webtrigger can return requested compliance data to configured callers.

## Verification & Quality Bar
* **347 automated tests pass (0 failures): 263 backend + 84 React/Vitest** across 9 files.
* Every release-gate rule is tested both ways: a fully compliant issue transitions into **Done**, while missing evidence, drifted approvals, invalid signatures, and unclassified safety issues are all blocked.
* Live sync is tested beyond the first page: pagination resume, mid-sync failure recovery, and fail-closed uninitialized states each have dedicated tests.
* Security and integrity are tested too: per-user RBAC/IDOR isolation, honest partial-failure reporting when task linking fails, and audit hash-chain verification.
* All strict gates pass: `npm run typecheck`, `npm run build:all`, `npm run test:all`, `npm run lint:manifest`, `npm run docs:check`, and approved `forge lint` (the plain run reports only the intentional `write:page:confluence` consent approval — 0 errors / 0 warnings). Pre-Marketplace validation additionally runs `node scripts/docs-check.mjs --strict-listing`.

## Judge Evaluation Guide
* **Public Forge App Installation Link (Jira + Confluence):** [Install MedTrace on Atlassian Cloud](https://developer.atlassian.com/console/install/5e49c10e-696f-4984-9d00-4a47d0a5dd99?signature=AYABeMiP1zS%2Fqyhad83bC8PeCZcAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucB1BD8mEv4t3Ljf3OukSd5eQAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDEh%2BKItDcqUwro%2BHrQIBEIA7MA0KHRf%2BF3YuTEAMovFxVALBMAXOWvXwcePSrlXd8eWbO0Gu4PlzXePH9QGutTzgsBB7obWKVcKw55kAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgHlW5ynSsuhZ7zbqiK2sh%2B2AAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMkPcTbpchY2MsayhfAgEQgDuWokoIpYBa88xi5ggk1L1JkcZBleXY2Fhu75VlWDzfTq%2FPjQu2HTJqqUvWAGr3gQmwdhbGrdneGDgHcgAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAbLrick3%2FS2k9TO8wl7jjBMAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAwPyU3UXZLk3LyqQEcCARCAO56x65zN0k8TKW9hcCjB8AjClKyO30ptqnOAj2gX5CQsUchhHNyCLeBw5CSlVzbE5lnPkVzoFWWWPI9DAgAAAAAMAAAQAAAAAAAAAAAAAAAAAN3ZE3nSZ2UgTJ9uNg%2FExXv%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADKY080GlKheizYgeQ7j1hfyCGMz%2B3h70XeCt2x8c9Wb68RhMMKY2K8hrL3MNvyTxR4UAv7xImuhzOVtv0ziWd4qqF4%3D&product=jira&product=confluence)
* MedTrace starts fail-closed in `LIVE` mode (uninitialized, zero data, release gates blocked) and renders a guided onboarding card without polluting real workspaces. Choose either walkthrough:

### Option A: 30-second demo (after install)
1. Open **MedTrace IEC 62304** on any Jira project (`Apps → MedTrace IEC 62304`) and click **Explore Demo Suite** (or **Seed Demo Suite** in the header; confirm overwrite if an initialized suite already exists) to load the **3-hazard** (`HAZ-101`–`HAZ-103`) Smart Infusion Pump safety scenario.
2. Inspect the live drift on `HAZ-101` / `MED-42` (`5.0 mL/hr → 5.5 mL/hr`), run **Blast Radius**, try **Test Human Gate** (it refuses demo data fail-closed — the same gate passes on a synced live suite in Option B), inspect the hash-chained **Audit Log**, and export the printable dossier.

### Option B: Live Jira & Confluence end-to-end drift walkthrough
1. **Create the real proof chain:** in a **Company-managed Jira project** (*Create project → Company-managed*) on an evaluation tenant, open **Apps → MedTrace IEC 62304** (or open any issue's **View app actions → MedTrace Regulatory & Safety** panel) and click **Create Live Proof Chain**. MedTrace creates one Confluence SRS page containing `Bolus delivery threshold: 5.0 mL/hr`, three native Jira issues (hazard, implementation work, verification test), two Jira issue links, and one Jira remote link to Confluence, then syncs those exact artifacts. It does **not** record evidence, sign approvals, or mark the chain compliant automatically. *(Note: Atlassian restricts Forge workflow validators to Company-managed projects; in Team-managed `next-gen` projects MedTrace displays an inline notice while `Test Human Gate` and the CI gate still work.)*
2. **Bind the workflow validator:** in **Jira Project Settings → Workflows** (Company-managed project), edit the active workflow, select the transition into **Done** (e.g., `Under Review → Done`), open **Validators → Add validator → MedTrace IEC 62304 Safety Gate**, and **Publish** the workflow.
3. **Establish the compliant baseline:** in the inspection drawer, record `PASSED` test evidence (`https://…`) and complete **Sign Off Spec (Attestation)** with `"I CERTIFY THIS ELECTRONIC SIGNATURE"`; **Test Human Gate** passes the compliant release simulation, and a real transition into **Done** succeeds after the Jira refresh.
4. **Trigger drift, then remediate:** edit the Confluence page from `5.0` to `5.5 mL/hr` — MedTrace automatically revokes the signature across Confluence and Jira, blocks **Done** transitions, and traces the impact in **Blast Radius**. Create the linked Jira re-verification task through **Ask Rovo (`MedTrace Auditor`)** or any MCP client (next section).

## Atlassian MCP
MedTrace exposes three hosted MCP tools over Atlassian OAuth 2.1, running under the invoking user's own permissions: `get-hazard-lineage-action` (read the trace lineage), `verify-iec-compliance-action` (verify the release gate), and `create-reverification-task-action` (write a linked re-verification task). Connect Claude Code with:

```bash
claude mcp add --scope user --transport http medtrace https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99
```

Prerequisites: the hosted MCP endpoint requires a **Rovo-enabled site**, trusted client domain/toolset settings under **Atlassian Administration → Connectors → Atlassian MCP server** (`Allow Atlassian supported domains` or custom domains under **Your domains**, using RFC 9728 OAuth 2.1 via `https://auth.atlassian.com` — not the legacy v1 proxy), and site-admin enablement under **Atlassian Administration → Apps → Sites → `<site>` → Connected apps → MedTrace** where applicable (on dual-product Jira + Confluence sites, keep **both** product toggles enabled — disabling Confluence blocks external MCP tool fetching). The bundled agent skill documenting the full read → verify → re-verify workflow is at [mcp-server/skills/medtrace-regulatory-auditor/SKILL.md](https://github.com/armageden/MedTrace/blob/main/mcp-server/skills/medtrace-regulatory-auditor/SKILL.md).

## Note on dual-product sites
On sites with both Jira and Confluence installed, Forge partitions `@forge/kvs` per product (`Jira` vs `Confluence`), and Confluence-side sessions can hit Atlassian's cross-product OAuth consent loop on some tenants while Jira-side MCP and **Ask Rovo (`MedTrace Auditor`)** keep working. If an external MCP call hits an uninitialized partition (`initialized: false`), run **Sync Live Atlassian** in the matching product view or invoke from the Jira-connected context — complete operator steps are in [docs/00-how-to/04-live-judge-proof.md](https://github.com/armageden/MedTrace/blob/main/docs/00-how-to/04-live-judge-proof.md) and [docs/03-mcp-integration/hosted-mcp-verification.md](https://github.com/armageden/MedTrace/blob/main/docs/03-mcp-integration/hosted-mcp-verification.md).

## Built With
TypeScript, Node.js 22 (Forge runtime), React 18, Vite, `@xyflow/react`, Atlassian Forge (Jira REST v3, Confluence REST v2, Rovo Agent & hosted Atlassian MCP), Model Context Protocol.
