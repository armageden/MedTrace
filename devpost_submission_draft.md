# Codegeist 2026 — Devpost Submission Draft

> Copy-ready sections for Devpost. Every feature, module, UI label, and test count below reflects the verified repository state.

## Project Title
**MedTrace**

## Elevator Pitch
**A clinical requirement changes in Confluence from `5.0` to `5.5 mL/hr` — MedTrace automatically revokes every stale sign-off across Confluence and Jira, and the Jira release gate blocks the unsafe release until the affected work is re-verified.** Everything happens natively inside Atlassian, with no spreadsheets and no external tools.

## Category / Track
* **Primary Category:** Apps for Specialized Industries
* **Bonus Prize:** Best app with Atlassian MCP

## Demo Video
[YOUTUBE URL — pending recording]

## Inspiration
In regulated medical-device software engineering (IEC 62304, ISO 14971, FDA 21 CFR Part 11), editing a single clinical threshold in Confluence invalidates prior sign-offs and requires re-verifying downstream hazards, Jira work items, and verification tests. Yet engineering teams still maintain traceability matrices in static spreadsheets that drift out of date while developers transition Jira issues to **Done**. MedTrace turns Jira, Confluence, and Rovo into a live traceability and release-gate system built natively on Atlassian Forge.

## What it does
1. **Automatic drift revocation with transitive blast radius:** editing a Confluence requirement instantly revokes every stale approval across Confluence and Jira — without resurrecting invalidated sign-offs when the page is reverted — and maps exactly which downstream hazards, Jira issues, and verification tests are affected.
2. **A hard Jira release gate:** a workflow validator on the transition into **Done** succeeds only when spec linkage, passing test evidence, a valid electronic sign-off, and a declared software safety class are all in place; missing evidence, drifted approvals, unclassified safety issues, and failing tests block the release.
3. **Hosted Atlassian MCP remediation:** ask **Rovo** in Jira or connect Claude Code (or any MCP client) to inspect hazard lineage, verify the compliance state, and create a linked Jira re-verification task — always under the invoking user's own permissions.
4. **Auditor-ready output:** the full 5-stage trace chain (ISO 14971 hazard ↔ Confluence spec ↔ Jira work item ↔ verification test ↔ electronic attestation), a hash-chained audit log filtered by the caller's permissions, printable reports, and formula-safe CSV / JSON dossier export.

## How we built it
* **Atlassian Forge backend (TypeScript, Node.js 22 runtime):** compliance rules and blast-radius traversal ([src/compliance-engine.ts](src/compliance-engine.ts)), Confluence change triggers ([src/triggers.ts](src/triggers.ts)), live paginated Jira/Confluence sync ([src/ingestion.ts](src/ingestion.ts)), sharded Forge storage with optimistic locking ([src/seeder-storage.ts](src/seeder-storage.ts)), and a hash-chained audit ledger ([src/audit-log.ts](src/audit-log.ts)).
* **React 18 + Vite custom UI** ([static/frontend](static/frontend)): an interactive trace graph (`@xyflow/react`) with guided live onboarding, a one-click **Create Live Proof Chain** bootstrap that creates real Jira/Confluence artifacts, and non-blocking background sync.
* **Security and MCP surface:** per-user RBAC with permission-filtered results ([src/rbac.ts](src/rbac.ts)), hosted MCP/Rovo actions ([src/mcp-server.ts](src/mcp-server.ts)) behind Atlassian OAuth, and an HMAC-signed webtrigger for CI release-gate checks ([src/webtrigger.ts](src/webtrigger.ts)). The manifest declares no external fetch permissions, so all data stays inside Atlassian Cloud (`npm run lint:manifest` and approved `forge lint` pass).

## Why you can trust the numbers
* Production installs are live on **2 Atlassian sites**, with both products (Jira + Confluence) installed on each.
* **326 automated tests / 0 failures** (259 backend + 67 frontend across 7 files).
* The submission build is deployed as **v8.3.0 on Forge production (2026-11-28)**, with all four installations upgraded.
* The hosted MCP endpoint (`rovo:mcp`) sits behind Atlassian OAuth, and the CI webtrigger it exposes is HMAC-signed.
* **Zero external data egress:** the manifest declares no external fetch permissions — nothing leaves Atlassian Cloud.

## Honest Scope & Boundaries
* **Assistive tooling, not formal QMS certification:** MedTrace enforces configured traceability and content-hash checks; it does not verify test execution authenticity, enforce dual-person QA sign-off, or replace a validated QMS or an official FDA eSTAR submission.
* **Tamper-evidence is software-level:** hash chaining and sealed electronic signatures provide tamper evidence inside Atlassian Cloud — not hardware WORM, HSM, or third-party PKI. A signed CI release-gate check complements the Jira workflow validator for automated/REST paths.
* **Fallback records:** Jira issues without native hazard or verification-test links appear as app-managed records labeled `App-Managed` in the UI until native Jira links are added; the judge walkthroughs below use real native artifacts instead.
* **Live proof bootstrap:** **Create Live Proof Chain** is explicit and non-idempotent, writes real evaluation artifacts (never fabricated evidence or approvals), and requires the one-time `write:page:confluence` installation consent plus suitable Jira/Confluence permissions — use an evaluation project/space. MedTrace is intentionally not enrolled in Runs on Atlassian because its signed webtrigger can return requested compliance data to configured callers.

## Verification & Quality Bar
* **326 automated tests pass (0 failures): 259 backend + 67 React/Vitest** across 7 files.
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
1. **Create the real proof chain:** open **Apps → MedTrace IEC 62304** from a Jira project in an evaluation tenant and click **Create Live Proof Chain**. MedTrace creates one Confluence SRS page containing `Bolus delivery threshold: 5.0 mL/hr`, three native Jira issues (hazard, implementation work, verification test), two Jira issue links, and one Jira remote link to Confluence, then syncs those exact artifacts. It does **not** record evidence, sign approvals, or mark the chain compliant automatically.
2. **Bind the workflow validator:** in **Jira Project Settings → Workflows**, edit the transition into **Done** (e.g., `Under Review → Done`) and add validator **MedTrace IEC 62304 Safety Gate**.
3. **Establish the compliant baseline:** in the inspection drawer, record `PASSED` test evidence (`https://…`) and complete **Sign Off Spec (Attestation)** with `"I CERTIFY THIS ELECTRONIC SIGNATURE"`; **Test Human Gate** passes the compliant release simulation, and a real transition into **Done** succeeds after the Jira refresh.
4. **Trigger drift, then remediate:** edit the Confluence page from `5.0` to `5.5 mL/hr` — MedTrace automatically revokes the signature across Confluence and Jira, blocks **Done** transitions, and traces the impact in **Blast Radius**. Create the linked Jira re-verification task through **Ask Rovo (`MedTrace Auditor`)** or any MCP client (next section).

## Atlassian MCP
MedTrace exposes three hosted MCP tools over Atlassian OAuth, running under the invoking user's own permissions: `get-hazard-lineage-action` (read the trace lineage), `verify-iec-compliance-action` (verify the release gate), and `create-reverification-task-action` (write a linked re-verification task). Connect Claude Code with:

```bash
claude mcp add --scope user --transport http medtrace https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99
```

One caveat: a site admin must enable MedTrace once under **Atlassian Administration → Connected apps** before the MCP tools work. The bundled agent skill documenting the full read → verify → re-verify workflow is at [mcp-server/skills/medtrace-regulatory-auditor/SKILL.md](mcp-server/skills/medtrace-regulatory-auditor/SKILL.md).

## Note on dual-product sites
On sites with both Jira and Confluence installed, Confluence-side MCP calls can fail closed on some tenants due to an Atlassian platform consent limitation, while Jira-side MCP and **Ask Rovo** keep working — recovery steps and the complete operator checklist are in [docs/00-how-to/04-live-judge-proof.md](docs/00-how-to/04-live-judge-proof.md).

## Built With
TypeScript, Node.js 22 (Forge runtime), React 18, Vite, `@xyflow/react`, Atlassian Forge (Jira REST v3, Confluence REST v2, Rovo Agent & hosted MCP), Model Context Protocol (zero-dependency JSON-RPC 2.0 over stdio).
