# MedTrace — Forge-Hosted IEC 62304 & ISO 14971 Traceability

**MedTrace** is an Atlassian Forge application (`nodejs22.x`) and Model Context Protocol (MCP) compliance platform for medical-device engineering teams on Jira Cloud and Confluence Cloud. It tracks end-to-end safety traceability across a deterministic 5-stage graph:

`HAZARD <-> SPEC <-> WORK <-> TEST <-> SIGNATURE`

Forge-side evaluation, live sync, Confluence drift checks, and audit writes run in Atlassian Cloud. The manifest grants no external backend-fetch permission. When configured, the authenticated MCP/CI webtrigger returns requested compliance results to those clients; that response data leaves Atlassian.

## Key Capabilities

- **Jira & Confluence UI Parity ([manifest.yml](manifest.yml)):**
  - **Jira:** Project Safety Matrix (`jira:projectPage`, `medtrace-matrix-page`), Issue Compliance Panel (`jira:issuePanel`, `medtrace-issue-panel` with bundled local icon `resource:icons;medtrace-icon.svg` from [static/icons/medtrace-icon.svg](static/icons/medtrace-icon.svg)), transition-blocking Workflow Validator (`jira:workflowValidator`, `medtrace-safety-validator`), and automatic `avi:jira:updated:issue` / `issuelink` trigger (`jira-trigger-fn`).
  - **Confluence:** Content Byline Item (`confluence:contentBylineItem`, `medtrace-confluence-byline`, `resource:icons;medtrace-icon.svg`), Global Compliance Workspace (`confluence:globalPage`, `medtrace-confluence-page`, route `medtrace-compliance`), and automatic `avi:confluence:updated:page` trigger (`confluence-trigger-fn`).
  - **Workflow validator boundary:** Atlassian issue [ECO-624](https://jira.atlassian.com/browse/ECO-624) reports an Automation case but is marked Invalid and does not establish REST/bulk behavior. The checked-in CI workflow calls the release gate on pull requests and pushes to main when its secrets are configured (skipped on forks); the gate also supports manual and published-release triggers.
- **Live Atlassian Ingestion & Drift Detection ([src/ingestion.ts](src/ingestion.ts)):**
  - `syncLiveSuite` (`LiveIngestionService.syncFromAtlassian`) paginates Jira issues (`/rest/api/3/search/jql`, `DEFAULT_SYNC_MAX_ISSUES = 250`, including `issuelinks`, persisting `syncIncomplete: true` and resumable `nextPageToken` / `pendingIssueKeys` KVS cursors at `medtrace:ingestion:cursor:*` via `resumeFromCursor` / **Resume Sync** until completion, keeping the global release gate blocked while truncated). It resolves native Jira Hazard and Verification Test issues via `issuelinks` when present (labeling provenance as `JIRA_ISSUE` vs `APP_MANAGED` fallback and omitting fabricated ISO severity/probability fields), skips full-tenant `/wiki/api/v2/pages` pagination when `spaceId` is unset in Jira-project mode, hashes Confluence storage XML (`sha256Hash`), marks unlabelled tracked issues fail-closed (`safetyClassAssigned: false`), records `lastSyncedAt`, and deduplicates `totalHazards` / `class*Count` by distinct hazard across M:N links.
  - Editing a Confluence Software Requirement Specification (SRS) triggers `avi:confluence:updated:page` (`handleConfluencePageUpdated`), and because Forge partitions `@forge/kvs` per installed product (Jira vs. Confluence), `getComplianceSuite`, `analyzeBlastRadius`, `workflowValidatorHandler`, and `rovoActionHandler` also run `LiveIngestionService.reconcileConfluenceSpecs` on demand—each with optimistic 3-attempt CAS retry (`MAX_CAS_RETRY_ATTEMPTS = 3`)—invalidating drifted Part 11 signatures (enforcing revert non-resurrection) and invalidating linked approvals when a resolved Confluence page returns `HTTP 404` (`CONFLUENCE_PAGE_NOT_FOUND`). Jira issue updates or link changes trigger `avi:jira:updated:issue` / `avi:jira:created:issuelink` / `avi:jira:deleted:issuelink` (`handleJiraIssueUpdated`) to refresh tracked work, hazard, and test items automatically.
  - Cold-start installations return an uninitialized empty `LIVE` suite (`initialized: false`, 0 trace links, failing release gates closed until explicit initialization) without auto-seeding synthetic `DEMO` data. Judges/operators can explicitly click **Create Live Proof Chain** (`createLiveProofScenario`) to create one real Confluence SRS page plus linked native Jira hazard/test/work issues (using the project's resolved `createmeta` issue type); test evidence and Part 11 attestation still require explicit user actions. When opened inside Confluence, the onboarding card explains that Forge partitions storage per product (Jira vs Confluence) and prompts a local **Sync Live Atlassian** to populate Confluence's partition.
- **Sharded Forge KVS & Tamper-Evident Audit Ledger ([src/seeder.ts](src/seeder.ts), [src/audit-log.ts](src/audit-log.ts)):**
  - Persists suite metadata (`medtrace:compliance:suite_meta`, `SHARDED_V2`, bounded by `MAX_KVS_META_BYTES = 128 * 1024`), an `issueKeyIndex` (overflow-sharded into `medtrace:compliance:meta_index:<version>:<chunk>` via `issueKeyIndexShardKeys` when metadata approaches `128 KiB`) for O(1) issue-scoped release-gate lookups (`getActiveComplianceSuite({ issueKeyFilter, projectKey })`), individual trace links (`medtrace:compliance:link:<id>` / `v<version>:` staged chunks), and composite `(hazardKey, specId)` `SignedSpecBaseline` records with optimistic `vlock` versioning, `kvs.transact()` for `<= 25` ops, staged chunking + GC for `> 25` ops, and `commitSuiteMutation` save-before-audit rollback.
  - Records every mutation in a SHA-256 hash-chained ledger (`medtrace:audit:head`, `medtrace:audit:entry:<seq>`) hashed canonically ([src/crypto-utils.ts](src/crypto-utils.ts)) over `seq`, `timestamp`, `actorAccountId`, `action`, `targetKey`, `details`, `prevHash`, and `authMethod`, written with `keyPolicy: 'FAIL_IF_EXISTS'`, paginated via `beforeSeq`, and verified across bounded windows (`fromSeq`, `maxEntries` defaulting to `500` in service / `200` in resolver, `expectedPrevHash`, returning `truncated` + `nextFromSeq`) via `verifyAuditChainBounded` ([static/frontend/src/auditVerify.ts](static/frontend/src/auditVerify.ts)) in [static/frontend/src/components/AuditLogModal.tsx](static/frontend/src/components/AuditLogModal.tsx) and [static/frontend/src/components/FdaExportModal.tsx](static/frontend/src/components/FdaExportModal.tsx).
  - **Honest Platform Scope:** SHA-256 hash chaining + `FAIL_IF_EXISTS` + `HMAC-SHA256-SEAL-V1` (with `MEDTRACE_PART11_PREVIOUS_SECRETS` key-ring rotation) provide **software tamper-evidence** inside the customer's Atlassian tenant. Forge KVS (`@forge/kvs`) is **not** hardware WORM, does **not** use an app-controlled HSM, and does **not** issue third-party X.509/PKI non-repudiation certificates ([SECURITY.md](SECURITY.md), [ADR-005](docs/99-design-decisions/005-hash-chained-audit-log-and-sharded-kvs.md)).
- **RBAC & Part 11-supporting Electronic Attestation ([src/index.ts](src/index.ts), [SECURITY.md](SECURITY.md)):**
  - All 6 read resolvers enforce `assertAuthorizedReader` (including project-scoped filtering via `filterLiveSuiteForCaller` reusing Confluence page read checks from `reconcileConfluenceSpecs`, and `filterAuditEntriesForCaller` on `getAuditLog`), and all 8 mutating resolvers (`seedDemoSuite`, `syncLiveSuite`, `createLiveProofScenario`, `remediateGap`, `recordTestResult`, `signOffPart11`, `bindIssueToHazard`, `createReverificationTask`) enforce `assertAuthorizedOperator` and caller-scoped `filterLiveSuiteForCaller` responses, with `assertOperatorAuthorizedForTarget` applied to target-bearing mutations. Rovo actions enforce `assertRovoUserReadAccess` and `CREATE_ISSUES` + `EDIT_ISSUES`/`ADMINISTER_PROJECTS` checks for `create-reverification-task-action`.
  - Supports Jira issue binding, test evidence logging, linked Jira re-verification task creation (`write:jira-work` under `api.asUser()`), and tamper-evident electronic attestations. The `attestationChecked` field is a session attestation checkbox, not Atlassian password re-authentication; this implementation is not a claim of Part 11 compliance or validated QMS software. Demo gap simulation (`remediateGap`) is restricted to `DEMO` mode.
- **5-Stage Blast Radius & Traceability Evidence Export ([src/compliance-engine.ts](src/compliance-engine.ts), [static/frontend/src/components/FdaExportModal.tsx](static/frontend/src/components/FdaExportModal.tsx)):**
  - `ComplianceEngine.computeBlastRadius` and `computeMultiBlastRadius` run deterministic artifact-node component BFS in [src/compliance-engine.ts](src/compliance-engine.ts) across `HAZARD`, `SPEC`, `WORK`, `TEST`, and `SIGNATURE` stages along `SIGNS`, `MITIGATES`, `IMPLEMENTS`, and `VERIFIES` edges with per-hazard/per-spec drift isolation; `@xyflow/react` renders the interactive UI graph in [static/frontend/src/components/LineageGraph.tsx](static/frontend/src/components/LineageGraph.tsx) alongside [static/frontend/src/components/TraceMatrixTable.tsx](static/frontend/src/components/TraceMatrixTable.tsx) (defaulting workspaces with `>= 25` links to the Matrix view with an `Open Gaps` filter).
  - Exports supporting traceability records as JSON, CWE-1236 formula-safe CSV, or printable report (`#fda-export-printable`).
- **Rovo AI & MCP Bridge ([src/mcp-server.ts](src/mcp-server.ts), [mcp-server/index.mjs](mcp-server/index.mjs)):**
  - In-cloud Rovo Agent (`medtrace-regulatory-auditor`) and Atlassian-hosted Rovo MCP (`medtrace-mcp-server`, `https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99` over OAuth 2.1 when enabled by a site/org admin under Connected apps) exposing `get-hazard-lineage-action`, `verify-iec-compliance-action`, and `create-reverification-task-action`.
  - Standalone local MCP stdio server (`SERVER_VERSION = '1.1.0'`) uses HMAC-SHA256 and replay protection. Its `get-hazard-lineage` webtrigger request returns a matching lineage when a lookup key is provided (omitting `availableKeys` on misses, with human-identifying signer fields `signedBy` / `signedByAccountId` stripped server-side while validity status, timestamps, and seal metadata are preserved), or only a status summary without `traceLinks` when omitted (never dumping the full suite over the shared perimeter secret). The configured MCP client receives that response and may retain it under its own policies.

## Architecture Overview

```text
+------------------------+            +---------------------------------------------------+
| Cursor / Claude / CI   |  HMAC-SHA  | Atlassian Forge Cloud (nodejs22.x, No Ext Fetch)  |
| mcp-server/index.mjs   +----------->+ mcp-webtrigger-fn (src/index.ts, nonce-store.ts)  |
+------------------------+   HTTPS    +-------------------------+-------------------------+
                                                                |
+------------------------+  @forge/bridge                       v
| Custom UI (React 18)   +---------------> 14 Resolvers (assertAuthorizedReader / Operator)
| Table + @xyflow/react  |  invokeResolver                      |
+------------------------+                                      v
                                          +-----------------------------------------------+
+------------------------+  Rovo Actions  | ComplianceEngine / SeederService (vlock KVS)  |
| Jira / Confluence UI   +--------------->+ LiveIngestionService + AuditLogService        |
| Workflow Gate (ECO-624)|                | TeamworkGraphService (Jira REST)              |
+------------------------+                +-----------------------------------------------+
```

## Quick Start & Verification

### 1. Install & Build

```bash
npm install && cd static/frontend && npm install && cd ../..
npm run build:all
```

### 2. Typecheck, Tests, Manifest & Docs Verification

```bash
npm run typecheck
npm test
npm run test:frontend
npm run lint:manifest
npm run docs:check
node --check mcp-server/index.mjs
forge lint --approve MAJOR_VERSION_RULE
```

- **Backend & MCP Tests (`npm test`):** Executes pre-test TypeScript build and `node --test "tests/*.test.*"` across [tests/compliance-engine.test.cjs](tests/compliance-engine.test.cjs), [tests/audit-log.test.cjs](tests/audit-log.test.cjs), [tests/seeder-storage.test.cjs](tests/seeder-storage.test.cjs), [tests/ingestion.test.cjs](tests/ingestion.test.cjs), [tests/nonce-store.test.cjs](tests/nonce-store.test.cjs), [tests/workflow-validator-and-mcp.test.cjs](tests/workflow-validator-and-mcp.test.cjs), [tests/index-rbac-webtrigger.test.cjs](tests/index-rbac-webtrigger.test.cjs), [tests/live-proof-scenario.test.cjs](tests/live-proof-scenario.test.cjs), [tests/mcp-server.test.mjs](tests/mcp-server.test.mjs), and [tests/scripts.test.mjs](tests/scripts.test.mjs).
- **Frontend Build & Tests (`npm run test:frontend`):** [static/frontend/vite.config.ts](static/frontend/vite.config.ts) splits vendor chunks (`vendor-xyflow`, `vendor-react`, `vendor-forge`) to keep built bundle sizes bounded; Vitest (`vitest run`) verifies UI race conditions, bounded audit verification, bridge loading, accessibility, blast-radius rendering, and CSV/export components under [static/frontend/src/__tests__/](static/frontend/src/__tests__/).
- **`forge lint` prerequisites:** requires an authenticated Forge CLI (`forge login`, or `FORGE_EMAIL` / `FORGE_API_TOKEN`). Without credentials it exits with `Error: Not logged in`; `npm run lint:manifest` is the offline substitute and does not replace it. Forge CLI v16 supports Node.js `^22.23.4`, `^24.22.1`, or `>=26.12.1`; other versions print an unsupported-version warning. Plain `forge lint` reports the intentional `write:page:confluence` scope increase as `MAJOR_VERSION_RULE` approval; after reviewing that consent change, `forge lint --approve MAJOR_VERSION_RULE` passes with `No issues found.`
- **Manifest & Docs Checks:** [scripts/validate-manifest.mjs](scripts/validate-manifest.mjs) validates [manifest.yml](manifest.yml) offline against `@forge/manifest` plus compiled handler exports and bundled icons; [scripts/docs-check.mjs](scripts/docs-check.mjs) validates relative links, `#anchor` heading slugs, overview/backlink rules, and source-to-doc coverage.

### 3. Deploy & Rotate Secrets

See [docs/00-how-to/03-deploy-production.md](docs/00-how-to/03-deploy-production.md) for setting encrypted `MEDTRACE_MCP_SECRET` and `MEDTRACE_PART11_SECRET`, deploying to Jira and Confluence, binding `medtrace-safety-validator`, configuring [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/medtrace-release-gate.yml](.github/workflows/medtrace-release-gate.yml), and rotating secrets via [scripts/rotate-mcp-secret.sh](scripts/rotate-mcp-secret.sh).

- **First-run setup:** Fresh installations start uninitialized and fail release or unknown-target Jira workflow transitions closed (`0 hazards synced`). Open **MedTrace IEC 62304** from a Jira project (or an issue view via **View app actions -> MedTrace Regulatory & Safety**) and either click **Create Live Proof Chain** for the real artifact walkthrough, click **Sync Live Atlassian** for manually prepared artifacts, or click **Explore Demo Suite** / **Seed Demo Suite** for evaluation. Binding the live **MedTrace IEC 62304 Safety Gate** workflow validator requires a **Company-managed Jira project** (Create project -> Company-managed); in Team-managed (`next-gen`) projects MedTrace shows an inline notice, and `Test Human Gate` plus the CI release gate still work. See [docs/00-how-to/04-live-judge-proof.md](docs/00-how-to/04-live-judge-proof.md).

## Documentation Map

- **Guides & Runbooks:** [docs/00-how-to/00-overview.md](docs/00-how-to/00-overview.md) (including [Production Deploy](docs/00-how-to/03-deploy-production.md), [Live Judge Proof](docs/00-how-to/04-live-judge-proof.md) & [Docs Sync Runbook](docs/00-how-to/sync-docs-runbook.md))
- **Architecture & Forge Modules:** [docs/01-architecture/00-overview.md](docs/01-architecture/00-overview.md)
- **Compliance Rules, Storage & Audit:** [docs/02-compliance-engine/00-overview.md](docs/02-compliance-engine/00-overview.md)
- **MCP Integration & Live Sync:** [docs/03-mcp-integration/00-overview.md](docs/03-mcp-integration/00-overview.md) & [mcp-server/README.md](mcp-server/README.md)
- **Architecture Decision Records (ADRs):** [docs/99-design-decisions/00-overview.md](docs/99-design-decisions/00-overview.md)
- **Security Policy:** [SECURITY.md](SECURITY.md)

## License

Apache-2.0 — see [package.json](package.json) license metadata.
