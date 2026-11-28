---
name: medtrace-regulatory-auditor
description: Audit IEC 62304 / ISO 14971 traceability in Atlassian via the MedTrace MCP tools. Inspect hazard lineage (hazard, Confluence spec, Jira work item, verification test, signature), verify configured compliance checks and signature drift, and create linked Jira re-verification tasks after drift. Use for traceability audits, hazard lineage lookups, release-gate verification, and drift-driven re-verification.
---

# MedTrace Regulatory Auditor

Assisted regulatory traceability auditing for MedTrace (Atlassian Forge app) over MCP.
The agent reads the live traceability graph, runs the configured IEC 62304 check
engine, and — only when explicitly requested — creates a linked Jira re-verification
task. It never signs approvals and never certifies compliance.

## When to use

- Traceability audits: find missing hazard/spec/work/test/signature links and open gaps before release review.
- Hazard lineage inspection: resolve a hazard, issue, spec, or test key to its full 5-stage trace chain.
- IEC 62304 configured-check verification: check `configuredChecksPassed`, signature drift, and blast radius for a change (Jira issue, PR diff, or component).
- Drift-driven re-verification: after a Confluence requirement edit revokes signatures, create the linked Jira re-verification task and confirm its links.

## Setup

### Option A — hosted Atlassian MCP (recommended)

1. Admin enablement (off by default): a site or org admin enables MedTrace's external
   MCP tools under **Atlassian Administration -> Apps -> Sites -> <site> -> Connected
   apps -> MedTrace**. On dual-product Jira+Confluence installations keep **both**
   product toggles Enabled: production testing (2026-11-26/27) showed that disabling
   the Confluence toggle while Jira stays enabled makes the tools fetch fail
   ("App is not allowed to expose its tools over the external MCP endpoint").
2. Server URL: `https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99`
   (the UUID is the app id from `manifest.yml`).
3. Connect via OAuth 2.1 and pick the site in the consent screen. Clients with native
   remote MCP support connect directly; verified example (Claude Code):
   `claude mcp add --scope user --transport http medtrace https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99`.
   Clients without native support can bridge the same URL through the `mcp-remote`
   adapter. Tools run under the invoking user's own permissions.

**KVS partition trap:** Forge app storage is product-partitioned (Jira vs Confluence).
A session routed through a product whose MedTrace partition was never synced fails
closed (`initialized: false`, empty `availableKeys`, `BLOCKED_BY_SAFETY_GATE`). Fix:
run **Sync Live Atlassian** in the MedTrace UI of the product whose partition the
session reads; prefer the Jira-connected context when the proof chain was created from
Jira. On some dual-product sites Confluence's user consent can loop
(`USER_CONSENT_REQUIRED`), leaving Confluence's partition uninitialized while Jira's
works — this is an Atlassian platform limitation, not a MedTrace failure.

### Option B — local stdio bridge (no OAuth)

Run `node mcp-server/index.mjs` (JSON-RPC 2.0 over stdio, NDJSON). It forwards
HMAC-SHA256-signed requests to the Forge webtrigger and fails closed on startup unless:

- `MEDTRACE_WEBTRIGGER_URL`: `https://` webtrigger URL
  (`forge webtrigger create -f mcp-sync-webtrigger -e production`); no embedded credentials.
- `MEDTRACE_MCP_SECRET`: must match `forge variables set MEDTRACE_MCP_SECRET "<secret>" --encrypt -e production`.
- `MEDTRACE_REQUEST_TIMEOUT_MS` (optional): default `15000`, clamped `1000`..`60000`.
- `MEDTRACE_ALLOW_INSECURE_LOCALHOST=true` (optional): permits `http://` loopback URLs for local development only.

Variables load from the process environment, then `.env` (cwd, then repo root).
Never commit secrets (`.env` is gitignored). The stdio bridge exposes
`medtrace_get_hazard_lineage`, `medtrace_verify_iec_compliance`, and the demo-only
`medtrace_remediate_safety_gap`; it has **no** re-verification-task creation tool.

## Tool catalog (hosted `rovo:mcp` tools)

Client-visible tool names are the manifest action keys below. All inputs are optional
strings unless noted.

### `get-hazard-lineage-action` (read)

Inputs: `hazardKey`, `issueKey` (the latter also accepts hazard or test keys, e.g.
`MED-42`, `HAZ-101`, `TEST-88`). Omit both for a project summary.

- Key provided, match: `found: true` with `datasetMode` (`DEMO`|`LIVE`), `initialized`,
  `traceLink`, `regulatoryStatus`, `riskClass`, `safetyRequirement`, `testStatus`,
  `part11Valid`, the full `hazard`, `spec`, `work`, `test`, `signature` records,
  `complianceState`, and `violations[]`.
- Key provided, miss: `found: false`, `queriedKey`, `message`, and `availableKeys[]`
  (`hazardKey`, `workKey`, `specId`, `testKey`) to retry with.
- No key: summary only (`projectName`, `totalHazards`, `verifiedPercentage`,
  `releaseBlocked`, `blockingReasons`, `traceLinks[]`).

Matching is case-insensitive across 9 canonical identifiers: `hazard.key`, `hazard.id`,
`work.key`, `work.id`, `test.testKey`, `test.id`, `spec.id`, `spec.pageId`, `signature.id`.

Uninitialized-partition responses additionally carry `nextSteps[]` and `partitionHint`
(additive, fail-closed); initialized suites omit both fields.

### `verify-iec-compliance-action` (read / release gate)

Inputs: `issueKey`, `prDiff`, `componentName`. Explicit keys plus word-boundary tokens
select the affected chain; a multi-trigger BFS computes the blast radius.

Returns `standards[]`, `datasetMode`, `initialized`, `configuredChecksPassed`,
`verifiedCoveragePercentage`, `classCSummary` (`totalClassC`, `status`:
`BLOCKED_BY_SAFETY_GATE` | `CONFIGURED_CHECKS_PASSED`), `signatureDriftDetected`,
`touchesSafetyCriticalCode`, `affectedHazards[]`, `activeViolations[]`,
`remediationGuidance[]`, and optional `graphBlastRadius` (`trigger`, `severity`,
`traversalPath`, `blockedWorkItems[]`, `invalidatedTests[]`, `executionTimeMs`).

- Uninitialized suite: `initialized: false`, `configuredChecksPassed: false`,
  `classCSummary.status: 'BLOCKED_BY_SAFETY_GATE'`,
  `activeViolations: ['MedTrace compliance suite is uninitialized; run Live Sync before verifying release readiness.']`,
  `remediationGuidance: ['Run Sync Live Atlassian in the MedTrace UI before verifying IEC 62304 compliance.']`,
  plus additive `nextSteps[]` (sync from Jira → enable external MCP exposure for the Jira
  product → re-invoke) and `partitionHint` (Jira vs Confluence KVS partitions on
  dual-installed sites; fail-closed empty means nothing was simulated).
  This is the partition-trap signature: follow `nextSteps`, do not retry blindly.
- `configuredChecksPassed` reflects configured traceability checks only, not regulatory approval.

### `create-reverification-task-action` (write)

Inputs: `hazardKey`, `issueKey`, `summary` (custom task title), `reason` (drift/gap
explanation). At least one of `hazardKey`/`issueKey` is required — the backend rejects
with `Bad Request: hazardKey or issueKey is required to create a re-verification task.`
The invoking user needs Jira `CREATE_ISSUES` plus `EDIT_ISSUES` or project
administration permission; the task is created under the caller's own permissions.

Returns `success`, `createdIssueKey`, `linkedIssueKeys[]`, `projectKey`, `hazardKey`,
`message`, plus honest partial-failure fields: `partialSuccess`, `fullyLinked`,
`linksVerified`, `failedLinkKeys[]` and `linkErrors` when native issue-link creation
failed, `missingLinkKeys[]` when links are missing or unverified, and `alreadyExisted`
when an open re-verification task was reused.

## Recommended audit workflow

1. **Read:** call `get-hazard-lineage-action` (with the issue/hazard key, or without
   for the project summary). Check `initialized` and `datasetMode` first; if
   uninitialized, resolve the partition/sync setup above before continuing.
2. **Verify:** call `verify-iec-compliance-action` with the change context (`issueKey`,
   optional `prDiff`/`componentName`). Report `configuredChecksPassed`,
   `signatureDriftDetected`, `affectedHazards`, `activeViolations`, and
   `graphBlastRadius` verbatim; do not paraphrase violations.
3. **Create re-verification task (only on explicit user request):** call
   `create-reverification-task-action` with the affected `hazardKey` or `issueKey`, a
   factual `summary`, and a `reason` quoting the triggering change (e.g. "Confluence
   requirement changed from 5.0 to 5.5 mL/hr").
4. **Confirm links:** treat the result as incomplete while `failedLinkKeys`,
   `missingLinkKeys`, or `linkErrors` are present. Report the partial-failure fields,
   point the user at Jira issue-link permissions or manual linking, and open the
   created Jira issue to confirm its native links before calling the task actionable.

## Honest boundaries

- MedTrace is assisted tooling, not QMS certification. Never claim 21 CFR Part 11
  compliance for the team or product; MedTrace records tamper-evident electronic
  attestations in Forge KVS, which is not hardware WORM or HSM storage.
- Electronic sign-off happens only in the MedTrace UI ("Sign Off Spec (Attestation)"),
  never in Confluence and never through the agent.
- Base findings strictly on tool output; independent quality review is still required.
