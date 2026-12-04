# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in MedTrace, **do not open a public GitHub issue**.

- **Security Contact:** farhantanvir277@gmail.com
- **Private Advisory Channel:** https://github.com/armageden/MedTrace/security/advisories/new
- **PGP / Encryption Key (Optional):** None (use GitHub Private Vulnerability Reporting above)

Please include:
1. Affected component (`manifest.yml`, Forge backend resolver, webtrigger, or product trigger in [src/index.ts](src/index.ts), Custom UI under `static/frontend/`, or local MCP stdio server [mcp-server/index.mjs](mcp-server/index.mjs)).
2. Reproduction steps or proof-of-concept request (redact all real secrets, tokens, and tenant IDs).
3. Potential impact on tenant isolation, authentication, RBAC, or audit-chain integrity.

---

## Supported Versions

| Component | Status | Notes |
|---|---|---|
| Forge App (`main` / latest deployed version) | Supported | Deployed via Atlassian Forge `nodejs22.x` runtime |
| Local Stdio MCP Server ([mcp-server/index.mjs](mcp-server/index.mjs)) | Supported | Requires `MEDTRACE_MCP_SECRET` and `https://` `MEDTRACE_WEBTRIGGER_URL` (`MEDTRACE_ALLOW_INSECURE_LOCALHOST=true` permits loopback `http://` for local dev/testing only) |

---

## Security Architecture and Boundaries

- **No External Backend-Fetch Permission:** [manifest.yml](manifest.yml) omits `permissions.external.fetch.backend`, so the Forge backend cannot initiate those external fetches. This is not a zero-data-egress guarantee: authenticated webtrigger responses return a status summary, matching lineage, verification result, or gate result to the configured MCP/CI caller. That client may retain the response under its own policies.
- **Tenant-Confined Persistence (`@forge/kvs`):** Compliance suites (`SHARDED_V2` with `vlock` optimistic locking, `kvs.transact()` up to 25 operations, versioned chunked staging above 25 operations, and save-before-audit compensating rollback), Confluence specification SHA-256 digests (`SignedSpecBaseline`), replay nonces, and the monotonic SHA-256 hash-chained audit ledger (`prevHash` → `entryHash` in [src/audit-log.ts](src/audit-log.ts) using `keyPolicy: 'FAIL_IF_EXISTS'`) are stored exclusively inside the customer's Atlassian Cloud tenant. Cold-start empty KVS returns a read-only uninitialized `LIVE` suite (`initialized: false`, `totalHazards: 0`, `releaseBlocked: true`) with zero automatic KVS writes or synthetic demo seeding.
- **Resolver RBAC and Confused-Deputy Protection ([src/index.ts](src/index.ts)):**
  - Every Custom UI resolver enforces authenticated Atlassian session checks (`accountId`), Jira identity/permission validation (`/rest/api/3/myself` and project/issue-scoped `/rest/api/3/mypermissions`), and Confluence identity/permission validation (`/wiki/rest/api/user/current`, `/wiki/api/v2/pages/{id}/operations`, `/wiki/api/v2/spaces/{id}/operations`, and `/wiki/api/v2/spaces?type=global&limit=25`).
  - `assertAuthorizedReader` gates all 6 read resolvers (`getComplianceSuite`, `queryGraphContext`, `simulateTransition`, `analyzeBlastRadius`, `getAuditLog`, `verifyAuditChain`), with `filterLiveSuiteForCaller` and `filterAuditEntriesForCaller` isolating `LIVE` suites and `getAuditLog` / export payloads per Jira project.
  - `assertAuthorizedOperator` gates all 8 mutating resolvers (`seedDemoSuite`, `syncLiveSuite`, `createLiveProofScenario`, `remediateGap`, `recordTestResult`, `signOffPart11`, `bindIssueToHazard`, `createReverificationTask`), rejecting Confluence read-only viewers, blocking cross-project overrides, enforcing `filterLiveSuiteForCaller` on mutation responses, and verifying `CREATE_ISSUES` under `api.asUser()` for `createReverificationTask` and `CREATE_ISSUES` + `LINK_ISSUES` for `createLiveProofScenario`. `createLiveProofScenario` also requires the user to have Confluence page-creation capability in the selected/resolved space before its explicit proof page write can succeed; partial real artifacts are disclosed and never auto-deleted.
  - Interactive Jira and Confluence calls execute under `api.asUser()` (`callerMode: 'USER'`). Rovo handlers (`rovoActionHandler` in [src/mcp-server.ts](src/mcp-server.ts)) enforce an explicit action allowlist, fail closed on missing or empty `accountId` in Forge runtime, verify target-scoped Jira/Confluence user read access (`assertRovoUserReadAccess`), and filter `LIVE` suites to caller-authorized projects (`scopeSuiteForRovoCaller`). Overwriting an initialized `LIVE` suite via `seedDemoSuite` additionally requires server-verified Jira site administrator (`ADMINISTER`) permission and writes a pre-overwrite recovery backup (`LIVE_BACKUP_KEY`).
- **Authenticated Inbound Webtrigger (`mcp-sync-webtrigger` / `mcpWebtriggerHandler`):**
  - Fails closed (`500`) if `MEDTRACE_MCP_SECRET` is unset or empty in the Forge environment.
  - Accepts only `GET` and `POST` (`405` with `Allow: GET, POST` for unsupported methods before consuming nonces).
  - Requires `x-medtrace-timestamp` (Unix epoch milliseconds), `x-medtrace-nonce` (or `x-medtrace-event-id`, 1–256 chars), and `x-medtrace-signature: sha256=<hex>` over `${timestamp}.${nonce}.${rawBody}`, verified with `crypto.timingSafeEqual`. Authentication is HMAC-only: no `x-medtrace-key` (or any shared-secret header) is read or accepted, so a leaked perimeter secret cannot be replayed without also forging a valid HMAC signature.
  - Enforces an asymmetric timestamp window of `[-300_000, +30_000]` ms (`MAX_TIMESTAMP_AGE_MS = 300_000` past age, `MAX_FUTURE_SKEW_MS = 30_000` future skew in [src/nonce-store.ts](src/nonce-store.ts)) and atomic single-use nonce claiming (`kvsNonceStore.claimDetailed` via `keyPolicy: 'FAIL_IF_EXISTS'` on `nonce:${sha256Hex(key)}` with `NONCE_TTL_MS = 390_000`, rounded to 7 minutes / 420 seconds in Forge KVS; replays return `409`).
  - Rejects `POST` `seed` and `remediate` actions with `403` when active `datasetMode` is `'LIVE'`; `verify-release-gate` rejects `DEMO` suites unconditionally (`403`) and defaults `requireLiveMode` to `true` (`403` unless an initialized `LIVE` suite passes release checks, unless a non-production caller explicitly passes `requireLiveMode: false`).
  - `MEDTRACE_MCP_SECRET` is a shared perimeter secret, not per-action authorization. Empty-key `get-hazard-lineage` requests return only a status summary without `traceLinks` (matching lineage requires a lookup key). Do not distribute a production secret to judges or untrusted clients, and provision separate secrets for CI release gates vs. any local MCP demonstration environment.
  - [mcp-server/index.mjs](mcp-server/index.mjs) fails closed on startup if `MEDTRACE_MCP_SECRET` or `MEDTRACE_WEBTRIGGER_URL` is missing or invalid, enforces `https://` without embedded credentials (loopback `http://` permitted only if `MEDTRACE_ALLOW_INSECURE_LOCALHOST=true`), and applies a `15000` ms default timeout (`MEDTRACE_REQUEST_TIMEOUT_MS`, clamped `1000..60000`).
- **Evidence URL and Export Hardening:** `validateHttpsUrl` in [src/crypto-utils.ts](src/crypto-utils.ts) enforces `https://` without embedded credentials on `evidenceUrl`, and `escapeCsvCell` in [static/frontend/src/components/FdaExportModal.tsx](static/frontend/src/components/FdaExportModal.tsx) neutralizes spreadsheet formula injection (`CWE-1236`).
- **Non-PHI Intended Use:** MedTrace is intended for engineering metadata. It does not detect or redact PHI in ingested Jira/Confluence fields, test notes, evidence URLs, or MCP inputs. Do not submit PHI; the intended-use statement is not a technical DLP guarantee or HIPAA/BAA determination.

---

## Honest Forge Platform and Part 11 Boundaries

- **No Hardware WORM, HSM, or X.509/PKI Certificates:** `@forge/kvs` provides tenant-scoped storage with `FAIL_IF_EXISTS` conditional write guards and SHA-256 audit hash-chaining (`tamper-evident`). Forge KVS is **not** hardware Write-Once-Read-Many (WORM) storage, provides **no** Hardware Security Module (HSM), and does **not** issue X.509/PKI digital certificates. A Forge app administrator/deployer with Forge CLI or environment access can redeploy app code, update environment variables, or trigger tenant KVS removal upon app uninstallation. Because the audit ledger uses an unkeyed SHA-256 chain without an external anchor, total ledger erasure (`lastSeq === 0`, where `verifyAuditChain` returns `valid: true` with `0` entries so brand-new uninitialized tenants do not alarm) or tail truncation with head rewind cannot be distinguished from an empty or shorter ledger.
- **Electronic Attestation Controls (`signOffPart11`):** These are tamper-evident software controls, not a claim of 21 CFR Part 11 conformance. Forge does not expose an IdP password re-authentication API, and `attestationChecked: true` is a session attestation checkbox, not proof of a second authentication component. Customers remain responsible for independent regulatory assessment and computer software validation. The implementation combines:
  1. Authoritative Atlassian session identity (`UserIdentityResolver` in [src/seeder.ts](src/seeder.ts), binding `signedBy`, `signedByAccountId`, and server-derived `role` while ignoring client-supplied signer fields),
  2. Explicit runtime attestation (`attestationConfirmed: true`, `attestationChecked: true` session attestation checkbox — a signer declaration within the active session, not §11.200 two-component re-authentication — exact `PART11_ATTESTATION_PHRASE = 'I CERTIFY THIS ELECTRONIC SIGNATURE'`, and `meaning` of at least 5 characters),
  3. Server-side `HMAC-SHA256-SEAL-V1` record sealing (`ComplianceEngine.computePart11Seal` / `verifyPart11Seal` in [src/compliance-engine.ts](src/compliance-engine.ts)) requiring `MEDTRACE_PART11_SECRET` (plus comma-separated `MEDTRACE_PART11_PREVIOUS_SECRETS` key-ring verification via `resolvePart11VerificationSecrets`), and
  4. Monotonic SHA-256 hash-chained audit logging ([src/audit-log.ts](src/audit-log.ts)) plus Confluence drift/revert non-resurrection (`invalidatedAt` persists if a modified page is reverted until freshly re-signed).
  Customers remain responsible for Computer Software Validation (CSV), organizational SOPs, Atlassian SSO/MFA enforcement, and external archival of FDA dossier exports. If a corrupt audit-ledger entry is detected, per-position behavior and the manual operator recovery path are documented in [docs/00-how-to/05-audit-corruption-recovery.md](docs/00-how-to/05-audit-corruption-recovery.md); no in-app recovery resolver exists.
- **Jira Workflow Validator Boundary:** Atlassian issue [`ECO-624`](https://jira.atlassian.com/browse/ECO-624) reports an Automation case but is marked Invalid and does not establish direct REST API behavior. The checked-in CI workflow calls the release gate on pull requests and pushes to main when its secrets are configured (skipped on forks); the gate also supports manual dispatch and published releases. Validate any deployment-specific workflow behavior before relying on it. The validator gates transitions to `Done` for matched work, hazard, test, **and** `reverificationTaskKey` issues (via `ComplianceEngine.linkMatchesIssueKey`), blocking while the parent chain has an invalidated Confluence spec hash, missing/non-`PASSED` test evidence, an invalid/revoked Part 11 signature, or an unclassified hazard, and allowing closure of a `medtrace-reverification` task once the parent chain is re-verified (without requiring `work.status` to already be `Done`).

---

## Secret Handling and Rotation

- Never commit `.env`, `.env.*`, `.forge-env`, API tokens, `MEDTRACE_MCP_SECRET`, or `MEDTRACE_PART11_SECRET` values to source control. Use [.env.example](.env.example) strictly as a placeholder template.
- **Rotating `MEDTRACE_MCP_SECRET`:** Run [scripts/rotate-mcp-secret.sh](scripts/rotate-mcp-secret.sh) to resolve the target webtrigger URL(s) first, generate a new 256-bit secret, set `MEDTRACE_MCP_SECRET` (`--encrypt`) across Forge environments (`production`, `development`), redeploy so Forge snapshots the updated variable, update local `.env` (`chmod 600`), and verify `401` rejection on the old secret alongside `200`/`409` live checks. Update any local Cursor, Claude Desktop, or CI `MEDTRACE_MCP_SECRET` configurations afterward.
- **Provisioning and Rotating `MEDTRACE_PART11_SECRET`:** Set an independent 256-bit secret via `forge variables set MEDTRACE_PART11_SECRET "<new-secret>" --encrypt -e production`. For zero-downtime key rotation, append the retiring key(s) to comma-separated `MEDTRACE_PART11_PREVIOUS_SECRETS` (`forge variables set MEDTRACE_PART11_PREVIOUS_SECRETS "<old-secret-1>,<old-secret-2>" --encrypt -e production`) before updating `MEDTRACE_PART11_SECRET` and running `forge deploy -e production`. New `signOffPart11` operations seal with the primary `MEDTRACE_PART11_SECRET` and record `sealKeyId` (`'env:MEDTRACE_PART11_SECRET'`), while historical `HMAC-SHA256-SEAL-V1` records sealed under retired keys remain verifiable via `resolvePart11VerificationSecrets`. Prior to retiring keys completely from `MEDTRACE_PART11_PREVIOUS_SECRETS`, export and archive FDA dossiers and re-sign any specs whose retired secrets are being decommissioned.
- **Rewriting Git History After Secret Exposure (`git filter-repo`):** If a pre-rotation `MEDTRACE_MCP_SECRET`, `MEDTRACE_PART11_SECRET`, or private webtrigger URL ever touched committed repository history:
  1. Immediately rotate the exposed secret in all Forge environments (`production`, `staging`, `development`) and run `forge deploy` first so the leaked secret is rejected at runtime (`401`).
  2. Install `git-filter-repo` and rewrite repository history (`git filter-repo --replace-text expressions.txt` to redact exposed secret literals across all commits, or `git filter-repo --invert-paths --path <exposed-file>`).
  3. Force-push rewritten branches and tags (`git push --force --all` and `git push --force --tags`), instruct collaborators to re-clone fresh copies, and contact your Git hosting provider to purge cached commit/PR refs.
- **Historical Secret Remediation (medtrace-sec-2026):** Early commits (`35c26b0` through `e77353f`, 2026-11-07) shipped a hardcoded `MEDTRACE_MCP_SECRET` fallback value (`medtrace-sec-2026`) plus a non-timing-safe bearer comparison of an `x-medtrace-key` header against it. Both were removed in `7f41e2b` (fail-closed secret guard; HMAC-only authentication that reads no bearer secret header, as described above), but the literal value remains recoverable in the repository's reachable Git history (11 code-bearing commits through `a690101` on 2026-11-13, plus the 2026-11-29 documentation commit that added this record). A live read-only probe on 2026-11-29 returned HTTP 401 from the production webtrigger (invalid signature): the historical value is not the active secret, and HMAC-only auth with fail-closed configuration has held since `7f41e2b`. Residual risk: the value stays readable in public repository history, so any cloner learns a former (now-rejected) shared secret and the historical request format — no current access, but reconstructive material for past-traffic analysis. Optional remediation is destructive and requires a repository-owner decision: follow the `git filter-repo` rewrite-and-force-push procedure above (rotation-first is already done and 401-verified); this repository has intentionally not rewritten history.

---

## Related Documentation and Pre-Listing Gate

- Privacy Policy: [marketplace/PRIVACY_POLICY.md](marketplace/PRIVACY_POLICY.md)
- Terms of Service and EULA: [marketplace/TERMS_OF_SERVICE.md](marketplace/TERMS_OF_SERVICE.md)
- Customer Support and SLA Policy: [marketplace/SUPPORT.md](marketplace/SUPPORT.md)
- Production Deployment Runbook: [docs/00-how-to/03-deploy-production.md](docs/00-how-to/03-deploy-production.md)
- MCP Webtrigger Contract: [docs/03-mcp-integration/live-sync.md](docs/03-mcp-integration/live-sync.md)
- Pre-Marketplace Gate: All vendor/legal configuration placeholders in this file and under `marketplace/` must be populated before Atlassian Marketplace submission and verified with `node scripts/docs-check.mjs --strict-listing` (exit `0`).
