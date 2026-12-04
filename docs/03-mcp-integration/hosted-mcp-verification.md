[<- MCP Integration Overview](./00-overview.md)

# Hosted Atlassian MCP Verification Runbook

Use this runbook when proving the **Best app with Atlassian MCP** path or validating a deployment for another agent. It distinguishes real hosted `rovo:mcp` evidence from local test evidence.

## Hosted MCP quickstart (read + write)

Shortest judge path for one read and one write tool invocation. This complements, not replaces, the full procedure in section 3 and the evidence checklist in section 4; the response fields quoted below are the shipped contract in [src/mcp-server.ts](../../src/mcp-server.ts).

1. **Enable external MCP exposure (off by default):** a site or org admin turns on MedTrace's tools under **Atlassian Administration -> Apps -> Sites -> <site> -> Connected apps -> MedTrace**. On dual-product Jira+Confluence sites keep **both** product toggles Enabled — production evidence (2026-11-26/27, section below) showed that disabling `?product=confluence` while `?product=jira` stays Enabled makes the tools fetch fail with `App is not allowed to expose its tools over the external MCP endpoint`.
2. **Connect the client** to the hosted server URL above and complete the OAuth 2.1 consent flow (a client with native remote-MCP support or the `mcp-remote` adapter; verified Claude Code example in the v7.5.0 evidence below). Ensure **Sync Live Atlassian** has already been run in the product whose partition the session will read.
3. **Read (verify):** invoke `verify-iec-compliance-action` with the drifted live-proof issue key. Expect `initialized`, `datasetMode`, `configuredChecksPassed`, `signatureDriftDetected`, `affectedHazards`, `activeViolations`, and `graphBlastRadius` returned verbatim; capture the response showing drift or a configured-check failure.
4. **Read (lineage):** invoke `get-hazard-lineage-action` with the same key and capture the connected hazard/spec/work/test/signature chain (or omit the key for the project summary).
5. **Write (create re-verification task):** invoke `create-reverification-task-action` with the affected `hazardKey` or `issueKey` and a reason such as `Confluence requirement changed from 5.0 to 5.5 mL/hr`. It succeeds only when the invoking user holds Jira `CREATE_ISSUES` plus `EDIT_ISSUES` or project administration permission, and the task is created under that user's identity.
6. **Expect honest partial failure:** if native issue-link creation fails after the task is created, the response reports it instead of claiming success — inspect `partialSuccess`, `failedLinkKeys`, `missingLinkKeys`, `linkErrors`, and `fullyLinked` / `linksVerified`, then fix the Jira issue-link permission or link manually. Treat the task as fully linked only when `linkedIssueKeys` matches the expected chain and no partial-failure fields remain.
7. **Partition trap note:** Forge KVS is product-partitioned (Jira vs Confluence). If a read tool returns `initialized: false` with additive `nextSteps[]`/`partitionHint` guidance (plus the `Run Sync Live Atlassian in the MedTrace UI` remediation text), the session hit an unsynced partition: follow `nextSteps` — run **Sync Live Atlassian** in that product's MedTrace UI and prefer the Jira-connected context when the proof chain was created from Jira. On consent-looping dual-product sites Confluence's partition can remain uninitialized while Jira's partition and **Ask Rovo (`MedTrace Auditor`)** work normally.

Agents driving these tools can follow the bundled third-party agent skill at [mcp-server/skills/medtrace-regulatory-auditor/SKILL.md](../../mcp-server/skills/medtrace-regulatory-auditor/SKILL.md).

## 1. Evidence hierarchy

| Evidence | What it proves | What it does not prove |
|---|---|---|
| `rovo:mcp` in [manifest.yml](../../manifest.yml) | The hosted MCP module and three tool backing actions are declared. | That an external client completed OAuth or invoked tools. |
| Backend tests in [tests/workflow-validator-and-mcp.test.cjs](../../tests/workflow-validator-and-mcp.test.cjs) | `rovoActionHandler` and the backing service enforce inputs, permissions, lineage, verification, and re-verification behavior. | Atlassian's hosted MCP transport. |
| Local stdio bridge tests in [tests/mcp-server.test.mjs](../../tests/mcp-server.test.mjs) | The optional HMAC webtrigger MCP bridge speaks JSON-RPC/MCP correctly. | Anything about hosted `rovo:mcp`. |
| A real external MCP client session | OAuth consent, hosted tool discovery, invocation, user permission enforcement, and visible Jira/Confluence effects. | Nothing less; this is the required judge-grade proof. |

Do not claim hosted Atlassian MCP was externally verified unless the fourth row was actually performed and captured.

## 2. Prerequisites

1. Deploy the current production manifest and upgrade both Jira and Confluence installations.
2. Initialize live data in the product partition that the MCP session will use. Forge KVS is product-partitioned; if the proof chain was created from Jira, run MedTrace in Jira and prefer the Jira-connected MCP context. If demonstrating from Confluence, open the Confluence workspace and run **Sync Live Atlassian** there first.
3. A site or org admin must enable MedTrace's external MCP tools under **Atlassian Administration -> Apps -> Sites -> <site> -> Connected apps -> MedTrace**. Exposure is off by default.
4. Use a test user who can read the relevant Jira project and Confluence page. For `create-reverification-task-action`, the same user needs Jira `CREATE_ISSUES` plus `EDIT_ISSUES` or project administration permission.
5. Use an MCP client that supports remote OAuth 2.1 servers. The exact connection UI is client-specific; do not invent client output in documentation or Devpost.
6. **Hosted `rovo:mcp` prerequisites (be honest with judges):** the hosted path requires a **Rovo-enabled site** plus trusted-client enablement — the org admin must enable the client under **Atlassian Administration -> Connectors -> Atlassian MCP server** (domains under **Your domains**, or the checked **Allow Atlassian supported domains** default) and grant toolset permissions (Read/Write/Search are allowed by default; Delete/Manage are not). Authorization uses the **RFC 9728 OAuth 2.1 flow with PKCE and dynamic client registration against `https://auth.atlassian.com`** (the `WWW-Authenticate` protected-resource metadata on the hosted server URL drives it) — **not** the legacy mcp.atlassian.com/v1 proxy. If the admin has no domain added and the signed-in account is not associated with a supported site, the consent screen's site picker comes back empty ("Your account isn't associated with a supported site") and the flow fails closed. Hosted `rovo:mcp` remains the primary MCP path; the local stdio bridge is a fallback, not a replacement.

Hosted server URL:

```text
https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99
```

The UUID is the app id suffix from [manifest.yml](../../manifest.yml).

## 3. External verification procedure

1. Connect the external MCP client to the hosted URL and complete the Atlassian OAuth consent flow as the test user.
2. List tools. Capture the client-visible names for the three logical MedTrace tools backed by:
   - `get-hazard-lineage-action`
   - `verify-iec-compliance-action`
   - `create-reverification-task-action`
3. Invoke the compliance verification tool with the live proof implementation key (for example, the `workIssueKey` created by [../00-how-to/04-live-judge-proof.md](../00-how-to/04-live-judge-proof.md)). Capture the tool response showing drift or configured-check failure after the `5.0 -> 5.5 mL/hr` edit.
4. Invoke the lineage tool with the same implementation or hazard key. Capture the connected hazard/spec/work/test/signature lineage.
5. Invoke the re-verification creation tool with the affected hazard or work key and a reason such as `Confluence requirement changed from 5.0 to 5.5 mL/hr`.
6. Open the created Jira issue natively and capture:
   - issue key and summary;
   - links to the affected hazard/work/test issues when available;
   - reporter/permission behavior consistent with the invoking user;
   - the MedTrace audit entry or UI state after the next trigger/sync refresh.
7. Repeat a read-only invocation as a user without project access if a negative permission proof is needed. It must fail closed rather than leaking restricted traceability data.

## 4. Minimum judge evidence checklist

Capture these artifacts in one continuous sequence:

- OAuth/connection success in the external MCP client.
- Tool list containing the MedTrace tools.
- Verification response for the drifted live proof issue.
- Lineage response for the same chain.
- Re-verification tool response containing the created or reused Jira key.
- The created Jira issue and its native links in Jira.
- MedTrace blast radius or audit evidence tying the task to the drifted chain.

Screenshots of the local stdio MCP bridge, source code, or the manifest are supporting evidence only; they are not substitutes for this sequence.

## 5. Troubleshooting

| Symptom | Likely cause | Resolution |
|---|---|---|
| MedTrace tools absent from the client | External MCP exposure disabled, wrong site/product installation, or stale deployment | Enable Connected apps access, upgrade both product installations, redeploy, and reconnect OAuth. |
| Read tools return an uninitialized or empty suite | MCP is reading the other Forge product KVS partition | Run **Sync Live Atlassian** in the product context being exposed through MCP, then retry. |
| Lineage misses a Confluence change | The partition has not reconciled yet | Invoke a read/gate path again after opening MedTrace or running sync; `reconcileConfluenceSpecs` runs on read/gate paths. |
| Re-verification creation is forbidden | Invoking user lacks Jira create/edit permission or cannot access the target artifact | Grant project permission or use the correct evaluation user. |
| Links are partially missing | Native issue-link creation can fail independently after task creation | The backend response reports partial success honestly; inspect `failedLinkKeys` / `missingLinkKeys` and Jira issue-link permission. |

## 6. Future `app.rovo` manifest metadata compatibility

Atlassian made `app.rovo` metadata (`tag`, `description`, and `keywords`) mandatory for apps declaring `rovo:skill` or `rovo:mcp` modules on Nov 27 2026 (enforced Jan 5 2027), so [manifest.yml](../../manifest.yml) now declares it. Verified constraints via `forge lint` v16 and the manifest reference: `tag` must match `^[a-z0-9]+(-[a-z0-9]+)*$` (lowercase kebab-case) and must not exceed 8 characters (`medtrace`), `description` must not exceed 100 characters, and the combined length of all `keywords` must not exceed 50 characters. No released `@forge/manifest` schema accepts the field yet (`13.9.1` and `13.9.2-next.1` reject it as an unknown property; `@forge/cli@16.0.0` pins `13.9.1`), so [scripts/validate-manifest.mjs](../../scripts/validate-manifest.mjs) patches the exported JSON schema in memory to validate `app.rovo` offline against those constraints while all other validations run unchanged.

When upgrading Forge CLI or `@forge/manifest`, future agents must:

1. check the current Atlassian `rovo:mcp` / Rovo manifest documentation;
2. test a small manifest change locally with `npm run lint:manifest`;
3. remove the in-memory `app.rovo` schema shim from `scripts/validate-manifest.mjs` once the installed `@forge/manifest` accepts the field natively;
4. run `forge lint` before deployment;
5. update this section and [../01-architecture/forge-modules.md](../01-architecture/forge-modules.md) with the verified schema behavior.

Never force invalid manifest syntax merely to satisfy future documentation.

## Verified production evidence (2026-11-25, v7.0.0)

Autonomous production probes against the live v7.0.0 deployment confirmed:

- Hosted MCP endpoint `https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99` returns correct `401` with RFC 9728 `WWW-Authenticate` protected-resource metadata; OAuth registration, authorization, and token endpoints live; dynamic client registration succeeds.
- HMAC webtrigger `verify-release-gate` returns live gate decisions (HTTP 403 blocked with real violation detail).
- Workflow validator blocked a real REST-initiated `MEDTRACE-2` → Done transition: Class C test coverage gap.
- Confluence page edit (SRS-201, v4→v5, 5.5→5.6 mL/hr) automatically revoked signature `sig-srs-3964930` within seconds (`AUTOMATIC REVOCATION` invalidation reason, hash drift `41e2589b...` → `c56a3eee...`), flipped hazard to `ACTION_REQUIRED`, dropped suite to `verifiedPercentage: 0` with `releaseBlocked: true`.
- Workflow validator **blocked** `MEDTRACE-2` into the release status `10002` (5 occurrences) at the same target as the row below.
- A `MEDTRACE-6` transition was also **approved** into the same target status `10002` at `2026-11-25T19:27:51Z`, but this is **not** proof of the compliant path: a signed `get-hazard-lineage` probe reports `found: false` for `MEDTRACE-6`, i.e. it is an **untracked, non-safety-tagged** issue, so the approval exercised the fail-open untracked-issue path. The compliant positive path — a **tracked** chain member transitioning to `Done` with a valid signed baseline — remains **unproven** and must be demonstrated with a `get-hazard-lineage`-visible issue key.
- Live Teamwork Graph spec-owner lookup returned `status=OK` with `1 owner(s)` for Confluence pages `3964930` and `3964950` (`fetchSpecOwnersFromTeamworkGraph`; this opt-in enrichment has since been removed entirely as dead code after `read:graph:*` scopes were dropped — see ADR-003).
- Live Rovo/MCP `verify-iec-compliance-action` executed against `MEDTRACE-2` on an initialized `LIVE` suite and correctly reported `signatureDriftDetected: true` with `configuredChecksPassed: false`.

Remaining manual steps (each requires an interactive Atlassian browser session, not this runbook's signed probes):

1. Re-prove the compliant positive path with a `get-hazard-lineage`-visible tracked issue: record `PASSED` evidence, sign off, transition to `Done` in the real Jira UI, then capture the same key's lineage as `VERIFIED`.
2. Re-establish a signed compliant baseline: the production suite is currently fully drifted (`verifiedPercentage: 0`, `releaseBlocked: true`), so no compliant demo path exists until a chain member is re-signed.
3. Complete the browser OAuth consent flow with an external MCP client.

## Verified production evidence (2026-11-26/27, v7.5.0)

Live verification against production (`7.4.0` and `7.5.0` after resolving the `reverificationTaskKey`, deleted-Confluence `404`, dynamic `createmeta`, post-append audit head, focus-reconcile, and `DEMO`-to-`LIVE` fixes):

- **Production deployment & HMAC webtrigger (`2026-11-26T20:05:54Z` UTC):** `forge deploy -e production --non-interactive --approve MAJOR_VERSION_RULE` deployed `7.5.0` across all 4 installations (`one-atlas-feur.atlassian.net` and `farhantanvir277.atlassian.net` for Jira & Confluence, all `Up-to-date`), and `SKIP_ROTATE=1 FORGE_SITE=farhantanvir277.atlassian.net bash scripts/rotate-mcp-secret.sh` passed (`401` invalid sig, `200` GET, `200`/`409`/`409`/`200` replay defense, `400` unknown action, `403` `verify-release-gate` on global drifted suite).
- **Compliant tracked baseline & re-verification closeout (`one-atlas-feur.atlassian.net`, `MEDTRACE`):**
  - `MEDTRACE-4` (`HAZ-MEDTRACE-4`, `SRS-204 Display Auto-Dim`, `TEST-MEDTRACE-4` `PASSED`, valid Part 11 signature) reached **`VERIFIED`**, `verify-release-gate` (`transitionToDone: true`) returned HTTP `200` (`result: true`), and its linked `medtrace-reverification` task `MEDTRACE-8` returned HTTP `200` (`result: true`), matching production `WorkflowValidator` `Transition APPROVED` logs (`MEDTRACE-4`, `MEDTRACE-8`) and `[TeamworkGraph] specOwners 3866646: 1 owner(s), status=OK` (this opt-in spec-owner Teamwork Graph enrichment has since been removed entirely as dead code after `read:graph:*` scopes were dropped — see ADR-003; current lineage lookups are Jira REST only).
- **Service Management live proof bootstrap (`farhantanvir277.atlassian.net`, `SMK`):**
  - **Sync Live Atlassian** cleared `SMK`'s synthetic `DEMO` dataset into uninitialized `LIVE` onboarding (`Audit Log (1)` -> `Audit Log (2)`).
  - **Create Live Proof Chain** created Confluence SRS page `4620289` (`SRS MedTrace Live Proof SMK 20261126-200729`, SHA-256 `5a855fae6a4220b90124e29c7a48bf90fbf983adde19676839e58bf0694a9b33`), native Jira Hazard `SMK-1` (`CLASS C`), native Verification Test `SMK-2`, and native Implementation Work `SMK-3` (`Audit Log (4)`), and recorded `SMK-2` as `PASSED` (`Audit Log (5)`).
  - User completed **Sign Off Spec (Attestation)** (`PART11_SIGNOFF`, `HMAC-SHA256-SEAL-V1`, `Audit Log (6)`), bound **MedTrace IEC 62304 Safety Gate** onto `SMK`'s `Mark as done (61)` workflow transition, and transitioned `SMK-3` to `Done` (`Transition APPROVED (SMK-3)`), bringing `SMK` to **`100% (1/1 Hazards)` `VERIFIED`** (`Audit Log (7)`).
  - Edited Confluence page `4620289` (`5.0` -> `5.5 mL/hr`, published `v2`, SHA-256 `00cbcbac9c496de76df8dbdb7d6978e182bc0ddfd185391082c67748895116a9`). Reloading `SMK` MedTrace automatically detected drift without clicking Sync (`0%`, `RELEASE BLOCKED`, `1 Drifted`, `INVALIDATED`, `Audit Log (8)`), **Blast Radius** traced all 4 hops (`SMK-1`, `SMK-3`, `SMK-2`, revoked `PART11_ATTESTATION` signature), and **Test Human Gate** blocked on `Cryptographic Signature Drift`.
  - Created linked Jira re-verification task `SMK-4` (`class-c`, `medtrace-reverification`, linked to `SMK-3`, `SMK-1`, `SMK-2`, `Audit Log (9)`/`(10)`). Attempting `Mark as done` on `SMK-4` in Jira UI while `SMK-1` was drifted **blocked live** via the workflow validator (`❌ [MedTrace Safety Gate] Human-initiated transition blocked for SMK-4! • Cryptographic Signature Drift...`), leaving `SMK-4` `Open`. Re-recorded `SMK-2` `PASSED` (`https://ci.example.internal/medtrace/smk-run-2`, `Audit Log (11)`).
  - User completed the second **Sign Off Spec (Attestation)** on `SMK-1` for `4620289` `v2` (`00cbcbac9c496de76df8dbdb7d6978e182bc0ddfd185391082c67748895116a9`), returning `SMK` to **`100% (1/1 Hazards)` `VERIFIED`** (`CONFIGURED CHECKS PASSED`, `Open Gaps (0)`, `Audit Log (14)`). Closing **`SMK-4` -> `Done`** (`Mark as done`) in Jira UI then succeeded (`Transition APPROVED (SMK-4)`, persisted as `Done`).
- **Live Rovo Agent & External OAuth 2.1 Hosted MCP (`rovo:mcp`):**
  - Enabled `Expose tools to MCP-compatible apps` in Atlassian Admin (`Connected apps -> medtrace-iec62304`, both Jira and Confluence) on `farhantanvir277.atlassian.net` (`one-atlas-feur.atlassian.net` already `Enabled`).
  - Inside Jira **Ask Rovo** (`one-atlas-feur.atlassian.net`, `MEDTRACE-4`), **`MedTrace Auditor`** invoked `get-hazard-lineage-action` and `verify-iec-compliance-action` live (`2026-11-27T13:26:08Z`–`13:26:10Z` UTC), returning `configuredChecksPassed: true` (`VERIFIED`) for `MEDTRACE-4` and `configuredChecksPassed: false` (`SAFETY_VIOLATION`) for `MEDTRACE-1`.
  - Connected an external OAuth 2.1 MCP client (Claude Code CLI `claude mcp add --scope user --transport http medtrace https://mcp.atlassian.com/forge/5e49c10e-696f-4984-9d00-4a47d0a5dd99` -> `✔ Connected`), authorized in browser (`auth.atlassian.com`), and invoked `verify-iec-compliance-action` + `get-hazard-lineage-action` on `SMK-3` (`2026-11-27T15:17:51Z`–`15:17:53Z` UTC). The calls routed to the uninitialized Confluence KVS partition and failed closed (`initialized: false`, `BLOCKED_BY_SAFETY_GATE`, `availableKeys: []`). Testing `Disable tools` on `?product=confluence` while keeping `?product=jira` `Enabled` caused `tools fetch failed` (`App is not allowed to expose its tools over the external MCP endpoint`), proving `?product=confluence` must stay **`Enabled`** on dual-product sites and operators/judges must run **Sync Live Atlassian** inside Confluence's MedTrace UI first so Confluence's KVS partition is initialized.

Verified Confluence consent & scope-isolation diagnostics (2026-11-27 and 2026-11-28):

- Reinstalling only `farhantanvir277.atlassian.net: Confluence` (`f1c0319b-...` -> `fab972cf-45fa-4e00-9034-0f08e3a33c4d`), re-enabling `?product=confluence` MCP exposure, and revoking `medtrace-iec62304` under `https://id.atlassian.com/manage-profile/apps` still reproduced Confluence's `Allow access` -> consent/grant (`201`) -> blank outboundAuth/finish -> `USER_CONSENT_REQUIRED` (`400`) / `NEEDS_AUTHENTICATION_ERR` (`401 atlassian-token-service-key`) loop across both granular and classic Confluence scopes (matching Atlassian's dual-product Jira+Confluence `asUser()` defect in `https://community.developer.atlassian.com/t/104088`).
- Controlled `development` experiments (`v9.0.0` granular Confluence scopes without `read:graph:*`, and `v10.0.0` classic Confluence scopes without `read:graph:*`) proved that declaring `read:graph:page:confluence` and `read:graph:user:atlassian` broke fresh user OAuth consent in **Jira** too (`v7.5.0` failed Jira `SMK` after `id.atlassian.com` revocation, whereas removing `read:graph:*` in `development` restored immediate Jira `SMK` loading with zero `NEEDS_AUTHENTICATION_ERR` entries). Accordingly, `read:graph:*` scopes were removed from `manifest.yml` while keeping granular Confluence scopes for REST v2 and **Create Live Proof Chain**.

## Verified hosted-MCP read evidence (2026-12-01)

After the partition and consent diagnostics above, an external OAuth 2.1 client was re-authenticated against `one-atlas-feur.atlassian.net` and invoked the hosted `rovo:mcp` read tools against initialized `LIVE` data:

- `verify-iec-compliance-action` and `get-hazard-lineage-action` returned `initialized: true` with real verification/lineage payloads for `MEDTRACE-1` and `MEDTRACE-4`, instead of the earlier uninitialized Confluence-partition response.

**Still pending — do not overclaim:** the `create-reverification-task-action` **write** has not yet been captured on camera through the hosted endpoint. Treat it as unverified for judging purposes until that recording exists. The action itself is covered by `tests/workflow-validator-and-mcp.test.cjs` and the in-Jira Ask Rovo path.
