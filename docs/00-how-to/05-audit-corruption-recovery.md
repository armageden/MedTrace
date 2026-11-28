[<- How-To Overview](./00-overview.md)

# Audit-Ledger Corruption Recovery Runbook

Use this runbook when the SHA-256 hash-chained audit ledger ([src/audit-log.ts](../../src/audit-log.ts)) reports a corrupt entry. It documents exactly what the code does per corruption position and the manual operator recovery path. **There is no in-app recovery resolver yet** — every remediation step below requires tenant KVS access (via Atlassian support or a temporary, administrator-authorized tooling script), and entries must never be "repaired" by rewriting their contents.

## Storage Layout

- `medtrace:audit:head` — the `AuditHead` pointer `{ lastSeq, headHash }` (see `AUDIT_HEAD_KEY` in [src/audit-log.ts](../../src/audit-log.ts)).
- `medtrace:audit:entry:<seq>` — one immutable `AuditLogEntry` per sequence number, created with `keyPolicy: 'FAIL_IF_EXISTS'` so a seq can never be overwritten.
- Tail resolution probes forward from the stored head in batches of 10 (`AUDIT_TAIL_PROBE_BATCH_SIZE`), capped at 500 hops (`AUDIT_TAIL_MAX_RECOVERY_HOPS`), re-verifying each probed entry's `entryHash` and `prevHash` linkage (`resolveChainTailFromHead`).

## What a Single Corrupt Entry Does, Per Position

| Position | Reads (`getAuditLog`) | Audit viewer | `verifyAuditChain` | Append |
|---|---|---|---|---|
| Below an up-to-date head (head points past it) | Work; page metadata reports `chainIntegrity { valid: false, verifiedThroughSeq: <brokenAtSeq - 1>, brokenAtSeq: <seq> }` | Works | Reports `brokenAtSeq` | Works (the tail probe starts past the head) |
| Above the head, or behind a lagging head where the probe reaches it | Refused | Refused | Refused | Refused |

Above the head, every operation that resolves the chain tail first — `append`, `getHead`, `getAuditLog`, and `verifyAuditChain` — throws:

`AuditLogService: Audit chain corruption detected at seq <seq> while resolving the chain tail: <detail>. Refusing to extend the audit chain.`

This fail-closed refusal is intentional (regression-tested in [tests/audit-log.test.cjs](../../tests/audit-log.test.cjs)): the app never chains new compliance evidence onto a tail it cannot verify.

## Operator Recovery Path (Manual — No In-App Resolver Exists)

1. **Identify** the corrupt `<seq>` from the exception message, or from `verifyAuditChain` / audit-viewer `brokenAtSeq` output for below-head corruption.
2. **Archive for forensics and retention:** export the raw KVS values of `medtrace:audit:entry:<seq>` and of every entry above it before deleting anything. External archival duties under 21 CFR Part 11 apply to those archived copies.
3. **Quarantine the corrupt entry:** delete the KVS key `medtrace:audit:entry:<seq>`.
4. **Quarantine every entry above it** (all seq greater than the corrupt seq): their `prevHash` references the removed entry's hash, so they can never re-link onto a repaired prefix. Keeping newer entries while deleting only the corrupt one leaves the chain permanently broken at `<seq>` (missing-entry break) and can wedge future appends on `FAIL_IF_EXISTS` sequence collisions.
5. **Re-point the head to the last valid prefix:** set `medtrace:audit:head` to `{ lastSeq: <seq - 1>, headHash: <entryHash of entry <seq - 1>> }`. For a ledger where the valid prefix ends at seq 0, use the genesis hash (`AUDIT_GENESIS_HASH`, 64 `0` characters).
6. **Verify the repair:** run `verifyAuditChain` (expect `valid: true` with `totalEntries = <seq - 1>`), then perform one real audited operation and confirm it lands exactly at seq `<seq>`.
7. **Re-ingest or archive:** re-run the underlying product operations whose audit entries were quarantined so fresh evidence is recorded, or retain the step-2 export as the audit record for those events.

While the corruption stays below an up-to-date head, reads and appends keep working and the metadata keeps reporting `brokenAtSeq` honestly; quarantine plus head re-point (steps 2-6) is still the only way to restore full-chain validity.

## Detection Surface

- `verifyAuditChain` (in-app **Verify Audit Chain** action) reports `brokenAtSeq` and `reason` for below-head corruption within its bounded window.
- `getAuditLog` page metadata (`chainIntegrity`) is AND-merged across scanned windows in [src/index.ts](../../src/index.ts), so a broken newer window is never masked by an older valid window (`mergeChainIntegrityWindows`).
