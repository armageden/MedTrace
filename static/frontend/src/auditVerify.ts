import { invokeResolver } from './bridge';
import type { AuditChainVerification, AuditLogEntry } from './types';
import { isPlainRecord } from './utils';

const AUDIT_VERIFY_PAGE_SIZE = 200;
const MAX_AUDIT_VERIFY_PAGES = 50;

/**
 * Runtime guard for hash-chain verification payloads. Requires the fields the UI
 * dereferences (`valid`, numeric `totalEntries`, non-empty `headHash`) so renderers can
 * fall back to "verification unavailable" instead of crashing on `.slice` of undefined.
 */
export function isAuditChainVerification(value: unknown): value is AuditChainVerification {
  return (
    isPlainRecord(value) &&
    typeof value.valid === 'boolean' &&
    typeof value.totalEntries === 'number' &&
    Number.isFinite(value.totalEntries) &&
    typeof value.headHash === 'string' &&
    value.headHash.length > 0
  );
}

/**
 * Runtime guard for audit ledger entries. Requires the fields the UI dereferences
 * (numeric `seq`, non-empty `entryHash`/`prevHash`) so hash cells can render a fallback
 * instead of crashing on `.slice` of undefined.
 */
export function isAuditLogEntry(value: unknown): value is AuditLogEntry {
  return (
    isPlainRecord(value) &&
    typeof value.seq === 'number' &&
    Number.isFinite(value.seq) &&
    typeof value.entryHash === 'string' &&
    value.entryHash.length > 0 &&
    typeof value.prevHash === 'string' &&
    value.prevHash.length > 0
  );
}

/**
 * Verifies the tamper-evident audit hash chain across bounded backend windows.
 * Starts with an unparameterized `verifyAuditChain` call (preserving backward compatibility)
 * and continues stepping sequentially through `nextFromSeq` + `expectedPrevHash` anchors
 * whenever the backend returns `truncated: true`.
 */
export async function verifyAuditChainBounded(
  shouldCancel?: () => boolean
): Promise<AuditChainVerification | null> {
  const first = await invokeResolver('verifyAuditChain');
  if (!first || shouldCancel?.()) {
    return first ?? null;
  }

  let current: AuditChainVerification = { ...first };
  const initialFromSeq = first.verifiedFromSeq ?? 1;
  let totalWindowCount =
    first.windowEntryCount ?? (first.verifiedToSeq ? first.verifiedToSeq - initialFromSeq + 1 : 0);
  let pages = 1;

  while (
    current.valid &&
    current.truncated === true &&
    typeof current.nextFromSeq === 'number' &&
    pages < MAX_AUDIT_VERIFY_PAGES
  ) {
    if (shouldCancel?.()) {
      return current;
    }

    const expectedNextSeq = current.nextFromSeq;
    const next = await invokeResolver('verifyAuditChain', {
      fromSeq: expectedNextSeq,
      maxEntries: AUDIT_VERIFY_PAGE_SIZE,
      expectedPrevHash: current.headHash,
    });

    if (!next) {
      break;
    }

    pages += 1;
    const nextCount =
      next.windowEntryCount ??
      (next.verifiedToSeq && next.verifiedToSeq >= expectedNextSeq
        ? next.verifiedToSeq - expectedNextSeq + 1
        : 0);
    totalWindowCount += Math.max(0, nextCount);

    current = {
      ...next,
      verifiedFromSeq: initialFromSeq,
      windowEntryCount: totalWindowCount,
    };

    if (!next.valid || !next.truncated) {
      break;
    }
    if (typeof next.nextFromSeq === 'number' && next.nextFromSeq <= expectedNextSeq) {
      // Defensive termination if a server or mock fails to advance the cursor.
      break;
    }
  }

  return current;
}
