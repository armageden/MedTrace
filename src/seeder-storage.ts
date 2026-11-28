import crypto from 'node:crypto';
import { kvs } from '@forge/kvs';
import { canonicalJsonStringify, cloneJsonValue, measureJsonBytes, sanitizeKvsKeySegment } from './crypto-utils';
import { ComplianceSummary, TraceLink } from './types';

export const SUITE_META_KEY = 'medtrace:compliance:suite_meta';
export const LINK_KEY_PREFIX = 'medtrace:compliance:link:';
export const SIGNED_SPEC_PREFIX = 'medtrace:compliance:signed_spec:';
export const VLOCK_PREFIX = 'medtrace:compliance:vlock:';
const META_REASONS_SHARD_PREFIX = 'medtrace:compliance:meta_reasons:';
const META_LINKS_SHARD_PREFIX = 'medtrace:compliance:meta_links:';
const META_INDEX_SHARD_PREFIX = 'medtrace:compliance:meta_index:';

export const BATCH_CHUNK_SIZE = 25;
export const MAX_TRANSACT_BYTES = Math.floor(3.5 * 1024 * 1024);
const MAX_KVS_META_BYTES = 128 * 1024;
const MAX_META_SHARD_BYTES = 96 * 1024;
export const MAX_AUDIT_DETAILS_BYTES = 200 * 1024;
const MAX_KVS_KEY_LENGTH = 500;
const FORGE_KVS_KEY_REGEX = /^(?!\s+$)[a-zA-Z0-9:._\s-#]+$/;
/**
 * Persisted baseline snapshot for an electronically signed Confluence SRS revision.
 * Scoped per `(hazardKey, specId)` when `hazardKey` is supplied to prevent cross-hazard leakage.
 */
export interface SignedSpecBaseline {
  hazardKey?: string;
  specId: string;
  pageId?: string;
  sha256Hash: string;
  signedBy: string;
  signedByAccountId?: string;
  signedAt: string;
  role: string;
  meaning: string;
  authMethod?: string;
  signatureAlgorithm?: 'HMAC-SHA256-SEAL-V1';
  signatureSeal?: string;
  sealKeyId?: string;
  invalidatedAt?: string;
  invalidatedByHash?: string;
  invalidationReason?: string;
}

export interface ShardedSuiteMetaV2 {
  projectName: string;
  datasetMode: 'DEMO' | 'LIVE';
  initialized: boolean;
  standards: string[];
  totalHazards: number;
  classCCount: number;
  classBCount: number;
  classACount: number;
  verifiedPercentage: number;
  releaseBlocked: boolean;
  blockingReasons: string[];
  blockingReasonShardKeys?: string[];
  signatureDriftCount: number;
  lastAuditTimestamp: string;
  lastSyncedAt?: string;
  syncIncomplete?: boolean;
  incompleteProjectKeys?: string[];
  linkKeys: string[];
  linkKeyShardKeys?: string[];
  issueKeyIndex?: Record<string, string[]>;
  issueKeyIndexShardKeys?: string[];
  storageFormat: 'SHARDED_V2';
  version: number;
}

export { cloneJsonValue };

export function buildSafeKvsKey(prefix: string, rawSegment: string): string {
  const remaining = MAX_KVS_KEY_LENGTH - prefix.length;
  const maxSegLen = Math.max(16, Math.min(180, remaining));
  const safeSegment = sanitizeKvsKeySegment(rawSegment, maxSegLen);
  const fullKey = `${prefix}${safeSegment}`;
  if (fullKey.length > MAX_KVS_KEY_LENGTH || !FORGE_KVS_KEY_REGEX.test(fullKey)) {
    throw new Error(`Constructed invalid Forge KVS key: ${fullKey}`);
  }
  return fullKey;
}

function chunkArray<T>(items: T[], size: number): T[][] {
  const chunks: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    chunks.push(items.slice(i, i + size));
  }
  return chunks;
}

function shardStringArray(
  items: string[],
  prefix: string,
  version: number
): Array<{ key: string; value: string[] }> {
  const shards: Array<{ key: string; value: string[] }> = [];
  let current: string[] = [];

  for (const item of items) {
    const candidate = [...current, item];
    if (current.length > 0 && measureJsonBytes(candidate) > MAX_META_SHARD_BYTES) {
      shards.push({ key: `${prefix}v${version}:${shards.length}`, value: current });
      current = [item];
    } else {
      current = candidate;
    }
  }
  if (current.length > 0 || shards.length === 0) {
    shards.push({ key: `${prefix}v${version}:${shards.length}`, value: current });
  }
  return shards;
}

function shardRecordOfStringArrays(
  record: Record<string, string[]>,
  prefix: string,
  nextVersion: number
): Array<{ key: string; value: Record<string, string[]> }> {
  const shards: Array<{ key: string; value: Record<string, string[]> }> = [];
  let current: Record<string, string[]> = {};
  let currentCount = 0;

  for (const [entryKey, entryVal] of Object.entries(record)) {
    const candidate = currentCount === 0 ? { [entryKey]: entryVal } : { ...current, [entryKey]: entryVal };
    if (currentCount > 0 && measureJsonBytes(candidate) > MAX_META_SHARD_BYTES) {
      shards.push({
        key: `${prefix}v${nextVersion}:${shards.length}`,
        value: current,
      });
      current = { [entryKey]: entryVal };
      currentCount = 1;
    } else {
      current[entryKey] = entryVal;
      currentCount++;
    }
  }
  if (currentCount > 0) {
    shards.push({
      key: `${prefix}v${nextVersion}:${shards.length}`,
      value: current,
    });
  }
  return shards;
}

export function buildMetaAndShardItems(
  summary: ComplianceSummary,
  linkKeys: string[],
  nextVersion: number
): {
  meta: ShardedSuiteMetaV2;
  metaShardItems: Array<{ key: string; value: string[] | Record<string, string[]> }>;
} {
  const initialized = summary.initialized ?? (summary.traceLinks.length > 0 || summary.datasetMode === 'DEMO');
  const issueKeyIndex: Record<string, string[]> = {};
  summary.traceLinks.forEach((link, idx) => {
    const kvsKey = linkKeys[idx];
    if (!kvsKey) return;
    for (const rawKey of [
      link.work?.key,
      link.hazard?.key,
      link.test?.testKey,
      link.reverificationTaskKey,
    ]) {
      const normalized = rawKey?.trim().toUpperCase();
      if (!normalized) continue;
      const existing = issueKeyIndex[normalized];
      if (!existing) {
        issueKeyIndex[normalized] = [kvsKey];
      } else if (!existing.includes(kvsKey)) {
        existing.push(kvsKey);
      }
    }
  });

  const meta: ShardedSuiteMetaV2 = {
    projectName: summary.projectName,
    datasetMode: summary.datasetMode ?? 'LIVE',
    initialized,
    standards: summary.standards,
    totalHazards: summary.totalHazards,
    classCCount: summary.classCCount,
    classBCount: summary.classBCount,
    classACount: summary.classACount,
    verifiedPercentage: summary.verifiedPercentage,
    releaseBlocked: summary.releaseBlocked,
    blockingReasons: [...summary.blockingReasons],
    signatureDriftCount: summary.signatureDriftCount,
    lastAuditTimestamp: summary.lastAuditTimestamp,
    ...(summary.lastSyncedAt ? { lastSyncedAt: summary.lastSyncedAt } : {}),
    ...(summary.syncIncomplete === true ? { syncIncomplete: true } : {}),
    ...(summary.incompleteProjectKeys && summary.incompleteProjectKeys.length > 0
      ? { incompleteProjectKeys: summary.incompleteProjectKeys }
      : {}),
    linkKeys: [...linkKeys],
    ...(Object.keys(issueKeyIndex).length > 0 ? { issueKeyIndex } : {}),
    storageFormat: 'SHARDED_V2',
    version: nextVersion,
  };

  if (measureJsonBytes(meta) <= MAX_KVS_META_BYTES) {
    return { meta, metaShardItems: [] };
  }

  const metaShardItems: Array<{ key: string; value: string[] | Record<string, string[]> }> = [];
  const shardReasons = () => {
    if (meta.blockingReasons.length === 0) return;
    const reasonShards = shardStringArray(meta.blockingReasons, META_REASONS_SHARD_PREFIX, nextVersion);
    meta.blockingReasons = [];
    meta.blockingReasonShardKeys = reasonShards.map((s) => s.key);
    metaShardItems.push(...reasonShards);
  };

  if (measureJsonBytes(meta.blockingReasons) > 32 * 1024) {
    shardReasons();
  }

  if (measureJsonBytes(meta) > MAX_KVS_META_BYTES && meta.linkKeys.length > 0) {
    const linkShards = shardStringArray(meta.linkKeys, META_LINKS_SHARD_PREFIX, nextVersion);
    meta.linkKeys = [];
    meta.linkKeyShardKeys = linkShards.map((s) => s.key);
    metaShardItems.push(...linkShards);
  }

  if (measureJsonBytes(meta) > MAX_KVS_META_BYTES && meta.issueKeyIndex) {
    const indexShards = shardRecordOfStringArrays(
      meta.issueKeyIndex,
      META_INDEX_SHARD_PREFIX,
      nextVersion
    );
    delete meta.issueKeyIndex;
    meta.issueKeyIndexShardKeys = indexShards.map((s) => s.key);
    metaShardItems.push(...indexShards);
  }

  if (measureJsonBytes(meta) > MAX_KVS_META_BYTES && meta.blockingReasons.length > 0) {
    shardReasons();
  }

  return { meta, metaShardItems };
}

export async function batchGetStrict<T>(keys: string[]): Promise<Map<string, T>> {
  const result = new Map<string, T>();
  if (keys.length === 0) return result;

  for (const chunk of chunkArray(keys, BATCH_CHUNK_SIZE)) {
    const firstPass = await kvs.batchGet<T>(chunk.map((key) => ({ key })));
    for (const item of firstPass.successfulKeys || []) {
      if (item.value !== undefined) {
        result.set(item.key, item.value);
      }
    }

    const failedOnce = firstPass.failedKeys || [];
    if (failedOnce.length > 0) {
      const retryPass = await kvs.batchGet<T>(failedOnce.map((f) => ({ key: f.key })));
      for (const item of retryPass.successfulKeys || []) {
        if (item.value !== undefined) {
          result.set(item.key, item.value);
        }
      }
      if (retryPass.failedKeys && retryPass.failedKeys.length > 0) {
        const details = retryPass.failedKeys.map((f) => `${f.key}:${f.error?.code || 'ERR'}`).join(', ');
        throw new Error(`Failed to batch-read KVS shards after retry: ${details}`);
      }
    }
  }

  for (const key of keys) {
    if (!result.has(key)) {
      throw new Error(`Missing expected KVS shard key during fail-closed suite load: ${key}`);
    }
  }
  return result;
}

export async function batchSetStrict(
  items: Array<{ key: string; value: unknown }>,
  writtenKeysOut?: string[]
): Promise<string[]> {
  const writtenKeys: string[] = writtenKeysOut ?? [];
  for (const chunk of chunkArray(items, BATCH_CHUNK_SIZE)) {
    const res = await kvs.batchSet(chunk);
    for (const item of chunk) {
      writtenKeys.push(item.key);
    }
    if (res.failedKeys && res.failedKeys.length > 0) {
      throw new Error(
        `Failed to persist compliance shards to Forge KVS: ${res.failedKeys.map((f) => `${f.key}:${f.error.code}`).join(', ')}`
      );
    }
  }
  return writtenKeys;
}

export async function batchDeleteBestEffort(keys: string[]): Promise<void> {
  if (keys.length === 0) return;
  for (const chunk of chunkArray(keys, BATCH_CHUNK_SIZE)) {
    await kvs.batchDelete(chunk.map((key) => ({ key })));
  }
}

export function getBaselineKeyCandidates(
  specId: string,
  pageId?: string,
  hazardKey?: string
): {
  compositeKeys: string[];
} {
  const compositeKeys: string[] = [];

  const cleanSpec = specId.trim();
  const cleanPage = pageId?.trim() || '';
  const cleanHaz = hazardKey?.trim() || '';

  if (cleanHaz) {
    if (cleanSpec) {
      compositeKeys.push(sanitizeKvsKeySegment(`${cleanHaz}--${cleanSpec}`, 180));
    }
    if (cleanPage && cleanPage !== cleanSpec) {
      compositeKeys.push(sanitizeKvsKeySegment(`${cleanHaz}--${cleanPage}`, 180));
    }
  }

  return { compositeKeys };
}

export function buildSignedBaselineRecord(
  link: TraceLink,
  signedBy: string,
  signedByAccountId: string,
  signedAt: string,
  role: string,
  meaning: string,
  authMethod: string,
  signatureSeal: string
): SignedSpecBaseline {
  return {
    hazardKey: link.hazard.key,
    specId: link.spec.id,
    pageId: link.spec.pageId,
    sha256Hash: link.spec.sha256Hash,
    signedBy,
    signedByAccountId,
    signedAt,
    role,
    meaning,
    authMethod,
    signatureAlgorithm: 'HMAC-SHA256-SEAL-V1',
    signatureSeal,
    sealKeyId: 'env:MEDTRACE_PART11_SECRET',
  };
}

export function resolveTraceLinkByHazard(
  traceLinks: TraceLink[],
  hazardKey: string,
  specId?: string,
  workKey?: string,
  linkId?: string
): number {
  const cleanLinkId = linkId?.trim();
  const cleanHaz = (hazardKey || '').trim().toLowerCase();
  const cleanSpec = specId?.trim().toLowerCase();
  const cleanWork = workKey?.trim().toLowerCase();
  if (cleanLinkId) {
    return traceLinks.findIndex(
      (l) =>
        l.id === cleanLinkId &&
        (!cleanHaz || (l.hazard?.key || '').toLowerCase() === cleanHaz) &&
        (!cleanSpec || (l.spec?.id || '').toLowerCase() === cleanSpec) &&
        (!cleanWork || (l.work?.key || '').toLowerCase() === cleanWork)
    );
  }
  return traceLinks.findIndex(
    (l) =>
      (l.hazard?.key || '').toLowerCase() === cleanHaz &&
      (!cleanSpec || (l.spec?.id || '').toLowerCase() === cleanSpec) &&
      (!cleanWork || (l.work?.key || '').toLowerCase() === cleanWork)
  );
}

// ===========================================================================
// Trace-link shard integrity (HMAC-SHA256 over the canonicalized link payload)
// ===========================================================================

/** Resolves the MAC subject: the link payload without its own integrity envelope. */
function linkIntegrityPayload(link: TraceLink): Omit<TraceLink, 'integrity'> {
  const { integrity: _envelope, ...payload } = link;
  return payload;
}

/**
 * Computes the deterministic HMAC-SHA256 shard-integrity MAC over the canonicalized
 * (key-sorted) trace-link payload, excluding the `integrity` envelope itself.
 */
export function computeTraceLinkIntegrityMac(link: TraceLink, secret: string): string {
  return crypto.createHmac('sha256', secret).update(canonicalJsonStringify(linkIntegrityPayload(link))).digest('hex');
}

/**
 * Returns a copy of the link with an `integrity: { alg: 'HMAC-SHA256', mac }` envelope attached.
 * When `secret` is empty the link is returned unchanged so legacy (envelope-free) writes stay valid.
 */
export function attachTraceLinkIntegrity(link: TraceLink, secret: string): TraceLink {
  if (!secret) return link;
  return { ...link, integrity: { alg: 'HMAC-SHA256', mac: computeTraceLinkIntegrityMac(link, secret) } };
}

/**
 * Returns a copy of the link without its integrity envelope so content diffing
 * (previous vs. re-evaluated links) compares domain state, not MAC bytes.
 */
export function stripTraceLinkIntegrity(link: TraceLink): TraceLink {
  if (!link.integrity) return link;
  return linkIntegrityPayload(link);
}

/**
 * Load-time integrity gate for persisted trace-link shards. Links WITHOUT an envelope
 * (legacy shards) load unchanged, and verification is skipped when no secret is configured.
 * On a MAC mismatch the link is force-marked with the least invasive honest fail state the
 * seeder controls (`complianceState: 'SAFETY_VIOLATION'` plus a per-link violation note)
 * instead of crashing the suite load; the stored shard itself is never mutated.
 */
export function enforceTraceLinkIntegrity(link: TraceLink, secret: string): TraceLink {
  const envelope = link.integrity;
  if (!envelope || !envelope.mac || !secret) return link;
  const expected = computeTraceLinkIntegrityMac(link, secret);
  if (expected === envelope.mac) return link;
  const note = `SHARD_INTEGRITY_VIOLATION: stored ${envelope.alg} MAC does not match the recomputed HMAC-SHA256 over this link's canonicalized payload; the persisted shard may have been tampered with or corrupted.`;
  return {
    ...link,
    complianceState: 'SAFETY_VIOLATION',
    violations: [...(Array.isArray(link.violations) ? link.violations : []), note],
  };
}

