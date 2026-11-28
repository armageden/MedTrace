import type {
  AuditLogEntry,
  MedTraceResolverMap as BackendMedTraceResolverMap,
} from '../../../src/types';

export * from '../../../src/types';

export interface ForgePanelContext {
  extensionType: string;
  isCompactPanel: boolean;
  isConfluence: boolean;
  issueKey?: string;
  projectKey?: string;
  spaceId?: string;
  contentId?: string;
}

export interface UiNotice {
  kind: 'error' | 'warning' | 'info' | 'success';
  source?: 'load' | 'mutation' | 'sync' | 'info' | (string & {});
  message: string;
  retryable?: boolean;
  /** True when the failure looked like a Forge auth/consent error (drives Confluence surface guidance). */
  authLike?: boolean;
  /** Optional safe https:// URL rendered as an obvious action link next to the message. */
  linkUrl?: string;
  /** Accessible/visible label for the optional notice link. */
  linkLabel?: string;
}

/**
 * Optional `getAuditLog` response envelope: the backend is gaining an explicit
 * `scanCapped` flag ("the listing stopped before the oldest entry") alongside the
 * legacy plain `AuditLogEntry[]` shape.
 */
export interface AuditLogEntryPage {
  entries: AuditLogEntry[];
  scanCapped?: boolean;
}

/**
 * Frontend resolver map. Overrides `getAuditLog` with the optional server-side
 * `projectKey` filter and the optional `scanCapped` response flag the backend is
 * gaining; every other resolver keeps the backend contract.
 */
export type MedTraceResolverMap = Omit<BackendMedTraceResolverMap, 'getAuditLog'> & {
  getAuditLog: {
    payload: { limit?: number; beforeSeq?: number; projectKey?: string } | undefined;
    response: AuditLogEntry[] | AuditLogEntryPage;
  };
};
