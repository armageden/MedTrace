export const PART11_ATTESTATION_PHRASE = 'I CERTIFY THIS ELECTRONIC SIGNATURE' as const;

export type RiskClass = 'CLASS_A' | 'CLASS_B' | 'CLASS_C';

export interface IsoHazard {
  id: string;
  key: string;
  title: string;
  riskClass: RiskClass;
  safetyClassAssigned?: boolean;
  severity?: 'CATASTROPHIC' | 'CRITICAL' | 'SERIOUS' | 'MINOR';
  probability?: 'FREQUENT' | 'PROBABLE' | 'OCCASIONAL' | 'REMOTE' | 'IMPROBABLE';
  mitigationRequirementId: string;
  status: 'MITIGATED' | 'UNVERIFIED_RISK' | 'ACTION_REQUIRED';
  source?: 'JIRA_ISSUE' | 'APP_MANAGED';
}

export interface ConfluenceSpec {
  id: string;
  pageId?: string;
  title: string;
  version: number;
  sha256Hash: string;
  lastSignedHash: string;
  isSignatureInvalidated: boolean;
  isMissingSentinel?: boolean;
  specRestricted?: boolean;
  contentSnippet: string;
  lastUpdated: string;
}

export interface JiraWorkItem {
  id: string;
  key: string;
  title: string;
  status: 'In Progress' | 'Done' | 'Under Review' | 'To Do';
  assignee: string;
  prNumber?: string;
  commitSha?: string;
}

export interface VerificationTest {
  id: string;
  testKey: string;
  title: string;
  testType: 'Automated HIL (Hardware-in-Loop)' | 'Integration Test' | 'Unit Test' | 'Clinical Validation';
  status: 'PASSED' | 'FAILED' | 'UNTESTED' | 'IN_PROGRESS';
  executionDate?: string;
  evidenceUrl?: string;
  recordedBy?: string;
  notes?: string;
  source?: 'JIRA_ISSUE' | 'APP_MANAGED';
}

export interface Part11Signature {
  id: string;
  signedBy: string;
  signedByAccountId?: string;
  signedAt: string;
  invalidatedAt?: string;
  role: string;
  meaning: string;
  artifactSha256: string;
  isValid: boolean;
  invalidationReason?: string;
  authMethod?: string;
  signatureAlgorithm?: 'HMAC-SHA256-SEAL-V1';
  signatureSeal?: string;
  sealKeyId?: string;
}

export interface GraphMetadata {
  entityAri: string;
  hazardAri: string;
  linkedSpecAri: string;
  edgeType: string;
  aggTraversalStatus: string;
}

export interface TraceLink {
  id: string;
  hazard: IsoHazard;
  spec: ConfluenceSpec;
  work: JiraWorkItem;
  test: VerificationTest;
  signature: Part11Signature;
  complianceState: 'VERIFIED' | 'SAFETY_VIOLATION' | 'SIGNATURE_DRIFT' | 'INCOMPLETE';
  violations: string[];
  graphMetadata?: GraphMetadata;
  reverificationTaskKey?: string;
  /** Optional tamper-evident HMAC integrity MAC over the canonicalized link payload. */
  integrity?: {
    alg: 'HMAC-SHA256';
    mac: string;
  };
}

export interface ComplianceSummary {
  projectName: string;
  datasetMode: 'DEMO' | 'LIVE';
  initialized?: boolean;
  standards: string[]; // ["IEC 62304:2006+A1:2015", "ISO 14971:2019", "FDA 21 CFR Part 11"]
  totalHazards: number;
  classCCount: number;
  classBCount: number;
  classACount: number;
  verifiedPercentage: number;
  releaseBlocked: boolean;
  blockingReasons: string[];
  signatureDriftCount: number;
  traceLinks: TraceLink[];
  lastAuditTimestamp: string;
  lastSyncedAt?: string;
  syncIncomplete?: boolean;
  incompleteProjectKeys?: string[];
  storageFormat?: 'SHARDED_V2';
  auditEntryCount?: number;
  auditHeadHash?: string;
}

export type GraphNodeType = 'HAZARD' | 'SPEC' | 'WORK' | 'TEST' | 'SIGNATURE';
export type GraphEdgeType = 'MITIGATES' | 'IMPLEMENTS' | 'VERIFIES' | 'SIGNS';

export interface BlastRadiusReport {
  triggerArtifact: {
    type: GraphNodeType;
    id: string;
    key: string;
    title: string;
    deltaReason: string;
  };
  impactSeverity: 'CRITICAL_CATASTROPHIC' | 'MAJOR_SERIOUS' | 'MINOR';
  affectedHazardKeys: string[];
  blockedWorkItemKeys: string[];
  invalidatedTestKeys: string[];
  invalidatedSignatureIds: string[];
  traversalPath: {
    hop: number;
    from: string;
    edge: GraphEdgeType;
    to: string;
    effect: string;
  }[];
  transitiveActionPlan: string[];
  executionTimeMs: number;
}

export type AuditActionType =
  | 'SEED_DEMO'
  | 'SYNC_LIVE'
  | 'BIND_ISSUE'
  | 'RECORD_TEST_RESULT'
  | 'PART11_SIGNOFF'
  | 'DEMO_SIMULATION'
  | 'CONFLUENCE_PAGE_DRIFT'
  | 'CREATE_REVERIFICATION_TASK'
  | 'CREATE_LIVE_PROOF_SCENARIO';

export type AuditAuthMethod =
  | 'FORGE_USER_SESSION'
  | 'PART11_ATTESTATION'
  | 'HMAC_WEBTRIGGER'
  | 'CONFLUENCE_EVENT_TRIGGER'
  | 'JIRA_EVENT_TRIGGER'
  | 'SYSTEM_INIT';

// NOTE: `action` / `authMethod` intentionally remain `AuditActionType | string` / `AuditAuthMethod | string`:
// every src/ writer uses literal values, but src/audit-log.ts's public `append` param still admits
// dynamic strings and is outside this file's ownership, so the entry contract stays open.
export interface AuditLogEntry {
  seq: number;
  timestamp: string;
  actorAccountId: string;
  action: AuditActionType | string;
  targetKey: string;
  details: Record<string, unknown>;
  prevHash: string;
  entryHash: string;
  authMethod: AuditAuthMethod | string;
}

/** Chain-integrity snapshot for a bounded audit scan (optional on getAuditLog responses). */
export interface AuditChainIntegrityStatus {
  valid: boolean;
  verifiedThroughSeq: number;
  brokenAtSeq?: number | null;
}

/**
 * Optional metadata riding on getAuditLog page responses: `scanCapped` reports whether the
 * bounded ledger scan stopped at its page/entry cap, and `chainIntegrity` summarizes hash-chain
 * verification through the scanned window (null when verification could not be performed).
 */
export interface AuditLogPageMetadata {
  scanCapped?: boolean;
  chainIntegrity?: AuditChainIntegrityStatus | null;
}

export type AuditLogPageResult = AuditLogEntry[] & AuditLogPageMetadata;

export interface VerifyAuditChainOptions {
  fromSeq?: number;
  maxEntries?: number;
  expectedPrevHash?: string;
}

export interface AuditChainVerification {
  valid: boolean;
  totalEntries: number;
  headHash: string;
  brokenAtSeq?: number;
  reason?: string;
  verifiedFromSeq?: number;
  verifiedToSeq?: number;
  nextFromSeq?: number;
  truncated?: boolean;
  windowEntryCount?: number;
  scanCapped?: boolean;
}

export type AuditChainVerificationResult = AuditChainVerification;

export interface AuthorizedUserIdentity {
  accountId: string;
  displayName: string;
  role: string;
  emailAddress?: string;
  authSource?: 'JIRA_MYSELF' | 'CONFLUENCE_CURRENT_USER' | 'LOCAL_TEST' | 'FALLBACK';
}

export interface Part11Attestation {
  meaning: string;
  attestationConfirmed: boolean;
  attestationPhrase?: string;
  attestationChecked?: boolean;
}

export interface ConfluenceRemoteLinkRef {
  pageId?: string;
  title: string;
  url: string;
  relationship?: string;
}

export interface SpecOwnerRef {
  pageId: string;
  accountId?: string;
  name: string;
}

export interface IssueGraphContextResult {
  source: 'JIRA_REST';
  confluenceSource?: 'JIRA_REMOTELINK_REST';
  issueKey: string;
  issueId?: string;
  issueAri?: string;
  summary?: string;
  status?: { name?: string; category?: string };
  issuelinks: unknown[];
  confluenceLinks: ConfluenceRemoteLinkRef[];
  specOwners?: SpecOwnerRef[];
  teamworkGraphStatus?: 'OK' | 'EMPTY' | 'ERROR' | 'SKIPPED_APP_MODE';
}

export interface LiveSyncOptions {
  projectKey?: string;
  spaceId?: string;
  jql?: string;
  includeUntaggedIssues?: boolean;
  callerMode?: 'USER' | 'APP';
  preserveReadOnlyProjects?: boolean;
  resumeFromCursor?: boolean;
  pageToken?: string;
}

export interface LiveSyncResult {
  success: boolean;
  datasetMode: 'LIVE' | 'DEMO';
  jiraIssuesScanned: number;
  confluencePagesScanned: number;
  linkedPairsFound: number;
  driftDetectedCount: number;
  truncated?: boolean;
  nextPageToken?: string;
  resumedFromCursor?: boolean;
  skippedUntaggedCount?: number;
  warnings: string[];
  summary: ComplianceSummary;
}

export interface SeedDemoResponse {
  success: boolean;
  confluenceEnabled: boolean;
  summary: ComplianceSummary;
  message: string;
}

export interface CreateLiveProofScenarioResponse {
  success: boolean;
  projectKey: string;
  spaceId: string;
  pageId: string;
  pageTitle: string;
  pageUrl?: string;
  hazardIssueKey: string;
  workIssueKey: string;
  testIssueKey: string;
  issueLinksCreated: string[];
  remoteLinkCreated: boolean;
  warnings: string[];
  summary: ComplianceSummary;
}

export interface BindIssueResponse {
  success: boolean;
  summary?: ComplianceSummary;
  error?: string;
}

export interface CreateReverificationTaskResponse {
  success: boolean;
  partialSuccess?: boolean;
  fullyLinked?: boolean;
  linksVerified?: boolean;
  createdIssueKey: string;
  linkedIssueKeys: string[];
  failedLinkKeys?: string[];
  linkErrors?: Array<{ issueKey: string; error: string }>;
  missingLinkKeys?: string[];
  projectKey: string;
  alreadyExisted?: boolean;
  summary: ComplianceSummary;
}

export interface TransitionResult {
  result: boolean;
  errorMessage?: string;
  evaluatedIssueKey?: string;
  evalError?: string;
}

export interface MedTraceResolverMap {
  getComplianceSuite: {
    payload: { skipReconcile?: boolean } | Record<string, never> | undefined;
    response: ComplianceSummary;
  };
  seedDemoSuite: {
    payload: { confirmOverwriteLive?: boolean } | undefined;
    response: SeedDemoResponse;
  };
  syncLiveSuite: {
    payload: Omit<LiveSyncOptions, 'callerMode'> | undefined;
    response: LiveSyncResult;
  };
  createLiveProofScenario: {
    payload: { projectKey?: string; spaceId?: string } | undefined;
    response: CreateLiveProofScenarioResponse;
  };
  remediateGap: {
    payload: {
      hazardKey: string;
      simulate: boolean;
      attestationConfirmed: boolean;
      meaning?: string;
    };
    response: ComplianceSummary;
  };
  recordTestResult: {
    payload: {
      hazardKey?: string;
      testKey?: string;
      linkId?: string;
      status: VerificationTest['status'];
      evidenceUrl?: string;
      executionDate?: string;
      notes?: string;
    };
    response: ComplianceSummary;
  };
  signOffPart11: {
    payload: {
      hazardKey: string;
      linkId?: string;
      specId?: string;
      meaning: string;
      attestationConfirmed: boolean;
      attestationChecked: boolean;
      attestationPhrase: string;
    };
    response: ComplianceSummary;
  };
  queryGraphContext: {
    payload: { issueKey?: string } | undefined;
    response: IssueGraphContextResult | null;
  };
  bindIssueToHazard: {
    payload: {
      hazardKey: string;
      issueKey?: string;
      linkId?: string;
    };
    response: BindIssueResponse;
  };
  createReverificationTask: {
    payload: {
      hazardKey?: string;
      linkId?: string;
      issueKey?: string;
      summary?: string;
      reason?: string;
    };
    response: CreateReverificationTaskResponse;
  };
  simulateTransition: {
    payload: {
      issueKey?: string;
      scope?: 'global' | 'issue';
    } | undefined;
    response: TransitionResult;
  };
  analyzeBlastRadius: {
    payload: { triggerKey?: string } | undefined;
    response: BlastRadiusReport;
  };
  getAuditLog: {
    payload: { limit?: number; beforeSeq?: number; projectKey?: string } | undefined;
    response: AuditLogPageResult;
  };
  verifyAuditChain: {
    payload: VerifyAuditChainOptions | undefined;
    response: AuditChainVerification;
  };
}
