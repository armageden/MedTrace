import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { FullContext } from '@forge/bridge';
import { App } from '../App';
import { AuditHeader } from '../components/AuditHeader';
import * as bridgeModule from '../bridge';
import {
  ComplianceSummary,
  PART11_ATTESTATION_PHRASE,
  TraceLink,
} from '../types';

vi.mock('@xyflow/react', () => ({
  ReactFlow: ({ children }: { children?: React.ReactNode }) => (
    <div data-testid="mock-react-flow">{children}</div>
  ),
  ReactFlowProvider: ({ children }: { children?: React.ReactNode }) => <>{children}</>,
  useReactFlow: () => ({ fitView: vi.fn() }),
  Background: () => null,
  Controls: () => null,
  MiniMap: () => null,
  MarkerType: { ArrowClosed: 'arrowclosed' },
  useViewport: () => ({ x: 0, y: 0, zoom: 1 }),
}));

vi.mock('../bridge', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../bridge')>();
  return {
    ...actual,
    getForgeContext: vi.fn(),
    enableForgeTheme: vi.fn(),
    invokeResolver: vi.fn(),
  };
});

interface Deferred<T> {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason?: unknown) => void;
}

function createDeferred<T>(): Deferred<T> {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function makeTraceLink(overrides: {
  id?: string;
  hazardKey?: string;
  workKey?: string;
  sigValid?: boolean;
  testStatus?: TraceLink['test']['status'];
  complianceState?: TraceLink['complianceState'];
}): TraceLink {
  const id = overrides.id ?? 'link-1';
  const hazardKey = overrides.hazardKey ?? 'HAZ-101';
  const workKey = overrides.workKey ?? 'MED-43';
  const sigValid = overrides.sigValid ?? false;
  const testStatus = overrides.testStatus ?? 'PASSED';
  const complianceState = overrides.complianceState ?? (sigValid ? 'VERIFIED' : 'SIGNATURE_DRIFT');

  return {
    id,
    hazard: {
      id: `haz-${id}`,
      key: hazardKey,
      title: `Hazard for ${hazardKey}`,
      riskClass: 'CLASS_C',
      severity: 'CRITICAL',
      probability: 'REMOTE',
      mitigationRequirementId: 'SRS-1',
      status: complianceState === 'VERIFIED' ? 'MITIGATED' : 'ACTION_REQUIRED',
    },
    spec: {
      id: `spec-${id}`,
      pageId: `page-${id}`,
      title: 'SRS-201: Basal Rate Safety Guard',
      version: 3,
      sha256Hash: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000',
      lastSignedHash: sigValid
        ? 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000'
        : '0000',
      isSignatureInvalidated: !sigValid,
      contentSnippet: 'Safety requirement snippet',
      lastUpdated: '2026-01-10T00:00:00.000Z',
    },
    work: {
      id: workKey ? `work-${id}` : '',
      key: workKey,
      title: workKey ? `Implement ${workKey}` : 'Unbound work item',
      status: workKey ? 'Done' : 'To Do',
      assignee: workKey ? 'Alice Engineer' : '',
    },
    test: {
      id: `test-${id}`,
      testKey: `TEST-${id}`,
      title: 'HIL safety verification',
      testType: 'Automated HIL (Hardware-in-Loop)',
      status: testStatus,
      evidenceUrl: 'https://ci.example.com/builds/42',
    },
    signature: {
      id: `sig-${id}`,
      signedBy: sigValid ? 'Alice QA' : '',
      signedAt: sigValid ? '2026-01-11T00:00:00.000Z' : '',
      role: 'QA Lead',
      meaning: 'Safety verification sign-off',
      artifactSha256: 'aaaa1111bbbb2222cccc3333dddd4444eeee5555ffff66667777888899990000',
      isValid: sigValid,
    },
    complianceState,
    violations: complianceState === 'VERIFIED' ? [] : ['Signature invalid or drifted'],
  };
}

function makeSuite(overrides?: Partial<ComplianceSummary>): ComplianceSummary {
  const traceLinks = overrides?.traceLinks ?? [
    makeTraceLink({ id: 'link-1', hazardKey: 'HAZ-101', workKey: 'MED-43', sigValid: false }),
  ];
  const verifiedCount = traceLinks.filter((l) => l.complianceState === 'VERIFIED').length;
  const totalHazards = overrides?.totalHazards ?? traceLinks.length;
  const releaseBlocked =
    overrides?.releaseBlocked ?? (totalHazards === 0 || verifiedCount < totalHazards);

  return {
    projectName: 'PumpGuard Live',
    datasetMode: 'LIVE',
    initialized: true,
    standards: ['IEC 62304:2006+A1:2015', 'ISO 14971:2019', 'FDA 21 CFR Part 11'],
    totalHazards,
    classCCount: totalHazards,
    classBCount: 0,
    classACount: 0,
    verifiedPercentage: totalHazards === 0 ? 0 : Math.round((verifiedCount / totalHazards) * 100),
    releaseBlocked,
    blockingReasons: releaseBlocked ? ['Unverified trace link present'] : [],
    signatureDriftCount: traceLinks.filter((l) => l.spec.isSignatureInvalidated).length,
    traceLinks,
    lastAuditTimestamp: '2026-01-11T00:00:00.000Z',
    auditEntryCount: 5,
    auditHeadHash: 'headhash1234567890',
    ...overrides,
  };
}

function makeFullContext(extension: FullContext['extension']): FullContext {
  return {
    accountId: 'acc-1',
    cloudId: 'cloud-1',
    extension,
    environmentId: 'env-1',
    environmentType: 'DEVELOPMENT',
    localId: 'local-1',
    locale: 'en-US',
    moduleKey: 'medtrace-panel',
    siteUrl: 'https://example.atlassian.net',
    timezone: 'UTC',
  };
}

describe('FE-01..FE-04 & FE-07: App races, bridge errors, confirm seed, and transition precedence', () => {
  const mockedGetForgeContext = vi.mocked(bridgeModule.getForgeContext);
  const mockedEnableForgeTheme = vi.mocked(bridgeModule.enableForgeTheme);
  const mockedInvokeResolver = vi.mocked(bridgeModule.invokeResolver);

  beforeEach(() => {
    vi.clearAllMocks();
    mockedGetForgeContext.mockResolvedValue(
      makeFullContext({ type: 'jira:projectPage', project: { key: 'MED' } })
    );
    mockedEnableForgeTheme.mockResolvedValue(true);
    Object.defineProperty(document, 'visibilityState', {
      configurable: true,
      get: () => 'visible',
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('renders role="alert" and Retry Live Load outside Forge without simulating data', async () => {
    mockedGetForgeContext.mockResolvedValue(null);
    mockedEnableForgeTheme.mockResolvedValue(false);
    mockedInvokeResolver
      .mockRejectedValueOnce(new bridgeModule.BridgeUnavailableError())
      .mockResolvedValueOnce(makeSuite());

    cleanup();
    render(<App />);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/could not be loaded/i);
    expect(screen.getByText('MedTrace compliance suite unavailable')).toBeInTheDocument();

    const retryBtn = screen.getByRole('button', { name: 'Retry Live Load' });
    await userEvent.click(retryBtn);

    await waitFor(() => {
      expect(screen.getByText('PumpGuard Live')).toBeInTheDocument();
    });
    // getForgeContext resolved null outside Forge: header must show the neutral fallback
    // instead of assuming "Jira Project View".
    expect(screen.getByText(/Atlassian surface context unavailable/i)).toBeInTheDocument();
    expect(mockedEnableForgeTheme).toHaveBeenCalledTimes(1);
  });

  it('discards stale in-flight poll responses that resolve after a mutation (mutationEpochRef)', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });

    const staleSuite = makeSuite({
      traceLinks: [makeTraceLink({ id: 'link-1', hazardKey: 'HAZ-101', workKey: 'MED-43', sigValid: false })],
      lastAuditTimestamp: '2026-01-11T00:00:00.000Z',
    });
    const signedSuite = makeSuite({
      traceLinks: [
        makeTraceLink({
          id: 'link-1',
          hazardKey: 'HAZ-101',
          workKey: 'MED-43',
          sigValid: true,
          complianceState: 'VERIFIED',
        }),
      ],
      lastAuditTimestamp: '2026-01-11T00:05:00.000Z',
    });

    const deferredPoll = createDeferred<ComplianceSummary>();
    let getSuiteCount = 0;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        getSuiteCount += 1;
        if (getSuiteCount === 1) return staleSuite;
        return deferredPoll.promise;
      }
      if (key === 'queryGraphContext') return null;
      if (key === 'signOffPart11') return signedSuite;
      throw new Error(`Unexpected resolver ${key}`);
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');

    // Switch to table view and open drawer
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    await user.click(screen.getByRole('button', { name: 'Inspect HAZ-101 lineage' }));

    // Trigger 30s poll while drawer is open
    await act(async () => {
      vi.advanceTimersByTime(30000);
    });
    expect(getSuiteCount).toBe(2);
    expect(mockedInvokeResolver).toHaveBeenCalledWith('getComplianceSuite', { skipReconcile: true });

    // Execute Part 11 sign-off while slow poll is still pending
    await user.type(
      screen.getByLabelText(/Required Attestation Phrase/i),
      PART11_ATTESTATION_PHRASE
    );
    await user.click(
      screen.getByLabelText(/I confirm I am the signer and intend this electronic attestation/i)
    );
    await user.click(
      screen.getByLabelText(/I attest that this electronic attestation/i)
    );
    await user.click(screen.getByRole('button', { name: /Sign Off Spec/i }));

    await waitFor(() => {
      expect(screen.getByText('VALID SIGNATURE')).toBeInTheDocument();
    });

    // Now resolve stale poll; UI MUST NOT revert to SIGNATURE REVOKED
    await act(async () => {
      deferredPoll.resolve(staleSuite);
      await deferredPoll.promise;
    });

    expect(screen.getByText('VALID SIGNATURE')).toBeInTheDocument();
    expect(screen.queryByText('SIGNATURE REVOKED')).not.toBeInTheDocument();
  });

  it('does not overlap slow background suite polls', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const suite = makeSuite();
    const slowPoll = createDeferred<ComplianceSummary>();
    let suiteCalls = 0;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        suiteCalls += 1;
        if (suiteCalls === 2) return slowPoll.promise;
        return suite;
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    try {
      cleanup();
      render(<App />);
      await screen.findByText('PumpGuard Live');
      expect(suiteCalls).toBe(1);

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(2);

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(2);

      await act(async () => {
        slowPoll.resolve(suite);
        await slowPoll.promise;
      });
      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(3);
    } finally {
      vi.useRealTimers();
    }
  });

  it('surfaces auth-paused background polling once and resumes it from Refresh Now', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    const suite = makeSuite();
    let suiteCalls = 0;
    let failAuth = true;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        suiteCalls += 1;
        if (failAuth && suiteCalls > 1) {
          // Structured auth marker: bare "401 authentication expired" prose no longer
          // counts as auth-like now that App matches structured markers only.
          throw new Error('HTTP 401: authentication expired');
        }
        return suite;
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    try {
      cleanup();
      render(<App />);
      await screen.findByText('PumpGuard Live');
      expect(suiteCalls).toBe(1);

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(await screen.findByRole('status')).toHaveTextContent(/Live refresh paused/i);
      expect(suiteCalls).toBe(2);

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(2);

      failAuth = false;
      await user.click(screen.getByRole('button', { name: 'Refresh Now' }));
      await waitFor(() => expect(suiteCalls).toBe(3));

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it('keeps polling on permission errors but pauses only on structured consent markers', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const suite = makeSuite();
    let suiteCalls = 0;
    let pollError: string | null = null;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        suiteCalls += 1;
        if (suiteCalls > 1 && pollError) {
          throw new Error(pollError);
        }
        return suite;
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    try {
      cleanup();
      render(<App />);
      await screen.findByText('PumpGuard Live');
      expect(suiteCalls).toBe(1);

      // Permission prose without a structured marker is NOT auth-like: no pause notice
      // and the 30s poller keeps running instead of silently halting.
      pollError = 'Forbidden: requires Jira site administrator (ADMINISTER) authorization.';
      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(2);
      expect(screen.queryByText(/Live refresh paused/i)).not.toBeInTheDocument();

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(3);

      // A structured consent marker pauses the poller once with a resume path.
      pollError = 'USER_CONSENT_REQUIRED: 401 atlassian-token-service-key';
      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(await screen.findByRole('status')).toHaveTextContent(/Live refresh paused/i);
      expect(suiteCalls).toBe(4);

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBe(4);
    } finally {
      vi.useRealTimers();
    }
  });

  it('preserves mutation error notices across focus refreshes and shows Refresh Now on malformed focus refresh', async () => {
    const suite = makeSuite();
    let nowMs = 10_000;
    const dateNowSpy = vi.spyOn(Date, 'now').mockImplementation(() => nowMs);
    let suiteCalls = 0;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        suiteCalls += 1;
        if (suiteCalls <= 2) return suite;
        if (suiteCalls === 3) return null as unknown as ComplianceSummary;
        return suite;
      }
      if (key === 'queryGraphContext') return null;
      if (key === 'bindIssueToHazard') {
        return { success: false, error: 'Forbidden: Jira issue belongs to another project' };
      }
      throw new Error(`Unexpected resolver ${key}`);
    });

    try {
      cleanup();
    render(<App />);
      await screen.findByText('PumpGuard Live');

      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: /matrix/i }));
      await user.click(screen.getByRole('button', { name: 'Inspect HAZ-101 lineage' }));
      await user.click(screen.getByRole('button', { name: /Bind/i }));

      const mutAlert = await screen.findByRole('alert');
      expect(mutAlert).toHaveTextContent(/Forbidden: Jira issue belongs to another project/i);

      // Focus refresh succeeds — mutation error notice must NOT be wiped
      nowMs += 2000;
      await act(async () => {
        fireEvent(window, new Event('focus'));
      });
      await waitFor(() => expect(suiteCalls).toBe(2));
      expect(screen.getByRole('alert')).toHaveTextContent(
        /Forbidden: Jira issue belongs to another project/i
      );

      // Dismiss mutation error, then trigger focus returning null -> Refresh Now warning
      await user.click(screen.getByRole('button', { name: 'Dismiss notification' }));
      expect(screen.queryByRole('alert')).not.toBeInTheDocument();

      nowMs += 2000;
      await act(async () => {
        fireEvent(window, new Event('focus'));
      });

      await waitFor(() => {
        expect(screen.getByRole('status')).toHaveTextContent(/showing last verified compliance state/i);
      });
      const refreshNowBtn = screen.getByRole('button', { name: 'Refresh Now' });
      await user.click(refreshNowBtn);

      await waitFor(() => {
        expect(screen.queryByRole('button', { name: 'Refresh Now' })).not.toBeInTheDocument();
      });
    } finally {
      dateNowSpy.mockRestore();
    }
  });

  it('preserves an active mutation error when a background focus refresh fails or returns malformed data', async () => {
    const suite = makeSuite();
    let nowMs = 10_000;
    const dateNowSpy = vi.spyOn(Date, 'now').mockImplementation(() => nowMs);
    let suiteCalls = 0;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        suiteCalls += 1;
        return suiteCalls === 1 ? suite : (null as unknown as ComplianceSummary);
      }
      if (key === 'queryGraphContext') return null;
      if (key === 'bindIssueToHazard') {
        return { success: false, error: 'Forbidden: Jira issue belongs to another project' };
      }
      throw new Error(`Unexpected resolver ${key}`);
    });

    try {
      cleanup();
      render(<App />);
      await screen.findByText('PumpGuard Live');

      const user = userEvent.setup();
      await user.click(screen.getByRole('button', { name: /matrix/i }));
      await user.click(screen.getByRole('button', { name: 'Inspect HAZ-101 lineage' }));
      await user.click(screen.getByRole('button', { name: /Bind/i }));

      const mutAlert = await screen.findByRole('alert');
      expect(mutAlert).toHaveTextContent(/Forbidden: Jira issue belongs to another project/i);

      // Focus refresh fails (malformed/null payload) — the actionable mutation error must survive.
      nowMs += 2000;
      await act(async () => {
        fireEvent(window, new Event('focus'));
      });
      await waitFor(() => expect(suiteCalls).toBe(2));

      expect(screen.getByRole('alert')).toHaveTextContent(
        /Forbidden: Jira issue belongs to another project/i
      );
      expect(screen.queryByText(/unexpected response/i)).not.toBeInTheDocument();
    } finally {
      dateNowSpy.mockRestore();
    }
  });

  it('prevents synchronous double-submit, disables cross-buttons while busy, and surfaces signOffPart11 null/false errors without clearing attestation', async () => {
    const suite = makeSuite();
    const deferredSync = createDeferred<Awaited<ReturnType<typeof bridgeModule.invokeResolver<'syncLiveSuite'>>>>();
    let syncCallCount = 0;

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return suite;
      if (key === 'queryGraphContext') return null;
      if (key === 'syncLiveSuite') {
        syncCallCount += 1;
        return deferredSync.promise;
      }
      if (key === 'signOffPart11') {
        return null as unknown as ComplianceSummary;
      }
      throw new Error(`Unexpected resolver ${key}`);
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    await user.click(screen.getByRole('button', { name: 'Inspect HAZ-101 lineage' }));

    const syncBtn = screen.getByRole('button', { name: /Sync Live Atlassian/i });
    const seedBtn = screen.getByRole('button', { name: /Seed Demo Suite/i });
    const testGateBtn = screen.getByRole('button', { name: /Test Human Gate/i });
    const blastBtn = screen.getByRole('button', { name: /Blast Radius/i });

    // Synchronous double-click before re-render
    fireEvent.click(syncBtn);
    fireEvent.click(syncBtn);
    expect(syncCallCount).toBe(1);

    await waitFor(() => {
      expect(syncBtn).toBeDisabled();
      expect(seedBtn).toBeDisabled();
      expect(testGateBtn).toBeDisabled();
      expect(blastBtn).toBeDisabled();
      expect(screen.getByRole('button', { name: /Bind/i })).toBeDisabled();
      expect(screen.getByRole('button', { name: /Record Test Result/i })).toBeDisabled();
    });

    await act(async () => {
      deferredSync.resolve({
        success: false,
        datasetMode: 'LIVE',
        jiraIssuesScanned: 4,
        confluencePagesScanned: 2,
        linkedPairsFound: 0,
        driftDetectedCount: 0,
        warnings: ['No safety-tracked Jira issues matched the live sync query.'],
        summary: suite,
      });
    });

    await waitFor(() => {
      expect(screen.getByRole('status')).toHaveTextContent(
        /No safety-tracked Jira issues matched the live sync query/i
      );
      expect(syncBtn).toBeEnabled();
    });

    // Test signOffPart11 returning null retains drawer attestation inputs
    const phraseInput = screen.getByLabelText(/Required Attestation Phrase/i);
    const pwdBox = screen.getByLabelText(/I confirm I am the signer and intend this electronic attestation/i);
    const attBox = screen.getByLabelText(/I attest that this electronic attestation/i);

    await user.type(phraseInput, PART11_ATTESTATION_PHRASE);
    await user.click(pwdBox);
    await user.click(attBox);
    await user.click(screen.getByRole('button', { name: /Sign Off Spec/i }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/Electronic attestation/i);
    });
    expect(phraseInput).toHaveValue(PART11_ATTESTATION_PHRASE);
    expect(pwdBox).toBeChecked();
    expect(attBox).toBeChecked();
  });

  it('gates LIVE Seed Demo Suite behind ConfirmSeedModal and passes confirmOverwriteLive: true on confirm', async () => {
    const liveSuite = makeSuite({ datasetMode: 'LIVE' });
    const demoSuite = makeSuite({ datasetMode: 'DEMO' });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return liveSuite;
      if (key === 'seedDemoSuite') {
        return {
          success: true,
          confluenceEnabled: true,
          summary: demoSuite,
          message: 'Seeded demo suite',
        };
      }
      throw new Error(`Unexpected resolver ${key}`);
    });

    cleanup();
    render(<App />);
    await screen.findByText(/LIVE ATLASSIAN SNAPSHOT/i);

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));

    const confirmDialog = await screen.findByRole('alertdialog');
    expect(confirmDialog).toHaveTextContent(/Overwrite Initialized LIVE Data with DEMO Suite/i);
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('seedDemoSuite', expect.anything());

    await user.click(within(confirmDialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('seedDemoSuite', expect.anything());

    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));
    const reopened = await screen.findByRole('alertdialog');
    await user.click(
      within(reopened).getByRole('button', { name: /Confirm Overwrite & Seed Demo/i })
    );

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('seedDemoSuite', {
        confirmOverwriteLive: true,
      });
      expect(screen.getByText('DEMO DATASET — MODELED RECORDS')).toBeInTheDocument();
    });
  });

  it('computes handleTestTransition precedence cleanly across global, panel issueKey, bound row, and unbound row', async () => {
    // 1. Outside issuePanel with no row selected -> { scope: 'global' }
    const suiteOutside = makeSuite({
      traceLinks: [
        makeTraceLink({ id: 'link-bound', hazardKey: 'HAZ-101', workKey: 'MED-43' }),
        makeTraceLink({ id: 'link-unbound', hazardKey: 'HAZ-102', workKey: '' }),
      ],
    });
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return suiteOutside;
      if (key === 'queryGraphContext') return null;
      if (key === 'simulateTransition') {
        return { result: false, errorMessage: 'Blocked' };
      }
      throw new Error(`Unexpected resolver ${key}`);
    });

    const user = userEvent.setup();
    const { unmount } = render(<App />);
    await screen.findByText('PumpGuard Live');

    await user.click(screen.getByRole('button', { name: /Test Human Gate/i }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('simulateTransition', {
        scope: 'global',
      });
    });
    unmount();

    // 2. Inside jira:issuePanel (MED-10) -> MED-10 when unselected, MED-43 when bound row selected, global when unbound row selected
    vi.clearAllMocks();
    mockedEnableForgeTheme.mockResolvedValue(true);
    mockedGetForgeContext.mockResolvedValue(
      makeFullContext({
        type: 'jira:issuePanel',
        issue: { key: 'MED-10' },
        project: { key: 'MED' },
      })
    );
    mockedInvokeResolver.mockImplementation(async (key, payload) => {
      if (key === 'getComplianceSuite') return suiteOutside;
      if (key === 'queryGraphContext') return null;
      if (key === 'simulateTransition') {
        const p = payload as { issueKey?: string; scope?: string } | undefined;
        return {
          result: p?.scope === 'issue',
          evaluatedIssueKey: p?.issueKey,
        };
      }
      throw new Error(`Unexpected resolver ${key}`);
    });

    cleanup();
    render(<App />);
    await screen.findByText(/Jira Issue: MED-10/i);

    await user.click(screen.getByRole('button', { name: /Test Human Gate/i }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('simulateTransition', {
        issueKey: 'MED-10',
        scope: 'issue',
      });
    });
    await user.click(screen.getByRole('button', { name: 'Close Intercept Dialog' }));

    // Select bound row HAZ-101 (MED-43)
    await user.click(screen.getByRole('button', { name: 'Inspect HAZ-101 lineage' }));
    await user.click(screen.getByRole('button', { name: /Test Human Gate/i }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('simulateTransition', {
        issueKey: 'MED-43',
        scope: 'issue',
      });
    });
    await user.click(screen.getByRole('button', { name: 'Close Intercept Dialog' }));

    // Select unbound row HAZ-102 (workKey = '') inside MED-10 panel -> MUST send { scope: 'global' }
    await user.click(screen.getByRole('button', { name: 'Inspect HAZ-102 lineage' }));
    await user.click(screen.getByRole('button', { name: /Test Human Gate/i }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenLastCalledWith('simulateTransition', {
        scope: 'global',
      });
    });
  });

  it('renders UNINITIALIZED (NO DATA) and No Records for 0-hazard suites and avoids All Valid on unsigned suites', () => {
    const emptySuite = makeSuite({
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      traceLinks: [],
      releaseBlocked: true,
      blockingReasons: ['Suite uninitialized'],
    });
    const noop = () => {};

    const { rerender } = render(
      <AuditHeader
        summary={emptySuite}
        panelContext={{ extensionType: 'jira:projectPage', isCompactPanel: false, isConfluence: false }}
        activeView="graph"
        onToggleView={noop}
        onSeed={noop}
        onSyncLive={noop}
        onOpenAuditLog={noop}
        onOpenExport={noop}
        onTestTransition={noop}
        onAnalyzeBlastRadius={noop}
        isSeeding={false}
        isSyncingLive={false}
        isAnalyzingBlastRadius={false}
      />
    );

    expect(screen.getAllByText('UNINITIALIZED (NO DATA)').length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText('No Records')).toBeInTheDocument();
    expect(screen.queryByText('All Valid')).not.toBeInTheDocument();
    expect(screen.queryByText('AUDIT READY (ZERO GAPS)')).not.toBeInTheDocument();

    const unsignedSuite = makeSuite({
      signatureDriftCount: 0,
      traceLinks: [makeTraceLink({ id: 'link-u', sigValid: false })],
    });
    unsignedSuite.traceLinks[0].spec.isSignatureInvalidated = false;

    rerender(
      <AuditHeader
        summary={unsignedSuite}
        panelContext={{ extensionType: 'jira:projectPage', isCompactPanel: false, isConfluence: false }}
        activeView="graph"
        onToggleView={noop}
        onSeed={noop}
        onSyncLive={noop}
        onOpenAuditLog={noop}
        onOpenExport={noop}
        onTestTransition={noop}
        onAnalyzeBlastRadius={noop}
        isSeeding={false}
        isSyncingLive={false}
        isAnalyzingBlastRadius={false}
      />
    );

    // The fixture signature carries artifactSha256 metadata with isValid=false, so the
    // per-link predicate classifies it as drift ("1 Drifted") instead of the old
    // backend-delta math ("1 Unsigned / Invalid").
    expect(screen.getByText('1 Drifted')).toBeInTheDocument();
    expect(screen.queryByText('All Valid')).not.toBeInTheDocument();
  });

  it('forwards linkId, specId, cleared test strings, and Part 11 attestation fields through App handlers', async () => {
    const initial = makeSuite();
    const updated = makeSuite({
      traceLinks: [
        makeTraceLink({
          id: 'link-1',
          hazardKey: 'HAZ-101',
          workKey: 'MED-43',
          sigValid: true,
          complianceState: 'VERIFIED',
        }),
      ],
    });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return initial;
      if (key === 'queryGraphContext') return null;
      if (key === 'bindIssueToHazard') return { success: true, summary: initial };
      if (key === 'recordTestResult') return updated;
      if (key === 'signOffPart11') return updated;
      throw new Error(`Unexpected resolver ${key}`);
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');

    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    await user.click(screen.getByRole('button', { name: 'Inspect HAZ-101 lineage' }));

    const bindInput = screen.getByLabelText(/Bind Jira Issue Key/i);
    await user.clear(bindInput);
    await user.type(bindInput, 'MED-99');
    await user.click(screen.getByRole('button', { name: /Bind/i }));

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('bindIssueToHazard', {
        hazardKey: 'HAZ-101',
        issueKey: 'MED-99',
        linkId: 'link-1',
      });
    });

    await user.clear(screen.getByLabelText('Evidence URL'));
    await user.clear(screen.getByLabelText('Test execution notes'));
    await user.click(screen.getByRole('button', { name: /Record Test Result/i }));

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('recordTestResult', {
        hazardKey: 'HAZ-101',
        linkId: 'link-1',
        testKey: 'TEST-link-1',
        status: 'PASSED',
        evidenceUrl: '',
        notes: '',
      });
    });

    await user.type(
      screen.getByLabelText(/Required Attestation Phrase/i),
      PART11_ATTESTATION_PHRASE
    );
    await user.click(
      screen.getByLabelText(/I confirm I am the signer and intend this electronic attestation/i)
    );
    await user.click(screen.getByLabelText(/I attest that this electronic attestation/i));
    await user.click(screen.getByRole('button', { name: /Sign Off Spec/i }));

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('signOffPart11', {
        hazardKey: 'HAZ-101',
        linkId: 'link-1',
        specId: 'spec-link-1',
        meaning: 'Safety verification sign-off',
        attestationConfirmed: true,
        attestationChecked: true,
        attestationPhrase: PART11_ATTESTATION_PHRASE,
      });
    });
  });

  it('defaults large workspaces (>= 25 links) to Matrix view and renders CONFIGURED CHECKS PASSED', async () => {
    const verified25 = Array.from({ length: 25 }, (_, idx) =>
      makeTraceLink({
        id: `link-${idx + 1}`,
        hazardKey: `HAZ-${idx + 1}`,
        workKey: `MED-${idx + 1}`,
        complianceState: 'VERIFIED',
        testStatus: 'PASSED',
        sigValid: true,
      })
    );
    const largeSuite = makeSuite({
      datasetMode: 'LIVE',
      totalHazards: 25,
      classCCount: 25,
      verifiedPercentage: 100,
      releaseBlocked: false,
      blockingReasons: [],
      traceLinks: verified25,
    });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return largeSuite;
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);

    await waitFor(() => {
      expect(screen.getByPlaceholderText(/Filter by Hazard ID/i)).toBeInTheDocument();
    });
    expect(screen.getByText('CONFIGURED CHECKS PASSED')).toBeInTheDocument();
    expect(screen.queryByText('AUDIT READY (ZERO GAPS)')).not.toBeInTheDocument();
  });

  it('creates a linked Jira re-verification task from InspectionDrawer in LIVE mode', async () => {
    const user = userEvent.setup();
    const brokenLink = makeTraceLink({
      id: 'link-broken',
      hazardKey: 'HAZ-1',
      workKey: 'MED-1',
      complianceState: 'SIGNATURE_DRIFT',
      testStatus: 'UNTESTED',
      sigValid: false,
    });
    brokenLink.violations = ['Cryptographic Signature Drift: SRS modified'];
    const brokenSuite = makeSuite({
      datasetMode: 'LIVE',
      totalHazards: 1,
      classCCount: 1,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Cryptographic Signature Drift: SRS modified'],
      traceLinks: [brokenLink],
    });
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return brokenSuite;
      if (key === 'queryGraphContext') return null;
      if (key === 'createReverificationTask') {
        return {
          success: true,
          createdIssueKey: 'MED-300',
          linkedIssueKeys: ['MED-1'],
          projectKey: 'MED',
          summary: brokenSuite,
        };
      }
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    const inspectButton = await screen.findByRole('button', { name: /Inspect HAZ-1 lineage/i });
    await user.click(inspectButton);
    await user.click(await screen.findByRole('button', { name: /Create Re-Verification Jira Task/i }));

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('createReverificationTask', {
        hazardKey: 'HAZ-1',
        linkId: 'link-broken',
        issueKey: 'MED-1',
        reason: 'Cryptographic Signature Drift: SRS modified',
      });
    });

    // When a re-verification task is already linked on the TraceLink, no duplicate creation CTA is offered
    const linkedLink = makeTraceLink({
      id: 'link-linked-rev',
      hazardKey: 'HAZ-2',
      workKey: 'MED-2',
      complianceState: 'SIGNATURE_DRIFT',
      testStatus: 'UNTESTED',
      sigValid: false,
    });
    linkedLink.reverificationTaskKey = 'MED-300';
    linkedLink.violations = ['Cryptographic Signature Drift: SRS modified'];
    const linkedSuite = makeSuite({
      datasetMode: 'LIVE',
      totalHazards: 1,
      classCCount: 1,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Cryptographic Signature Drift: SRS modified'],
      traceLinks: [linkedLink],
    });
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return linkedSuite;
      if (key === 'queryGraphContext') return null;
      return null;
    });
    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    const inspectLinked = await screen.findByRole('button', { name: /Inspect HAZ-2 lineage/i });
    await user.click(inspectLinked);
    expect(await screen.findByText(/Linked Re-Verification Jira Task: MED-300/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Create Re-Verification Jira Task/i })).not.toBeInTheDocument();
  });

  it('shows Resume Sync when syncIncomplete is true and surfaces honest warning on partial Jira link failure', async () => {
    const user = userEvent.setup();
    const brokenLink = makeTraceLink({
      id: 'link-incomplete-sync',
      hazardKey: 'HAZ-9',
      workKey: 'MED-9',
      complianceState: 'SIGNATURE_DRIFT',
      testStatus: 'UNTESTED',
      sigValid: false,
    });
    brokenLink.violations = ['Cryptographic Signature Drift: SRS modified'];
    const incompleteSuite = makeSuite({
      datasetMode: 'LIVE',
      totalHazards: 1,
      classCCount: 1,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Live Atlassian synchronization is incomplete (truncated).'],
      traceLinks: [brokenLink],
    });
    incompleteSuite.syncIncomplete = true;

    const completedSuite = makeSuite({
      datasetMode: 'LIVE',
      totalHazards: 1,
      classCCount: 1,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Cryptographic Signature Drift: SRS modified'],
      traceLinks: [brokenLink],
    });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return incompleteSuite;
      if (key === 'queryGraphContext') return null;
      if (key === 'syncLiveSuite') {
        return {
          success: true,
          datasetMode: 'LIVE',
          jiraIssuesScanned: 2,
          confluencePagesScanned: 1,
          linkedPairsFound: 1,
          driftDetectedCount: 1,
          truncated: false,
          resumedFromCursor: true,
          warnings: [],
          summary: completedSuite,
        };
      }
      if (key === 'createReverificationTask') {
        return {
          success: false,
          partialSuccess: true,
          fullyLinked: false,
          createdIssueKey: 'MED-301',
          linkedIssueKeys: ['MED-9'],
          failedLinkKeys: ['HAZ-9'],
          projectKey: 'MED',
          summary: completedSuite,
        };
      }
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');
    expect(screen.getByText(/SYNC INCOMPLETE — GLOBAL GATE BLOCKED/i)).toBeInTheDocument();
    const resumeBtn = screen.getByRole('button', { name: /Resume Sync/i });
    await user.click(resumeBtn);

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('syncLiveSuite', {
        projectKey: 'MED',
        resumeFromCursor: true,
      });
    });

    await user.click(screen.getByRole('button', { name: /matrix/i }));
    await user.click(await screen.findByRole('button', { name: /Inspect HAZ-9 lineage/i }));
    await user.click(await screen.findByRole('button', { name: /Create Re-Verification Jira Task/i }));

    expect(
      await screen.findByText(/Created Jira re-verification task MED-301, but failed to link: HAZ-9/i)
    ).toBeInTheDocument();
  });

  it('pauses background 30s polling when initial/auth load fails and resumes on Retry Live Load', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    let suiteCalls = 0;
    let shouldFail = true;
    const recoveredSuite = makeSuite({ datasetMode: 'LIVE', traceLinks: [] });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        suiteCalls += 1;
        if (shouldFail) {
          throw new Error('NEEDS_AUTHENTICATION_ERR: 401');
        }
        return recoveredSuite;
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    try {
      render(<App />);
      await screen.findByText(/Live compliance suite could not be loaded/i);
      const callsAfterFailure = suiteCalls;

      await act(async () => {
        vi.advanceTimersByTime(60000);
      });
      expect(suiteCalls).toBe(callsAfterFailure);

      shouldFail = false;
      await user.click(screen.getByRole('button', { name: /Retry Live Load/i }));
      await screen.findByText('PumpGuard Live');
      const callsAfterRetry = suiteCalls;

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });
      expect(suiteCalls).toBeGreaterThan(callsAfterRetry);
    } finally {
      vi.useRealTimers();
    }
  });

  it('renders 4-step live onboarding instructions in uninitialized LIVE state across Graph and Matrix views', async () => {
    const user = userEvent.setup();
    const uninitializedLive = makeSuite({
      projectName: 'Uninitialized Live Workspace',
      datasetMode: 'LIVE',
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Run Sync Live Atlassian to scan Jira & Confluence artifacts.'],
      traceLinks: [],
    });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return uninitializedLive;
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('Uninitialized Live Workspace');

    // Graph view (default) must show the guided 4-step live onboarding instructions
    expect(screen.getByText(/Connect Your Live Jira & Confluence Artifacts/i)).toBeInTheDocument();
    expect(screen.getByText(/class-a, class-b, or class-c/i)).toBeInTheDocument();
    expect(screen.getByText(/21 CFR Part 11/i)).toBeInTheDocument();

    // Switching to Matrix view must also show the 4-step live onboarding card
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    expect(screen.getByText(/Connect Your Live Jira & Confluence Artifacts/i)).toBeInTheDocument();
  });

  it('creates a live proof chain from onboarding with the current Jira project context', async () => {
    const user = userEvent.setup();
    const uninitializedLive = makeSuite({
      projectName: 'Uninitialized Live Workspace',
      datasetMode: 'LIVE',
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Run Sync Live Atlassian to scan Jira & Confluence artifacts.'],
      traceLinks: [],
    });
    const createdSummary = makeSuite({
      projectName: 'Created Proof Workspace',
      traceLinks: [
        makeTraceLink({ id: 'proof-link', hazardKey: 'MED-101', workKey: 'MED-103', sigValid: false }),
      ],
    });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return uninitializedLive;
      if (key === 'createLiveProofScenario') {
        return {
          success: true,
          projectKey: 'MED',
          spaceId: '555',
          pageId: '987',
          pageTitle: 'SRS MedTrace Live Proof MED',
          pageUrl: 'https://example.atlassian.net/wiki/pages/viewpage.action?pageId=987',
          hazardIssueKey: 'MED-101',
          workIssueKey: 'MED-103',
          testIssueKey: 'MED-102',
          issueLinksCreated: ['MED-101->MED-103', 'MED-102->MED-103'],
          remoteLinkCreated: true,
          warnings: [],
          summary: createdSummary,
        };
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    const createButton = await screen.findByRole('button', { name: /Create Live Proof Chain/i });
    await waitFor(() => expect(createButton).toBeEnabled());
    await user.click(createButton);

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('createLiveProofScenario', {
        projectKey: 'MED',
      });
    });
    expect(await screen.findByText(/Created live proof chain: Confluence page 987/i)).toBeInTheDocument();
    expect(screen.getByText(/record HTTPS test evidence and sign off/i)).toBeInTheDocument();

    // The judge's next physical action is editing that page, so the notice must link to it.
    const pageLink = await screen.findByRole('link', { name: /Open Confluence page 987/i });
    expect(pageLink).toHaveAttribute(
      'href',
      'https://example.atlassian.net/wiki/pages/viewpage.action?pageId=987'
    );
    expect(pageLink).toHaveAttribute('target', '_blank');
    expect(pageLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(pageLink).toHaveTextContent('SRS MedTrace Live Proof MED');
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
  });

  it('reconciles Confluence on window focus without skipReconcile while interval polling stays cache-only', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const suite = makeSuite();
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return suite;
      if (key === 'queryGraphContext') return null;
      return null;
    });

    const dateNowSpy = vi.spyOn(Date, 'now').mockReturnValue(20_000);
    try {
      cleanup();
      render(<App />);
      await screen.findByText('PumpGuard Live');
      await waitFor(() => expect(mockedInvokeResolver).toHaveBeenCalledWith('getComplianceSuite'));

      mockedInvokeResolver.mockClear();

      await act(async () => {
        fireEvent(window, new Event('focus'));
      });

      // Returning from editing Confluence must trigger a full reconcile, so focus must NOT skip it.
      await waitFor(() => {
        expect(mockedInvokeResolver).toHaveBeenCalledWith('getComplianceSuite');
      });
      expect(mockedInvokeResolver).not.toHaveBeenCalledWith('getComplianceSuite', { skipReconcile: true });

      mockedInvokeResolver.mockClear();

      await act(async () => {
        vi.advanceTimersByTime(30000);
      });

      // Interval polling remains cache-only to avoid a Confluence sweep every 30s.
      expect(mockedInvokeResolver).toHaveBeenCalledWith('getComplianceSuite', { skipReconcile: true });
    } finally {
      dateNowSpy.mockRestore();
      vi.useRealTimers();
    }
  });

  it('renders the onboarding card for a zero-link non-LIVE suite instead of a dead end', async () => {
    const user = userEvent.setup();
    const emptyDemo = makeSuite({
      projectName: 'Empty Demo Workspace',
      datasetMode: 'DEMO',
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['No artifacts synced yet.'],
      traceLinks: [],
    });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return emptyDemo;
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('Empty Demo Workspace');

    // Graph view (default) must show the guided onboarding card, not a blank canvas
    expect(screen.getByText(/Connect Your Live Jira & Confluence Artifacts/i)).toBeInTheDocument();

    // Matrix view must not fall back to a button-less "no records" dead end
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    expect(screen.getByText(/Connect Your Live Jira & Confluence Artifacts/i)).toBeInTheDocument();
  });

  it('posts a success notice after a clean live sync with no warnings', async () => {
    const user = userEvent.setup();
    const suite = makeSuite();

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return suite;
      if (key === 'queryGraphContext') return null;
      if (key === 'syncLiveSuite') {
        return {
          success: true,
          datasetMode: 'LIVE',
          jiraIssuesScanned: 3,
          confluencePagesScanned: 2,
          linkedPairsFound: 1,
          driftDetectedCount: 0,
          truncated: false,
          warnings: [],
          skippedUntaggedCount: 0,
          summary: suite,
        };
      }
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');

    await user.click(screen.getByRole('button', { name: /Sync Live Atlassian/i }));

    const notice = await screen.findByRole('status');
    expect(notice).toHaveTextContent(
      /Live sync scanned 3 Jira issue\(s\) and 2 Confluence page\(s\): 1 trace link\(s\) active/i
    );
  });

  it('shows a non-overwrite demo-load confirm for fresh uninitialized LIVE and keeps overwrite copy + confirmOverwriteLive for initialized LIVE', async () => {
    const user = userEvent.setup();
    const uninitializedLive = makeSuite({
      projectName: 'Fresh Live Workspace',
      datasetMode: 'LIVE',
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Run Sync Live Atlassian to scan Jira & Confluence artifacts.'],
      traceLinks: [],
    });
    const demoSuite = makeSuite({ datasetMode: 'DEMO' });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return uninitializedLive;
      if (key === 'seedDemoSuite') {
        return {
          success: true,
          confluenceEnabled: true,
          summary: demoSuite,
          message: 'Seeded demo suite',
        };
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    // Fresh install: zero-data LIVE must NOT claim overwrite or admin requirements
    cleanup();
    render(<App />);
    await screen.findByText('Fresh Live Workspace');

    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));
    const freshDialog = await screen.findByRole('alertdialog');
    expect(freshDialog).toHaveTextContent(/Load the Demo Dataset into This Workspace/i);
    expect(freshDialog).toHaveTextContent(/loads the demo dataset/i);
    expect(freshDialog).not.toHaveTextContent(/Destructive Dataset Overwrite Warning/i);
    expect(freshDialog).not.toHaveTextContent(/Overwrite Initialized LIVE Data/i);
    expect(freshDialog).not.toHaveTextContent(/ADMINISTER/i);
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('seedDemoSuite', expect.anything());

    await user.click(within(freshDialog).getByRole('button', { name: 'Load Demo Dataset' }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('seedDemoSuite', undefined);
      expect(screen.getByText('DEMO DATASET — MODELED RECORDS')).toBeInTheDocument();
    });

    // Initialized LIVE: identical overwrite copy and confirmOverwriteLive: true as before
    const initializedLive = makeSuite({ datasetMode: 'LIVE' });
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return initializedLive;
      if (key === 'seedDemoSuite') {
        return {
          success: true,
          confluenceEnabled: true,
          summary: demoSuite,
          message: 'Seeded demo suite',
        };
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText(/LIVE ATLASSIAN SNAPSHOT/i);

    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));
    const overwriteDialog = await screen.findByRole('alertdialog');
    expect(overwriteDialog).toHaveTextContent(/Overwrite Initialized LIVE Data with DEMO Suite/i);
    expect(overwriteDialog).toHaveTextContent(/ADMINISTER/);

    await user.click(
      within(overwriteDialog).getByRole('button', { name: /Confirm Overwrite & Seed Demo/i })
    );
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('seedDemoSuite', {
        confirmOverwriteLive: true,
      });
    });
  });

  it('gates a DEMO reseed that would discard recorded links behind ConfirmSeedModal and proceeds only on confirm', async () => {
    const user = userEvent.setup();
    const demoSuite = makeSuite({ datasetMode: 'DEMO' });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return demoSuite;
      if (key === 'seedDemoSuite') {
        return {
          success: true,
          confluenceEnabled: true,
          summary: demoSuite,
          message: 'Seeded demo suite',
        };
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('DEMO DATASET — MODELED RECORDS');

    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));

    // An initialized DEMO suite with recorded links must show the (revived) DEMO branch
    // of the modal instead of wiping the recorded links on a single misclick.
    const demoDialog = await screen.findByRole('alertdialog');
    expect(demoDialog).toHaveTextContent(/Reset Active DEMO Compliance Suite/i);
    expect(demoDialog).toHaveTextContent(/baseline demonstration dataset/i);
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('seedDemoSuite', expect.anything());

    await user.click(within(demoDialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('seedDemoSuite', expect.anything());

    // Reseed proceeds only after explicit confirmation, with no confirmOverwriteLive payload.
    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));
    const reopened = await screen.findByRole('alertdialog');
    await user.click(
      within(reopened).getByRole('button', { name: /Confirm Overwrite & Seed Demo/i })
    );

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('seedDemoSuite', undefined);
    });
    expect(await screen.findByText('DEMO DATASET — MODELED RECORDS')).toBeInTheDocument();
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });

  it('seeds an empty uninitialized DEMO suite directly without a confirmation dialog', async () => {
    const user = userEvent.setup();
    const emptyDemo = makeSuite({
      projectName: 'Empty Demo Workspace',
      datasetMode: 'DEMO',
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['No artifacts synced yet.'],
      traceLinks: [],
    });
    const seededSuite = makeSuite({ datasetMode: 'DEMO' });

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return emptyDemo;
      if (key === 'seedDemoSuite') {
        return {
          success: true,
          confluenceEnabled: true,
          summary: seededSuite,
          message: 'Seeded demo suite',
        };
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('Empty Demo Workspace');

    // First seed into an empty, uninitialized suite runs immediately: nothing to lose.
    await user.click(screen.getByRole('button', { name: /Seed Demo Suite/i }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('seedDemoSuite', undefined);
    });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(await screen.findByText('DEMO DATASET — MODELED RECORDS')).toBeInTheDocument();
  });

  it('renders Confluence consent guidance with Jira entry point for auth-like initial load failure on Confluence surfaces', async () => {
    mockedGetForgeContext.mockResolvedValue(
      makeFullContext({ type: 'confluence:globalPage', space: { id: '555' } })
    );
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        throw new Error('USER_CONSENT_REQUIRED: 401 atlassian-token-service-key');
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);

    // Honest raw error copy is still shown, fail-closed
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Live compliance suite could not be loaded/i);
    expect(alert).toHaveTextContent(/USER_CONSENT_REQUIRED/);

    const guidance = await screen.findByRole('note', { name: 'Confluence consent guidance' });
    expect(guidance).toHaveTextContent(/Forge storage for Confluence could not be reached/i);
    expect(guidance).toHaveTextContent(/Open MedTrace from a Jira project page/i);
    expect(guidance).toHaveTextContent(/Apps/);

    expect(screen.getByRole('button', { name: /Retry Live Load/i })).toBeInTheDocument();
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('seedDemoSuite', expect.anything());
  });

  it('keeps the honest auth-failure copy on Jira surfaces without Confluence guidance', async () => {
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') {
        throw new Error('USER_CONSENT_REQUIRED: 401 atlassian-token-service-key');
      }
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/Live compliance suite could not be loaded/i);
    expect(alert).toHaveTextContent(/USER_CONSENT_REQUIRED/);
    expect(screen.getByRole('button', { name: /Retry Live Load/i })).toBeInTheDocument();

    // Give the (Jira) context resolution a moment; no Confluence note must ever appear
    await waitFor(() => {
      expect(screen.queryByRole('note', { name: 'Confluence consent guidance' })).not.toBeInTheDocument();
    });
  });

  it('gates DEMO-mode Sync Live Atlassian behind a demo-reset confirm and syncs directly in LIVE mode', async () => {
    const user = userEvent.setup();
    const demoSuite = makeSuite({ datasetMode: 'DEMO' });
    const liveSuite = makeSuite({ datasetMode: 'LIVE' });
    const syncResponse = {
      success: true,
      datasetMode: 'LIVE' as const,
      jiraIssuesScanned: 3,
      confluencePagesScanned: 1,
      linkedPairsFound: 1,
      driftDetectedCount: 0,
      truncated: false,
      warnings: [],
      summary: liveSuite,
    };

    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return demoSuite;
      if (key === 'syncLiveSuite') return syncResponse;
      if (key === 'queryGraphContext') return null;
      return null;
    });

    // DEMO mode: sync must first explain the demo-reset risk
    cleanup();
    render(<App />);
    await screen.findByText('DEMO DATASET — MODELED RECORDS');

    await user.click(screen.getByRole('button', { name: /Sync Live Atlassian/i }));
    const demoDialog = await screen.findByRole('alertdialog');
    expect(demoDialog).toHaveTextContent(/Sync Live Atlassian While in DEMO Mode/i);
    expect(demoDialog).toHaveTextContent(/can reset the demo dataset/i);
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('syncLiveSuite', expect.anything());

    await user.click(within(demoDialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    expect(mockedInvokeResolver).not.toHaveBeenCalledWith('syncLiveSuite', expect.anything());

    await user.click(screen.getByRole('button', { name: /Sync Live Atlassian/i }));
    const reopened = await screen.findByRole('alertdialog');
    await user.click(within(reopened).getByRole('button', { name: /Confirm & Sync Live Data/i }));

    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('syncLiveSuite', { projectKey: 'MED' });
    });
    await waitFor(() => {
      expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
    });

    // LIVE mode: no extra dialog, sync runs directly
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return liveSuite;
      if (key === 'syncLiveSuite') return syncResponse;
      if (key === 'queryGraphContext') return null;
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText(/LIVE ATLASSIAN SNAPSHOT/i);

    await user.click(screen.getByRole('button', { name: /Sync Live Atlassian/i }));
    await waitFor(() => {
      expect(mockedInvokeResolver).toHaveBeenCalledWith('syncLiveSuite', { projectKey: 'MED' });
    });
    expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument();
  });

  it('surfaces a failing drawer mutation as a visible inline role=alert above the drawer', async () => {
    const user = userEvent.setup();
    const brokenLink = makeTraceLink({
      id: 'link-mutation-fail',
      hazardKey: 'HAZ-9',
      workKey: 'MED-9',
      complianceState: 'SIGNATURE_DRIFT',
      testStatus: 'UNTESTED',
      sigValid: false,
    });
    brokenLink.violations = ['Cryptographic Signature Drift: SRS modified'];
    const suite = makeSuite({
      datasetMode: 'LIVE',
      totalHazards: 1,
      classCCount: 1,
      verifiedPercentage: 0,
      releaseBlocked: true,
      blockingReasons: ['Cryptographic Signature Drift: SRS modified'],
      traceLinks: [brokenLink],
    });
    mockedInvokeResolver.mockImplementation(async (key) => {
      if (key === 'getComplianceSuite') return suite;
      if (key === 'queryGraphContext') return null;
      if (key === 'createReverificationTask') throw new Error('jira link permission denied');
      return null;
    });

    cleanup();
    render(<App />);
    await screen.findByText('PumpGuard Live');
    await user.click(screen.getByRole('button', { name: /matrix/i }));
    await user.click(await screen.findByRole('button', { name: /Inspect HAZ-9 lineage/i }));

    const drawer = await screen.findByRole('dialog');
    await user.click(
      await within(drawer).findByRole('button', { name: /Create Re-Verification Jira Task/i })
    );

    const banner = await within(drawer).findByTestId('drawer-action-notice');
    expect(banner).toHaveAttribute('role', 'alert');
    expect(banner).toHaveTextContent(/Failed to create re-verification Jira task.*jira link permission denied/i);
  });
});
