import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { TransitionModal } from '../components/TransitionModal';
import { ComplianceSummary, TraceLink } from '../types';

function makeLink(workKey: string, complianceState: TraceLink['complianceState']): TraceLink {
  return {
    id: `link-${workKey}`,
    hazard: {
      id: 'haz-1',
      key: 'HAZ-101',
      title: 'Hazard 101',
      riskClass: 'CLASS_C',
      severity: 'CRITICAL',
      probability: 'REMOTE',
      mitigationRequirementId: 'SRS-1',
      status: complianceState === 'VERIFIED' ? 'MITIGATED' : 'ACTION_REQUIRED',
    },
    spec: {
      id: 'spec-1',
      title: 'SRS-1',
      version: 1,
      sha256Hash: 'abc',
      lastSignedHash: 'abc',
      isSignatureInvalidated: false,
      contentSnippet: 'Spec',
      lastUpdated: '2026-01-01T00:00:00.000Z',
    },
    work: {
      id: 'work-1',
      key: workKey,
      title: 'Task',
      status: 'Done',
      assignee: 'Alice',
    },
    test: {
      id: 'test-1',
      testKey: 'TEST-1',
      title: 'Test',
      testType: 'Unit Test',
      status: complianceState === 'VERIFIED' ? 'PASSED' : 'FAILED',
    },
    signature: {
      id: 'sig-1',
      signedBy: 'Alice',
      signedAt: '2026-01-01T00:00:00.000Z',
      role: 'QA',
      meaning: 'Approved',
      artifactSha256: 'abc',
      isValid: complianceState === 'VERIFIED',
    },
    complianceState,
    violations: complianceState === 'VERIFIED' ? [] : ['Safety violation'],
  };
}

function makeSummary(overrides?: Partial<ComplianceSummary>): ComplianceSummary {
  return {
    projectName: 'PumpGuard Live',
    datasetMode: 'LIVE',
    initialized: true,
    standards: ['IEC 62304'],
    totalHazards: 1,
    classCCount: 1,
    classBCount: 0,
    classACount: 0,
    verifiedPercentage: 100,
    releaseBlocked: false,
    blockingReasons: [],
    signatureDriftCount: 0,
    traceLinks: [makeLink('MED-42', 'VERIFIED')],
    lastAuditTimestamp: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

describe('FE-04: TransitionModal global vs issue gate and fail-closed empty suite', () => {
  it('renders No Trace Links Configured and stays blocked for 0-hazard / uninitialized global gate even if result=true', () => {
    const emptySummary = makeSummary({
      initialized: false,
      totalHazards: 0,
      classCCount: 0,
      verifiedPercentage: 0,
      traceLinks: [],
      releaseBlocked: true,
      blockingReasons: ['Suite uninitialized'],
    });

    render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: true }}
        summary={emptySummary}
      />
    );

    expect(screen.getByText(/GLOBAL RELEASE GATE/)).toBeInTheDocument();
    expect(screen.getByText('Transition to "Done" Blocked')).toBeInTheDocument();
    expect(
      screen.getByText(
        'No Trace Links Configured — Sync Live Atlassian artifacts or seed a dataset before release'
      )
    ).toBeInTheDocument();
    expect(screen.queryByText(/All 0 hazard trace links verified/i)).not.toBeInTheDocument();
  });

  it('renders evalError cleanly when backend is unreachable', () => {
    render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{
          result: false,
          evaluatedIssueKey: 'MED-42',
          evalError: 'Forge backend unreachable',
        }}
        summary={makeSummary()}
      />
    );

    expect(screen.getByText(/ISSUE MED-42/)).toBeInTheDocument();
    expect(screen.getByText('Gate Evaluation Failed')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Forge backend unreachable');
  });

  it('distinguishes unlinked permitted issue from verified linked issue and global gate', () => {
    const blockedSummary = makeSummary({
      releaseBlocked: true,
      blockingReasons: ['HAZ-101 requires review'],
      traceLinks: [makeLink('MED-42', 'SAFETY_VIOLATION')],
    });

    const { rerender } = render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: true, evaluatedIssueKey: 'MED-999' }}
        summary={blockedSummary}
      />
    );

    expect(screen.getByText(/ISSUE MED-999/)).toBeInTheDocument();
    expect(screen.getByText('Unlinked Issue Permitted:')).toBeInTheDocument();
    expect(screen.getByText(/Global release remains blocked/i)).toBeInTheDocument();

    rerender(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: true, evaluatedIssueKey: 'MED-42' }}
        summary={makeSummary()}
      />
    );

    expect(screen.getByText('Linked Hazard Verification Satisfied (MED-42):')).toBeInTheDocument();
    expect(screen.getByText('Transition to "Done" Authorized')).toBeInTheDocument();
  });

  it('matches Proof Test and re-verification task keys via the shared backend gate policy', () => {
    const link = makeLink('MED-42', 'VERIFIED');
    link.test = { ...link.test, testKey: 'TEST-88' };
    link.reverificationTaskKey = 'MED-900';
    const summary = makeSummary({ traceLinks: [link] });

    const { rerender } = render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: true, evaluatedIssueKey: 'TEST-88' }}
        summary={summary}
      />
    );

    // The verification test key matches the link: NOT "Unlinked Issue Permitted".
    expect(
      screen.getByText('Linked Hazard Verification Satisfied (TEST-88):')
    ).toBeInTheDocument();
    expect(screen.queryByText('Unlinked Issue Permitted:')).not.toBeInTheDocument();

    rerender(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: true, evaluatedIssueKey: 'MED-900' }}
        summary={summary}
      />
    );

    expect(
      screen.getByText('Linked Hazard Verification Satisfied (MED-900):')
    ).toBeInTheDocument();
    expect(screen.queryByText('Unlinked Issue Permitted:')).not.toBeInTheDocument();
  });

  it('labels DEMO gate refusals as SIMULATED (DEMO), never as a live safety-gate lockout', () => {
    const demoSummary = makeSummary({
      datasetMode: 'DEMO',
      releaseBlocked: true,
      blockingReasons: ['Modeled demo gap'],
      traceLinks: [makeLink('MED-42', 'SIGNATURE_DRIFT')],
    });

    render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{
          result: false,
          evaluatedIssueKey: 'MED-42',
          errorMessage:
            'MedTrace Safety Gate: release-gate evaluation is disabled against DEMO data; switch the compliance suite to LIVE.',
        }}
        summary={demoSummary}
      />
    );

    expect(screen.getByText('SIMULATED GATE (DEMO MODE)')).toBeInTheDocument();
    expect(
      screen.getByText(/Simulated Gate \(DEMO\): Transition Preview Blocked/)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/SIMULATED GATE \(DEMO MODE\) — release decisions are disabled/)
    ).toBeInTheDocument();
    expect(screen.queryByText(/MedTrace IEC 62304 Safety Gate Lockout/)).not.toBeInTheDocument();
  });

  it('keeps LIVE gate refusals framed as a real safety-gate lockout', () => {
    const liveSummary = makeSummary({
      datasetMode: 'LIVE',
      releaseBlocked: true,
      blockingReasons: ['Live gap'],
      traceLinks: [makeLink('MED-42', 'SIGNATURE_DRIFT')],
    });

    render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{
          result: false,
          evaluatedIssueKey: 'MED-42',
          errorMessage: 'Cryptographic Signature Drift: SRS modified after sign-off.',
        }}
        summary={liveSummary}
      />
    );

    expect(screen.getByText(/COMPLIANCE RELEASE GATE — ISSUE MED-42/)).toBeInTheDocument();
    expect(screen.getByText('Transition to "Done" Blocked')).toBeInTheDocument();
    expect(screen.getByText('MedTrace IEC 62304 Safety Gate Lockout:')).toBeInTheDocument();
    expect(screen.queryByText(/SIMULATED GATE/)).not.toBeInTheDocument();
  });
});
