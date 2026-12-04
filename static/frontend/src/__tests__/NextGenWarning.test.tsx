import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { LiveOnboardingCard } from '../components/LiveOnboardingCard';
import { TransitionModal } from '../components/TransitionModal';
import { ComplianceSummary, TraceLink } from '../types';

function makeLink(workKey: string): TraceLink {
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
      status: 'MITIGATED',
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
      status: 'PASSED',
    },
    signature: {
      id: 'sig-1',
      signedBy: 'Alice',
      signedAt: '2026-01-01T00:00:00.000Z',
      role: 'QA',
      meaning: 'Approved',
      artifactSha256: 'abc',
      isValid: true,
    },
    complianceState: 'VERIFIED',
    violations: [],
  };
}

const summary: ComplianceSummary = {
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
  traceLinks: [makeLink('MED-42')],
  lastAuditTimestamp: '2026-01-01T00:00:00.000Z',
};

describe('FE: Team-managed (next-gen) workflow validator restriction notice', () => {
  it('shows the Company-managed validator notice on the LiveOnboardingCard when project is next-gen', () => {
    render(<LiveOnboardingCard onSyncLive={() => {}} isTeamManagedProject={true} />);

    const notice = screen.getByRole('note', { name: 'Team-managed project notice' });
    expect(notice).toHaveTextContent(/Team-managed \(next-gen\) Jira project/);
    expect(notice).toHaveTextContent(/Company-managed/);
    expect(notice).toHaveTextContent(/MedTrace IEC 62304 Safety Gate/);
    expect(notice).toHaveTextContent(/Test Human Gate and the CI release gate still work here/);
  });

  it('hides the notice on the LiveOnboardingCard for classic (Company-managed) projects', () => {
    render(<LiveOnboardingCard onSyncLive={() => {}} isTeamManagedProject={false} />);

    expect(screen.queryByRole('note', { name: 'Team-managed project notice' })).not.toBeInTheDocument();
  });

  it('shows the notice inside the TransitionModal when project is next-gen', () => {
    render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: false, evaluatedIssueKey: 'MED-42', errorMessage: 'Blocked' }}
        summary={summary}
        isTeamManagedProject={true}
      />
    );

    const notice = screen.getByRole('note', { name: 'Team-managed project notice' });
    expect(notice).toHaveTextContent(/Company-managed/);
    expect(screen.getByText('Transition to "Done" Blocked')).toBeInTheDocument();
  });

  it('hides the notice inside the TransitionModal for classic (Company-managed) projects', () => {
    render(
      <TransitionModal
        isOpen={true}
        onClose={() => {}}
        result={{ result: false, evaluatedIssueKey: 'MED-42', errorMessage: 'Blocked' }}
        summary={summary}
        isTeamManagedProject={false}
      />
    );

    expect(screen.queryByRole('note', { name: 'Team-managed project notice' })).not.toBeInTheDocument();
  });
});
