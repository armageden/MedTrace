import React, { useId, useRef } from 'react';
import { X, ShieldAlert, ShieldCheck } from 'lucide-react';
import { ComplianceSummary, TransitionResult } from '../types';
import { linkMatchesIssueKey } from '../utils';
import { useDialogA11y } from '../hooks/useDialogA11y';
import { NEXT_GEN_VALIDATOR_NOTICE } from '../projectStyle';

export interface TransitionModalProps {
  isOpen: boolean;
  onClose: () => void;
  result: TransitionResult | null;
  summary: ComplianceSummary;
  isTeamManagedProject?: boolean;
}

export const TransitionModal: React.FC<TransitionModalProps> = ({ isOpen, onClose, result, summary, isTeamManagedProject = false }) => {
  const titleId = useId();
  const descId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);

  const isActive = isOpen && Boolean(result);

  useDialogA11y({
    isOpen: isActive,
    onClose,
    containerRef: dialogRef,
  });

  if (!isOpen || !result) return null;

  const hasEvalError = Boolean(result.evalError);
  const evaluatedKey = (result.evaluatedIssueKey || '').trim().toUpperCase();
  const isEmptyGlobalSuite = !evaluatedKey && (summary.initialized === false || summary.totalHazards === 0);
  const isBlocked = !result.result || isEmptyGlobalSuite;
  // Mirror the backend's shared issue-gate match (work key, hazard key, verification test
  // key, and reverification task key) so Proof Test / hazard issues are recognized as
  // linked instead of misreported as "Unlinked Issue Permitted".
  const matchedLinks = evaluatedKey
    ? summary.traceLinks.filter((l) => linkMatchesIssueKey(l, evaluatedKey))
    : [];
  const isLinkedIssue = matchedLinks.length > 0;
  const blockingReasons = summary.blockingReasons || [];
  // DEMO suites can never authorize a real release (the backend refuses them), so the modal
  // must never present a DEMO result as a live safety-gate lockout.
  const isDemo = summary.datasetMode === 'DEMO';

  return (
    <div
      className="mt-modal-backdrop no-print"
      style={{ zIndex: 2500 }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="mt-modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        style={{
          maxWidth: 540,
          borderTop: `6px solid ${
            hasEvalError
              ? 'var(--mt-warning-text)'
              : isBlocked
              ? 'var(--mt-danger-bold)'
              : 'var(--mt-success-bold)'
          }`,
        }}
      >
        <div
          style={{
            padding: '20px 24px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            {hasEvalError ? (
              <div
                style={{
                  background: 'var(--mt-warning-bg)',
                  borderRadius: '50%',
                  padding: 10,
                  display: 'flex',
                }}
              >
                <ShieldAlert size={28} color="var(--mt-warning-text)" />
              </div>
            ) : isBlocked ? (
              <div
                style={{
                  background: 'var(--mt-danger-bg)',
                  borderRadius: '50%',
                  padding: 10,
                  display: 'flex',
                }}
              >
                <ShieldAlert size={28} color="var(--mt-danger-text)" />
              </div>
            ) : (
              <div
                style={{
                  background: 'var(--mt-success-bg)',
                  borderRadius: '50%',
                  padding: 10,
                  display: 'flex',
                }}
              >
                <ShieldCheck size={28} color="var(--mt-success-text)" />
              </div>
            )}
            <div>
              <div
                style={{
                  fontSize: 11,
                  fontWeight: 700,
                  color: 'var(--mt-text-muted)',
                  textTransform: 'uppercase',
                }}
              >
                {isDemo
                  ? 'SIMULATED GATE (DEMO MODE)'
                  : `COMPLIANCE RELEASE GATE — ${
                      evaluatedKey ? `ISSUE ${evaluatedKey}` : 'GLOBAL RELEASE GATE'
                    }`}
              </div>
              <div
                id={titleId}
                style={{
                  fontSize: 17,
                  fontWeight: 800,
                  color: 'var(--mt-text-primary)',
                  marginTop: 2,
                }}
              >
                {hasEvalError
                  ? 'Gate Evaluation Failed'
                  : isBlocked
                  ? isDemo
                    ? 'Simulated Gate (DEMO): Transition Preview Blocked'
                    : 'Transition to "Done" Blocked'
                  : isDemo
                    ? 'Simulated Gate (DEMO): Transition Preview Authorized'
                    : 'Transition to "Done" Authorized'}
              </div>
              {!hasEvalError && (
                <div
                  style={{
                    fontSize: 11,
                    color: 'var(--mt-text-muted)',
                    marginTop: 2,
                    fontStyle: 'italic',
                  }}
                >
                  {isDemo
                    ? 'Simulation only — DEMO data can never authorize or block a real Jira release. Use a LIVE suite for real enforcement.'
                    : 'Evaluated via shared workflowValidatorHandler policy; Jira workflow attachment requires site-admin.'}
                </div>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close transition gate dialog"
            className="mt-icon-btn"
          >
            <X size={20} />
          </button>
        </div>

        <div id={descId} style={{ padding: '0 24px 20px 24px', overflowY: 'auto' }}>
          {isTeamManagedProject && (
            <div
              role="note"
              aria-label="Team-managed project notice"
              style={{
                marginBottom: 14,
                padding: '10px 12px',
                fontSize: 12,
                lineHeight: '18px',
                color: 'var(--mt-text-primary)',
                background: 'var(--mt-brand-subtle-bg, #deebff)',
                border: '1px solid var(--mt-border, #dfe1e6)',
                borderRadius: 6,
              }}
            >
              {NEXT_GEN_VALIDATOR_NOTICE}
            </div>
          )}
          {hasEvalError ? (
            <div
              role="alert"
              style={{
                background: 'var(--mt-warning-bg)',
                border: '1px solid var(--mt-warning-border)',
                borderRadius: 6,
                padding: '14px 16px',
              }}
            >
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 13,
                  color: 'var(--mt-warning-text)',
                  marginBottom: 6,
                }}
              >
                No Verdict Rendered:
              </div>
              <div
                style={{
                  fontSize: 12,
                  color: 'var(--mt-text-secondary)',
                  whiteSpace: 'pre-line',
                  lineHeight: '18px',
                }}
              >
                {result.evalError}
                <br />
                The validator handler could not be reached, so no blocked/approved outcome is displayed. Retry once the backend is reachable.
              </div>
            </div>
          ) : isEmptyGlobalSuite ? (
            <div
              style={{
                background: 'var(--mt-danger-row-bg)',
                border: '1px solid var(--mt-danger-border)',
                borderRadius: 6,
                padding: '14px 16px',
              }}
            >
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 13,
                  color: 'var(--mt-danger-text)',
                  marginBottom: 6,
                }}
              >
                No Trace Links Configured — Sync Live Atlassian artifacts or seed a dataset before release
              </div>
              <div
                style={{
                  fontSize: 12,
                  color: 'var(--mt-text-secondary)',
                  whiteSpace: 'pre-line',
                  lineHeight: '18px',
                }}
              >
                {result.errorMessage ||
                  'Global Release Gate fails closed when the compliance suite is uninitialized or contains 0 hazard trace links.'}
              </div>
              {blockingReasons.length > 0 && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--mt-danger-text)', marginBottom: 4 }}>
                    Blocking Reasons ({blockingReasons.length}):
                  </div>
                  <ul
                    style={{
                      margin: 0,
                      paddingLeft: 18,
                      fontSize: 12,
                      color: 'var(--mt-text-secondary)',
                      lineHeight: '18px',
                    }}
                  >
                    {blockingReasons.map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : isBlocked ? (
            <div
              style={{
                background: 'var(--mt-danger-row-bg)',
                border: '1px solid var(--mt-danger-border)',
                borderRadius: 6,
                padding: '14px 16px',
              }}
            >
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 13,
                  color: 'var(--mt-danger-text)',
                  marginBottom: 6,
                }}
              >
                {isDemo
                  ? 'SIMULATED GATE (DEMO MODE) — release decisions are disabled against modeled data:'
                  : 'MedTrace IEC 62304 Safety Gate Lockout:'}
              </div>
              <div
                style={{
                  fontSize: 12,
                  color: 'var(--mt-text-secondary)',
                  whiteSpace: 'pre-line',
                  lineHeight: '18px',
                }}
              >
                {result.errorMessage ||
                  'Linked safety hazard lacks verified test coverage or has an invalidated electronic attestation.'}
              </div>
              {blockingReasons.length > 0 && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--mt-danger-text)', marginBottom: 4 }}>
                    {evaluatedKey
                      ? `Active Suite Blocking Reasons (${blockingReasons.length}):`
                      : `Blocking Reasons (${blockingReasons.length}):`}
                  </div>
                  <ul
                    style={{
                      margin: 0,
                      paddingLeft: 18,
                      fontSize: 12,
                      color: 'var(--mt-text-secondary)',
                      lineHeight: '18px',
                    }}
                  >
                    {blockingReasons.map((reason, idx) => (
                      <li key={idx}>{reason}</li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          ) : evaluatedKey && !isLinkedIssue ? (
            <div
              style={{
                background: 'var(--mt-success-bg)',
                border: '1px solid var(--mt-success-border)',
                borderRadius: 6,
                padding: '14px 16px',
              }}
            >
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 13,
                  color: 'var(--mt-success-text)',
                  marginBottom: 6,
                }}
              >
                Unlinked Issue Permitted:
              </div>
              <div style={{ fontSize: 12, color: 'var(--mt-text-secondary)', lineHeight: '18px' }}>
                ✓ Issue <b>{evaluatedKey}</b> is not bound to any ISO 14971 safety hazard in the active trace matrix.
                <br />
                ✓ Under the shared issue-gate policy, unlinked Jira issues are not blocked unless bound to a failing hazard.
                {summary.releaseBlocked && (
                  <>
                    <br />
                    <span style={{ color: 'var(--mt-warning-text)', fontWeight: 600 }}>
                      Note: Global release remains blocked by {blockingReasons.length || 'unresolved'} hazard{' '}
                      {blockingReasons.length === 1 ? 'gap' : 'gaps'} in the suite.
                    </span>
                    {blockingReasons.length > 0 && (
                      <ul style={{ margin: '6px 0 0', paddingLeft: 18, color: 'var(--mt-text-secondary)' }}>
                        {blockingReasons.map((reason, idx) => (
                          <li key={idx}>{reason}</li>
                        ))}
                      </ul>
                    )}
                  </>
                )}
              </div>
            </div>
          ) : evaluatedKey && isLinkedIssue ? (
            <div
              style={{
                background: 'var(--mt-success-bg)',
                border: '1px solid var(--mt-success-border)',
                borderRadius: 6,
                padding: '14px 16px',
              }}
            >
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 13,
                  color: 'var(--mt-success-text)',
                  marginBottom: 6,
                }}
              >
                Linked Hazard Verification Satisfied ({evaluatedKey}):
              </div>
              <div style={{ fontSize: 12, color: 'var(--mt-text-secondary)', lineHeight: '18px' }}>
                ✓ {matchedLinks.length} linked trace link(s) ({matchedLinks.map((l) => l.hazard.key).join(', ')}) verified with passing tests.
                <br />
                ✓ Electronic attestation hashes match current Confluence SHA-256 digests.
                <br />
                ✓ Issue transition to <b>Done / Released</b> is authorized.
              </div>
            </div>
          ) : (
            <div
              style={{
                background: 'var(--mt-success-bg)',
                border: '1px solid var(--mt-success-border)',
                borderRadius: 6,
                padding: '14px 16px',
              }}
            >
              <div
                style={{
                  fontWeight: 700,
                  fontSize: 13,
                  color: 'var(--mt-success-text)',
                  marginBottom: 6,
                }}
              >
                All Global Release Gate Criteria Satisfied:
              </div>
              <div style={{ fontSize: 12, color: 'var(--mt-text-secondary)', lineHeight: '18px' }}>
                ✓ All {summary.totalHazards} hazard(s) ({summary.traceLinks.length} trace link(s)) passed configured verification checks.
                <br />
                ✓ Electronic attestation hashes matched stored Confluence SHA-256 digests.
                <br />
                ✓ Configured release transition checks for <b>Done / Released</b> passed (independent QA/regulatory review still required).
              </div>
            </div>
          )}
        </div>

        <div
          style={{
            padding: '12px 24px',
            background: 'var(--mt-bg-surface-subtle)',
            borderTop: '1px solid var(--mt-border-subtle)',
            display: 'flex',
            justifyContent: 'flex-end',
          }}
        >
          <button
            type="button"
            onClick={onClose}
            className="mt-btn"
            style={{
              padding: '8px 16px',
              borderRadius: 4,
              border: 'none',
              background: 'var(--mt-brand-bg)',
              color: 'var(--ds-text-inverse, #ffffff)',
            }}
          >
            Close Intercept Dialog
          </button>
        </div>
      </div>
    </div>
  );
};
