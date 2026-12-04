import React, { useState } from 'react';
import { ComplianceSummary } from '../types';
import { getSignatureBadgeState } from '../utils';
import { LiveOnboardingCard } from './LiveOnboardingCard';
import { Search, AlertTriangle, CheckCircle2, AlertOctagon, X } from 'lucide-react';

interface TraceMatrixTableProps {
  summary: ComplianceSummary;
  onSelectTraceLink: (linkId: string) => void;
  onSyncLive?: () => void;
  onSeedDemo?: () => void;
  onCreateLiveProof?: () => void;
  canCreateLiveProof?: boolean;
  isBusy?: boolean;
  isConfluence?: boolean;
  isTeamManagedProject?: boolean;
}

export const TraceMatrixTable: React.FC<TraceMatrixTableProps> = ({
  summary,
  onSelectTraceLink,
  onSyncLive,
  onSeedDemo,
  onCreateLiveProof,
  canCreateLiveProof,
  isBusy = false,
  isConfluence = false,
  isTeamManagedProject = false,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [onlyOpenGaps, setOnlyOpenGaps] = useState(false);
  const normalizedQuery = searchTerm.trim().toLowerCase();

  const openGapsCount = summary.traceLinks.filter((l) => l.complianceState !== 'VERIFIED').length;

  const filteredLinks = summary.traceLinks.filter((link) => {
    if (onlyOpenGaps && link.complianceState === 'VERIFIED') return false;
    if (!normalizedQuery) return true;
    const text = [
      link.hazard.key,
      link.hazard.title,
      link.hazard.riskClass,
      link.spec.title,
      link.work.key,
      link.work.title,
      link.work.assignee,
      link.test.testKey,
      link.signature.signedBy,
      link.complianceState,
    ]
      .filter(Boolean)
      .join(' ')
      .toLowerCase();
    return text.includes(normalizedQuery);
  });

  const isDemoMode = summary.datasetMode === 'DEMO';
  const hasNoLinksAtAll = summary.traceLinks.length === 0 && !normalizedQuery;
  const showNoOpenGaps = !hasNoLinksAtAll && onlyOpenGaps && openGapsCount === 0;

  return (
    <div
      style={{
        background: 'var(--mt-bg-surface, #ffffff)',
        borderRadius: 8,
        border: '1px solid var(--mt-border-subtle, #ebecf0)',
        overflow: 'hidden',
      }}
    >
      {/* Search Bar */}
      <div
        style={{
          padding: '12px 16px',
          borderBottom: '1px solid var(--mt-border-subtle, #ebecf0)',
          display: 'flex',
          alignItems: 'center',
          gap: 10,
        }}
      >
        <Search size={16} color="var(--mt-text-muted, #505f79)" aria-hidden="true" />
        <input
          type="text"
          aria-label="Filter traceability matrix"
          placeholder="Filter by Hazard ID, Requirement, Jira Key, Assignee, Signer, or Test..."
          value={searchTerm}
          onChange={(e) => setSearchTerm(e.target.value)}
          className="mt-search-input"
        />
        {searchTerm && (
          <button
            type="button"
            onClick={() => setSearchTerm('')}
            aria-label="Clear search"
            title="Clear search"
            className="mt-icon-btn"
          >
            <X size={14} />
          </button>
        )}
        <button
          type="button"
          aria-pressed={onlyOpenGaps}
          onClick={() => setOnlyOpenGaps((prev) => !prev)}
          className="mt-btn"
          style={{
            padding: '5px 10px',
            fontSize: 11,
            whiteSpace: 'nowrap',
            border: onlyOpenGaps
              ? '1px solid var(--mt-danger-border, #ffbdad)'
              : '1px solid var(--mt-border, #dfe1e6)',
            background: onlyOpenGaps
              ? 'var(--mt-danger-bg, #ffebe6)'
              : 'var(--mt-bg-page, #f4f5f7)',
            color: onlyOpenGaps
              ? 'var(--mt-danger-text, #bf2600)'
              : 'var(--mt-text-secondary, #42526e)',
          }}
        >
          Open Gaps ({openGapsCount})
        </button>
      </div>

      {/* Table */}
      <div style={{ overflowX: 'auto' }}>
        <table
          aria-label="Compliance traceability matrix"
          style={{ width: '100%', borderCollapse: 'collapse', textAlign: 'left', fontSize: 13 }}
        >
          <thead>
            <tr
              style={{
                background: 'var(--mt-bg-page, #f4f5f7)',
                color: 'var(--mt-text-secondary, #42526e)',
                borderBottom: '1px solid var(--mt-border, #dfe1e6)',
                fontSize: 11,
                fontWeight: 700,
                letterSpacing: '0.5px',
              }}
            >
              <th scope="col" style={{ padding: '10px 14px' }}>ISO 14971 HAZARD</th>
              <th scope="col" style={{ padding: '10px 14px' }}>SAFETY CLASS</th>
              <th scope="col" style={{ padding: '10px 14px' }}>CONFLUENCE SRS SPEC</th>
              <th scope="col" style={{ padding: '10px 14px' }}>JIRA WORK ITEM</th>
              <th scope="col" style={{ padding: '10px 14px' }}>IEC 62304 VERIFICATION</th>
              <th scope="col" style={{ padding: '10px 14px' }}>ATTESTATION STATUS</th>
              <th scope="col" style={{ padding: '10px 14px' }}>AUDIT STATE</th>
            </tr>
          </thead>
          <tbody>
            {filteredLinks.length === 0 ? (
              <tr>
                <td colSpan={7} style={{ padding: '48px 24px', textAlign: 'center' }}>
                  {hasNoLinksAtAll ? (
                    <LiveOnboardingCard
                      onSyncLive={onSyncLive}
                      onSeedDemo={onSeedDemo}
                      onCreateLiveProof={onCreateLiveProof}
                      canCreateLiveProof={canCreateLiveProof}
                      isBusy={isBusy}
                      isConfluence={isConfluence}
                      isTeamManagedProject={isTeamManagedProject}
                    />
                  ) : showNoOpenGaps ? (
                    <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
                      <div
                        style={{
                          width: 44,
                          height: 44,
                          borderRadius: 22,
                          background: 'var(--mt-success-bg, #e3fcef)',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          color: 'var(--mt-success-text, #006644)',
                        }}
                      >
                        <CheckCircle2 size={22} aria-hidden="true" />
                      </div>
                      <div>
                        <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--mt-text-primary, #172b4d)' }}>
                          No open gaps
                        </div>
                        <div
                          style={{
                            fontSize: 12,
                            color: 'var(--mt-text-muted, #505f79)',
                            marginTop: 4,
                            maxWidth: 440,
                          }}
                        >
                          Every trace link currently passes configured verification checks. Clear the
                          Open Gaps filter to review all records.
                        </div>
                      </div>
                    </div>
                  ) : (
                  <div style={{ display: 'inline-flex', flexDirection: 'column', alignItems: 'center', gap: 12 }}>
                    <div
                      style={{
                        width: 44,
                        height: 44,
                        borderRadius: 22,
                        background: 'var(--mt-bg-page, #f4f5f7)',
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'center',
                        color: 'var(--mt-text-muted, #505f79)',
                      }}
                    >
                      <Search size={22} aria-hidden="true" />
                    </div>
                    <div>
                      <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--mt-text-primary, #172b4d)' }}>
                        No matching traceability records found
                      </div>
                      <div
                        style={{
                          fontSize: 12,
                          color: 'var(--mt-text-muted, #505f79)',
                          marginTop: 4,
                          maxWidth: 440,
                        }}
                      >
                        No records matched{' '}
                        <strong style={{ color: 'var(--mt-brand-text, #0052cc)' }}>
                          &ldquo;{searchTerm}&rdquo;
                        </strong>
                        .{' '}
                        {isDemoMode
                          ? 'Try filtering by Hazard ID (e.g. HAZ-101), Confluence requirement (SRS-104), Jira issue (MED-42), or test key (TEST-88).'
                          : 'Try filtering by Hazard ID, Confluence SRS title, Jira issue key, assignee, or test key.'}
                      </div>
                    </div>
                    {searchTerm && (
                      <button
                        type="button"
                        onClick={() => setSearchTerm('')}
                        className="mt-btn"
                        style={{
                          marginTop: 4,
                          padding: '6px 14px',
                          background: 'var(--mt-bg-page, #f4f5f7)',
                          border: '1px solid var(--mt-border, #dfe1e6)',
                          color: 'var(--mt-brand-text, #0052cc)',
                        }}
                      >
                        Clear search filter
                      </button>
                    )}
                  </div>
                  )}
                </td>
              </tr>
            ) : (
              filteredLinks.map((link) => {
                const isClassC = link.hazard.riskClass === 'CLASS_C';
                const isBroken = link.complianceState !== 'VERIFIED';
                const hasSpecTitle = Boolean(link.spec.title && !link.spec.isMissingSentinel);

                return (
                  <tr
                    key={link.id}
                    className={`mt-table-row ${isBroken ? 'mt-table-row--broken' : ''}`}
                    onClick={() => onSelectTraceLink(link.id)}
                    style={{ cursor: 'pointer' }}
                  >
                    {/* Hazard */}
                    <td style={{ padding: '12px 14px', maxWidth: 200 }}>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectTraceLink(link.id);
                        }}
                        aria-label={`Inspect ${link.hazard.key} lineage`}
                        title="Open inspection: record evidence, sign off, create re-verification task"
                        className="mt-row-inspect-btn"
                      >
                        {link.hazard.key}
                      </button>
                      <div
                        style={{
                          fontSize: 11,
                          color: 'var(--mt-text-muted, #505f79)',
                          whiteSpace: 'nowrap',
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                        }}
                      >
                        {link.hazard.title}
                      </div>
                    </td>

                    {/* Safety Class */}
                    <td style={{ padding: '12px 14px' }}>
                      <span
                        style={{
                          fontSize: 10,
                          fontWeight: 800,
                          padding: '2px 8px',
                          borderRadius: 4,
                          background: isClassC
                            ? 'var(--mt-danger-bg, #ffebe6)'
                            : link.hazard.riskClass === 'CLASS_B'
                            ? 'var(--mt-warning-bg, #fff0b3)'
                            : 'var(--mt-brand-subtle-bg, #deebff)',
                          color: isClassC
                            ? 'var(--mt-danger-text, #bf2600)'
                            : link.hazard.riskClass === 'CLASS_B'
                            ? 'var(--mt-warning-text, #974f0c)'
                            : 'var(--mt-brand-text, #0052cc)',
                        }}
                      >
                        {link.hazard.riskClass.replace('_', ' ')}
                      </span>
                    </td>

                    {/* Confluence Spec */}
                    <td style={{ padding: '12px 14px', maxWidth: 240 }}>
                      <div
                        style={{
                          fontWeight: 600,
                          color: 'var(--mt-brand-text, #0052cc)',
                          display: 'flex',
                          alignItems: 'center',
                          gap: 4,
                        }}
                      >
                        {link.spec.version > 0 && <span>v{link.spec.version}</span>}
                        <span
                          style={{
                            fontSize: 12,
                            color: 'var(--mt-text-primary, #172b4d)',
                            whiteSpace: 'nowrap',
                            overflow: 'hidden',
                            textOverflow: 'ellipsis',
                          }}
                          title={hasSpecTitle ? link.spec.title : 'Unlinked (No SRS)'}
                        >
                          {hasSpecTitle ? link.spec.title : 'Unlinked (No SRS)'}
                        </span>
                      </div>
                      {!link.spec.isMissingSentinel && link.spec.isSignatureInvalidated ? (
                        <div
                          style={{
                            fontSize: 10,
                            color: 'var(--mt-danger-text, #bf2600)',
                            fontWeight: 600,
                            display: 'flex',
                            alignItems: 'center',
                            gap: 3,
                          }}
                        >
                          <AlertOctagon size={11} aria-hidden="true" /> Spec Drift Detected
                        </div>
                      ) : link.spec.sha256Hash ? (
                        <div style={{ fontSize: 10, color: 'var(--mt-text-muted, #505f79)' }}>
                          SHA: {link.spec.sha256Hash.slice(0, 8)}...
                        </div>
                      ) : (
                        <div style={{ fontSize: 10, color: 'var(--mt-text-muted, #505f79)' }}>
                          No linked Confluence page
                        </div>
                      )}
                    </td>

                    {/* Jira Task */}
                    <td style={{ padding: '12px 14px' }}>
                      <div style={{ fontWeight: 700, color: 'var(--mt-brand-text, #0052cc)' }}>
                        {link.work.key || 'Unbound'}
                      </div>
                      <div style={{ fontSize: 11, color: 'var(--mt-text-muted, #505f79)' }}>
                        {(link.work.assignee || 'Unassigned').split(' ')[0]}
                      </div>
                    </td>

                    {/* Verification Test */}
                    <td style={{ padding: '12px 14px' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                        <span
                          style={{
                            fontSize: 10,
                            fontWeight: 800,
                            padding: '2px 6px',
                            borderRadius: 4,
                            background:
                              link.test.status === 'PASSED'
                                ? 'var(--mt-success-bg, #e3fcef)'
                                : 'var(--mt-danger-bg, #ffebe6)',
                            color:
                              link.test.status === 'PASSED'
                                ? 'var(--mt-success-text, #006644)'
                                : 'var(--mt-danger-text, #bf2600)',
                          }}
                        >
                          {link.test.status}
                        </span>
                        <span
                          style={{
                            fontSize: 11,
                            fontWeight: 600,
                            color: 'var(--mt-text-secondary, #42526e)',
                          }}
                        >
                          {link.test.testKey}
                        </span>
                      </div>
                    </td>

                    {/* 21 CFR Part 11 */}
                    <td style={{ padding: '12px 14px' }}>
                      {(() => {
                        const badgeState = getSignatureBadgeState(link.signature);
                        return (
                          <>
                            <div
                              style={{
                                fontSize: 11,
                                fontWeight: 700,
                                color:
                                  badgeState === 'valid'
                                    ? 'var(--mt-success-text, #006644)'
                                    : badgeState === 'invalidated'
                                      ? 'var(--mt-danger-text, #bf2600)'
                                      : 'var(--mt-warning-text, #974f0c)',
                              }}
                            >
                              {badgeState === 'valid'
                                ? '✓ Validated'
                                : badgeState === 'invalidated'
                                  ? '✗ Invalidated Drift'
                                  : '○ Pending Sign-off'}
                            </div>
                            <div style={{ fontSize: 10, color: 'var(--mt-text-muted, #505f79)' }}>
                              {(link.signature.signedBy || 'Unsigned').split('(')[0]}
                            </div>
                          </>
                        );
                      })()}
                    </td>

                    {/* Audit State */}
                    <td style={{ padding: '12px 14px' }}>
                      <span
                        style={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 4,
                          fontSize: 11,
                          fontWeight: 700,
                          padding: '3px 8px',
                          borderRadius: 4,
                          background:
                            link.complianceState === 'VERIFIED'
                              ? 'var(--mt-success-bg, #e3fcef)'
                              : 'var(--mt-danger-bg, #ffebe6)',
                          color:
                            link.complianceState === 'VERIFIED'
                              ? 'var(--mt-success-text, #006644)'
                              : 'var(--mt-danger-text, #bf2600)',
                        }}
                      >
                        {link.complianceState === 'VERIFIED' ? (
                          <CheckCircle2 size={12} aria-hidden="true" />
                        ) : (
                          <AlertTriangle size={12} aria-hidden="true" />
                        )}
                        {link.complianceState.replace('_', ' ')}
                      </span>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
