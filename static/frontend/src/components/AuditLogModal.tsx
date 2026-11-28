import React, { useCallback, useEffect, useRef, useState } from 'react';
import { invokeResolver } from '../bridge';
import {
  isAuditChainVerification,
  isAuditLogEntry,
  verifyAuditChainBounded,
} from '../auditVerify';
import { useDialogA11y } from '../hooks/useDialogA11y';
import { AuditChainVerification, AuditLogEntry } from '../types';
import { getErrorMessage, normalizeAuditLogResponse } from '../utils';
import { X, ShieldCheck, ShieldAlert, RefreshCw, ScrollText } from 'lucide-react';

interface AuditLogModalProps {
  isOpen: boolean;
  onClose: () => void;
  projectKey?: string;
  datasetMode?: 'DEMO' | 'LIVE';
}

const AUDIT_PAGE_SIZE = 100;

export const AuditLogModal: React.FC<AuditLogModalProps> = ({
  isOpen,
  onClose,
  projectKey,
  datasetMode,
}) => {
  const dialogRef = useRef<HTMLDivElement>(null);
  const requestSeqRef = useRef(0);
  const cleanProjectKey = projectKey?.trim().toUpperCase() || undefined;
  const isProjectScoped = Boolean(cleanProjectKey && datasetMode === 'LIVE');

  const [entries, setEntries] = useState<AuditLogEntry[]>([]);
  const [verification, setVerification] = useState<AuditChainVerification | null>(null);
  const [scanCapped, setScanCapped] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [isLoadingMore, setIsLoadingMore] = useState(false);
  const [hasExhaustedOlder, setHasExhaustedOlder] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useDialogA11y({ isOpen, onClose, containerRef: dialogRef });

  const loadLedger = useCallback(async () => {
    const reqId = ++requestSeqRef.current;
    setIsLoading(true);
    setIsLoadingMore(false);
    setError(null);
    setHasExhaustedOlder(false);
    try {
      const [logRes, verifyRes] = await Promise.all([
        invokeResolver('getAuditLog', {
          limit: AUDIT_PAGE_SIZE,
          ...(isProjectScoped && cleanProjectKey ? { projectKey: cleanProjectKey } : {}),
        }),
        verifyAuditChainBounded(() => reqId !== requestSeqRef.current),
      ]);
      if (reqId !== requestSeqRef.current) return;
      const logPage = normalizeAuditLogResponse(logRes);
      const newestFirst = [...logPage.entries].reverse();
      setEntries(newestFirst);
      setScanCapped(logPage.scanCapped);
      setVerification(verifyRes || null);
      if (
        newestFirst.length < AUDIT_PAGE_SIZE &&
        (!isProjectScoped || (verifyRes?.totalEntries ?? 0) <= 5000)
      ) {
        setHasExhaustedOlder(true);
      }
    } catch (err) {
      if (reqId !== requestSeqRef.current) return;
      setError(getErrorMessage(err, 'Failed to load audit ledger from Forge backend.'));
    } finally {
      if (reqId === requestSeqRef.current) {
        setIsLoading(false);
      }
    }
  }, [isProjectScoped, cleanProjectKey]);

  const loadOlderEntries = useCallback(async () => {
    if (entries.length === 0 || isLoading || isLoadingMore || hasExhaustedOlder) return;
    const oldestLoadedSeq = entries.reduce(
      (min, item) => Math.min(min, item.seq),
      entries[0].seq
    );
    if (oldestLoadedSeq <= 1) {
      setHasExhaustedOlder(true);
      return;
    }

    const reqId = ++requestSeqRef.current;
    setIsLoadingMore(true);
    setError(null);
    try {
      // Backend returns entries strictly older than beforeSeq in ascending seq order.
      const olderAsc = await invokeResolver('getAuditLog', {
        limit: AUDIT_PAGE_SIZE,
        beforeSeq: oldestLoadedSeq,
        ...(isProjectScoped && cleanProjectKey ? { projectKey: cleanProjectKey } : {}),
      });
      if (reqId !== requestSeqRef.current) return;

      const olderPage = normalizeAuditLogResponse(olderAsc);
      const olderNewestFirst = [...olderPage.entries].reverse();
      if (olderNewestFirst.length === 0) {
        setHasExhaustedOlder(true);
        return;
      }

      if (olderNewestFirst.length < AUDIT_PAGE_SIZE && !isProjectScoped) {
        setHasExhaustedOlder(true);
      }

      setEntries((prev) => {
        const seen = new Set(prev.map((item) => item.seq));
        const uniqueOlder = olderNewestFirst.filter((item) => !seen.has(item.seq));
        return [...prev, ...uniqueOlder];
      });
    } catch (err) {
      if (reqId !== requestSeqRef.current) return;
      setError(getErrorMessage(err, 'Failed to load older audit ledger entries.'));
    } finally {
      if (reqId === requestSeqRef.current) {
        setIsLoadingMore(false);
      }
    }
  }, [entries, isLoading, isLoadingMore, hasExhaustedOlder, isProjectScoped, cleanProjectKey]);

  useEffect(() => {
    if (!isOpen) {
      // Reset ledger state on close so stale entries/verification from a previous DEMO or
      // LIVE session never flash on reopen.
      requestSeqRef.current += 1;
      setEntries([]);
      setVerification(null);
      setScanCapped(false);
      setHasExhaustedOlder(false);
      setError(null);
      setIsLoading(false);
      setIsLoadingMore(false);
      return;
    }
    loadLedger();
    return () => {
      // Invalidate any in-flight fetch if modal closes before completion.
      requestSeqRef.current += 1;
      setIsLoading(false);
      setIsLoadingMore(false);
    };
  }, [isOpen, loadLedger]);

  if (!isOpen) return null;

  const oldestLoadedSeq =
    entries.length > 0 ? entries.reduce((min, item) => Math.min(min, item.seq), entries[0].seq) : null;
  const usableVerification =
    verification && isAuditChainVerification(verification) ? verification : null;
  const isTruncated = Boolean(
    usableVerification &&
      usableVerification.totalEntries > entries.length &&
      (!isProjectScoped || !hasExhaustedOlder)
  );
  const canLoadOlder =
    isTruncated && !hasExhaustedOlder && oldestLoadedSeq !== null && oldestLoadedSeq > 1;

  return (
    <div
      className="mt-modal-backdrop no-print"
      style={{ zIndex: 2300 }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="mt-modal-card"
        role="dialog"
        aria-modal="true"
        aria-labelledby="audit-log-modal-title"
        style={{ maxWidth: 920 }}
      >
        <div
          style={{
            padding: '14px 20px',
            borderBottom: '1px solid var(--mt-border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            background: 'var(--mt-bg-surface-subtle)',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <ScrollText size={18} color="var(--mt-brand-text)" />
            <span
              id="audit-log-modal-title"
              style={{ fontWeight: 700, fontSize: 14, color: 'var(--mt-text-primary)' }}
            >
              SHA-256 Hash-Chained Audit Ledger (Forge KVS)
            </span>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <button
              type="button"
              onClick={loadLedger}
              disabled={isLoading || isLoadingMore}
              className="mt-btn"
              style={{
                padding: '6px 10px',
                borderRadius: 4,
                border: '1px solid var(--mt-border)',
                background: 'var(--mt-bg-surface)',
                color: 'var(--mt-text-primary)',
              }}
            >
              <RefreshCw size={14} /> {isLoading ? 'Verifying...' : 'Verify Hash Chain (server-side)'}
            </button>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close audit log modal"
              className="mt-icon-btn"
            >
              <X size={18} />
            </button>
          </div>
        </div>

        <div style={{ flex: 1, overflowY: 'auto', padding: 20 }}>
          {error && (
            <div
              role="alert"
              style={{
                marginBottom: 14,
                padding: '10px 12px',
                borderRadius: 6,
                background: 'var(--mt-danger-bg)',
                border: '1px solid var(--mt-danger-border)',
                color: 'var(--mt-danger-text)',
                fontSize: 12,
                fontWeight: 600,
              }}
            >
              {error}
            </div>
          )}

          {verification && !usableVerification ? (
            <div
              role="status"
              style={{
                marginBottom: 16,
                padding: '12px 14px',
                borderRadius: 6,
                background: 'var(--mt-warning-bg)',
                border: '1px solid var(--mt-warning-border)',
                color: 'var(--mt-warning-text)',
                fontSize: 12,
                fontWeight: 600,
              }}
            >
              Verification unavailable — the backend returned a malformed hash-chain verification
              payload. Treat the ledger as unverified and retry.
            </div>
          ) : usableVerification ? (
            <div
              style={{
                marginBottom: 16,
                padding: '12px 14px',
                borderRadius: 6,
                background: usableVerification.valid
                  ? 'var(--mt-success-bg)'
                  : 'var(--mt-danger-bg)',
                border: `1px solid ${
                  usableVerification.valid
                    ? 'var(--mt-success-border)'
                    : 'var(--mt-danger-border)'
                }`,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                flexWrap: 'wrap',
                gap: 10,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                {usableVerification.valid ? (
                  <ShieldCheck size={18} color="var(--mt-success-text)" aria-hidden="true" />
                ) : (
                  <ShieldAlert size={18} color="var(--mt-danger-text)" aria-hidden="true" />
                )}
                <div>
                  <div
                    style={{
                      fontSize: 13,
                      fontWeight: 800,
                      color: usableVerification.valid
                        ? 'var(--mt-success-text)'
                        : 'var(--mt-danger-text)',
                    }}
                  >
                    {usableVerification.valid
                      ? usableVerification.truncated
                        ? `HASH CHAIN PARTIALLY VERIFIED THROUGH SEQ #${usableVerification.verifiedToSeq ?? usableVerification.windowEntryCount ?? 0} OF ${usableVerification.totalEntries} (WINDOW TRUNCATED)`
                        : `HASH CHAIN VERIFIED (${usableVerification.totalEntries} tamper-evident entries)`
                      : `CHAIN INTEGRITY FAILURE${
                          usableVerification.brokenAtSeq
                            ? ` AT SEQ #${usableVerification.brokenAtSeq}`
                            : ''
                        }`}
                  </div>
                  {usableVerification.reason && (
                    <div style={{ fontSize: 11, color: 'var(--mt-danger-text)', marginTop: 2 }}>
                      {usableVerification.reason}
                    </div>
                  )}
                </div>
              </div>
              <div
                style={{
                  fontSize: 10,
                  fontFamily: 'monospace',
                  color: 'var(--mt-text-secondary)',
                }}
              >
                Head: {usableVerification.headHash.slice(0, 20)}...
              </div>
            </div>
          ) : null}

          {isProjectScoped && usableVerification && !isTruncated && !scanCapped && (
            <div
              role="status"
              style={{
                marginBottom: 14,
                padding: '10px 12px',
                borderRadius: 6,
                background: 'var(--mt-brand-subtle-bg, #deebff)',
                border: '1px solid var(--mt-border-subtle)',
                color: 'var(--mt-text-primary)',
                fontSize: 12,
                fontWeight: 600,
              }}
            >
              Showing all {entries.length} audit {entries.length === 1 ? 'entry' : 'entries'} for
              project {cleanProjectKey} (global ledger holds {usableVerification.totalEntries}{' '}
              chained entries; hash-chain verification covers the full ledger).
            </div>
          )}

          {scanCapped && (
            <div
              role="status"
              style={{
                marginBottom: 14,
                padding: '10px 12px',
                borderRadius: 6,
                background: 'var(--mt-warning-bg)',
                border: '1px solid var(--mt-warning-border)',
                color: 'var(--mt-warning-text)',
                fontSize: 12,
                fontWeight: 600,
              }}
            >
              Listing capped — older entries exist. The {entries.length} most recent{' '}
              {entries.length === 1 ? 'entry' : 'entries'} were scanned; older entries exist but
              were not scanned in this pass.
            </div>
          )}

          {isTruncated && usableVerification && (
            <div
              role="status"
              style={{
                marginBottom: 14,
                padding: '10px 12px',
                borderRadius: 6,
                background: 'var(--mt-warning-bg)',
                border: '1px solid var(--mt-warning-border)',
                color: 'var(--mt-warning-text)',
                fontSize: 12,
                fontWeight: 600,
              }}
            >
              {isProjectScoped
                ? `Showing ${entries.length} audit entries for project ${cleanProjectKey} (global ledger holds ${usableVerification.totalEntries} entries; click Load Older Entries for earlier pages).`
                : `Showing ${entries.length} of ${usableVerification.totalEntries} audit entries. Hash-chain verification above covers all ${usableVerification.totalEntries} entries.`}
            </div>
          )}

          {entries.length === 0 && !isLoading ? (
            <div
              style={{
                padding: 32,
                textAlign: 'center',
                color: 'var(--mt-text-secondary)',
                fontSize: 13,
              }}
            >
              No audit log entries recorded yet.
            </div>
          ) : (
            <div style={{ overflowX: 'auto' }}>
              <table
                aria-label="Tamper-evident audit ledger"
                style={{ width: '100%', borderCollapse: 'collapse', fontSize: 11, textAlign: 'left' }}
              >
                <thead>
                  <tr
                    style={{
                      background: 'var(--mt-bg-page)',
                      color: 'var(--mt-text-secondary)',
                      borderBottom: '1px solid var(--mt-border)',
                    }}
                  >
                    <th scope="col" style={{ padding: '8px 10px' }}>Seq</th>
                    <th scope="col" style={{ padding: '8px 10px' }}>Timestamp</th>
                    <th scope="col" style={{ padding: '8px 10px' }}>Action</th>
                    <th scope="col" style={{ padding: '8px 10px' }}>Target</th>
                    <th scope="col" style={{ padding: '8px 10px' }}>Actor</th>
                    <th scope="col" style={{ padding: '8px 10px' }}>Auth Method</th>
                    <th scope="col" style={{ padding: '8px 10px' }}>Entry Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((entry, idx) => {
                    const entryUsable = isAuditLogEntry(entry);
                    return (
                      <tr
                        key={entryUsable ? entry.seq : `malformed-${idx}`}
                        style={{
                          borderBottom: '1px solid var(--mt-border-subtle)',
                          verticalAlign: 'top',
                        }}
                      >
                        <td style={{ padding: '8px 10px', fontWeight: 700 }}>#{entry.seq}</td>
                        <td
                          style={{
                            padding: '8px 10px',
                            whiteSpace: 'nowrap',
                            color: 'var(--mt-text-secondary)',
                          }}
                        >
                          {entry.timestamp}
                        </td>
                        <td
                          style={{
                            padding: '8px 10px',
                            fontWeight: 700,
                            color: 'var(--mt-brand-text)',
                          }}
                        >
                          {entry.action}
                          {entry.details && Object.keys(entry.details).length > 0 && (
                            <div
                              style={{
                                fontSize: 10,
                                fontWeight: 400,
                                color: 'var(--mt-text-secondary)',
                                marginTop: 2,
                                maxWidth: 220,
                                wordBreak: 'break-word',
                              }}
                            >
                              {JSON.stringify(entry.details)}
                            </div>
                          )}
                        </td>
                        <td style={{ padding: '8px 10px', fontWeight: 600 }}>{entry.targetKey}</td>
                        <td style={{ padding: '8px 10px', fontFamily: 'monospace', fontSize: 10 }}>
                          {entry.actorAccountId}
                        </td>
                        <td style={{ padding: '8px 10px', fontSize: 10 }}>{entry.authMethod}</td>
                        <td style={{ padding: '8px 10px', fontFamily: 'monospace', fontSize: 10 }}>
                          {entryUsable ? (
                            <>
                              <div title={entry.entryHash}>
                                cur: {entry.entryHash.slice(0, 12)}...
                              </div>
                              <div
                                title={entry.prevHash}
                                style={{ color: 'var(--mt-text-secondary)' }}
                              >
                                prev: {entry.prevHash.slice(0, 12)}...
                              </div>
                            </>
                          ) : (
                            <div style={{ color: 'var(--mt-text-secondary)' }}>
                              Hash unavailable
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {canLoadOlder && (
            <div style={{ marginTop: 14, display: 'flex', justifyContent: 'center' }}>
              <button
                type="button"
                onClick={loadOlderEntries}
                disabled={isLoading || isLoadingMore}
                className="mt-btn"
                style={{
                  padding: '7px 14px',
                  borderRadius: 4,
                  border: '1px solid var(--mt-brand-bg)',
                  background: 'var(--mt-brand-subtle-bg)',
                  color: 'var(--mt-brand-text)',
                }}
              >
                {isLoadingMore ? 'Loading Older Entries...' : 'Load Older Entries'}
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
