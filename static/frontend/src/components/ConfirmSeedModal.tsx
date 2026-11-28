import React, { useCallback, useId, useRef } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { useDialogA11y } from '../hooks/useDialogA11y';

export interface ConfirmSeedModalProps {
  isOpen: boolean;
  currentMode?: 'DEMO' | 'LIVE';
  linkCount?: number;
  /** False when the LIVE suite is uninitialized (fresh install) — shows a simple load confirmation instead of overwrite copy. */
  suiteInitialized?: boolean;
  isSubmitting?: boolean;
  isBusy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export const ConfirmSeedModal: React.FC<ConfirmSeedModalProps> = ({
  isOpen,
  currentMode = 'LIVE',
  linkCount = 0,
  suiteInitialized = true,
  isSubmitting = false,
  isBusy = false,
  onConfirm,
  onCancel,
}) => {
  const titleId = useId();
  const descId = useId();
  const dialogRef = useRef<HTMLDivElement>(null);
  const cancelBtnRef = useRef<HTMLButtonElement>(null);

  const busy = Boolean(isSubmitting || isBusy);

  const handleClose = useCallback(() => {
    if (!busy) {
      onCancel();
    }
  }, [busy, onCancel]);

  useDialogA11y({
    isOpen,
    onClose: handleClose,
    containerRef: dialogRef,
    initialFocusRef: cancelBtnRef,
  });

  if (!isOpen) return null;

  const isLive = currentMode === 'LIVE';
  const isFreshLiveInstall = isLive && !suiteInitialized;

  return (
    <div
      className="mt-modal-backdrop no-print"
      style={{ zIndex: 2600 }}
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) {
          onCancel();
        }
      }}
    >
      <div
        ref={dialogRef}
        className="mt-modal-card"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        style={{
          maxWidth: 480,
          borderTop: `6px solid ${isFreshLiveInstall ? 'var(--mt-brand-bg)' : 'var(--mt-danger-bold)'}`,
        }}
      >
        <div
          style={{
            padding: '20px 24px 12px',
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
            <div
              style={{
                background: 'var(--mt-danger-bg)',
                borderRadius: '50%',
                padding: 10,
                display: 'flex',
                flexShrink: 0,
              }}
            >
              <AlertTriangle size={24} color="var(--mt-danger-text)" />
            </div>
            <div>
            <div
              style={{
                fontSize: 11,
                fontWeight: 700,
                color: isFreshLiveInstall ? 'var(--mt-brand-text)' : 'var(--mt-danger-text)',
                textTransform: 'uppercase',
                letterSpacing: '0.4px',
              }}
            >
              {isFreshLiveInstall ? 'Demo Dataset Loader' : 'Destructive Dataset Overwrite Warning'}
            </div>
            <h2
              id={titleId}
              style={{
                margin: '2px 0 0',
                fontSize: 17,
                fontWeight: 800,
                color: 'var(--mt-text-primary)',
              }}
            >
              {isFreshLiveInstall
                ? 'Load the Demo Dataset into This Workspace?'
                : isLive
                  ? 'Overwrite Initialized LIVE Data with DEMO Suite?'
                  : 'Reset Active DEMO Compliance Suite?'}
            </h2>
            </div>
          </div>
          <button
            type="button"
            onClick={handleClose}
            disabled={busy}
            aria-label={
              isFreshLiveInstall
                ? 'Close demo dataset confirmation dialog'
                : 'Close overwrite confirmation dialog'
            }
            className="mt-icon-btn"
          >
            <X size={20} />
          </button>
        </div>

        <div id={descId} style={{ padding: '0 24px 20px' }}>
          <div
            style={{
              background: 'var(--mt-warning-bg)',
              border: '1px solid var(--mt-warning-border)',
              borderRadius: 6,
              padding: '12px 14px',
              fontSize: 12,
              lineHeight: '18px',
              color: 'var(--mt-text-secondary)',
            }}
          >
            {isFreshLiveInstall ? (
              <>
                <strong>Seed Demo Suite loads the demo dataset</strong> for this workspace: a modeled
                DEMO compliance suite for exploring the IEC 62304 &amp; ISO 14971 traceability
                engine. Nothing is overwritten — this workspace has no initialized compliance data
                yet, so no Jira Site Administrator permission is needed.
                <div style={{ marginTop: 8, color: 'var(--mt-text-muted)' }}>
                  Forge partitions compliance storage per product (<strong>Jira</strong> vs{' '}
                  <strong>Confluence</strong>), so this loads the demo suite into this surface&apos;s
                  own partition; underlying Jira issues and Confluence pages are not modified, and
                  you can re-run <em>Sync Live Atlassian</em> at any time to track live artifacts
                  instead.
                </div>
              </>
            ) : isLive ? (
              <>
                <strong style={{ color: 'var(--mt-danger-text)' }}>
                  Warning: Active mode is LIVE.
                </strong>{' '}
                Seeding the modeled DEMO suite will overwrite{' '}
                {linkCount > 0 ? (
                  <>
                    your initialized LIVE dataset (<strong>{linkCount}</strong> active trace{' '}
                    {linkCount === 1 ? 'link' : 'links'})
                  </>
                ) : (
                  'your active LIVE compliance state'
                )}{' '}
                in Forge KVS, including live test evidence references and electronic attestation
                records, and switch the workspace to <strong>DEMO</strong> mode.
                <div style={{ marginTop: 8, color: 'var(--mt-text-muted)' }}>
                  Overwriting an initialized LIVE suite requires Jira Site Administrator (
                  <code>ADMINISTER</code>) permission on the server and records a pre-overwrite
                  recovery snapshot in Forge KVS and the audit log. Forge partitions compliance
                  storage per product (<strong>Jira</strong> vs <strong>Confluence</strong>);
                  underlying Jira issues and Confluence pages are not deleted, and you can re-run{' '}
                  <em>Sync Live Atlassian</em> to restore live compliance tracking.
                </div>
              </>
            ) : (
              <>
                Seeding the DEMO suite will replace the current {linkCount} modeled trace{' '}
                {linkCount === 1 ? 'link' : 'links'} with the baseline demonstration dataset.
              </>
            )}
          </div>
        </div>

        <div
          style={{
            padding: '12px 24px',
            background: 'var(--mt-bg-surface-subtle)',
            borderTop: '1px solid var(--mt-border-subtle)',
            display: 'flex',
            justifyContent: 'flex-end',
            gap: 8,
            flexWrap: 'wrap',
          }}
        >
          <button
            ref={cancelBtnRef}
            type="button"
            onClick={onCancel}
            disabled={busy}
            className="mt-btn"
            style={{
              border: '1px solid var(--mt-border-input)',
              background: 'var(--mt-bg-surface)',
              color: 'var(--mt-text-primary)',
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            disabled={busy}
            className="mt-btn"
            style={{
              border: 'none',
              background: 'var(--mt-danger-bold)',
              color: 'var(--ds-text-inverse, #ffffff)',
            }}
          >
            {busy
              ? 'Seeding Demo Suite…'
              : isFreshLiveInstall
                ? 'Load Demo Dataset'
                : 'Confirm Overwrite & Seed Demo'}
          </button>
        </div>
      </div>
    </div>
  );
};
