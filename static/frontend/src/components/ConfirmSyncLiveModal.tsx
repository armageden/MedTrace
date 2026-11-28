import React, { useCallback, useId, useRef } from 'react';
import { AlertTriangle, X } from 'lucide-react';
import { useDialogA11y } from '../hooks/useDialogA11y';

export interface ConfirmSyncLiveModalProps {
  isOpen: boolean;
  isSubmitting?: boolean;
  isBusy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

/**
 * Lightweight confirmation shown before running Sync Live Atlassian while DEMO mode is active:
 * a live sync with zero matching safety-tagged issues resets the demo dataset into an
 * uninitialized LIVE workspace (documented backend behavior).
 */
export const ConfirmSyncLiveModal: React.FC<ConfirmSyncLiveModalProps> = ({
  isOpen,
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
          borderTop: '6px solid var(--mt-warning-border)',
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
                background: 'var(--mt-warning-bg)',
                borderRadius: '50%',
                padding: 10,
                display: 'flex',
                flexShrink: 0,
              }}
            >
              <AlertTriangle size={24} color="var(--mt-warning-text)" />
            </div>
            <div>
              <div
                style={{
                  fontSize: 11,
                  fontWeight: 700,
                  color: 'var(--mt-warning-text)',
                  textTransform: 'uppercase',
                  letterSpacing: '0.4px',
                }}
              >
                Demo Dataset Reset Warning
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
                Sync Live Atlassian While in DEMO Mode?
              </h2>
            </div>
          </div>
          <button
            type="button"
            onClick={handleClose}
            disabled={busy}
            aria-label="Close live sync confirmation dialog"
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
            <strong style={{ color: 'var(--mt-warning-text)' }}>
              Warning: Active mode is DEMO.
            </strong>{' '}
            Syncing live Atlassian data now can reset the demo dataset: when no live safety-tagged
            issues match (class-a, class-b, or class-c), the DEMO suite is cleared into an
            uninitialized LIVE workspace and the modeled demo records are replaced.
            <div style={{ marginTop: 8, color: 'var(--mt-text-muted)' }}>
              Underlying Jira issues and Confluence pages are not deleted — only MedTrace&apos;s
              Forge KVS compliance state changes. Cancel to keep exploring the demo dataset.
            </div>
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
              background: 'var(--mt-warning-text)',
              color: 'var(--ds-text-inverse, #ffffff)',
            }}
          >
            {busy ? 'Syncing Live Atlassian…' : 'Confirm & Sync Live Data'}
          </button>
        </div>
      </div>
    </div>
  );
};
