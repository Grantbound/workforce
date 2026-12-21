import { formatApprovalFields, formatApprovalTitle, getCapabilityMeta } from '../friendly';
import type { Approval } from '../types';
import { AuthorizedViewCard } from './AuthorizedViewCard';
import { BotAvatar } from './BotAvatar';

export function ApprovalCard(props: {
  approval: Approval;
  botName?: string;
  botSlug?: string;
  channelName?: string;
  busy: boolean;
  canApprove?: boolean;
  cannotApproveReason?: string;
  onResolve: (decision: 'approve' | 'deny') => void;
}) {
  const { approval, botName, botSlug, channelName, busy, canApprove = true, cannotApproveReason, onResolve } = props;
  const title = formatApprovalTitle(approval.capability, approval.input);
  const fields = formatApprovalFields(approval.input);
  const meta = getCapabilityMeta(approval.capability);

  return (
    <div className="approval-card">
      <div className="approval-head">
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
          {botSlug && <BotAvatar slug={botSlug} name={botName} size="sm" />}
          <div>
            <div style={{ display: 'flex', gap: 6, marginBottom: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              <span className={`pill ${approval.guardrailTriggered ? 'pill-amber' : 'pill-blue'}`}>
                {approval.guardrailTriggered ? 'Extra Review Required' : 'Approval Needed'}
              </span>
              {botName && <span className="pill pill-slate">{botName}</span>}
              {channelName && <span className="pill pill-slate">{channelName}</span>}
            </div>
            <div className="approval-title">{title}</div>
          </div>
        </div>
      </div>

      <div className="approval-reason">
        {approval.guardrailTriggered
          ? 'External content was read in this conversation, so this action needs your approval before running.'
          : meta.description}
      </div>

      {approval.authorizedView ? (
        <AuthorizedViewCard view={approval.authorizedView} compact />
      ) : (
        fields.length > 0 && (
          <div className="approval-kv">
            {fields.map((row) => (
              <div key={row.label} className="approval-kv-row">
                <span className="approval-kv-key">{row.label}</span>
                <span className="approval-kv-val">{row.value}</span>
              </div>
            ))}
          </div>
        )
      )}

      {canApprove ? (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
          <button className="btn btn-danger-outline" disabled={busy} onClick={() => onResolve('deny')}>
            Deny
          </button>
          <button className="btn btn-primary" disabled={busy} onClick={() => onResolve('approve')}>
            {busy ? 'Applying…' : 'Approve'}
          </button>
        </div>
      ) : (
        <div
          style={{
            padding: '9px 12px',
            borderRadius: 8,
            background: 'var(--accent-amber-bg)',
            border: '1px solid var(--accent-amber-border)',
            color: 'var(--accent-amber)',
            fontSize: 12.5,
            fontWeight: 600,
          }}
        >
          {cannotApproveReason ?? 'Waiting for a workspace admin to approve this action.'}
        </div>
      )}

      <details className="approval-details">
        <summary>Technical details</summary>
        <div className="approval-details-body">
          <div>Action ID: {approval.capability}</div>
          <div>Verification hash: {approval.inputHash.slice(0, 16)}…</div>
          <div>Request ID: {approval.requestId}</div>
        </div>
      </details>
    </div>
  );
}
