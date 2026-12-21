import type {
  ApprovalCardAuthorizedView,
  AuthorizedView,
  DiffEditorAuthorizedView,
  IncidentTriageAuthorizedView,
  RecordCardAuthorizedView,
  SqlTableAuthorizedView,
} from '../types';

function riskPillClass(risk: 'low' | 'medium' | 'high'): string {
  if (risk === 'high') return 'pill-red';
  if (risk === 'medium') return 'pill-amber';
  return 'pill-green';
}

function severityPillClass(severity: IncidentTriageAuthorizedView['severity']): string {
  if (severity === 'critical' || severity === 'high') return 'pill-red';
  if (severity === 'medium') return 'pill-amber';
  return 'pill-slate';
}

function modePillClass(mode: DiffEditorAuthorizedView['mode']): string {
  if (mode === 'delete') return 'pill-red';
  if (mode === 'create') return 'pill-green';
  return 'pill-blue';
}

function buildUnifiedDiffLines(before: string, after: string, mode: DiffEditorAuthorizedView['mode']): Array<{ prefix: '-' | '+' | ' '; text: string }> {
  const beforeLines = before ? before.split('\n') : [];
  const afterLines = after ? after.split('\n') : [];

  if (mode === 'create') {
    return afterLines.map((text) => ({ prefix: '+', text }));
  }
  if (mode === 'delete') {
    return beforeLines.map((text) => ({ prefix: '-', text }));
  }

  // Simple readable unified diff: shared prefix/suffix context, removed block, added block
  let start = 0;
  while (start < beforeLines.length && start < afterLines.length && beforeLines[start] === afterLines[start]) {
    start += 1;
  }
  let endBefore = beforeLines.length - 1;
  let endAfter = afterLines.length - 1;
  while (endBefore >= start && endAfter >= start && beforeLines[endBefore] === afterLines[endAfter]) {
    endBefore -= 1;
    endAfter -= 1;
  }

  const out: Array<{ prefix: '-' | '+' | ' '; text: string }> = [];
  const contextStart = Math.max(0, start - 2);
  for (let i = contextStart; i < start; i += 1) {
    out.push({ prefix: ' ', text: beforeLines[i] ?? '' });
  }
  for (let i = start; i <= endBefore; i += 1) {
    out.push({ prefix: '-', text: beforeLines[i] ?? '' });
  }
  for (let i = start; i <= endAfter; i += 1) {
    out.push({ prefix: '+', text: afterLines[i] ?? '' });
  }
  const suffixLimit = Math.min(beforeLines.length, endBefore + 3);
  for (let i = endBefore + 1; i < suffixLimit; i += 1) {
    out.push({ prefix: ' ', text: beforeLines[i] ?? '' });
  }
  return out;
}

function DiffEditorBody({ view }: { view: DiffEditorAuthorizedView }) {
  const diffLines = buildUnifiedDiffLines(view.before, view.after, view.mode);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
        <code
          style={{
            fontSize: 12,
            padding: '2px 7px',
            borderRadius: 6,
            background: 'var(--bg-elevated)',
            border: '1px solid var(--border-subtle)',
            wordBreak: 'break-all',
          }}
        >
          {view.filePath}
        </code>
        <span className={`pill ${modePillClass(view.mode)}`} style={{ textTransform: 'uppercase', fontSize: 10.5 }}>
          {view.mode}
        </span>
      </div>

      <div
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: 11.5,
          lineHeight: 1.5,
          maxHeight: 240,
          overflow: 'auto',
          borderRadius: 8,
          border: '1px solid var(--border-subtle)',
          background: 'var(--bg-canvas)',
        }}
      >
        {diffLines.length === 0 ? (
          <div style={{ padding: '10px 12px', color: 'var(--text-muted)' }}>(Empty file change)</div>
        ) : (
          diffLines.map((line, idx) => {
            const bg =
              line.prefix === '+'
                ? 'var(--accent-emerald-bg)'
                : line.prefix === '-'
                  ? 'var(--accent-red-bg)'
                  : 'transparent';
            const color =
              line.prefix === '+'
                ? 'var(--accent-emerald)'
                : line.prefix === '-'
                  ? 'var(--accent-red)'
                  : 'var(--text-secondary)';
            return (
              <div
                key={idx}
                style={{
                  display: 'flex',
                  gap: 8,
                  padding: '1px 10px',
                  background: bg,
                  color,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                }}
              >
                <span style={{ userSelect: 'none', opacity: 0.85, width: 10, flexShrink: 0 }}>{line.prefix}</span>
                <span>{line.text || ' '}</span>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}

function SqlTableBody({ view }: { view: SqlTableAuthorizedView }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {view.query && (
        <pre
          style={{
            margin: 0,
            padding: '8px 10px',
            borderRadius: 7,
            background: 'var(--bg-elevated)',
            border: '1px solid var(--border-subtle)',
            fontSize: 11.5,
            overflowX: 'auto',
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
          }}
        >
          {view.query}
        </pre>
      )}
      <div className="table-scroll" style={{ maxHeight: 240, border: '1px solid var(--border-subtle)', borderRadius: 8 }}>
        <table className="data-table" style={{ fontSize: 11.5, width: '100%' }}>
          <thead>
            <tr>
              {view.columns.map((col) => (
                <th key={col}>{col}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {view.rows.length === 0 ? (
              <tr>
                <td colSpan={Math.max(1, view.columns.length)} style={{ textAlign: 'center', color: 'var(--text-muted)' }}>
                  No rows projected
                </td>
              </tr>
            ) : (
              view.rows.map((row, rIdx) => (
                <tr key={rIdx}>
                  {view.columns.map((col) => {
                    const val = row[col];
                    const text = val === null || val === undefined ? '—' : String(val);
                    const isRedacted = text.includes('[REDACTED');
                    return (
                      <td
                        key={col}
                        style={{
                          maxWidth: 220,
                          wordBreak: 'break-word',
                          color: isRedacted ? 'var(--accent-amber)' : undefined,
                          fontWeight: isRedacted ? 600 : undefined,
                        }}
                      >
                        {text}
                      </td>
                    );
                  })}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <div style={{ fontSize: 11, color: 'var(--text-muted)', display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 6 }}>
        <span>
          Showing {view.rows.length} of {view.rowCount} row(s)
          {view.truncated ? ' (truncated to bounded preview)' : ''}
        </span>
      </div>
    </div>
  );
}

function IncidentTriageBody({ view }: { view: IncidentTriageAuthorizedView }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
        <span className={`pill ${severityPillClass(view.severity)}`} style={{ textTransform: 'uppercase', fontSize: 10.5 }}>
          {view.severity} severity
        </span>
        <span className="pill pill-slate" style={{ fontSize: 11 }}>
          Service: {view.service}
        </span>
        <span
          className={`pill ${view.status === 'mitigated' ? 'pill-green' : view.status === 'investigating' ? 'pill-blue' : 'pill-amber'}`}
          style={{ textTransform: 'capitalize', fontSize: 11 }}
        >
          {view.status}
        </span>
      </div>

      <div
        style={{
          fontSize: 12.5,
          padding: '8px 10px',
          borderRadius: 7,
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border-subtle)',
          fontFamily: 'var(--font-mono)',
          wordBreak: 'break-word',
        }}
      >
        {view.summary}
      </div>

      {view.signals.length > 0 && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
            gap: 6,
          }}
        >
          {view.signals.map((sig, idx) => (
            <div
              key={`${sig.label}:${idx}`}
              style={{
                padding: '6px 9px',
                borderRadius: 7,
                border: '1px solid var(--border-subtle)',
                background: 'var(--bg-subtle)',
              }}
            >
              <div style={{ fontSize: 10.5, color: 'var(--text-muted)', fontWeight: 600 }}>{sig.label}</div>
              <div style={{ fontSize: 12, color: 'var(--text-primary)', wordBreak: 'break-word', marginTop: 2 }}>
                {sig.value || '—'}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function KeyValueCardBody({ view }: { view: RecordCardAuthorizedView | ApprovalCardAuthorizedView }) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
        {view.kind === 'record_card' && view.connector && (
          <span className="pill pill-slate" style={{ fontSize: 11 }}>
            Connector: {view.connector}
          </span>
        )}
        {view.kind === 'approval_card' && view.approvalId && (
          <span className="pill pill-slate" style={{ fontSize: 11 }}>
            Approval: {view.approvalId}
          </span>
        )}
      </div>
      {view.fields.length > 0 && (
        <div className="approval-kv">
          {view.fields.map((field, idx) => {
            const isRedacted = field.value.includes('[REDACTED') || ('sensitive' in field && field.sensitive);
            return (
              <div key={`${field.key}:${idx}`} className="approval-kv-row">
                <span className="approval-kv-key">{field.key}</span>
                <span
                  className="approval-kv-val"
                  style={isRedacted ? { color: 'var(--accent-amber)', fontWeight: 600 } : undefined}
                >
                  {field.value || '—'}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function AuthorizedViewCard(props: { view: AuthorizedView; compact?: boolean }) {
  const { view, compact = false } = props;

  return (
    <div
      className="authorized-view-card"
      style={{
        marginTop: compact ? 6 : 10,
        marginBottom: compact ? 6 : 4,
        padding: compact ? '10px 12px' : '12px 14px',
        borderRadius: 10,
        border: '1px solid var(--border-strong)',
        background: 'var(--bg-surface)',
        display: 'flex',
        flexDirection: 'column',
        gap: 9,
      }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ minWidth: 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
            <span className="pill pill-blue" style={{ fontSize: 10.5 }}>
              Grantbound Projected View
            </span>
            <span className={`pill ${riskPillClass(view.risk)}`} style={{ fontSize: 10.5, textTransform: 'capitalize' }}>
              {view.risk} risk
            </span>
          </div>
          <div style={{ fontWeight: 700, fontSize: 13, marginTop: 4, color: 'var(--text-primary)' }}>{view.title}</div>
          {view.subtitle && (
            <div style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 1 }}>{view.subtitle}</div>
          )}
        </div>
        <code style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>{view.capability}</code>
      </div>

      {view.kind === 'diff_editor' && <DiffEditorBody view={view} />}
      {view.kind === 'sql_table' && <SqlTableBody view={view} />}
      {view.kind === 'incident_triage' && <IncidentTriageBody view={view} />}
      {(view.kind === 'record_card' || view.kind === 'approval_card') && <KeyValueCardBody view={view} />}

      {view.redactedFields && view.redactedFields.length > 0 && (
        <div
          role="note"
          style={{
            fontSize: 11.5,
            padding: '6px 9px',
            borderRadius: 7,
            background: 'var(--accent-amber-bg)',
            border: '1px solid var(--accent-amber-border)',
            color: 'var(--accent-amber)',
          }}
        >
          <strong>Redacted by Grantbound:</strong> {Array.from(new Set(view.redactedFields)).join(', ')}
        </div>
      )}
    </div>
  );
}
