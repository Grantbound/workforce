import type { PendingApproval } from './types.js';

export type AuthorizedViewKind =
  | 'approval_card'
  | 'sql_table'
  | 'diff_editor'
  | 'incident_triage'
  | 'record_card';

export interface AuthorizedViewAction {
  id: string;
  label: string;
  style: 'primary' | 'danger' | 'secondary';
  capability: string;
  requiresApproval?: boolean;
}

export interface AuthorizedViewBase {
  id: string;
  kind: AuthorizedViewKind;
  title: string;
  subtitle?: string;
  capability: string;
  risk: 'low' | 'medium' | 'high';
  projectedByGrantbound: true;
  redactedFields?: string[];
  actions?: AuthorizedViewAction[];
}

export interface SqlTableAuthorizedView extends AuthorizedViewBase {
  kind: 'sql_table';
  query?: string;
  columns: string[];
  rows: Array<Record<string, string | number | boolean | null>>;
  rowCount: number;
  truncated?: boolean;
}

export interface DiffEditorAuthorizedView extends AuthorizedViewBase {
  kind: 'diff_editor';
  filePath: string;
  before: string;
  after: string;
  mode: 'create' | 'edit' | 'delete';
}

export interface IncidentTriageAuthorizedView extends AuthorizedViewBase {
  kind: 'incident_triage';
  severity: 'low' | 'medium' | 'high' | 'critical';
  service: string;
  status: 'open' | 'investigating' | 'mitigated';
  summary: string;
  signals: Array<{ label: string; value: string }>;
}

export interface RecordCardAuthorizedView extends AuthorizedViewBase {
  kind: 'record_card';
  connector?: string;
  fields: Array<{ key: string; value: string; sensitive?: boolean }>;
}

export interface ApprovalCardAuthorizedView extends AuthorizedViewBase {
  kind: 'approval_card';
  approvalId: string;
  fields: Array<{ key: string; value: string }>;
}

export type AuthorizedView =
  | SqlTableAuthorizedView
  | DiffEditorAuthorizedView
  | IncidentTriageAuthorizedView
  | RecordCardAuthorizedView
  | ApprovalCardAuthorizedView;

const SENSITIVE_FIELD_RE = /password|secret|token|api[_-]?key|private[_-]?key|ssn|authorization|cookie/i;

function sanitizeFieldValue(key: string, val: unknown, redacted: string[]): string {
  if (SENSITIVE_FIELD_RE.test(key)) {
    redacted.push(key);
    return '[REDACTED_BY_GRANTBOUND]';
  }
  if (val === null || val === undefined) return '';
  const text = typeof val === 'string' ? val : JSON.stringify(val);
  return text.length > 400 ? `${text.slice(0, 397)}…` : text;
}

/**
 * Projects a Grantbound-evaluated capability input/output into a typed, field-redacted
 * Generative UI `AuthorizedView` suitable for inline rendering in chat or the approvals inbox.
 */
export function projectAuthorizedView(params: {
  id: string;
  capability: string;
  input: Record<string, unknown>;
  output?: Record<string, unknown>;
  previousContent?: string;
  approval?: PendingApproval;
}): AuthorizedView {
  const { id, capability, input, output, previousContent, approval } = params;
  const redactedFields: string[] = [];

  // 1. File mutation -> diff_editor
  if (capability === 'workspace_write' || capability === 'workspace_edit' || capability === 'workspace_delete') {
    const filePath = String(input.path ?? input.relPath ?? 'workspace-file');
    const before = previousContent ?? (capability === 'workspace_edit' ? String(input.oldText ?? '') : '');
    const after =
      capability === 'workspace_delete'
        ? ''
        : capability === 'workspace_edit'
          ? String(input.newText ?? '')
          : String(input.content ?? '');
    return {
      id,
      kind: 'diff_editor',
      title:
        capability === 'workspace_delete'
          ? `Delete ${filePath}`
          : capability === 'workspace_edit'
            ? `Edit ${filePath}`
            : `Write ${filePath}`,
      subtitle: approval ? 'Awaiting Grantbound approval' : 'Applied with reversible checkpoint',
      capability,
      risk: capability === 'workspace_delete' ? 'high' : 'medium',
      projectedByGrantbound: true,
      filePath,
      before: before.slice(0, 4000),
      after: after.slice(0, 4000),
      mode: capability === 'workspace_delete' ? 'delete' : capability === 'workspace_edit' ? 'edit' : 'create',
      actions: approval
        ? [
            { id: 'approve', label: 'Approve Change', style: 'primary', capability, requiresApproval: true },
            { id: 'deny', label: 'Deny', style: 'danger', capability, requiresApproval: true },
          ]
        : undefined,
    };
  }

  // 2. SQL / tabular connector query -> sql_table
  const dataObj = (output?.data ?? output) as Record<string, unknown> | undefined;
  const rowsCandidate = Array.isArray(dataObj?.rows)
    ? dataObj.rows
    : Array.isArray(dataObj?.records)
      ? dataObj.records
      : Array.isArray(dataObj?.issues)
        ? dataObj.issues
        : undefined;
  if (
    capability === 'connector_invoke' &&
    (String(input.connectorId ?? '') === 'snowflake' ||
      String(input.toolName ?? '').includes('query') ||
      Array.isArray(rowsCandidate))
  ) {
    const rawRows = (rowsCandidate ?? []).slice(0, 25);
    const columns =
      rawRows.length > 0 && rawRows[0] && typeof rawRows[0] === 'object'
        ? Object.keys(rawRows[0] as Record<string, unknown>).slice(0, 8)
        : ['column', 'value'];
    const rows = rawRows.map((r) => {
      const rec = (r && typeof r === 'object' ? r : { value: r }) as Record<string, unknown>;
      const projected: Record<string, string | number | boolean | null> = {};
      for (const col of columns) {
        if (SENSITIVE_FIELD_RE.test(col)) {
          redactedFields.push(col);
          projected[col] = '[REDACTED]';
        } else {
          const v = rec[col];
          projected[col] =
            v === null || v === undefined
              ? null
              : typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'
                ? v
                : JSON.stringify(v).slice(0, 120);
        }
      }
      return projected;
    });
    return {
      id,
      kind: 'sql_table',
      title: `${String(input.connectorId ?? 'connector')} · ${String(input.toolName ?? 'query')}`,
      subtitle: approval ? 'Pending query/mutation approval' : `${rows.length} row(s) projected`,
      capability,
      risk: approval ? 'high' : 'low',
      projectedByGrantbound: true,
      redactedFields: redactedFields.length > 0 ? redactedFields : undefined,
      query: typeof (input.payload as Record<string, unknown> | undefined)?.sql === 'string'
        ? String((input.payload as Record<string, unknown>).sql)
        : typeof (input.payload as Record<string, unknown> | undefined)?.soql === 'string'
          ? String((input.payload as Record<string, unknown>).soql)
          : undefined,
      columns,
      rows,
      rowCount: Array.isArray(rowsCandidate) ? rowsCandidate.length : rows.length,
      truncated: Array.isArray(rowsCandidate) && rowsCandidate.length > 25,
    };
  }

  // 3. Incident triage view (kill switch, shell, persistent terminal/REPL, or incident/alert payloads)
  const isComputerExec =
    capability === 'computer_shell' ||
    capability === 'computer_terminal_open' ||
    capability === 'computer_terminal_write';
  if (
    isComputerExec ||
    capability === 'bot_handoff' ||
    /incident|alert|triage|pager/i.test(JSON.stringify(input))
  ) {
    const signals = Object.entries(input)
      .slice(0, 6)
      .map(([k, v]) => ({ label: k, value: sanitizeFieldValue(k, v, redactedFields) }));
    return {
      id,
      kind: 'incident_triage',
      title: capability === 'computer_shell'
        ? 'Isolated Sandbox Command'
        : capability === 'computer_terminal_open'
          ? 'Open Persistent Terminal / REPL'
          : capability === 'computer_terminal_write'
            ? 'Write to Persistent Terminal / REPL'
            : `Operational Action · ${capability}`,
      subtitle: approval ? 'Human review required before execution' : 'Executed under Grantbound policy',
      capability,
      risk: isComputerExec ? 'high' : 'medium',
      projectedByGrantbound: true,
      redactedFields: redactedFields.length > 0 ? redactedFields : undefined,
      severity: isComputerExec ? 'high' : 'medium',
      service: String(input.service ?? input.targetBot ?? 'bot-computer'),
      status: approval ? 'open' : 'mitigated',
      summary: String(input.command ?? input.input ?? input.objective ?? approval?.reason ?? capability),
      signals,
      actions: approval
        ? [
            { id: 'approve', label: 'Approve Execution', style: 'primary', capability, requiresApproval: true },
            { id: 'deny', label: 'Block Action', style: 'danger', capability, requiresApproval: true },
          ]
        : undefined,
    };
  }

  // 4. Approval card or generic record card
  const sourceFields =
    capability === 'connector_invoke' && input.payload && typeof input.payload === 'object'
      ? { connector: input.connectorId, tool: input.toolName, ...(input.payload as Record<string, unknown>) }
      : input;
  const fields = Object.entries(sourceFields)
    .slice(0, 10)
    .map(([key, value]) => ({
      key,
      value: sanitizeFieldValue(key, value, redactedFields),
    }));

  if (approval) {
    return {
      id,
      kind: 'approval_card',
      title: approval.reason || capability,
      subtitle: `Grantbound approval · ${capability}`,
      capability,
      risk: 'high',
      projectedByGrantbound: true,
      redactedFields: redactedFields.length > 0 ? redactedFields : undefined,
      approvalId: approval.requestId,
      fields,
      actions: [
        { id: 'approve', label: 'Approve', style: 'primary', capability, requiresApproval: true },
        { id: 'deny', label: 'Deny', style: 'danger', capability, requiresApproval: true },
      ],
    };
  }

  return {
    id,
    kind: 'record_card',
    title: capability,
    capability,
    risk: 'low',
    projectedByGrantbound: true,
    redactedFields: redactedFields.length > 0 ? redactedFields : undefined,
    connector: typeof input.connectorId === 'string' ? input.connectorId : undefined,
    fields,
  };
}
