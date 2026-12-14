import type { AuditEvent } from './types.js';

/**
 * Formats a Grantbound Workforce audit event into OCSF (Open Cybersecurity Schema Framework)
 * API/Policy Activity JSON for AWS Security Lake, Splunk, Datadog, and Microsoft Sentinel.
 */
export function toOcsfEvent(ev: AuditEvent): Record<string, unknown> {
  const severityId =
    ev.decision === 'killed' ? 4 : ev.decision === 'denied' && ev.guardrailTriggered ? 3 : ev.decision === 'denied' ? 2 : 1;
  return {
    class_uid: 6003,
    class_name: 'API Activity',
    category_uid: 6,
    category_name: 'Application Activity',
    severity_id: severityId,
    time: new Date(ev.createdAt).getTime(),
    metadata: {
      version: '1.3.0',
      product: { name: 'Grantbound Workforce', vendor_name: 'Grantbound' },
      uid: ev.id,
    },
    actor: {
      user: { uid: ev.actorId },
      app_name: ev.botId ?? 'control-plane',
    },
    api: {
      operation: ev.capability,
      response: { code: ev.decision === 'allowed' || ev.decision === 'approved' ? 200 : 403, message: ev.summary },
    },
    unmapped: {
      org_id: ev.orgId,
      channel_id: ev.channelId ?? null,
      initiator_kind: ev.initiatorKind,
      credential_kind: ev.credentialKind,
      guardrail_triggered: ev.guardrailTriggered,
      receipt_id: ev.receiptId ?? null,
      event_hash: ev.eventHash,
      prev_hash: ev.prevHash,
    },
  };
}

/**
 * Formats an audit event into CEF (Common Event Format) for legacy enterprise SIEMs.
 */
export function toCefLine(ev: AuditEvent): string {
  const severity = ev.decision === 'killed' ? 8 : ev.guardrailTriggered ? 6 : ev.decision === 'denied' ? 5 : 2;
  const esc = (s: string) =>
    s
      .replace(/\\/g, '\\\\')
      .replace(/\|/g, '\\|')
      .replace(/=/g, '\\=')
      .replace(/\r/g, '\\r')
      .replace(/\n/g, '\\n');
  return `CEF:0|Grantbound|Workforce|1.0|${esc(ev.capability)}|${esc(ev.decision)}|${severity}|suser=${esc(ev.actorId)} cs1Label=initiatorKind cs1=${esc(ev.initiatorKind)} cs2Label=guardrailTriggered cs2=${String(ev.guardrailTriggered)} msg=${esc(ev.summary)}`;
}

/**
 * Sanitizes CSV cells against spreadsheet formula injection (`=`, `+`, `-`, `@`, including after leading whitespace/tabs/CR).
 */
export function sanitizeCsvCell(value: string): string {
  const safe = /^[\s\t\r\n]*[=+\-@]/.test(value) ? `'${value}` : value;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function exportAuditCsv(events: readonly AuditEvent[]): string {
  const header = [
    'seq',
    'created_at',
    'actor_id',
    'bot_id',
    'initiator_kind',
    'credential_kind',
    'guardrail_triggered',
    'capability',
    'decision',
    'receipt_id',
    'summary',
    'event_hash',
  ].join(',');

  const rows = events.map((ev) =>
    [
      String(ev.seq),
      ev.createdAt,
      ev.actorId,
      ev.botId ?? '',
      ev.initiatorKind,
      ev.credentialKind,
      String(ev.guardrailTriggered),
      ev.capability,
      ev.decision,
      ev.receiptId ?? '',
      ev.summary,
      ev.eventHash,
    ]
      .map(sanitizeCsvCell)
      .join(','),
  );

  return [header, ...rows].join('\r\n') + '\r\n';
}
