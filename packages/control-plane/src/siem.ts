import { assertSafeOutboundUrl } from '@grantbound/workforce-model-router';
import type { AuditEvent } from './types.js';

/**
 * Formats a Grantbound Workforce audit event into valid OCSF v1.3.0 Class 6003 (API Activity)
 * JSON for AWS Security Lake, Splunk, Datadog, and Microsoft Sentinel.
 */
export function toOcsfEvent(ev: AuditEvent): Record<string, unknown> {
  const severityId =
    ev.decision === 'killed'
      ? 4
      : ev.decision === 'denied' && ev.guardrailTriggered
        ? 3
        : ev.decision === 'denied'
          ? 2
          : 1;

  const isSuccess = ev.decision === 'allowed' || ev.decision === 'approved' || ev.decision === 'reversed';
  const activityId = ev.decision === 'reversed' ? 3 : ev.decision === 'denied' || ev.decision === 'killed' ? 2 : 1;
  const statusId = isSuccess ? 1 : ev.decision === 'pending_approval' ? 99 : 2;
  const responseCode = isSuccess ? 200 : ev.decision === 'pending_approval' ? 202 : 403;

  return {
    class_uid: 6003,
    class_name: 'API Activity',
    category_uid: 6,
    category_name: 'Application Activity',
    activity_id: activityId,
    activity_name: ev.decision,
    type_uid: 600300 + activityId,
    status_id: statusId,
    status: ev.decision,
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
      response: { code: responseCode, message: ev.summary },
    },
    unmapped: {
      seq: ev.seq,
      org_id: ev.orgId,
      channel_id: ev.channelId ?? null,
      initiator_kind: ev.initiatorKind,
      credential_kind: ev.credentialKind,
      guardrail_triggered: ev.guardrailTriggered,
      receipt_id: ev.receiptId ?? null,
      checkpoint_id: ev.checkpointId ?? null,
      event_hash: ev.eventHash,
      prev_hash: ev.prevHash,
      created_at: ev.createdAt,
    },
  };
}

/**
 * Formats an audit event into spec-compliant CEF (Common Event Format) for enterprise SIEMs.
 * Separately escapes CEF header pipes (`|`) vs extension key-value pairs (`=`, `\`, newlines)
 * and includes timestamp (`rt`), bot, receipt, and SHA-256 hash chain fields.
 */
export function toCefLine(ev: AuditEvent): string {
  const severity =
    ev.decision === 'killed'
      ? 9
      : ev.decision === 'denied'
        ? 6
        : ev.decision === 'pending_approval'
          ? 4
          : ev.guardrailTriggered
            ? 3
            : 2;

  const escHeader = (s: string) =>
    s
      .replace(/\\/g, '\\\\')
      .replace(/\|/g, '\\|')
      .replace(/\r/g, '\\r')
      .replace(/\n/g, '\\n');

  const escExt = (s: string) =>
    s
      .replace(/\\/g, '\\\\')
      .replace(/=/g, '\\=')
      .replace(/\r/g, '\\r')
      .replace(/\n/g, '\\n');

  const rtMs = new Date(ev.createdAt).getTime();
  const extParts = [
    `rt=${Number.isFinite(rtMs) ? rtMs : 0}`,
    `externalId=${escExt(ev.id)}`,
    `suser=${escExt(ev.actorId)}`,
    `cs1Label=initiatorKind cs1=${escExt(ev.initiatorKind)}`,
    `cs2Label=guardrailTriggered cs2=${String(ev.guardrailTriggered)}`,
    `cs3Label=botId cs3=${escExt(ev.botId ?? 'control-plane')}`,
    `cs4Label=eventHash cs4=${escExt(ev.eventHash)}`,
    `cs5Label=prevHash cs5=${escExt(ev.prevHash)}`,
    ...(ev.receiptId ? [`cs6Label=receiptId cs6=${escExt(ev.receiptId)}`] : []),
    `msg=${escExt(ev.summary)}`,
  ];

  return `CEF:0|Grantbound|Workforce|1.0|${escHeader(ev.capability)}|${escHeader(ev.decision)}|${severity}|${extParts.join(' ')}`;
}

/**
 * Sanitizes CSV cells against spreadsheet formula injection (`=`, `+`, `-`, `@`, `|`, leading tab/CR).
 */
export function sanitizeCsvCell(value: string): string {
  const safe = /^[\s\t\r\n]*[=+\-@|]|^[\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export const AUDIT_CSV_HEADER = [
  'seq',
  'id',
  'org_id',
  'created_at',
  'channel_id',
  'actor_id',
  'bot_id',
  'initiator_kind',
  'credential_kind',
  'guardrail_triggered',
  'capability',
  'decision',
  'receipt_id',
  'checkpoint_id',
  'summary',
  'prev_hash',
  'event_hash',
].join(',');

export function formatAuditCsvRow(ev: AuditEvent): string {
  return [
    String(ev.seq),
    ev.id,
    ev.orgId,
    ev.createdAt,
    ev.channelId ?? '',
    ev.actorId,
    ev.botId ?? '',
    ev.initiatorKind,
    ev.credentialKind,
    String(ev.guardrailTriggered),
    ev.capability,
    ev.decision,
    ev.receiptId ?? '',
    ev.checkpointId ?? '',
    ev.summary,
    ev.prevHash,
    ev.eventHash,
  ]
    .map(sanitizeCsvCell)
    .join(',');
}

export function exportAuditCsv(events: readonly AuditEvent[]): string {
  const rows = events.map(formatAuditCsvRow);
  return [AUDIT_CSV_HEADER, ...rows].join('\r\n') + '\r\n';
}

export function exportAuditOcsfNdjson(events: readonly AuditEvent[]): string {
  if (events.length === 0) return '';
  return events.map((e) => JSON.stringify(toOcsfEvent(e))).join('\n') + '\n';
}

export function exportAuditCef(events: readonly AuditEvent[]): string {
  if (events.length === 0) return '';
  return events.map((e) => toCefLine(e)).join('\n') + '\n';
}

/**
 * Optional non-blocking batched SIEM Push Forwarder (Splunk HEC / Datadog / Generic OCSF Webhook).
 * Enabled via SIEM_PUSH_URL (+ optional SIEM_PUSH_TOKEN, SIEM_PUSH_FORMAT=ocsf|cef).
 */
export class SiemPushForwarder {
  private readonly queue: AuditEvent[] = [];
  private timer?: ReturnType<typeof setTimeout>;
  private flushing = false;

  constructor(
    private readonly config: {
      url: string;
      token?: string;
      format?: 'ocsf' | 'cef';
      batchSize?: number;
      flushDelayMs?: number;
    },
  ) {}

  enqueue(ev: AuditEvent): void {
    this.queue.push(ev);
    if (this.queue.length > 2000) {
      this.queue.splice(0, this.queue.length - 2000);
    }
    if (this.queue.length >= (this.config.batchSize ?? 25)) {
      void this.flush();
    } else if (!this.timer) {
      this.timer = setTimeout(() => {
        this.timer = undefined;
        void this.flush();
      }, this.config.flushDelayMs ?? 3000);
      this.timer.unref();
    }
  }

  async flush(): Promise<void> {
    if (this.flushing || this.queue.length === 0) return;
    this.flushing = true;
    const batch = this.queue.splice(0, this.config.batchSize ?? 50);
    try {
      await assertSafeOutboundUrl(this.config.url, { allowHttpLoopback: true, allowPrivateVpc: true });
      const isCef = this.config.format === 'cef';
      const body = isCef ? exportAuditCef(batch) : exportAuditOcsfNdjson(batch);
      const headers: Record<string, string> = {
        'Content-Type': isCef ? 'text/plain; charset=utf-8' : 'application/x-ndjson; charset=utf-8',
      };
      if (this.config.token) {
        headers['Authorization'] = this.config.token.startsWith('Splunk ')
          ? this.config.token
          : `Bearer ${this.config.token}`;
      }
      await fetch(this.config.url, {
        method: 'POST',
        headers,
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
    } catch {
      // Non-blocking best-effort SIEM push; local hash-chained audit DB remains authoritative
    } finally {
      this.flushing = false;
    }
  }

  stop(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }
}
