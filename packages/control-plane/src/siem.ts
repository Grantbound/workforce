import { assertSafeOutboundUrl, ssrfSafeFetch } from '@grantbound/workforce-model-router';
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

export interface SiemDlqStore {
  enqueueSiemDlq(entry: {
    id: string;
    orgId: string;
    payload: unknown;
    attempts: number;
    lastError?: string;
    nextRetryAt: string;
  }): void;
  listSiemDlq(
    orgId: string,
    dueBeforeIso?: string,
    limit?: number,
  ): Array<{ id: string; orgId: string; payload: unknown; attempts: number; lastError?: string; nextRetryAt: string; createdAt: string }>;
  countSiemDlq?(orgId: string): number;
  deleteSiemDlq(orgId: string, id: string): void;
}

/**
 * Non-blocking batched SIEM Push Forwarder (Splunk HEC / Datadog / Generic OCSF Webhook)
 * with persistent Dead Letter Queue (DLQ) & exponential backoff retry.
 * Enabled via SIEM_PUSH_URL (+ optional SIEM_PUSH_TOKEN, SIEM_PUSH_FORMAT=ocsf|cef).
 */
export class SiemPushForwarder {
  private readonly queue: AuditEvent[] = [];
  private timer?: ReturnType<typeof setTimeout>;
  private inFlightFlush?: Promise<void>;
  private deliveredCount = 0;
  private failedCount = 0;

  constructor(
    private readonly config: {
      url: string;
      orgId?: string;
      token?: string;
      format?: 'ocsf' | 'cef';
      batchSize?: number;
      flushDelayMs?: number;
      maxRetries?: number;
      dlqStore?: SiemDlqStore;
      fetchImpl?: typeof fetch;
    },
  ) {}

  getStats(): { queued: number; delivered: number; failed: number; dlqSize: number } {
    const dlqSize =
      this.config.dlqStore && this.config.orgId
        ? typeof this.config.dlqStore.countSiemDlq === 'function'
          ? this.config.dlqStore.countSiemDlq(this.config.orgId)
          : this.config.dlqStore.listSiemDlq(this.config.orgId, undefined, 1000).length
        : 0;
    return {
      queued: this.queue.length,
      delivered: this.deliveredCount,
      failed: this.failedCount,
      dlqSize,
    };
  }

  enqueue(ev: AuditEvent): void {
    this.queue.push(ev);
    if (this.queue.length > 2000) {
      const overflow = this.queue.splice(0, this.queue.length - 2000);
      this.persistToDlq(overflow, 0, 'QUEUE_OVERFLOW');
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

  private persistToDlq(batch: AuditEvent[], attempts: number, lastError: string, existingId?: string): void {
    if (!this.config.dlqStore) return;
    const orgId = this.config.orgId ?? batch[0]?.orgId ?? 'default';
    const backoffMs = Math.min(60 * 60_000, 1000 * Math.pow(2, Math.min(attempts, 12)));
    const nextRetryAt = new Date(Date.now() + backoffMs).toISOString();
    this.config.dlqStore.enqueueSiemDlq({
      id: existingId ?? `siem_dlq_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`,
      orgId,
      payload: batch,
      attempts,
      lastError,
      nextRetryAt,
    });
  }

  private async postBatch(batch: AuditEvent[]): Promise<void> {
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
    const init: RequestInit = {
      method: 'POST',
      headers,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(10_000),
    };
    const ssrfOpts = {
      allowHttpLoopback: true,
      allowPrivateVpc: true,
      allowHttpPrivateVpc: true,
      maxRedirects: 0,
    };
    let res: Response;
    if (this.config.fetchImpl) {
      await assertSafeOutboundUrl(this.config.url, ssrfOpts);
      res = await this.config.fetchImpl(this.config.url, init);
    } else {
      res = await ssrfSafeFetch(this.config.url, init, ssrfOpts);
    }
    if (!res.ok) {
      throw new Error(`SIEM_HTTP_${res.status}`);
    }
  }

  async flush(): Promise<void> {
    if (this.inFlightFlush) {
      await this.inFlightFlush;
      if (this.queue.length === 0) return;
    }
    if (this.queue.length === 0) return;
    const batch = this.queue.splice(0, this.config.batchSize ?? 50);
    const run = (async () => {
      try {
        await this.postBatch(batch);
        this.deliveredCount += batch.length;
      } catch (err) {
        this.failedCount += batch.length;
        this.persistToDlq(batch, 1, err instanceof Error ? err.message : String(err));
      } finally {
        this.inFlightFlush = undefined;
      }
    })();
    this.inFlightFlush = run;
    await run;
  }

  async replayDlq(now = new Date()): Promise<{ replayed: number; failed: number }> {
    if (!this.config.dlqStore) return { replayed: 0, failed: 0 };
    const orgId = this.config.orgId ?? 'default';
    const due = this.config.dlqStore.listSiemDlq(orgId, now.toISOString(), 50);
    let replayed = 0;
    let failed = 0;
    const maxRetries = this.config.maxRetries ?? 10;
    for (const item of due) {
      const batch = Array.isArray(item.payload) ? (item.payload as AuditEvent[]) : [];
      if (batch.length === 0 || item.attempts > maxRetries) {
        this.config.dlqStore.deleteSiemDlq(orgId, item.id);
        continue;
      }
      try {
        await this.postBatch(batch);
        this.config.dlqStore.deleteSiemDlq(orgId, item.id);
        this.deliveredCount += batch.length;
        replayed += batch.length;
      } catch (err) {
        failed += batch.length;
        this.failedCount += batch.length;
        const nextAttempts = item.attempts + 1;
        if (nextAttempts <= maxRetries) {
          this.persistToDlq(batch, nextAttempts, err instanceof Error ? err.message : String(err), item.id);
        } else {
          // Prune permanently exhausted entries so they cannot head-of-line block newer DLQ batches
          this.config.dlqStore.deleteSiemDlq(orgId, item.id);
        }
      }
    }
    return { replayed, failed };
  }

  stop(): void {
    if (this.timer) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }
}
