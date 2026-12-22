import { randomBytes } from 'node:crypto';
import { assertSafeOutboundUrl } from '@grantbound/workforce-model-router';

export interface OtelSpanRecord {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  status: 'OK' | 'ERROR';
  attributes: Record<string, string | number | boolean>;
}

/**
 * Lightweight zero-dependency OpenTelemetry-compatible tracer with optional OTLP/JSON HTTP export.
 */
export class WorkforceTracer {
  private readonly spans: OtelSpanRecord[] = [];
  private readonly pendingExport: OtelSpanRecord[] = [];
  private flushTimer?: ReturnType<typeof setTimeout>;
  private readonly otlpEndpoint?: string;
  private readonly serviceName: string;
  private readonly fetchImpl: typeof fetch;
  private readonly batchSize = 32;
  private readonly maxPendingSpans = 512;

  constructor(options?: { otlpEndpoint?: string; serviceName?: string; fetchImpl?: typeof fetch }) {
    const rawEndpoint = (options?.otlpEndpoint ?? process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? '').trim();
    this.otlpEndpoint = rawEndpoint || undefined;
    this.serviceName = options?.serviceName ?? 'grantbound-workforce-control-plane';
    this.fetchImpl = options?.fetchImpl ?? fetch;
  }

  private scheduleOtlpFlush(): void {
    if (!this.otlpEndpoint) return;
    if (this.pendingExport.length >= this.batchSize) {
      if (this.flushTimer) {
        clearTimeout(this.flushTimer);
        this.flushTimer = undefined;
      }
      void this.flushOtlp();
      return;
    }
    if (!this.flushTimer) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = undefined;
        void this.flushOtlp();
      }, 2_000);
      this.flushTimer.unref?.();
    }
  }

  async flushOtlp(): Promise<boolean> {
    if (this.flushTimer) {
      clearTimeout(this.flushTimer);
      this.flushTimer = undefined;
    }
    if (!this.otlpEndpoint || this.pendingExport.length === 0) return false;
    const batch = this.pendingExport.splice(0, this.batchSize);
    return this.exportOtlp(batch);
  }

  startSpan(
    name: string,
    attributes: Record<string, string | number | boolean> = {},
    parent?: { traceId: string; spanId: string },
  ): {
    traceId: string;
    spanId: string;
    end: (status?: 'OK' | 'ERROR', extraAttributes?: Record<string, string | number | boolean>) => OtelSpanRecord;
  } {
    const traceId = parent?.traceId ?? randomBytes(16).toString('hex');
    const spanId = randomBytes(8).toString('hex');
    const startNs = BigInt(Date.now()) * 1_000_000n;
    return {
      traceId,
      spanId,
      end: (status = 'OK', extraAttributes = {}) => {
        const endNs = BigInt(Date.now()) * 1_000_000n;
        const record: OtelSpanRecord = {
          traceId,
          spanId,
          parentSpanId: parent?.spanId,
          name,
          startTimeUnixNano: startNs.toString(),
          endTimeUnixNano: endNs.toString(),
          status,
          attributes: { ...attributes, ...extraAttributes },
        };
        this.spans.push(record);
        if (this.spans.length > 500) this.spans.shift();
        if (this.otlpEndpoint) {
          this.pendingExport.push(record);
          if (this.pendingExport.length > this.maxPendingSpans) {
            this.pendingExport.splice(0, this.pendingExport.length - this.maxPendingSpans);
          }
          this.scheduleOtlpFlush();
        }
        return record;
      },
    };
  }

  listRecentSpans(limit = 50): OtelSpanRecord[] {
    return this.spans.slice(-limit);
  }

  async exportOtlp(spans: readonly OtelSpanRecord[]): Promise<boolean> {
    if (!this.otlpEndpoint || spans.length === 0) return false;
    try {
      const target = this.otlpEndpoint.endsWith('/v1/traces')
        ? this.otlpEndpoint
        : `${this.otlpEndpoint.replace(/\/+$/, '')}/v1/traces`;
      await assertSafeOutboundUrl(target, {
        allowHttpLoopback: true,
        allowPrivateVpc: true,
        allowHttpPrivateVpc: true,
      });
      const body = JSON.stringify({
        resourceSpans: [
          {
            resource: {
              attributes: [{ key: 'service.name', value: { stringValue: this.serviceName } }],
            },
            scopeSpans: [
              {
                scope: { name: '@grantbound/workforce-control-plane', version: '0.2.0' },
                spans: spans.map((s) => ({
                  traceId: s.traceId,
                  spanId: s.spanId,
                  ...(s.parentSpanId ? { parentSpanId: s.parentSpanId } : {}),
                  name: s.name,
                  kind: 1,
                  startTimeUnixNano: s.startTimeUnixNano,
                  endTimeUnixNano: s.endTimeUnixNano,
                  status: { code: s.status === 'OK' ? 1 : 2 },
                  attributes: Object.entries(s.attributes).map(([key, val]) => ({
                    key,
                    value:
                      typeof val === 'boolean'
                        ? { boolValue: val }
                        : typeof val === 'number'
                          ? { doubleValue: val }
                          : { stringValue: String(val) },
                  })),
                })),
              },
            ],
          },
        ],
      });
      const res = await this.fetchImpl(target, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      return res.ok;
    } catch {
      return false;
    }
  }
}

export interface WorkforceMetricsSnapshot {
  httpRequestsTotal: number;
  httpErrorsTotal: number;
  activeRuns: number;
  pendingApprovals: number;
  auditEventsTotal: number;
  dlpRedactionsTotal: number;
  siemDlqSize: number;
  registeredBots: number;
  registeredUsers: number;
}

/**
 * Renders Prometheus text exposition format (v0.0.4) metrics for `/metrics`.
 */
export function renderPrometheusMetrics(m: WorkforceMetricsSnapshot): string {
  const lines = [
    '# HELP grantbound_workforce_http_requests_total Total HTTP API requests handled by the control plane.',
    '# TYPE grantbound_workforce_http_requests_total counter',
    `grantbound_workforce_http_requests_total ${m.httpRequestsTotal}`,
    '# HELP grantbound_workforce_http_errors_total Total HTTP 5xx responses.',
    '# TYPE grantbound_workforce_http_errors_total counter',
    `grantbound_workforce_http_errors_total ${m.httpErrorsTotal}`,
    '# HELP grantbound_workforce_active_runs Currently executing coworker runs.',
    '# TYPE grantbound_workforce_active_runs gauge',
    `grantbound_workforce_active_runs ${m.activeRuns}`,
    '# HELP grantbound_workforce_pending_approvals Pending human-in-the-loop approvals.',
    '# TYPE grantbound_workforce_pending_approvals gauge',
    `grantbound_workforce_pending_approvals ${m.pendingApprovals}`,
    '# HELP grantbound_workforce_audit_events_total Total hash-chained audit events stored.',
    '# TYPE grantbound_workforce_audit_events_total gauge',
    `grantbound_workforce_audit_events_total ${m.auditEventsTotal}`,
    '# HELP grantbound_workforce_dlp_redactions_total Total inline DLP redactions performed.',
    '# TYPE grantbound_workforce_dlp_redactions_total counter',
    `grantbound_workforce_dlp_redactions_total ${m.dlpRedactionsTotal}`,
    '# HELP grantbound_workforce_siem_dlq_size Undelivered SIEM batches in Dead Letter Queue.',
    '# TYPE grantbound_workforce_siem_dlq_size gauge',
    `grantbound_workforce_siem_dlq_size ${m.siemDlqSize}`,
    '# HELP grantbound_workforce_bots_total Provisioned coworkers in the workspace.',
    '# TYPE grantbound_workforce_bots_total gauge',
    `grantbound_workforce_bots_total ${m.registeredBots}`,
    '# HELP grantbound_workforce_users_total Registered workspace users.',
    '# TYPE grantbound_workforce_users_total gauge',
    `grantbound_workforce_users_total ${m.registeredUsers}`,
  ];
  return `${lines.join('\n')}\n`;
}

export function logStructured(
  level: 'info' | 'warn' | 'error',
  event: string,
  fields: Record<string, unknown> = {},
): void {
  if (process.env.GRANTBOUND_LOG_FORMAT !== 'json') return;
  const line = JSON.stringify({
    timestamp: new Date().toISOString(),
    level,
    service: 'grantbound-workforce',
    event,
    ...fields,
  });
  if (level === 'error') console.error(line);
  else if (level === 'warn') console.warn(line);
  else console.log(line);
}
