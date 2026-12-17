/**
 * PostgreSQL 16 + pgvector + LISTEN/NOTIFY Multi-Replica Adapter.
 * Schema is 100% synchronized with WorkforceStore's embedded node:sqlite schema so
 * enterprises can run stateless horizontal replicas behind an internal ALB with zero SaaS gateway.
 */

import type { RealtimeBus } from './realtime.js';
import type { WorkforceEvent } from './types.js';

export interface PgSqlClient {
  query<T = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<{ rows: T[] }>;
  on?(event: 'notification', listener: (msg: { channel: string; payload?: string }) => void): void;
}

export const WORKFORCE_POSTGRES_SCHEMA = /* sql */ `
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS ws_users (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  email TEXT NOT NULL,
  display_name TEXT NOT NULL,
  roles_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  groups_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  password_hash TEXT,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ws_users_org_email ON ws_users (org_id, lower(email));

CREATE TABLE IF NOT EXISTS ws_groups (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  description TEXT,
  member_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  admin_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_by_user_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ws_groups_org_slug ON ws_groups (org_id, slug);

CREATE TABLE IF NOT EXISTS ws_sessions (
  token_hash TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_user ON ws_sessions (user_id);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_org_user ON ws_sessions (org_id, user_id);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_expires ON ws_sessions (expires_at);

CREATE TABLE IF NOT EXISTS ws_bots (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  kind TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  role_prompt TEXT NOT NULL,
  model_endpoint_id TEXT,
  egress_policy TEXT NOT NULL DEFAULT 'allowlist_only',
  egress_allowlist_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  allowed_capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  daily_budget_usd DOUBLE PRECISION NOT NULL DEFAULT 5.0,
  daily_budget_tokens INTEGER NOT NULL DEFAULT 500000,
  frozen BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_bots_org ON ws_bots (org_id);

CREATE TABLE IF NOT EXISTS ws_bot_shares (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  granted_by_user_id TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_bot_shares_org_bot ON ws_bot_shares (org_id, bot_id);

CREATE TABLE IF NOT EXISTS ws_channels (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  kind TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  member_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  bot_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  permissions_json JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_channels_org ON ws_channels (org_id);

CREATE TABLE IF NOT EXISTS ws_channel_guardrails (
  channel_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  armed BOOLEAN NOT NULL DEFAULT FALSE,
  trigger_uri TEXT,
  armed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_messages (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  author_id TEXT NOT NULL,
  author_type TEXT NOT NULL,
  author_name TEXT NOT NULL,
  content TEXT NOT NULL,
  run_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_messages_channel_time ON ws_messages (channel_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_pending_approvals (
  request_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  approver_group TEXT,
  capability TEXT NOT NULL,
  input_json JSONB NOT NULL,
  input_hash TEXT NOT NULL,
  action_token TEXT NOT NULL,
  reason TEXT NOT NULL,
  guardrail_triggered BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'pending',
  resolved_by_user_id TEXT,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_approvals_org_status ON ws_pending_approvals (org_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_memories (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  owner_user_id TEXT,
  channel_id TEXT,
  bot_id TEXT NOT NULL,
  content TEXT NOT NULL,
  embedding vector(1536),
  provenance_run_id TEXT,
  provenance_source TEXT,
  status TEXT NOT NULL DEFAULT 'pending_review',
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_memories_org_scope ON ws_memories (org_id, scope, status);
CREATE INDEX IF NOT EXISTS idx_ws_memories_bot ON ws_memories (org_id, bot_id);

CREATE TABLE IF NOT EXISTS ws_checkpoints (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  existed_before BOOLEAN NOT NULL DEFAULT FALSE,
  previous_content TEXT,
  trashed_path TEXT,
  reverted_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_checkpoints_org_time ON ws_checkpoints (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_audit_events (
  seq BIGSERIAL PRIMARY KEY,
  id TEXT UNIQUE NOT NULL,
  org_id TEXT NOT NULL,
  channel_id TEXT,
  bot_id TEXT,
  actor_id TEXT NOT NULL,
  initiator_kind TEXT NOT NULL,
  credential_kind TEXT NOT NULL,
  guardrail_triggered BOOLEAN NOT NULL DEFAULT FALSE,
  capability TEXT NOT NULL,
  decision TEXT NOT NULL,
  receipt_id TEXT,
  checkpoint_id TEXT,
  summary TEXT NOT NULL,
  prev_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_seq ON ws_audit_events (org_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_actor ON ws_audit_events (org_id, actor_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_bot ON ws_audit_events (org_id, bot_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_decision ON ws_audit_events (org_id, decision, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_created ON ws_audit_events (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_vault_secrets (
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  allow_targets_json JSONB NOT NULL,
  envelope_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (org_id, name)
);

CREATE TABLE IF NOT EXISTS ws_model_endpoints (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  label TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  base_url TEXT,
  secret_name TEXT,
  sovereign_vpc_only BOOLEAN NOT NULL DEFAULT FALSE,
  cost_per_1k_input_usd DOUBLE PRECISION,
  cost_per_1k_output_usd DOUBLE PRECISION,
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_routines (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  trigger_kind TEXT NOT NULL DEFAULT 'interval',
  interval_ms INTEGER,
  cron_expression TEXT,
  timezone TEXT,
  webhook_secret TEXT,
  prompt TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  max_daily_usd DOUBLE PRECISION NOT NULL DEFAULT 2.0,
  last_run_at TIMESTAMPTZ,
  next_run_at TIMESTAMPTZ,
  last_status TEXT,
  last_error TEXT,
  run_count INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_messaging_bridges (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  name TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  target_channel_id TEXT,
  mode TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  external_sender_policy TEXT NOT NULL DEFAULT 'deny',
  external_channel_allowlist_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  app_id TEXT,
  tenant_id TEXT,
  bot_token_secret_name TEXT,
  signing_secret_name TEXT,
  app_token_secret_name TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_kv_state (
  org_id TEXT NOT NULL,
  namespace TEXT NOT NULL,
  value_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (org_id, namespace)
);

CREATE TABLE IF NOT EXISTS ws_work_items (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload JSONB NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  leased_until TIMESTAMPTZ,
  available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ws_work_items_claim_idx ON ws_work_items (status, available_at) WHERE status = 'queued';
`;

export interface ClaimedWorkItem {
  id: string;
  org_id: string;
  kind: string;
  payload: Record<string, unknown>;
  attempts: number;
}

/**
 * Atomic PostgreSQL `FOR UPDATE SKIP LOCKED` work-item claimer for multi-replica routines & handoffs.
 */
export async function claimNextWorkItem(pg: PgSqlClient, leaseSeconds = 120): Promise<ClaimedWorkItem | null> {
  const { rows } = await pg.query<ClaimedWorkItem>(
    `WITH next_item AS (
       SELECT id FROM ws_work_items
       WHERE (status = 'queued' AND available_at <= NOW())
          OR (status = 'running' AND leased_until < NOW() AND attempts < max_attempts)
       ORDER BY available_at ASC
       FOR UPDATE SKIP LOCKED
       LIMIT 1
     )
     UPDATE ws_work_items w
     SET status = 'running',
         attempts = w.attempts + 1,
         leased_until = NOW() + ($1 || ' seconds')::interval
     FROM next_item
     WHERE w.id = next_item.id
     RETURNING w.id, w.org_id, w.kind, w.payload, w.attempts`,
    [String(leaseSeconds)],
  );
  return rows[0] ?? null;
}

const PG_NOTIFY_CHANNEL = 'grantbound_wf_events';
const MAX_PG_NOTIFY_BYTES = 7_400; // PostgreSQL NOTIFY hard limit is 8,000 bytes

/**
 * Multi-replica RealtimeBus powered by PostgreSQL `LISTEN` / `NOTIFY`.
 * Safely truncates oversized NOTIFY envelopes (< 7.4 KiB), uses monotonic timestamps for cross-replica
 * ordering, binds `LISTEN` automatically when `startListening()` is called, and cleans up empty Sets.
 */
export class PostgresNotifyRealtimeBus implements RealtimeBus {
  private readonly listeners = new Map<string, Set<(ev: WorkforceEvent) => void>>();
  private readonly history = new Map<string, WorkforceEvent[]>();
  private seq = Date.now() * 1000;
  private listening = false;
  private readonly maxPerChannel = 500;
  private readonly maxChannels = 2_000;

  constructor(private readonly pg: PgSqlClient) {}

  async startListening(): Promise<void> {
    if (this.listening) return;
    this.listening = true;
    this.pg.on?.('notification', (msg) => {
      if (msg.channel === PG_NOTIFY_CHANNEL && msg.payload) {
        this.handleRemoteNotification(msg.payload);
      }
    });
    await this.pg.query(`LISTEN ${PG_NOTIFY_CHANNEL}`);
  }

  publish(channelId: string, type: WorkforceEvent['type'], payload: Record<string, unknown>): WorkforceEvent {
    const ev: WorkforceEvent = {
      seq: ++this.seq,
      channelId,
      type,
      payload,
      at: new Date().toISOString(),
    };
    this.recordAndFanOut(ev);
    let serialized = JSON.stringify(ev);
    if (Buffer.byteLength(serialized, 'utf8') > MAX_PG_NOTIFY_BYTES) {
      // Compact pointer envelope so PostgreSQL pg_notify never fails on >8KB payloads
      serialized = JSON.stringify({
        seq: ev.seq,
        channelId: ev.channelId,
        type: ev.type,
        payload: { truncated: true },
        at: ev.at,
      });
    }
    void this.pg
      .query(`SELECT pg_notify($1, $2)`, [PG_NOTIFY_CHANNEL, serialized])
      .catch(() => {
        // Non-fatal in single-node or mocked test environments
      });
    return ev;
  }

  /**
   * Called by the PostgreSQL `LISTEN grantbound_wf_events` subscriber on every replica.
   */
  handleRemoteNotification(rawPayload: string): void {
    try {
      const ev = JSON.parse(rawPayload) as WorkforceEvent;
      if (typeof ev.seq === 'number' && ev.seq > this.seq) {
        this.seq = ev.seq;
      }
      this.recordAndFanOut(ev);
    } catch {
      // Ignore malformed notifications
    }
  }

  private recordAndFanOut(ev: WorkforceEvent): void {
    const bucket = this.history.get(ev.channelId) ?? [];
    if (bucket.some((x) => x.seq === ev.seq && x.at === ev.at && x.type === ev.type)) {
      return; // Deduplicate self-echo from LISTEN
    }
    bucket.push(ev);
    if (bucket.length > this.maxPerChannel) bucket.splice(0, bucket.length - this.maxPerChannel);
    this.history.set(ev.channelId, bucket);
    while (this.history.size > this.maxChannels) {
      const oldest = this.history.keys().next().value;
      if (oldest === undefined) break;
      this.history.delete(oldest);
    }

    for (const fn of this.listeners.get(ev.channelId) ?? []) fn(ev);
    if (ev.channelId !== '*') {
      for (const fn of this.listeners.get('*') ?? []) fn(ev);
    }
  }

  subscribe(channelId: string, listener: (event: WorkforceEvent) => void): () => void {
    const set = this.listeners.get(channelId) ?? new Set();
    set.add(listener);
    this.listeners.set(channelId, set);
    return () => {
      set.delete(listener);
      if (set.size === 0) {
        this.listeners.delete(channelId);
      }
    };
  }

  replay(channelId: string, afterSeq = 0): WorkforceEvent[] {
    if (channelId === '*') {
      const all: WorkforceEvent[] = [];
      for (const list of this.history.values()) {
        for (const ev of list) {
          if (ev.seq > afterSeq) all.push(ev);
        }
      }
      return all.sort((a, b) => a.seq - b.seq);
    }
    return (this.history.get(channelId) ?? []).filter((e) => e.seq > afterSeq);
  }

  clearChannel(channelId: string): void {
    this.history.delete(channelId);
  }
}
