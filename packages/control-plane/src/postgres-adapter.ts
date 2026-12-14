/**
 * PostgreSQL 16 + pgvector + LISTEN/NOTIFY Multi-Replica Adapter.
 * Mirrors WorkforceStore's single-node node:sqlite schema so enterprises can run
 * stateless horizontal replicas behind an internal ALB with zero external SaaS gateway.
 */

import type { RealtimeBus } from './realtime.js';
import type { WorkforceEvent } from './types.js';

export interface PgSqlClient {
  query<T = Record<string, unknown>>(sql: string, params?: readonly unknown[]): Promise<{ rows: T[] }>;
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
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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

CREATE TABLE IF NOT EXISTS ws_channels (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  member_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  bot_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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

CREATE TABLE IF NOT EXISTS ws_routines (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  schedule_kind TEXT NOT NULL,
  interval_ms INTEGER,
  prompt TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  max_daily_usd DOUBLE PRECISION NOT NULL DEFAULT 2.0,
  next_run_at TIMESTAMPTZ,
  last_run_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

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
  status TEXT NOT NULL,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_groups (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  slug TEXT NOT NULL,
  description TEXT,
  member_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  admin_user_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, slug)
);

CREATE TABLE IF NOT EXISTS ws_sessions (
  token_hash TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS ws_pending_approvals (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  capability TEXT NOT NULL,
  resource TEXT NOT NULL,
  summary TEXT NOT NULL,
  risk TEXT NOT NULL,
  reason_code TEXT NOT NULL,
  decision TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  action_token TEXT NOT NULL,
  input_hash TEXT NOT NULL,
  input_json JSONB NOT NULL,
  resolved_by_user_id TEXT,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_vault_secrets (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  scope TEXT NOT NULL,
  owner_user_id TEXT,
  ciphertext TEXT NOT NULL,
  iv TEXT NOT NULL,
  tag TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_model_endpoints (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  base_url TEXT NOT NULL,
  api_key_secret_id TEXT,
  api_key_env_var TEXT,
  aws_region TEXT,
  gcp_project TEXT,
  gcp_location TEXT,
  is_default BOOLEAN NOT NULL DEFAULT FALSE,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_messaging_bridges (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  mode TEXT NOT NULL,
  name TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  bot_token_secret_id TEXT,
  app_token_secret_id TEXT,
  signing_secret_id TEXT,
  app_id TEXT,
  tenant_id TEXT,
  allowed_channel_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  external_sender_policy TEXT NOT NULL DEFAULT 'deny',
  created_by_user_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_kv_state (
  namespace TEXT NOT NULL,
  org_id TEXT NOT NULL,
  key TEXT NOT NULL,
  value_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (namespace, org_id, key)
);

CREATE TABLE IF NOT EXISTS ws_audit_events (
  seq BIGSERIAL PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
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

CREATE INDEX IF NOT EXISTS idx_ws_users_org_email ON ws_users (org_id, lower(email));
CREATE INDEX IF NOT EXISTS idx_ws_groups_org ON ws_groups (org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_user ON ws_sessions (user_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_ws_sessions_expires ON ws_sessions (expires_at);
CREATE INDEX IF NOT EXISTS idx_ws_bots_org ON ws_bots (org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ws_bot_shares_bot ON ws_bot_shares (org_id, bot_id);
CREATE INDEX IF NOT EXISTS idx_ws_channels_org ON ws_channels (org_id, created_at);
CREATE INDEX IF NOT EXISTS idx_ws_messages_channel_time ON ws_messages (org_id, channel_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_approvals_org_status ON ws_pending_approvals (org_id, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_approvals_channel ON ws_pending_approvals (org_id, channel_id, status);
CREATE INDEX IF NOT EXISTS idx_ws_memories_org ON ws_memories (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_checkpoints_org ON ws_checkpoints (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_routines_org ON ws_routines (org_id, enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_seq ON ws_audit_events (org_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_channel ON ws_audit_events (org_id, channel_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_actor ON ws_audit_events (org_id, actor_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_bot ON ws_audit_events (org_id, bot_id, seq DESC);
`;

/** @deprecated Use `WORKFORCE_POSTGRES_SCHEMA`. */
export const WORKSPACE_POSTGRES_SCHEMA = WORKFORCE_POSTGRES_SCHEMA;

/**
 * Claims the next queued work item across multiple Control Plane replicas using
 * `SELECT ... FOR UPDATE SKIP LOCKED` with DB-clock leases.
 */
export async function claimNextWorkItem(
  pg: PgSqlClient,
  leaseSeconds = 60,
): Promise<{ id: string; orgId: string; kind: string; payload: Record<string, unknown> } | undefined> {
  const { rows } = await pg.query<{
    id: string;
    org_id: string;
    kind: string;
    payload: Record<string, unknown>;
  }>(
    `WITH next_item AS (
       SELECT id FROM ws_work_items
       WHERE (status = 'queued' AND available_at <= NOW())
          OR (status = 'leased' AND leased_until < NOW() AND attempts < max_attempts)
       ORDER BY available_at ASC
       LIMIT 1
       FOR UPDATE SKIP LOCKED
     )
     UPDATE ws_work_items w
     SET status = 'leased',
         attempts = w.attempts + 1,
         leased_until = NOW() + ($1 || ' seconds')::interval
     FROM next_item
     WHERE w.id = next_item.id
     RETURNING w.id, w.org_id, w.kind, w.payload`,
    [String(leaseSeconds)],
  );
  const row = rows[0];
  if (!row) return undefined;
  return { id: row.id, orgId: row.org_id, kind: row.kind, payload: row.payload };
}

/**
 * Multi-replica RealtimeBus backed by PostgreSQL LISTEN/NOTIFY while keeping local listeners in sync.
 */
export class PostgresNotifyRealtimeBus implements RealtimeBus {
  private readonly listeners = new Map<string, Set<(ev: WorkforceEvent) => void>>();
  private readonly history = new Map<string, WorkforceEvent[]>();
  private seq = 0;

  constructor(private readonly pg: PgSqlClient) {}

  publish(channelId: string, type: WorkforceEvent['type'], payload: Record<string, unknown>): WorkforceEvent {
    const ev: WorkforceEvent = {
      seq: ++this.seq,
      channelId,
      type,
      payload,
      at: new Date().toISOString(),
    };
    this.recordAndFanOut(ev);

    // Emit lightweight PG NOTIFY payload asynchronously
    void this.pg
      .query('SELECT pg_notify($1, $2)', ['grantbound_wf_events', JSON.stringify(ev)])
      .catch(() => {});

    return ev;
  }

  /**
   * Dispatches an event received from a PostgreSQL `LISTEN grantbound_wf_events` subscriber
   * on peer replicas into local SSE/WebSocket listeners.
   */
  handleRemoteNotification(rawPayload: string): void {
    try {
      const ev = JSON.parse(rawPayload) as WorkforceEvent;
      if (ev && ev.channelId && ev.type) {
        this.seq = Math.max(this.seq, ev.seq);
        this.recordAndFanOut(ev);
      }
    } catch {
      // Ignore malformed notification payloads
    }
  }

  private recordAndFanOut(ev: WorkforceEvent): void {
    const bucket = this.history.get(ev.channelId) ?? [];
    bucket.push(ev);
    if (bucket.length > 500) bucket.shift();
    this.history.set(ev.channelId, bucket);

    for (const key of [ev.channelId, '*']) {
      for (const fn of this.listeners.get(key) ?? []) fn(ev);
    }
  }

  subscribe(channelId: string, listener: (event: WorkforceEvent) => void): () => void {
    const set = this.listeners.get(channelId) ?? new Set();
    set.add(listener);
    this.listeners.set(channelId, set);
    return () => set.delete(listener);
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
}
