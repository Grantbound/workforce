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
DO $$
BEGIN
  CREATE EXTENSION IF NOT EXISTS vector;
EXCEPTION WHEN OTHERS THEN
  NULL;
END $$;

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
  default_watchtower_visibility TEXT,
  subagent_limits_json JSONB,
  runtime_kind TEXT NOT NULL DEFAULT 'native',
  remote_agui_json JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_bots_org ON ws_bots (org_id);
CREATE INDEX IF NOT EXISTS idx_ws_bots_org_owner ON ws_bots (org_id, owner_user_id);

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
  task_id TEXT,
  parent_bot_id TEXT,
  watchtower_visibility TEXT,
  archived BOOLEAN NOT NULL DEFAULT FALSE,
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
  attachments_json JSONB,
  run_id TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_messages_channel_time ON ws_messages (channel_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_messages_org ON ws_messages (org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_attachments (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  uploaded_by_user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes BIGINT NOT NULL,
  kind TEXT NOT NULL,
  sandbox_path TEXT,
  text_preview TEXT,
  truncated BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_attachments_org_channel ON ws_attachments (org_id, channel_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_pending_approvals (
  request_id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  initiator_kind TEXT NOT NULL DEFAULT 'person',
  credential_kind TEXT NOT NULL DEFAULT 'local_session',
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
CREATE INDEX IF NOT EXISTS idx_ws_approvals_channel ON ws_pending_approvals (org_id, channel_id);
CREATE INDEX IF NOT EXISTS idx_ws_approvals_bot ON ws_pending_approvals (org_id, bot_id);

CREATE TABLE IF NOT EXISTS ws_memories (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  owner_user_id TEXT,
  channel_id TEXT,
  bot_id TEXT NOT NULL,
  content TEXT NOT NULL,
  provenance_run_id TEXT,
  provenance_source TEXT,
  status TEXT NOT NULL DEFAULT 'pending_review',
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_type WHERE typname = 'vector') THEN
    ALTER TABLE ws_memories ADD COLUMN IF NOT EXISTS embedding vector(1536);
  ELSE
    ALTER TABLE ws_memories ADD COLUMN IF NOT EXISTS embedding JSONB;
  END IF;
END $$;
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
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_channel ON ws_audit_events (org_id, channel_id, seq DESC);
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
  mode TEXT NOT NULL DEFAULT 'act',
  until_criteria TEXT,
  goal_completed_at TIMESTAMPTZ,
  only_if_json JSONB,
  thread_routing TEXT NOT NULL DEFAULT 'same_thread',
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
  id TEXT PRIMARY KEY,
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

CREATE TABLE IF NOT EXISTS ws_tasks (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  title TEXT NOT NULL,
  objective TEXT NOT NULL,
  status TEXT NOT NULL,
  lead_bot_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  plan_summary TEXT,
  plan_approved_by_user_id TEXT,
  plan_approved_at TIMESTAMPTZ,
  guardrail_triggered BOOLEAN NOT NULL DEFAULT FALSE,
  estimated_usd DOUBLE PRECISION NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ws_tasks_org_status ON ws_tasks (org_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS ws_task_steps (
  id TEXT PRIMARY KEY,
  task_id TEXT NOT NULL,
  order_index INTEGER NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  assignee_type TEXT NOT NULL,
  assignee_label TEXT NOT NULL,
  status TEXT NOT NULL,
  subagent_run_id TEXT,
  workspace_path TEXT,
  summary TEXT,
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ws_task_steps_task ON ws_task_steps (task_id, order_index ASC);

CREATE TABLE IF NOT EXISTS ws_subagent_runs (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  task_id TEXT,
  task_step_id TEXT,
  parent_run_id TEXT NOT NULL,
  parent_bot_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL,
  objective TEXT NOT NULL,
  status TEXT NOT NULL,
  workspace_path TEXT NOT NULL,
  isolation_mode TEXT NOT NULL,
  allowed_capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  blocked_capabilities_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  grant_ids_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  grants_revoked BOOLEAN NOT NULL DEFAULT FALSE,
  guardrail_triggered BOOLEAN NOT NULL DEFAULT FALSE,
  revision_count INTEGER NOT NULL DEFAULT 0,
  review_verdict TEXT,
  output_summary TEXT,
  logs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ws_subagents_org_channel ON ws_subagent_runs (org_id, channel_id, started_at DESC);

CREATE TABLE IF NOT EXISTS ws_human_decisions (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  task_id TEXT,
  run_id TEXT,
  bot_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  title TEXT NOT NULL,
  question TEXT NOT NULL,
  reason TEXT,
  options_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  allow_freeform BOOLEAN NOT NULL DEFAULT TRUE,
  status TEXT NOT NULL DEFAULT 'pending',
  selected_option_id TEXT,
  freeform_text TEXT,
  resolved_by_user_id TEXT,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_decisions_org_status ON ws_human_decisions (org_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_user_watchtower_prefs (
  org_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  global_visibility TEXT NOT NULL DEFAULT 'none',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS ws_artifacts (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  task_id TEXT,
  bot_id TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  title TEXT NOT NULL,
  kind TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  summary TEXT,
  current_version INTEGER NOT NULL DEFAULT 1,
  content TEXT NOT NULL,
  guardrail_triggered BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_artifacts_org_updated ON ws_artifacts (org_id, updated_at DESC);

CREATE TABLE IF NOT EXISTS ws_artifact_versions (
  id TEXT PRIMARY KEY,
  artifact_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  content TEXT NOT NULL,
  change_note TEXT,
  created_by_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_artifact_versions_art ON ws_artifact_versions (artifact_id, version DESC);

CREATE TABLE IF NOT EXISTS ws_artifact_comments (
  id TEXT PRIMARY KEY,
  artifact_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  author_user_id TEXT NOT NULL,
  author_name TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_computer_takeover_requests (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  url TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  resolved_by_user_id TEXT,
  resolved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_takeovers_org_status ON ws_computer_takeover_requests (org_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS ws_skills (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  scope TEXT NOT NULL DEFAULT 'personal',
  owner_user_id TEXT NOT NULL,
  bot_id TEXT,
  instructions TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (org_id, slug)
);
CREATE INDEX IF NOT EXISTS idx_ws_skills_org_status ON ws_skills (org_id, status, slug);

CREATE TABLE IF NOT EXISTS ws_browser_logins (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  bot_id TEXT,
  label TEXT NOT NULL,
  hostname TEXT NOT NULL,
  username TEXT NOT NULL,
  secret_ref TEXT NOT NULL,
  username_selector TEXT NOT NULL,
  password_selector TEXT NOT NULL,
  submit_selector TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ws_browser_logins_org_host ON ws_browser_logins (org_id, hostname);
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
export async function claimNextWorkItem(
  pg: PgSqlClient,
  leaseSeconds = 120,
  filter?: { orgId?: string; kind?: string },
): Promise<ClaimedWorkItem | null> {
  const params: unknown[] = [String(leaseSeconds)];
  const extraClauses: string[] = [];
  if (filter?.orgId) {
    params.push(filter.orgId);
    extraClauses.push(`org_id = $${params.length}`);
  }
  if (filter?.kind) {
    params.push(filter.kind);
    extraClauses.push(`kind = $${params.length}`);
  }
  const extraWhere = extraClauses.length > 0 ? `AND ${extraClauses.join(' AND ')}` : '';
  const { rows } = await pg.query<ClaimedWorkItem>(
    `WITH next_item AS (
       SELECT id FROM ws_work_items
       WHERE ((status = 'queued' AND available_at <= NOW())
          OR (status = 'running' AND leased_until < NOW() AND attempts < max_attempts))
         ${extraWhere}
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
    params,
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

export const WORKFORCE_POSTGRES_EXTENDED_SCHEMA = /* sql */ `
CREATE TABLE IF NOT EXISTS ws_run_checkpoints (
  request_id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  tool_call_id TEXT NOT NULL,
  messages_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  provenance_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  initiator_kind TEXT NOT NULL DEFAULT 'person',
  credential_kind TEXT NOT NULL DEFAULT 'local_session',
  metadata_json JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_run_checkpoints_run ON ws_run_checkpoints (org_id, run_id);

CREATE TABLE IF NOT EXISTS ws_run_events (
  seq BIGSERIAL PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_run_events_channel_seq ON ws_run_events (org_id, channel_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_ws_run_events_run ON ws_run_events (org_id, run_id, seq ASC);

CREATE TABLE IF NOT EXISTS ws_siem_dlq (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  payload_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  next_retry_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_siem_dlq_retry ON ws_siem_dlq (org_id, next_retry_at ASC);

CREATE TABLE IF NOT EXISTS ws_workspace_archives (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  bot_id TEXT NOT NULL,
  bot_name TEXT NOT NULL,
  scope_key TEXT NOT NULL,
  channel_id TEXT,
  owner_user_id TEXT,
  file_count INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  compressed_bytes INTEGER NOT NULL DEFAULT 0,
  files_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  search_text TEXT NOT NULL DEFAULT '',
  archive_path TEXT NOT NULL,
  last_activity_at TIMESTAMPTZ NOT NULL,
  archived_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  archived_by TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT 'retention_policy',
  restored_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ws_workspace_archives_org_archived ON ws_workspace_archives (org_id, archived_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_workspace_archives_org_bot ON ws_workspace_archives (org_id, bot_id);

CREATE TABLE IF NOT EXISTS ws_kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ws_push_subscriptions (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  endpoint TEXT NOT NULL UNIQUE,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  user_agent TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_push_subs_org_user ON ws_push_subscriptions (org_id, user_id);

CREATE TABLE IF NOT EXISTS ws_state_snapshots (
  org_id TEXT PRIMARY KEY,
  snapshot_json JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
-- Note: @grantbound/core owns its own gb_grants / gb_receipts / gb_confirmations schema (GRANTBOUND_POSTGRES_SCHEMA).
`;

export interface WorkforcePostgresMigration {
  version: number;
  name: string;
  sql: string;
}

export const WORKFORCE_POSTGRES_MIGRATIONS: readonly WorkforcePostgresMigration[] = [
  {
    version: 1,
    name: '001_core_tables_and_indexes',
    sql: 'SELECT 1;',
  },
  {
    version: 2,
    name: '002_auth_channel_bot_audit_columns',
    sql: /* sql */ `
ALTER TABLE ws_users ADD COLUMN IF NOT EXISTS password_hash TEXT;
ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS egress_allowlist_json JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE ws_audit_events ADD COLUMN IF NOT EXISTS checkpoint_id TEXT;
ALTER TABLE ws_channels ADD COLUMN IF NOT EXISTS description TEXT;
ALTER TABLE ws_channels ADD COLUMN IF NOT EXISTS permissions_json JSONB;
`,
  },
  {
    version: 3,
    name: '003_routine_cron_and_status_columns',
    sql: /* sql */ `
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS cron_expression TEXT;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS timezone TEXT;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS last_status TEXT;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS last_error TEXT;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS run_count INTEGER NOT NULL DEFAULT 0;
`,
  },
  {
    version: 4,
    name: '004_wave4_durable_runtime_and_archives',
    sql: /* sql */ `
CREATE INDEX IF NOT EXISTS idx_ws_run_checkpoints_run ON ws_run_checkpoints (org_id, run_id);
CREATE INDEX IF NOT EXISTS idx_ws_run_events_channel_seq ON ws_run_events (org_id, channel_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_ws_run_events_run ON ws_run_events (org_id, run_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_ws_siem_dlq_retry ON ws_siem_dlq (org_id, next_retry_at ASC);
CREATE INDEX IF NOT EXISTS idx_ws_workspace_archives_org_archived ON ws_workspace_archives (org_id, archived_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_workspace_archives_org_bot ON ws_workspace_archives (org_id, bot_id);
`,
  },
  {
    version: 5,
    name: '005_wave5_tasks_subagents_watchtower',
    sql: /* sql */ `
ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS default_watchtower_visibility TEXT;
ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS subagent_limits_json JSONB;
ALTER TABLE ws_channels ADD COLUMN IF NOT EXISTS task_id TEXT;
ALTER TABLE ws_channels ADD COLUMN IF NOT EXISTS parent_bot_id TEXT;
ALTER TABLE ws_channels ADD COLUMN IF NOT EXISTS watchtower_visibility TEXT;
ALTER TABLE ws_channels ADD COLUMN IF NOT EXISTS archived BOOLEAN NOT NULL DEFAULT FALSE;
`,
  },
  {
    version: 6,
    name: '006_wave6_artifacts_and_computer_takeover',
    sql: /* sql */ `
CREATE INDEX IF NOT EXISTS idx_ws_artifacts_org_updated ON ws_artifacts (org_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_artifacts_channel ON ws_artifacts (org_id, channel_id);
CREATE INDEX IF NOT EXISTS idx_ws_takeovers_org_status ON ws_computer_takeover_requests (org_id, status, created_at DESC);
`,
  },
  {
    version: 7,
    name: '007_wave7_agui_skills_routines_browser_vault',
    sql: /* sql */ `
ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS runtime_kind TEXT NOT NULL DEFAULT 'native';
ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS remote_agui_json JSONB;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'act';
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS until_criteria TEXT;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS goal_completed_at TIMESTAMPTZ;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS only_if_json JSONB;
ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS thread_routing TEXT NOT NULL DEFAULT 'same_thread';
CREATE INDEX IF NOT EXISTS idx_ws_skills_org_status ON ws_skills (org_id, status, slug);
CREATE INDEX IF NOT EXISTS idx_ws_browser_logins_org_host ON ws_browser_logins (org_id, hostname);
`,
  },
  {
    version: 8,
    name: '008_work_items_text_id_and_approval_provenance',
    sql: /* sql */ `
ALTER TABLE ws_work_items ALTER COLUMN id DROP DEFAULT;
ALTER TABLE ws_work_items ALTER COLUMN id TYPE TEXT USING id::text;
ALTER TABLE ws_pending_approvals ADD COLUMN IF NOT EXISTS initiator_kind TEXT NOT NULL DEFAULT 'person';
ALTER TABLE ws_pending_approvals ADD COLUMN IF NOT EXISTS credential_kind TEXT NOT NULL DEFAULT 'local_session';
CREATE INDEX IF NOT EXISTS idx_ws_bots_org_owner ON ws_bots (org_id, owner_user_id);
CREATE INDEX IF NOT EXISTS idx_ws_messages_org ON ws_messages (org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ws_approvals_channel ON ws_pending_approvals (org_id, channel_id);
CREATE INDEX IF NOT EXISTS idx_ws_approvals_bot ON ws_pending_approvals (org_id, bot_id);
CREATE INDEX IF NOT EXISTS idx_ws_audit_org_channel ON ws_audit_events (org_id, channel_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_ws_artifact_comments_art ON ws_artifact_comments (artifact_id, created_at ASC);
`,
  },
  {
    version: 9,
    name: '009_message_attachments',
    sql: /* sql */ `
ALTER TABLE ws_messages ADD COLUMN IF NOT EXISTS attachments_json JSONB;
CREATE TABLE IF NOT EXISTS ws_attachments (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  uploaded_by_user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  mime_type TEXT NOT NULL,
  size_bytes BIGINT NOT NULL,
  kind TEXT NOT NULL,
  sandbox_path TEXT,
  text_preview TEXT,
  truncated BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ws_attachments_org_channel ON ws_attachments (org_id, channel_id, created_at DESC);
`,
  },
];

export const WORKFORCE_POSTGRES_SCHEMA_VERSION =
  WORKFORCE_POSTGRES_MIGRATIONS[WORKFORCE_POSTGRES_MIGRATIONS.length - 1]!.version;

export interface PgPoolLike {
  query<T = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: T[] }>;
  end(): Promise<void>;
}

/**
 * Production PostgreSQL 16 + pgvector Workforce Store adapter.
 * Connects via `pg.Pool` when `DATABASE_URL` is configured, applies both core and extended
 * schemas, supports durable AG-UI `ws_run_events` replay,
 * KV/push subscriptions, multi-replica state snapshots, `FOR UPDATE SKIP LOCKED` routine claims,
 * and `LISTEN/NOTIFY` realtime fan-out. ALWAYS fails closed (`POSTGRES_CONNECTION_FAILED`).
 */
export class PostgresWorkforceStore {
  private readonly pool: PgPoolLike;
  private readonly databaseUrl?: string;
  private readonly ssl?: boolean | Record<string, unknown>;
  private notifyClient?: { end: () => Promise<void> };
  private closed = false;

  constructor(pool: PgPoolLike, databaseUrl?: string, ssl?: boolean | Record<string, unknown>) {
    this.pool = pool;
    this.databaseUrl = databaseUrl;
    this.ssl = ssl;
  }

  static async connect(
    databaseUrl: string,
    options?: { max?: number; connectionTimeoutMillis?: number; ssl?: boolean | Record<string, unknown> },
  ): Promise<PostgresWorkforceStore> {
    if (!databaseUrl || !/^postgres(?:ql)?:\/\//i.test(databaseUrl)) {
      throw new Error('POSTGRES_CONFIG_INVALID: DATABASE_URL must use a postgres:// or postgresql:// URI.');
    }
    try {
      const pgMod = await import('pg');
      const PoolCtor = pgMod.Pool ?? pgMod.default?.Pool;
      if (!PoolCtor) {
        throw new Error('pg Pool export unavailable');
      }
      const pool = new PoolCtor({
        connectionString: databaseUrl,
        max: options?.max ?? 10,
        connectionTimeoutMillis: options?.connectionTimeoutMillis ?? 5000,
        ...(options?.ssl !== undefined ? { ssl: options.ssl } : {}),
      });
      // Prevent unhandled 'error' event crash on idle client drop or PostgreSQL primary failover
      pool.on?.('error', () => {
        // Pool automatically evicts failed idle clients and opens fresh connections on next query
      });
      const store = new PostgresWorkforceStore(pool, databaseUrl, options?.ssl);
      await store.healthCheck();
      return store;
    } catch (err) {
      throw new Error(
        `POSTGRES_CONNECTION_FAILED: Unable to connect to PostgreSQL (${err instanceof Error ? err.message : String(err)}). Refusing to fall back silently to SQLite.`,
      );
    }
  }

  async healthCheck(): Promise<boolean> {
    const res = await this.pool.query<{ ok: number }>('SELECT 1 AS ok');
    if (res.rows[0]?.ok !== 1) {
      throw new Error('POSTGRES_HEALTHCHECK_FAILED');
    }
    return true;
  }

  async migrate(): Promise<void> {
    await this.pool.query(WORKFORCE_POSTGRES_SCHEMA);
    await this.pool.query(WORKFORCE_POSTGRES_EXTENDED_SCHEMA);
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS ws_schema_migrations (
        version INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);
    const existing = await this.pool.query<{ version: number }>(
      'SELECT version FROM ws_schema_migrations ORDER BY version ASC',
    );
    const applied = new Set<number>(existing.rows.map((r) => Number(r.version)));
    for (const migration of WORKFORCE_POSTGRES_MIGRATIONS) {
      if (applied.has(migration.version)) continue;
      await this.pool.query(migration.sql);
      await this.pool.query(
        'INSERT INTO ws_schema_migrations (version, name) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING',
        [migration.version, migration.name],
      );
    }
  }

  async getSchemaVersion(): Promise<number> {
    const res = await this.pool.query<{ version: number }>(
      'SELECT COALESCE(MAX(version), 0) AS version FROM ws_schema_migrations',
    );
    return Number(res.rows[0]?.version ?? 0);
  }

  async listAppliedMigrations(): Promise<Array<{ version: number; name: string; appliedAt: string }>> {
    const res = await this.pool.query<{ version: number; name: string; applied_at: string }>(
      'SELECT version, name, applied_at::text AS applied_at FROM ws_schema_migrations ORDER BY version ASC',
    );
    return res.rows.map((r) => ({
      version: Number(r.version),
      name: String(r.name),
      appliedAt: String(r.applied_at),
    }));
  }

  async getKv(key: string): Promise<string | undefined> {
    const res = await this.pool.query<{ value: string }>('SELECT value FROM ws_kv WHERE key = $1', [key]);
    return res.rows[0]?.value;
  }

  async setKv(key: string, value: string): Promise<void> {
    await this.pool.query(
      `INSERT INTO ws_kv (key, value, updated_at) VALUES ($1, $2, NOW())
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW()`,
      [key, value],
    );
  }

  async saveOrgStateSnapshot(orgId: string, snapshot: Record<string, unknown>): Promise<void> {
    await this.pool.query(
      `INSERT INTO ws_state_snapshots (org_id, snapshot_json, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (org_id) DO UPDATE SET snapshot_json = EXCLUDED.snapshot_json, updated_at = NOW()`,
      [orgId, JSON.stringify(snapshot)],
    );
  }

  async loadOrgStateSnapshot(orgId: string): Promise<Record<string, unknown> | undefined> {
    const res = await this.pool.query<{ snapshot_json: Record<string, unknown> }>(
      'SELECT snapshot_json FROM ws_state_snapshots WHERE org_id = $1',
      [orgId],
    );
    return res.rows[0]?.snapshot_json;
  }

  async enqueueRoutineWorkItem(item: {
    id: string;
    orgId: string;
    kind: string;
    payload: Record<string, unknown>;
    runAfterIso?: string;
  }): Promise<void> {
    await this.pool.query(
      `INSERT INTO ws_work_items (id, org_id, kind, payload, status, available_at)
       VALUES ($1, $2, $3, $4::jsonb, 'queued', COALESCE($5::timestamptz, NOW()))
       ON CONFLICT (id) DO NOTHING`,
      [item.id, item.orgId, item.kind, JSON.stringify(item.payload), item.runAfterIso ?? null],
    );
  }

  async claimNextRoutineWorkItem(
    _workerId?: string,
    leaseSeconds = 120,
    filter?: { orgId?: string; kind?: string },
  ): Promise<ClaimedWorkItem | null> {
    const client: PgSqlClient = {
      query: <T = Record<string, unknown>>(text: string, values?: unknown[]) => this.pool.query<T>(text, values),
    };
    return claimNextWorkItem(client, leaseSeconds, filter);
  }

  async completeRoutineWorkItem(workItemId: string, status: 'done' | 'failed'): Promise<void> {
    await this.pool.query('UPDATE ws_work_items SET status = $2 WHERE id = $1', [workItemId, status]);
  }

  async savePushSubscription(sub: {
    id: string;
    orgId: string;
    userId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    userAgent?: string;
  }): Promise<void> {
    await this.pool.query(
      `INSERT INTO ws_push_subscriptions (id, org_id, user_id, endpoint, p256dh, auth, user_agent)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       ON CONFLICT (endpoint) DO UPDATE SET
         org_id = EXCLUDED.org_id,
         user_id = EXCLUDED.user_id,
         p256dh = EXCLUDED.p256dh,
         auth = EXCLUDED.auth,
         user_agent = EXCLUDED.user_agent`,
      [sub.id, sub.orgId, sub.userId, sub.endpoint, sub.p256dh, sub.auth, sub.userAgent ?? null],
    );
  }

  async listPushSubscriptions(orgId: string, userIds?: string[]): Promise<Array<{
    id: string;
    orgId: string;
    userId: string;
    endpoint: string;
    p256dh: string;
    auth: string;
    userAgent?: string;
    createdAt: string;
  }>> {
    const res =
      userIds && userIds.length > 0
        ? await this.pool.query<Record<string, unknown>>(
            'SELECT * FROM ws_push_subscriptions WHERE org_id = $1 AND user_id = ANY($2::text[])',
            [orgId, userIds],
          )
        : await this.pool.query<Record<string, unknown>>(
            'SELECT * FROM ws_push_subscriptions WHERE org_id = $1',
            [orgId],
          );
    return res.rows.map((r) => ({
      id: String(r.id),
      orgId: String(r.org_id),
      userId: String(r.user_id),
      endpoint: String(r.endpoint),
      p256dh: String(r.p256dh),
      auth: String(r.auth),
      userAgent: r.user_agent ? String(r.user_agent) : undefined,
      createdAt: String(r.created_at),
    }));
  }

  async deletePushSubscription(endpoint: string, orgId?: string, userId?: string): Promise<void> {
    if (orgId && userId) {
      await this.pool.query(
        'DELETE FROM ws_push_subscriptions WHERE endpoint = $1 AND org_id = $2 AND user_id = $3',
        [endpoint, orgId, userId],
      );
      return;
    }
    if (orgId) {
      await this.pool.query('DELETE FROM ws_push_subscriptions WHERE endpoint = $1 AND org_id = $2', [endpoint, orgId]);
      return;
    }
    await this.pool.query('DELETE FROM ws_push_subscriptions WHERE endpoint = $1', [endpoint]);
  }

  /**
   * Creates a live cross-replica `PostgresNotifyRealtimeBus` backed by a dedicated `pg.Client` listening on `LISTEN`,
   * with SSL forwarding, error-event handling, persistent listener rebinding, and exponential-backoff reconnect.
   */
  async createNotifyRealtimeBus(): Promise<PostgresNotifyRealtimeBus | undefined> {
    if (!this.databaseUrl) return undefined;
    try {
      const pgMod = await import('pg');
      const ClientCtor = pgMod.Client ?? pgMod.default?.Client;
      if (!ClientCtor) return undefined;

      const connectSubscriber = async () => {
        const client = new ClientCtor({
          connectionString: this.databaseUrl,
          ...(this.ssl !== undefined ? { ssl: this.ssl } : {}),
        });
        client.on('error', () => {
          // Handled via reconnect listener below; prevents unhandled 'error' event crash
        });
        await client.connect();
        return client;
      };

      let subscriber = await connectSubscriber();
      this.notifyClient = subscriber;
      let reconnecting = false;
      let reconnectAttempt = 0;

      const sqlClient: PgSqlClient = {
        query: <T = Record<string, unknown>>(text: string, values?: unknown[]) =>
          this.pool.query<T>(text, values),
        on: (event, listener) => {
          if (event === 'notification') {
            subscriber.on('notification', listener);
          }
        },
      };
      const bus = new PostgresNotifyRealtimeBus(sqlClient);
      const onNotify = (msg: { channel: string; payload?: string }) => {
        if (msg.channel === PG_NOTIFY_CHANNEL && msg.payload) {
          bus.handleRemoteNotification(msg.payload);
        }
      };

      const scheduleReconnect = () => {
        if (this.closed || reconnecting) return;
        reconnecting = true;
        const delayMs = Math.min(30_000, 1_000 * Math.pow(2, Math.min(reconnectAttempt, 5)));
        reconnectAttempt += 1;
        const timer = setTimeout(() => {
          if (this.closed) {
            reconnecting = false;
            return;
          }
          void (async () => {
            try {
              const next = await connectSubscriber();
              if (this.closed) {
                await next.end().catch(() => {});
                reconnecting = false;
                return;
              }
              this.notifyClient = next;
              subscriber = next;
              reconnectAttempt = 0;
              bindLifecycle(next);
              await next.query(`LISTEN ${PG_NOTIFY_CHANNEL}`);
              reconnecting = false;
            } catch {
              // Retry with exponential backoff until PostgreSQL recovers or store closes
              reconnecting = false;
              scheduleReconnect();
            }
          })();
        }, delayMs);
        timer.unref();
      };

      const bindLifecycle = (client: typeof subscriber) => {
        client.on('notification', onNotify);
        client.on('error', scheduleReconnect);
        client.on('end', scheduleReconnect);
      };

      bindLifecycle(subscriber);
      await subscriber.query(`LISTEN ${PG_NOTIFY_CHANNEL}`);
      return bus;
    } catch {
      return undefined;
    }
  }

  async appendRunEvent(event: {
    orgId: string;
    channelId: string;
    runId: string;
    eventType: string;
    payload: unknown;
  }): Promise<number> {
    const res = await this.pool.query<{ seq: string | number }>(
      `INSERT INTO ws_run_events (org_id, channel_id, run_id, event_type, payload_json)
       VALUES ($1, $2, $3, $4, $5::jsonb)
       RETURNING seq`,
      [event.orgId, event.channelId, event.runId, event.eventType, JSON.stringify(event.payload ?? {})],
    );
    return Number(res.rows[0]?.seq ?? 0);
  }

  async listRunEvents(
    orgId: string,
    filter: { channelId?: string; runId?: string; afterSeq?: number; limit?: number },
  ): Promise<Array<{ seq: number; orgId: string; channelId: string; runId: string; eventType: string; payload: unknown; createdAt: string }>> {
    const clauses = ['org_id = $1'];
    const params: unknown[] = [orgId];
    let idx = 2;
    if (filter.channelId) {
      clauses.push(`channel_id = $${idx++}`);
      params.push(filter.channelId);
    }
    if (filter.runId) {
      clauses.push(`run_id = $${idx++}`);
      params.push(filter.runId);
    }
    if (typeof filter.afterSeq === 'number' && Number.isFinite(filter.afterSeq)) {
      clauses.push(`seq > $${idx++}`);
      params.push(filter.afterSeq);
    }
    const limit = Math.min(Math.max(1, filter.limit ?? 200), 1000);
    params.push(limit);
    const res = await this.pool.query<Record<string, unknown>>(
      `SELECT seq, org_id, channel_id, run_id, event_type, payload_json, created_at
       FROM ws_run_events WHERE ${clauses.join(' AND ')} ORDER BY seq ASC LIMIT $${idx}`,
      params,
    );
    return res.rows.map((r) => ({
      seq: Number(r.seq),
      orgId: String(r.org_id),
      channelId: String(r.channel_id),
      runId: String(r.run_id),
      eventType: String(r.event_type),
      payload: r.payload_json,
      createdAt: String(r.created_at),
    }));
  }

  async close(): Promise<void> {
    this.closed = true;
    if (this.notifyClient) {
      await this.notifyClient.end().catch(() => {});
      this.notifyClient = undefined;
    }
    await this.pool.end();
  }
}
