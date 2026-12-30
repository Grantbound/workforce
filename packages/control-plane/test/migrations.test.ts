import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { GrantboundKernel, migrateGrantboundSqliteSchemaSync } from '../src/kernel.js';
import {
  PostgresWorkforceStore,
  WORKFORCE_POSTGRES_MIGRATIONS,
  WORKFORCE_POSTGRES_SCHEMA,
  WORKFORCE_POSTGRES_SCHEMA_VERSION,
  type PgPoolLike,
} from '../src/postgres-adapter.js';
import { BotWorkspaceSandbox } from '../src/sandbox.js';
import { WorkforceStore } from '../src/store.js';

test('WorkforceStore upgrades a legacy Wave-1 SQLite database atomically with version tracking and zero data loss', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gb-wf-mig-sqlite-'));
  const dbPath = join(dir, 'workforce.db');
  try {
    // Seed a minimal legacy Wave-1 database (no Wave 2-7 tables or columns, no ws_schema_migrations)
    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE ws_users (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        email TEXT NOT NULL,
        display_name TEXT NOT NULL,
        roles_json TEXT NOT NULL,
        groups_json TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );
      CREATE TABLE ws_bots (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        slug TEXT NOT NULL,
        kind TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        role_prompt TEXT NOT NULL,
        model_endpoint_id TEXT,
        egress_policy TEXT NOT NULL,
        allowed_capabilities_json TEXT NOT NULL,
        daily_budget_usd REAL NOT NULL,
        daily_budget_tokens INTEGER NOT NULL,
        frozen INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
      CREATE TABLE ws_channels (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        created_by_user_id TEXT NOT NULL,
        member_user_ids_json TEXT NOT NULL,
        bot_ids_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE TABLE ws_routines (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        bot_id TEXT NOT NULL,
        channel_id TEXT NOT NULL,
        owner_user_id TEXT NOT NULL,
        trigger_kind TEXT NOT NULL,
        interval_ms INTEGER,
        webhook_secret TEXT,
        prompt TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 1,
        max_daily_usd REAL NOT NULL DEFAULT 2.0,
        last_run_at TEXT,
        next_run_at TEXT,
        created_at TEXT NOT NULL
      );
      CREATE TABLE ws_audit_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        org_id TEXT NOT NULL,
        channel_id TEXT,
        bot_id TEXT,
        actor_id TEXT NOT NULL,
        initiator_kind TEXT NOT NULL,
        credential_kind TEXT NOT NULL,
        guardrail_triggered INTEGER NOT NULL DEFAULT 0,
        capability TEXT NOT NULL,
        decision TEXT NOT NULL,
        receipt_id TEXT,
        summary TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      INSERT INTO ws_users VALUES ('u1', 'default', 'admin@acme.test', 'Admin', '["owner"]', '[]', 1, '2026-01-01T00:00:00Z');
      INSERT INTO ws_bots VALUES ('b1', 'default', 'Ops Bot', 'ops-bot', 'general', 'u1', 'Help ops.', NULL, 'deny_all', '[]', 5.0, 500000, 0, '2026-01-01T00:00:00Z');
      INSERT INTO ws_channels VALUES ('c1', 'default', 'general', 'direct', 'u1', '["u1"]', '["b1"]', '2026-01-01T00:00:00Z');
      INSERT INTO ws_routines VALUES ('r1', 'default', 'Daily', 'b1', 'c1', 'u1', 'interval', 60000, NULL, 'Check status', 1, 2.0, NULL, NULL, '2026-01-01T00:00:00Z');
    `);
    legacy.close();

    // Open with latest WorkforceStore -> runs atomic versioned migrations 1..7
    const store = new WorkforceStore(dbPath);
    assert.equal(store.getSchemaVersion(), 7);
    const applied = store.listAppliedMigrations();
    assert.equal(applied.length, 7);
    assert.deepEqual(
      applied.map((m) => m.version),
      [1, 2, 3, 4, 5, 6, 7],
    );

    // Verify all legacy rows survived intact and new Wave 2-7 defaults work
    const user = store.getUser('u1', 'default');
    assert.equal(user?.email, 'admin@acme.test');
    const bot = store.getBot('b1', 'default');
    assert.equal(bot?.name, 'Ops Bot');
    assert.equal(bot?.runtimeKind, 'native');
    const channel = store.getChannel('c1', 'default');
    assert.equal(channel?.name, 'general');
    const routines = store.listRoutines('default');
    assert.equal(routines.length, 1);
    assert.equal(routines[0]?.mode, 'act');
    assert.equal(routines[0]?.threadRouting, 'same_thread');
    store.close();

    // Verify PRAGMA user_version and idempotency on second open
    const checkDb = new DatabaseSync(dbPath, { readOnly: true });
    const uv = checkDb.prepare('PRAGMA user_version').get() as { user_version: number };
    assert.equal(uv.user_version, 7);
    checkDb.close();

    const store2 = new WorkforceStore(dbPath);
    assert.equal(store2.getSchemaVersion(), 7);
    assert.deepEqual(store2.listAppliedMigrations(), applied);
    store2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('GrantboundKernel migrates legacy 0.3/0.4 grantbound.db to v0.5.0 with unique seq index AND tolerates legacy duplicate seq rows', () => {
  const dir = mkdtempSync(join(tmpdir(), 'gb-wf-mig-gb-'));
  try {
    // Case 1: Clean legacy 0.3/0.4 database (no seq/operation columns, input_hash NOT NULL)
    const cleanPath = join(dir, 'gb-clean.db');
    const db1 = new DatabaseSync(cleanPath);
    db1.exec(`
      CREATE TABLE gb_receipts (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        status TEXT NOT NULL,
        actor_id TEXT NOT NULL,
        actor_type TEXT NOT NULL,
        capability_id TEXT NOT NULL,
        input_hash TEXT NOT NULL,
        decision TEXT NOT NULL,
        result_summary TEXT,
        created_at TEXT NOT NULL
      );
      INSERT INTO gb_receipts VALUES (
        'rcpt_old_1', 'req_1', 'succeeded', 'user:u1', 'human',
        'workspace_read', 'hash1', '{"effect":"allow"}', '{}', '2026-01-01T00:00:00Z'
      );
    `);
    db1.close();

    const m1 = migrateGrantboundSqliteSchemaSync(cleanPath);
    assert.equal(m1.hasLegacyDuplicateReceiptSeq, false);

    const sandbox1 = new BotWorkspaceSandbox(join(dir, 'ws1'));
    const k1 = new GrantboundKernel({ grantboundDbPath: cleanPath, sandbox: sandbox1 });
    k1.close();

    const verify1 = new DatabaseSync(cleanPath, { readOnly: true });
    const idx1 = verify1
      .prepare("SELECT name FROM sqlite_master WHERE type='index' AND name='gb_receipts_seq_unique'")
      .get() as { name?: string } | undefined;
    assert.equal(idx1?.name, 'gb_receipts_seq_unique');
    const quotasTable = verify1
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='gb_quotas'")
      .get() as { name?: string } | undefined;
    assert.equal(quotasTable?.name, 'gb_quotas');
    const rcptCols = (verify1.prepare('PRAGMA table_info(gb_receipts)').all() as Array<{ name: string }>).map(
      (c) => c.name,
    );
    assert.ok(rcptCols.includes('confirmation'), 'gb_receipts must include v0.7 confirmation column');
    assert.ok(rcptCols.includes('content_hash'), 'gb_receipts must include content_hash column');
    const row1 = verify1
      .prepare('SELECT id, operation FROM gb_receipts WHERE id = ?')
      .get('rcpt_old_1') as { id: string; operation: string };
    assert.equal(row1.operation, 'execute');
    verify1.close();

    // Case 2: Legacy database containing duplicate seq values from a pre-648b2c2 race
    const dupPath = join(dir, 'gb-dup-seq.db');
    const db2 = new DatabaseSync(dupPath);
    db2.exec(`
      CREATE TABLE gb_subjects (
        id TEXT PRIMARY KEY,
        subject_type TEXT NOT NULL,
        authenticated INTEGER NOT NULL DEFAULT 1,
        attributes TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL DEFAULT (datetime('now'))
      );
      INSERT INTO gb_subjects VALUES ('user:u1', 'human', 1, '{}', '2026-01-01T00:00:00Z');
      CREATE TABLE gb_receipts (
        id TEXT PRIMARY KEY,
        request_id TEXT NOT NULL,
        status TEXT NOT NULL,
        actor_id TEXT NOT NULL REFERENCES gb_subjects(id),
        actor_type TEXT NOT NULL,
        capability_id TEXT NOT NULL,
        operation TEXT,
        input_hash TEXT,
        decision TEXT NOT NULL,
        seq INTEGER,
        created_at TEXT NOT NULL
      );
      INSERT INTO gb_receipts VALUES ('rcpt_a', 'req_a', 'succeeded', 'user:u1', 'human', 'workspace_read', 'execute', 'h1', '{}', 5, '2026-01-01T00:00:00Z');
      INSERT INTO gb_receipts VALUES ('rcpt_b', 'req_b', 'succeeded', 'user:u1', 'human', 'workspace_read', 'execute', 'h2', '{}', 5, '2026-01-01T00:00:01Z');
    `);
    db2.close();

    const m2 = migrateGrantboundSqliteSchemaSync(dupPath);
    assert.equal(m2.hasLegacyDuplicateReceiptSeq, true);

    // Kernel must still boot cleanly without failing on unique index creation, preserving both receipts
    const sandbox2 = new BotWorkspaceSandbox(join(dir, 'ws2'));
    const k2 = new GrantboundKernel({ grantboundDbPath: dupPath, sandbox: sandbox2 });
    k2.close();

    const verify2 = new DatabaseSync(dupPath, { readOnly: true });
    const countRow = verify2.prepare('SELECT COUNT(*) AS c FROM gb_receipts').get() as { c: number };
    assert.equal(countRow.c, 2);
    const rcptCols2 = (verify2.prepare('PRAGMA table_info(gb_receipts)').all() as Array<{ name: string }>).map(
      (c) => c.name,
    );
    assert.ok(rcptCols2.includes('confirmation'), 'non-rebuild migration must add v0.7 confirmation column');
    assert.ok(rcptCols2.includes('content_hash'), 'non-rebuild migration must add content_hash column');
    verify2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('PostgresWorkforceStore includes Wave 7 columns and applies ordered idempotent upgrade migrations', async () => {
  // Verify fresh schema includes Wave 7 columns on ws_bots and ws_routines
  assert.match(WORKFORCE_POSTGRES_SCHEMA, /runtime_kind TEXT NOT NULL DEFAULT 'native'/);
  assert.match(WORKFORCE_POSTGRES_SCHEMA, /remote_agui_json JSONB/);
  assert.match(WORKFORCE_POSTGRES_SCHEMA, /mode TEXT NOT NULL DEFAULT 'act'/);
  assert.match(WORKFORCE_POSTGRES_SCHEMA, /only_if_json JSONB/);
  assert.match(WORKFORCE_POSTGRES_SCHEMA, /thread_routing TEXT NOT NULL DEFAULT 'same_thread'/);

  // Simulate an existing Postgres DB upgrading via PostgresWorkforceStore.migrate()
  const applied = new Map<number, { version: number; name: string; applied_at: string }>();
  const executedSql: string[] = [];

  const mockPool: PgPoolLike = {
    async query<T = Record<string, unknown>>(text: string, values?: unknown[]): Promise<{ rows: T[] }> {
      const normalized = text.trim();
      executedSql.push(normalized);
      if (normalized.startsWith('SELECT version FROM ws_schema_migrations')) {
        return {
          rows: [...applied.values()]
            .sort((a, b) => a.version - b.version)
            .map((r) => ({ version: r.version })) as T[],
        };
      }
      if (normalized.startsWith('SELECT COALESCE(MAX(version), 0) AS version FROM ws_schema_migrations')) {
        const max = applied.size > 0 ? Math.max(...applied.keys()) : 0;
        return { rows: [{ version: max }] as T[] };
      }
      if (normalized.startsWith('SELECT version, name, applied_at::text')) {
        return {
          rows: [...applied.values()].sort((a, b) => a.version - b.version) as T[],
        };
      }
      if (normalized.startsWith('INSERT INTO ws_schema_migrations')) {
        const ver = Number(values?.[0]);
        const name = String(values?.[1]);
        if (!applied.has(ver)) {
          applied.set(ver, { version: ver, name, applied_at: new Date().toISOString() });
        }
        return { rows: [] };
      }
      return { rows: [] };
    },
    async end(): Promise<void> {},
  };

  const pg = new PostgresWorkforceStore(mockPool);
  await pg.migrate();
  assert.equal(await pg.getSchemaVersion(), WORKFORCE_POSTGRES_SCHEMA_VERSION);
  assert.equal((await pg.listAppliedMigrations()).length, WORKFORCE_POSTGRES_MIGRATIONS.length);
  // Confirm Wave 7 ALTER TABLE upgrade SQL actually ran
  assert.ok(
    executedSql.some((s) => s.includes('ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS runtime_kind')),
    'Expected Wave 7 ws_bots ALTER TABLE migration to run',
  );
  assert.ok(
    executedSql.some((s) => s.includes('ALTER TABLE ws_routines ADD COLUMN IF NOT EXISTS only_if_json')),
    'Expected Wave 7 ws_routines ALTER TABLE migration to run',
  );

  // Second migrate() call must be idempotent and skip already-applied migration SQL bodies
  const queriesBeforeSecond = executedSql.length;
  await pg.migrate();
  const secondRunSql = executedSql.slice(queriesBeforeSecond);
  assert.equal(
    secondRunSql.some((s) => s.includes('ALTER TABLE ws_bots ADD COLUMN IF NOT EXISTS')),
    false,
    'Already-applied Postgres migrations should not re-execute on subsequent migrate() calls',
  );
});
