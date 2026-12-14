import { createInterface } from 'node:readline';
import { detectLocalProviders, type ModelProviderKind } from '@grantbound/workforce-model-router';
import { exportAuditCsv } from './siem.js';
import type { WorkforceEngine } from './runtime.js';
import type { InitiatorKind, WorkforceUser } from './types.js';

export interface McpExecutionContext {
  actorUser?: WorkforceUser;
  localCli?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const WORKFORCE_MCP_TOOLS: McpToolDefinition[] = [
  {
    name: 'workforce_status',
    description: 'Get Grantbound Workforce overview: users, coworkers, pending approvals, active runs, and audit log integrity.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_list_users',
    description: 'List all workspace users with roles and active status.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_add_user',
    description: 'Add a new user (Admin or Member) to the workspace.',
    inputSchema: {
      type: 'object',
      required: ['displayName', 'email'],
      properties: {
        displayName: { type: 'string' },
        email: { type: 'string' },
        role: { type: 'string', enum: ['admin', 'member'] },
      },
    },
  },
  {
    name: 'workforce_update_user',
    description: 'Update a user profile, role (admin/member), or active status.',
    inputSchema: {
      type: 'object',
      required: ['userId'],
      properties: {
        userId: { type: 'string' },
        displayName: { type: 'string' },
        email: { type: 'string' },
        role: { type: 'string', enum: ['admin', 'member'] },
        active: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_list_bots',
    description: 'List all AI coworkers in the workspace.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_create_bot',
    description: 'Create a new AI coworker with Grantbound deny-by-default policies and a direct chat channel.',
    inputSchema: {
      type: 'object',
      required: ['name'],
      properties: {
        name: { type: 'string' },
        rolePrompt: { type: 'string' },
        ownerUserId: { type: 'string' },
        egressPolicy: { type: 'string', enum: ['allowlist_only', 'internal_only', 'deny_all'] },
        egressAllowlist: { type: 'array', items: { type: 'string' } },
        dailyBudgetUsd: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_provision_setup_architect',
    description: 'Provision or open the guided Setup Architect coworker.',
    inputSchema: {
      type: 'object',
      properties: { ownerUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_pause_bot',
    description: 'Immediately pause a coworker and stop its active computer sandboxes.',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: { botId: { type: 'string' }, actorUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_resume_bot',
    description: 'Resume a paused coworker.',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: { botId: { type: 'string' }, actorUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_pause_all_bots',
    description: 'Emergency control: pause every coworker and stop all running sandboxes.',
    inputSchema: { type: 'object', properties: { actorUserId: { type: 'string' } } },
  },
  {
    name: 'workforce_resume_all_bots',
    description: 'Resume all paused coworkers.',
    inputSchema: { type: 'object', properties: { actorUserId: { type: 'string' } } },
  },
  {
    name: 'workforce_update_bot',
    description: 'Update a coworker name, instructions, type (personal/specialist), model, budget, web access, or allowed actions.',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: {
        botId: { type: 'string' },
        actorUserId: { type: 'string' },
        name: { type: 'string' },
        rolePrompt: { type: 'string' },
        kind: { type: 'string', enum: ['personal', 'specialist'] },
        modelEndpointId: { type: 'string' },
        egressPolicy: { type: 'string', enum: ['allowlist_only', 'internal_only', 'deny_all'] },
        egressAllowlist: { type: 'array', items: { type: 'string' } },
        allowedCapabilities: { type: 'array', items: { type: 'string' } },
        dailyBudgetUsd: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_delete_bot',
    description: 'Delete a coworker and stop its sandboxes.',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: { botId: { type: 'string' }, actorUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_share_bot',
    description: 'Share a coworker with a specific teammate, group, or the entire workspace (org).',
    inputSchema: {
      type: 'object',
      required: ['botId', 'targetType', 'targetId'],
      properties: {
        botId: { type: 'string' },
        grantedByUserId: { type: 'string' },
        targetType: { type: 'string', enum: ['user', 'group', 'org'] },
        targetId: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_revoke_bot_share',
    description: 'Revoke a coworker share grant.',
    inputSchema: {
      type: 'object',
      required: ['shareId'],
      properties: { shareId: { type: 'string' }, actorUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_list_channels',
    description: 'List direct and team channels.',
    inputSchema: { type: 'object', properties: { userId: { type: 'string' } } },
  },
  {
    name: 'workforce_create_channel',
    description: 'Create a new team channel or direct channel with chosen members, coworkers, and channel permissions.',
    inputSchema: {
      type: 'object',
      required: ['name'],
      properties: {
        name: { type: 'string' },
        description: { type: 'string' },
        kind: { type: 'string', enum: ['group_multi_bot', 'direct'] },
        createdByUserId: { type: 'string' },
        memberUserIds: { type: 'array', items: { type: 'string' } },
        botIds: { type: 'array', items: { type: 'string' } },
        permissions: { type: 'object' },
      },
    },
  },
  {
    name: 'workforce_update_channel',
    description: 'Edit a channel name, description, team members, coworkers, or channel permissions.',
    inputSchema: {
      type: 'object',
      required: ['channelId'],
      properties: {
        channelId: { type: 'string' },
        actorUserId: { type: 'string' },
        name: { type: 'string' },
        description: { type: 'string' },
        memberUserIds: { type: 'array', items: { type: 'string' } },
        botIds: { type: 'array', items: { type: 'string' } },
        permissions: { type: 'object' },
      },
    },
  },
  {
    name: 'workforce_delete_channel',
    description: 'Delete a team channel.',
    inputSchema: {
      type: 'object',
      required: ['channelId'],
      properties: { channelId: { type: 'string' }, actorUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_send_message',
    description: 'Send a message to a coworker or team channel (governed by Grantbound; returns replies and any pending approvals).',
    inputSchema: {
      type: 'object',
      required: ['channelId', 'content'],
      properties: {
        channelId: { type: 'string' },
        content: { type: 'string' },
        actorUserId: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_messages',
    description: 'Read message history for a channel.',
    inputSchema: {
      type: 'object',
      required: ['channelId'],
      properties: { channelId: { type: 'string' }, limit: { type: 'number' } },
    },
  },
  {
    name: 'workforce_list_approvals',
    description: 'List pending or resolved human approval requests.',
    inputSchema: {
      type: 'object',
      properties: { status: { type: 'string', enum: ['pending', 'approved', 'denied', 'all'] } },
    },
  },
  {
    name: 'workforce_resolve_approval',
    description: 'Approve or deny a pending Grantbound approval request using its HMAC inputHash and actionToken.',
    inputSchema: {
      type: 'object',
      required: ['requestId', 'decision', 'actionToken', 'inputHash'],
      properties: {
        requestId: { type: 'string' },
        decision: { type: 'string', enum: ['approve', 'deny'] },
        approverUserId: { type: 'string' },
        actionToken: { type: 'string' },
        inputHash: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_models',
    description: 'List configured AI model providers and which one is active.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_add_model',
    description: 'Add an AI model provider (OpenAI, Anthropic, Gemini, Ollama, MLX, Bedrock, Vertex) with encrypted API key storage.',
    inputSchema: {
      type: 'object',
      required: ['provider', 'model'],
      properties: {
        id: { type: 'string' },
        label: { type: 'string' },
        provider: { type: 'string' },
        model: { type: 'string' },
        baseUrl: { type: 'string' },
        apiKey: { type: 'string' },
        sovereignVpcOnly: { type: 'boolean' },
        makeDefault: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_set_default_model',
    description: 'Switch the active default AI model provider.',
    inputSchema: {
      type: 'object',
      required: ['endpointId'],
      properties: { endpointId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_remove_model',
    description: 'Remove a configured AI model provider.',
    inputSchema: {
      type: 'object',
      required: ['endpointId'],
      properties: { endpointId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_detect_local_models',
    description: 'Scan localhost for running Ollama or Apple Silicon MLX models.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_list_connectors',
    description: 'List built-in apps and custom MCP servers along with connection and coworker grant status.',
    inputSchema: { type: 'object', properties: { userId: { type: 'string' } } },
  },
  {
    name: 'workforce_connect_app',
    description: 'Connect a built-in app or MCP server for a user.',
    inputSchema: {
      type: 'object',
      required: ['connectorId'],
      properties: {
        connectorId: { type: 'string' },
        userId: { type: 'string' },
        grantAllBots: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_disconnect_app',
    description: 'Disconnect an app for a user.',
    inputSchema: {
      type: 'object',
      required: ['connectorId'],
      properties: { connectorId: { type: 'string' }, userId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_grant_connector',
    description: 'Grant or revoke a coworker’s access to a connected app or MCP server.',
    inputSchema: {
      type: 'object',
      required: ['botId', 'connectorId', 'granted'],
      properties: {
        botId: { type: 'string' },
        connectorId: { type: 'string' },
        granted: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_register_mcp_server',
    description: 'Connect a custom external MCP server with optional encrypted API key storage.',
    inputSchema: {
      type: 'object',
      required: ['id', 'name', 'url'],
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
        url: { type: 'string' },
        apiKey: { type: 'string' },
        grantAllBots: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_list_routines',
    description: 'List scheduled automations.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_create_routine',
    description: 'Create a scheduled recurring automation for a coworker.',
    inputSchema: {
      type: 'object',
      required: ['name', 'botId', 'channelId', 'prompt'],
      properties: {
        name: { type: 'string' },
        botId: { type: 'string' },
        channelId: { type: 'string' },
        ownerUserId: { type: 'string' },
        intervalMinutes: { type: 'number' },
        prompt: { type: 'string' },
        maxDailyUsd: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_run_routine',
    description: 'Run a scheduled automation immediately.',
    inputSchema: {
      type: 'object',
      required: ['routineId'],
      properties: { routineId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_toggle_routine',
    description: 'Pause or resume a scheduled automation.',
    inputSchema: {
      type: 'object',
      required: ['routineId', 'enabled'],
      properties: { routineId: { type: 'string' }, enabled: { type: 'boolean' } },
    },
  },
  {
    name: 'workforce_list_memories',
    description: 'List saved knowledge entries across scopes.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_review_memory',
    description: 'Approve, pause, or expire a saved knowledge entry.',
    inputSchema: {
      type: 'object',
      required: ['memoryId', 'status'],
      properties: {
        memoryId: { type: 'string' },
        status: { type: 'string', enum: ['approved', 'paused', 'expired'] },
      },
    },
  },
  {
    name: 'workforce_policy_matrix',
    description: 'Inspect the effective Grantbound permission matrix across all coworkers.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_simulate_policy',
    description: 'Dry-run a Grantbound safety policy evaluation for a coworker and capability.',
    inputSchema: {
      type: 'object',
      required: ['botId', 'capability'],
      properties: {
        botId: { type: 'string' },
        actorUserId: { type: 'string' },
        capability: { type: 'string' },
        initiatorKind: { type: 'string', enum: ['person', 'routine', 'handoff'] },
        externalInputGuardrail: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_list_audit_events',
    description: 'List recent tamper-evident activity log events.',
    inputSchema: { type: 'object', properties: { limit: { type: 'number' } } },
  },
  {
    name: 'workforce_verify_audit_chain',
    description: 'Verify cryptographic hash-chain integrity of the workspace activity log.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_export_audit_csv',
    description: 'Export the activity log as formula-safe CSV.',
    inputSchema: { type: 'object', properties: { limit: { type: 'number' } } },
  },
  {
    name: 'workforce_revert_checkpoint',
    description: 'Undo a coworker file write or deletion using its checkpoint ID.',
    inputSchema: {
      type: 'object',
      required: ['checkpointId'],
      properties: { checkpointId: { type: 'string' }, actorUserId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_list_computers',
    description: 'List active isolated coworker computers and their status.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_take_computer_control',
    description: 'Take exclusive control of a coworker computer (pausing bot actions).',
    inputSchema: {
      type: 'object',
      required: ['botId', 'scopeKey'],
      properties: { botId: { type: 'string' }, scopeKey: { type: 'string' }, userId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_release_computer_control',
    description: 'Release exclusive control back to a coworker computer.',
    inputSchema: {
      type: 'object',
      required: ['botId', 'scopeKey'],
      properties: { botId: { type: 'string' }, scopeKey: { type: 'string' }, userId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_list_bridges',
    description: 'List Slack and Microsoft Teams messaging bridges configured for coworkers.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_configure_bridge',
    description: 'Connect a coworker to Slack (Socket Mode or Events API) or Microsoft Teams (Bot Framework) with encrypted credential storage.',
    inputSchema: {
      type: 'object',
      required: ['provider', 'botId'],
      properties: {
        id: { type: 'string' },
        provider: { type: 'string', enum: ['slack', 'teams'] },
        name: { type: 'string' },
        botId: { type: 'string' },
        mode: { type: 'string', enum: ['socket_mode', 'events_api', 'bot_framework'] },
        externalSenderPolicy: { type: 'string', enum: ['deny', 'guardrail_p50'] },
        externalChannelAllowlist: { type: 'array', items: { type: 'string' } },
        appId: { type: 'string' },
        tenantId: { type: 'string' },
        botToken: { type: 'string' },
        signingSecret: { type: 'string' },
        appToken: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_update_bridge',
    description: 'Enable, pause, or update a Slack or Microsoft Teams messaging bridge.',
    inputSchema: {
      type: 'object',
      required: ['bridgeId'],
      properties: {
        bridgeId: { type: 'string' },
        enabled: { type: 'boolean' },
        botId: { type: 'string' },
        name: { type: 'string' },
        externalSenderPolicy: { type: 'string', enum: ['deny', 'guardrail_p50'] },
      },
    },
  },
  {
    name: 'workforce_remove_bridge',
    description: 'Disconnect and remove a Slack or Microsoft Teams messaging bridge.',
    inputSchema: {
      type: 'object',
      required: ['bridgeId'],
      properties: { bridgeId: { type: 'string' } },
    },
  },
];

function resolveActorUserId(engine: WorkforceEngine, context: McpExecutionContext | undefined, provided?: unknown): string {
  if (context?.actorUser) return context.actorUser.id;
  if (!context?.localCli) {
    throw new Error('MCP_UNAUTHENTICATED: Authenticated session required.');
  }
  if (typeof provided === 'string' && provided.trim()) return provided.trim();
  const first = engine.store.listUsers(engine.orgId)[0];
  if (!first) throw new Error('NO_USERS_CONFIGURED: Add a user first with workforce_add_user.');
  return first.id;
}

async function assertAdminMcp(engine: WorkforceEngine, context: McpExecutionContext | undefined, resourceId: string): Promise<void> {
  if (context?.localCli && !context.actorUser) return;
  const actor = context?.actorUser;
  if (!actor) throw new Error('MCP_UNAUTHENTICATED: Authenticated session required.');
  const authz = await engine.kernel.authorizeControlPlaneAction({ actor, resourceId });
  if (!authz.allowed) {
    throw new Error(`MCP_FORBIDDEN: Admin role required for "${resourceId}" (${authz.reasonCode}).`);
  }
}

export async function executeWorkforceMcpTool(
  engine: WorkforceEngine,
  name: string,
  args: Record<string, unknown> = {},
  context?: McpExecutionContext,
): Promise<unknown> {
  if (!context?.localCli && !context?.actorUser) {
    throw new Error('MCP_UNAUTHENTICATED: Authenticated session required.');
  }
  const sessionUser = context?.actorUser;
  const isAdmin = !sessionUser || engine.kernel.isOrgAdmin(sessionUser);
  const canReadOrgAudit = !sessionUser || engine.kernel.canReadOrgAudit(sessionUser);

  switch (name) {
    case 'workforce_status': {
      const users = engine.store.listUsers(engine.orgId);
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const bots = sessionUser
        ? engine.store.listBots(engine.orgId).filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
        : engine.store.listBots(engine.orgId);
      const myChIds = sessionUser
        ? new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id))
        : undefined;
      const pendingApprovals = engine.store
        .listPendingApprovals(engine.orgId, 'pending')
        .filter((ap) => !sessionUser || engine.canUserApprove(sessionUser, ap));
      const activeRuns =
        !sessionUser || isAdmin
          ? engine.listActiveRuns()
          : engine.listActiveRuns().filter((r) => myChIds?.has(r.channelId));
      return {
        orgId: engine.orgId,
        usersCount: users.length,
        botsCount: bots.length,
        pendingApprovalsCount: pendingApprovals.length,
        activeRuns,
        auditChain: canReadOrgAudit ? engine.store.getAuditChainSummary(engine.orgId) : { valid: true, checked: 0 },
        models: engine.modelRouter.listEndpoints(),
      };
    }

    case 'workforce_list_users': {
      const users = engine.store.listUsers(engine.orgId);
      if (isAdmin || canReadOrgAudit) return { users };
      return { users: users.map((u) => (u.id === sessionUser?.id ? u : { ...u, email: '' })) };
    }

    case 'workforce_add_user': {
      await assertAdminMcp(engine, context, 'cp.admin.users');
      const role = typeof args.role === 'string' && args.role.trim() ? args.role.trim() : 'member';
      const user = engine.createUser({
        displayName: String(args.displayName),
        email: String(args.email),
        roles: role === 'admin' ? ['admin', 'member'] : [role],
        groups: role === 'admin' || role === 'owner' ? ['all-employees', 'approvers'] : ['all-employees'],
      });
      return { user };
    }

    case 'workforce_update_user': {
      await assertAdminMcp(engine, context, 'cp.admin.users');
      const uid = String(args.userId);
      const existing = engine.store.getUser(uid, engine.orgId);
      if (!existing) throw new Error(`USER_NOT_FOUND: ${uid}`);
      const roles =
        typeof args.role === 'string' && args.role.trim()
          ? args.role.trim() === 'admin'
            ? ['admin', 'member']
            : [args.role.trim()]
          : existing.roles;
      const updated = {
        ...existing,
        displayName: args.displayName !== undefined ? String(args.displayName) : existing.displayName,
        email: args.email !== undefined ? String(args.email) : existing.email,
        roles,
        active: args.active !== undefined ? Boolean(args.active) : existing.active,
      };
      engine.store.upsertUser(updated);
      if (!updated.active) {
        await engine.offboardUser(sessionUser?.id ?? 'mcp_admin', updated.id);
      }
      return { user: updated };
    }

    case 'workforce_list_bots': {
      const bots = engine.store.listBots(engine.orgId);
      return { bots: sessionUser ? bots.filter((b) => engine.store.canUserAccessBot(sessionUser, b)) : bots };
    }

    case 'workforce_create_bot': {
      const ownerUserId = resolveActorUserId(engine, context, args.ownerUserId);
      const bot = engine.createBot({
        name: String(args.name),
        kind: isAdmin ? ((args.kind as 'personal' | 'specialist') ?? 'specialist') : 'personal',
        ownerUserId,
        rolePrompt:
          typeof args.rolePrompt === 'string' && args.rolePrompt.trim()
            ? args.rolePrompt.trim()
            : 'You are a helpful AI coworker that asks for approval before sensitive actions.',
        egressPolicy: (args.egressPolicy as 'allowlist_only' | 'internal_only' | 'deny_all') ?? 'allowlist_only',
        egressAllowlist: Array.isArray(args.egressAllowlist) ? (args.egressAllowlist as string[]) : undefined,
        dailyBudgetUsd: typeof args.dailyBudgetUsd === 'number' ? args.dailyBudgetUsd : 10,
      });
      const channel = engine.createChannel({
        name: `${bot.name} (Direct)`,
        kind: 'direct',
        createdByUserId: ownerUserId,
        memberUserIds: [ownerUserId],
        botIds: [bot.id],
      });
      return { bot, channel };
    }

    case 'workforce_provision_setup_architect': {
      await assertAdminMcp(engine, context, 'cp.admin.setup_architect');
      const ownerUserId = resolveActorUserId(engine, context, args.ownerUserId);
      return engine.provisionSetupArchitect(ownerUserId);
    }

    case 'workforce_pause_bot': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return engine.killBot(String(args.botId), actorUserId);
    }

    case 'workforce_resume_bot': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      engine.unfreezeBot(String(args.botId), actorUserId);
      return { resumed: true, botId: String(args.botId) };
    }

    case 'workforce_pause_all_bots': {
      await assertAdminMcp(engine, context, 'cp.admin.kill_org');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return engine.killOrg(actorUserId);
    }

    case 'workforce_resume_all_bots': {
      await assertAdminMcp(engine, context, 'cp.admin.resume_all');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const bots = engine.store.listBots(engine.orgId);
      for (const b of bots) {
        if (b.frozen) engine.unfreezeBot(b.id, actorUserId);
      }
      return { resumedCount: bots.length };
    }

    case 'workforce_update_bot': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const bot = engine.updateBot(String(args.botId), actorUserId, {
        name: typeof args.name === 'string' ? args.name : undefined,
        rolePrompt: typeof args.rolePrompt === 'string' ? args.rolePrompt : undefined,
        kind: args.kind === 'personal' || args.kind === 'specialist' ? args.kind : undefined,
        modelEndpointId:
          args.modelEndpointId === null
            ? null
            : typeof args.modelEndpointId === 'string'
              ? args.modelEndpointId
              : undefined,
        egressPolicy:
          args.egressPolicy === 'allowlist_only' || args.egressPolicy === 'internal_only' || args.egressPolicy === 'deny_all'
            ? args.egressPolicy
            : undefined,
        egressAllowlist: Array.isArray(args.egressAllowlist) ? (args.egressAllowlist as string[]) : undefined,
        allowedCapabilities: Array.isArray(args.allowedCapabilities) ? (args.allowedCapabilities as string[]) : undefined,
        dailyBudgetUsd: typeof args.dailyBudgetUsd === 'number' ? args.dailyBudgetUsd : undefined,
      });
      return { bot };
    }

    case 'workforce_delete_bot': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return { removed: engine.deleteBot(String(args.botId), actorUserId) };
    }

    case 'workforce_share_bot': {
      const grantedByUserId = resolveActorUserId(engine, context, args.grantedByUserId);
      const share = engine.shareBot({
        botId: String(args.botId),
        grantedByUserId,
        targetType: (args.targetType as 'user' | 'group' | 'org') ?? 'org',
        targetId: String(args.targetId),
      });
      return { share };
    }

    case 'workforce_revoke_bot_share': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return { removed: engine.revokeBotShare(String(args.shareId), actorUserId) };
    }

    case 'workforce_list_channels': {
      const uid = resolveActorUserId(engine, context, args.userId);
      return { channels: engine.store.listChannelsForUser(engine.orgId, uid) };
    }

    case 'workforce_create_channel': {
      const createdByUserId = resolveActorUserId(engine, context, args.createdByUserId);
      const memberUserIds = Array.isArray(args.memberUserIds)
        ? (args.memberUserIds as string[])
        : engine.store.listUsers(engine.orgId).map((u) => u.id);
      const bots = Array.isArray(args.botIds)
        ? (args.botIds as string[])
        : engine.store.listBots(engine.orgId).map((b) => b.id);
      const channel = engine.createChannel({
        name: String(args.name),
        description: typeof args.description === 'string' ? args.description : undefined,
        kind: (args.kind as 'group_multi_bot' | 'direct') ?? 'group_multi_bot',
        createdByUserId,
        memberUserIds: memberUserIds.length > 0 ? memberUserIds : [createdByUserId],
        botIds: bots,
        permissions:
          args.permissions && typeof args.permissions === 'object'
            ? (args.permissions as Record<string, unknown>)
            : undefined,
      });
      return { channel };
    }

    case 'workforce_update_channel': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const channel = engine.updateChannel(String(args.channelId), actorUserId, {
        name: typeof args.name === 'string' ? args.name : undefined,
        description:
          args.description === null ? null : typeof args.description === 'string' ? args.description : undefined,
        memberUserIds: Array.isArray(args.memberUserIds) ? (args.memberUserIds as string[]) : undefined,
        botIds: Array.isArray(args.botIds) ? (args.botIds as string[]) : undefined,
        permissions:
          args.permissions && typeof args.permissions === 'object'
            ? (args.permissions as Record<string, unknown>)
            : undefined,
      });
      return { channel };
    }

    case 'workforce_delete_channel': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return { removed: engine.deleteChannel(String(args.channelId), actorUserId) };
    }

    case 'workforce_send_message': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const res = await engine.sendMessage({
        channelId: String(args.channelId),
        actorUserId,
        content: String(args.content),
      });
      if (sessionUser) {
        return {
          ...res,
          pendingApprovals: res.pendingApprovals.map((ap) => engine.presentApprovalForUser(sessionUser, ap)),
        };
      }
      return res;
    }

    case 'workforce_list_messages': {
      const channelId = String(args.channelId);
      if (sessionUser) {
        const ch = engine.store.getChannel(channelId, engine.orgId);
        if (!ch || !ch.memberUserIds.includes(sessionUser.id)) {
          throw new Error('CHANNEL_ACCESS_DENIED: You are not a member of this channel.');
        }
      }
      const limit = typeof args.limit === 'number' ? args.limit : 50;
      return { messages: engine.store.listMessages(channelId, limit) };
    }

    case 'workforce_list_approvals': {
      const st = args.status === 'pending' || args.status === 'approved' || args.status === 'denied' ? args.status : undefined;
      const all = engine.store.listPendingApprovals(engine.orgId, st);
      if (sessionUser) {
        return {
          approvals: all
            .filter((ap) => engine.canUserApprove(sessionUser, ap))
            .map((ap) => engine.presentApprovalForUser(sessionUser, ap)),
        };
      }
      return { approvals: all };
    }

    case 'workforce_resolve_approval': {
      const requestId = String(args.requestId ?? '').trim();
      const actionToken = typeof args.actionToken === 'string' ? args.actionToken.trim() : '';
      const inputHash = typeof args.inputHash === 'string' ? args.inputHash.trim() : '';
      if (!requestId || !actionToken || !inputHash) {
        throw new Error('MISSING_APPROVAL_PROOF: requestId, actionToken, and inputHash are strictly required.');
      }
      const approverUserId = resolveActorUserId(engine, context, args.approverUserId);
      return engine.resolveApproval({
        requestId,
        approverUserId,
        decision: args.decision === 'deny' ? 'deny' : 'approve',
        actionToken,
        inputHash,
      });
    }

    case 'workforce_list_models':
      return { models: engine.modelRouter.listEndpoints() };

    case 'workforce_add_model': {
      await assertAdminMcp(engine, context, 'cp.admin.models');
      const endpoint = engine.configureModelEndpoint({
        id: typeof args.id === 'string' ? args.id : undefined,
        label: typeof args.label === 'string' ? args.label : `${String(args.provider)} (${String(args.model)})`,
        provider: String(args.provider) as ModelProviderKind,
        model: String(args.model),
        baseUrl: typeof args.baseUrl === 'string' ? args.baseUrl : undefined,
        apiKey: typeof args.apiKey === 'string' ? args.apiKey : undefined,
        sovereignVpcOnly: typeof args.sovereignVpcOnly === 'boolean' ? args.sovereignVpcOnly : undefined,
        makeDefault: args.makeDefault !== false,
      });
      return { endpoint };
    }

    case 'workforce_set_default_model': {
      await assertAdminMcp(engine, context, 'cp.admin.models');
      engine.setDefaultModelEndpoint(String(args.endpointId));
      return { defaultEndpointId: String(args.endpointId) };
    }

    case 'workforce_remove_model': {
      await assertAdminMcp(engine, context, 'cp.admin.models');
      const removed = engine.removeModelEndpoint(String(args.endpointId));
      return { removed };
    }

    case 'workforce_detect_local_models': {
      await assertAdminMcp(engine, context, 'cp.admin.models');
      return detectLocalProviders();
    }

    case 'workforce_list_connectors': {
      const uid =
        sessionUser?.id ??
        (engine.store.listUsers(engine.orgId).length > 0 ? resolveActorUserId(engine, context, args.userId) : undefined);
      const bots = engine.store
        .listBots(engine.orgId)
        .filter((b) => !sessionUser || engine.store.canUserAccessBot(sessionUser, b));
      return {
        connectors: engine.connectors.listConnectors().map((c) => ({
          ...c,
          userConnected: uid ? engine.connectors.isUserConnected(uid, c.id) : false,
          accessByBot: Object.fromEntries(
            bots.map((b) => [b.id, uid ? engine.connectors.resolveAccessState(uid, b.id, c.id) : 'not_granted']),
          ),
        })),
      };
    }

    case 'workforce_connect_app': {
      const uid = resolveActorUserId(engine, context, args.userId);
      const cid = String(args.connectorId);
      engine.connectors.connectUserOAuth(uid, cid);
      if (args.grantAllBots !== false) {
        for (const b of engine.store.listBots(engine.orgId)) {
          if (isAdmin || b.ownerUserId === uid) {
            engine.connectors.grantConnectorToBot(b.id, cid);
          }
        }
      }
      return { connected: true, userId: uid, connectorId: cid };
    }

    case 'workforce_disconnect_app': {
      const uid = resolveActorUserId(engine, context, args.userId);
      engine.connectors.disconnectUserOAuth(uid, String(args.connectorId));
      return { disconnected: true, userId: uid, connectorId: String(args.connectorId) };
    }

    case 'workforce_grant_connector': {
      const botId = String(args.botId);
      const connectorId = String(args.connectorId);
      const bot = engine.store.getBot(botId, engine.orgId);
      if (sessionUser) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.connector_grant',
          isResourceOwner: Boolean(bot && bot.ownerUserId === sessionUser.id),
        });
        if (!authz.allowed) throw new Error('CONNECTOR_GRANT_DENIED: Only the bot owner or an admin may change grants.');
      }
      const granted = Boolean(args.granted);
      if (granted) engine.connectors.grantConnectorToBot(botId, connectorId);
      else engine.connectors.revokeConnectorFromBot(botId, connectorId);
      return { botId, connectorId, granted };
    }

    case 'workforce_register_mcp_server': {
      await assertAdminMcp(engine, context, 'cp.admin.connectors_mcp');
      const id = String(args.id).trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-');
      const connector = engine.connectors.registerCustomMcpServer({
        id,
        name: String(args.name),
        url: String(args.url),
        tools: [],
      });
      if (typeof args.apiKey === 'string' && args.apiKey.trim()) {
        const secName = `MCP_KEY_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
        engine.setVaultSecret(secName, args.apiKey.trim(), [connector.id]);
      }
      if (args.grantAllBots !== false) {
        for (const b of engine.store.listBots(engine.orgId)) {
          engine.connectors.grantConnectorToBot(b.id, connector.id);
        }
      }
      return { connector };
    }

    case 'workforce_list_routines': {
      const all = engine.routines.listRoutines();
      if (!sessionUser || isAdmin) return { routines: all };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      return { routines: all.filter((r) => r.ownerUserId === sessionUser.id || myChIds.has(r.channelId)) };
    }

    case 'workforce_create_routine': {
      const ownerUserId = resolveActorUserId(engine, context, args.ownerUserId);
      const botId = String(args.botId);
      const channelId = String(args.channelId);
      if (sessionUser) {
        const bot = engine.store.getBot(botId, engine.orgId);
        const ch = engine.store.getChannel(channelId, engine.orgId);
        if (!bot || !engine.store.canUserAccessBot(sessionUser, bot)) {
          throw new Error('BOT_ACCESS_DENIED: Cannot create routine for inaccessible bot.');
        }
        if (!ch || !ch.memberUserIds.includes(sessionUser.id)) {
          throw new Error('CHANNEL_ACCESS_DENIED: Cannot create routine in inaccessible channel.');
        }
      }
      const intervalMs = Math.max(60_000, Math.round((Number(args.intervalMinutes) || 60) * 60_000));
      const routine = engine.routines.registerRoutine({
        name: String(args.name),
        botId,
        channelId,
        ownerUserId,
        triggerKind: 'interval',
        intervalMs,
        prompt: String(args.prompt),
        maxDailyUsd: Number(args.maxDailyUsd) || 2.0,
      });
      return { routine };
    }

    case 'workforce_run_routine': {
      const rid = String(args.routineId);
      const r = engine.routines.getRoutine(rid);
      if (sessionUser && r) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: r.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) throw new Error('ROUTINE_RUN_DENIED: Only the routine owner or an admin may run this routine.');
      }
      return engine.routines.fireRoutine(rid);
    }

    case 'workforce_toggle_routine': {
      const rid = String(args.routineId);
      const r = engine.routines.getRoutine(rid);
      if (sessionUser && r) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: r.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) throw new Error('ROUTINE_TOGGLE_DENIED: Only the routine owner or an admin may toggle this routine.');
      }
      engine.routines.setEnabled(rid, Boolean(args.enabled));
      return { routineId: rid, enabled: Boolean(args.enabled) };
    }

    case 'workforce_list_memories': {
      const all = engine.store.listMemories(engine.orgId);
      if (!sessionUser) return { memories: all };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      return {
        memories: all.filter((m) => {
          if (m.scope === 'personal') return m.ownerUserId === sessionUser.id;
          if (m.scope === 'channel') return isAdmin || Boolean(m.channelId && myChIds.has(m.channelId));
          return isAdmin || visibleBotIds.has(m.botId);
        }),
      };
    }

    case 'workforce_review_memory': {
      const actorUserId = sessionUser ? sessionUser.id : undefined;
      return {
        memory: engine.reviewMemory(String(args.memoryId), args.status as 'approved' | 'paused' | 'expired', actorUserId),
      };
    }

    case 'workforce_policy_matrix': {
      const bots = engine.store
        .listBots(engine.orgId)
        .filter((b) => !sessionUser || canReadOrgAudit || engine.store.canUserAccessBot(sessionUser, b));
      return { policyMatrix: engine.kernel.getPolicyMatrix(bots) };
    }

    case 'workforce_simulate_policy': {
      const bot = engine.store.getBot(String(args.botId), engine.orgId);
      const actor = engine.store.getUser(resolveActorUserId(engine, context, args.actorUserId), engine.orgId);
      if (!bot || !actor) throw new Error('BOT_OR_USER_NOT_FOUND');
      if (sessionUser && !canReadOrgAudit && !engine.store.canUserAccessBot(sessionUser, bot)) {
        throw new Error('BOT_ACCESS_DENIED');
      }
      const simulation = await engine.kernel.simulatePolicy({
        bot,
        actorUser: actor,
        capability: String(args.capability),
        initiatorKind: (args.initiatorKind as InitiatorKind) ?? 'person',
        externalInputGuardrail: Boolean(args.externalInputGuardrail),
      });
      return { simulation };
    }

    case 'workforce_list_audit_events': {
      const limit = typeof args.limit === 'number' ? args.limit : 100;
      const all = engine.store.listAuditEvents(engine.orgId, limit);
      if (!sessionUser || canReadOrgAudit) return { events: all };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      return { events: all.filter((ev) => ev.actorId === sessionUser.id || (ev.channelId && myChIds.has(ev.channelId))) };
    }

    case 'workforce_verify_audit_chain': {
      await assertAdminMcp(engine, context, 'cp.audit.read');
      return engine.store.verifyAuditChain(engine.orgId);
    }

    case 'workforce_export_audit_csv': {
      await assertAdminMcp(engine, context, 'cp.audit.export');
      const limit = typeof args.limit === 'number' ? args.limit : 500;
      return { csv: exportAuditCsv(engine.store.listAuditEvents(engine.orgId, limit)) };
    }

    case 'workforce_revert_checkpoint': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return engine.revertCheckpoint(String(args.checkpointId), actorUserId);
    }

    case 'workforce_list_computers': {
      const all = engine.supervisor.listSnapshots(engine.orgId);
      if (!sessionUser || isAdmin) return { computers: all };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      return {
        computers: all.filter(
          (c) =>
            visibleBotIds.has(c.botId) &&
            (c.scopeKey === `user_${sessionUser.id}` ||
              (c.scopeKey.startsWith('channel_') && myChIds.has(c.scopeKey.slice('channel_'.length)))),
        ),
      };
    }

    case 'workforce_take_computer_control': {
      const uid = resolveActorUserId(engine, context, args.userId);
      return { computer: engine.takeComputerControl(String(args.botId), String(args.scopeKey), uid) };
    }

    case 'workforce_release_computer_control': {
      const uid = resolveActorUserId(engine, context, args.userId);
      return { computer: engine.releaseComputerControl(String(args.botId), String(args.scopeKey), uid) };
    }

    case 'workforce_list_bridges': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      return { bridges: engine.bridges.listSnapshots() };
    }

    case 'workforce_configure_bridge': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      const bridge = engine.bridges.configureBridge({
        id: typeof args.id === 'string' ? args.id : undefined,
        provider: args.provider === 'teams' ? 'teams' : 'slack',
        name: typeof args.name === 'string' ? args.name : undefined,
        botId: String(args.botId),
        mode: typeof args.mode === 'string' ? (args.mode as 'socket_mode' | 'events_api' | 'bot_framework') : undefined,
        externalSenderPolicy: args.externalSenderPolicy === 'guardrail_p50' ? 'guardrail_p50' : 'deny',
        externalChannelAllowlist: Array.isArray(args.externalChannelAllowlist)
          ? (args.externalChannelAllowlist as string[])
          : undefined,
        appId: typeof args.appId === 'string' ? args.appId : undefined,
        tenantId: typeof args.tenantId === 'string' ? args.tenantId : undefined,
        botToken: typeof args.botToken === 'string' ? args.botToken : undefined,
        signingSecret: typeof args.signingSecret === 'string' ? args.signingSecret : undefined,
        appToken: typeof args.appToken === 'string' ? args.appToken : undefined,
      });
      return { bridge };
    }

    case 'workforce_update_bridge': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      const bridge = engine.bridges.updateBridge(String(args.bridgeId), {
        enabled: typeof args.enabled === 'boolean' ? args.enabled : undefined,
        botId: typeof args.botId === 'string' ? args.botId : undefined,
        name: typeof args.name === 'string' ? args.name : undefined,
        externalSenderPolicy:
          args.externalSenderPolicy === 'guardrail_p50' || args.externalSenderPolicy === 'deny'
            ? args.externalSenderPolicy
            : undefined,
      });
      return { bridge };
    }

    case 'workforce_remove_bridge': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      return { removed: engine.bridges.deleteBridge(String(args.bridgeId)) };
    }

    default:
      throw new Error(`UNKNOWN_MCP_TOOL: ${name}`);
  }
}

const ADMIN_ONLY_MCP_TOOLS = new Set([
  'workforce_add_user',
  'workforce_update_user',
  'workforce_provision_setup_architect',
  'workforce_pause_all_bots',
  'workforce_resume_all_bots',
  'workforce_register_mcp_server',
  'workforce_approve_access_request',
  'workforce_set_vault_secret',
  'workforce_list_vault_secrets',
  'workforce_configure_model',
  'workforce_set_default_model',
  'workforce_remove_model',
  'workforce_configure_idp',
  'workforce_export_encrypted_backup',
  'workforce_list_bridges',
  'workforce_configure_bridge',
  'workforce_update_bridge',
  'workforce_remove_bridge',
]);

export async function handleMcpJsonRpc(
  engine: WorkforceEngine,
  req: JsonRpcRequest,
  context?: McpExecutionContext,
): Promise<JsonRpcResponse | null> {
  const id = req.id ?? null;
  try {
    switch (req.method) {
      case 'initialize':
        return {
          jsonrpc: '2.0',
          id,
          result: {
            protocolVersion: '2024-11-05',
            capabilities: { tools: {} },
            serverInfo: { name: 'grantbound-workforce-mcp', version: '0.1.0' },
          },
        };
      case 'notifications/initialized':
        return null;
      case 'ping':
        return { jsonrpc: '2.0', id, result: {} };
      case 'tools/list': {
        const caller = context?.actorUser;
        const callerIsAdmin = !caller || engine.kernel.isOrgAdmin(caller);
        const tools = callerIsAdmin
          ? WORKFORCE_MCP_TOOLS
          : WORKFORCE_MCP_TOOLS.filter((t) => !ADMIN_ONLY_MCP_TOOLS.has(t.name));
        return { jsonrpc: '2.0', id, result: { tools } };
      }
      case 'tools/call': {
        const params = req.params ?? {};
        const toolName = String(params.name ?? '');
        const toolArgs = (params.arguments && typeof params.arguments === 'object'
          ? params.arguments
          : {}) as Record<string, unknown>;
        const data = await executeWorkforceMcpTool(engine, toolName, toolArgs, context);
        return {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
            structuredContent: data,
          },
        };
      }
      default:
        return {
          jsonrpc: '2.0',
          id,
          error: { code: -32601, message: `Method not found: ${req.method}` },
        };
    }
  } catch (err) {
    return {
      jsonrpc: '2.0',
      id,
      error: {
        code: -32000,
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

/**
 * Starts a stdio MCP JSON-RPC 2.0 server (line-delimited JSON per MCP stdio transport).
 */
export function serveMcpStdio(engine: WorkforceEngine): void {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on('line', async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as JsonRpcRequest;
      const response = await handleMcpJsonRpc(engine, parsed, { localCli: true });
      if (response) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    } catch (err) {
      const errResp: JsonRpcResponse = {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: err instanceof Error ? err.message : 'Parse error' },
      };
      process.stdout.write(`${JSON.stringify(errResp)}\n`);
    }
  });
}
