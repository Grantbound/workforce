import { createInterface } from 'node:readline';
import { discoverCustomMcpTools } from '@grantbound/workforce-connectors';
import { detectLocalProviders, type ModelProviderKind } from '@grantbound/workforce-model-router';
import { hashPasswordAsync, verifyPasswordAsync } from './auth.js';
import { generateSlackManifestYaml, generateTeamsManifestJson } from './bridges.js';
import { executeTypedBotHandoff } from './handoff.js';
import type { WorkforceEngine } from './runtime.js';
import { exportAuditCef, exportAuditCsv, exportAuditOcsfNdjson } from './siem.js';
import {
  WORKFORCE_ROLE_DEFINITIONS,
  type AuditEvent,
  type ChannelPermissions,
  type InitiatorKind,
  type MemoryScope,
  type WorkforceUser,
} from './types.js';

export interface McpExecutionContext {
  actorUser?: WorkforceUser;
  tokenHash?: string;
  publicOrigin?: string;
  localCli?: boolean;
  allowStdioOperator?: boolean;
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

const ALL_ROLES_ENUM = ['owner', 'admin', 'security_admin', 'team_admin', 'member', 'auditor', 'viewer'];
const MIN_PASSWORD_LENGTH = 8;

export const WORKFORCE_MCP_TOOLS: McpToolDefinition[] = [
  // --- Overview, State, Roles & Spend ---
  {
    name: 'workforce_status',
    description: 'Get Grantbound Workforce overview: users, coworkers, pending approvals, active runs, and audit log integrity.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_get_state',
    description: 'Get the complete role-scoped workspace state (matching the Web UI bootstrap payload).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_list_roles',
    description: 'List all 7 Workforce RBAC role definitions and the current caller permission flags.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_get_spend_summary',
    description: 'Inspect scoped AI model spend/token usage and inline DLP redaction statistics.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_list_channel_guardrails',
    description: 'List Priority-50 external-input guardrail status across visible channels.',
    inputSchema: { type: 'object', properties: {} },
  },

  // --- Users, Passwords, Sessions, Offboarding & Permissions ---
  {
    name: 'workforce_list_users',
    description: 'List all workspace users with roles and active status (emails redacted for non-admin/non-auditor members).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_add_user',
    description: 'Add a new user with any supported Workforce role (and optional password/groups) to the workspace.',
    inputSchema: {
      type: 'object',
      required: ['displayName', 'email'],
      properties: {
        displayName: { type: 'string' },
        email: { type: 'string' },
        role: { type: 'string', enum: ALL_ROLES_ENUM },
        roles: { type: 'array', items: { type: 'string', enum: ALL_ROLES_ENUM } },
        groups: { type: 'array', items: { type: 'string' } },
        password: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_update_user',
    description: 'Update a user profile (self displayName allowed; privileged role/group/email/active/password mutations require Admin).',
    inputSchema: {
      type: 'object',
      required: ['userId'],
      properties: {
        userId: { type: 'string' },
        displayName: { type: 'string' },
        email: { type: 'string' },
        role: { type: 'string', enum: ALL_ROLES_ENUM },
        roles: { type: 'array', items: { type: 'string', enum: ALL_ROLES_ENUM } },
        groups: { type: 'array', items: { type: 'string' } },
        active: { type: 'boolean' },
        password: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_set_password',
    description: 'Change your own password (requires currentPassword if one is set) or admin-reset another user password.',
    inputSchema: {
      type: 'object',
      required: ['newPassword'],
      properties: {
        targetUserId: { type: 'string' },
        currentPassword: { type: 'string' },
        newPassword: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_user_sessions',
    description: 'List active login sessions for yourself or (as Admin) for any user.',
    inputSchema: {
      type: 'object',
      properties: { userId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_revoke_user_sessions',
    description: 'Revoke one or all active login sessions for yourself or (as Admin) for any user.',
    inputSchema: {
      type: 'object',
      properties: {
        userId: { type: 'string' },
        prefix: { type: 'string', description: 'Optional session tokenHash prefix to revoke a single session.' },
        keepCurrent: { type: 'boolean', description: 'When revoking your own sessions, keep the current session active.' },
      },
    },
  },
  {
    name: 'workforce_offboard_user',
    description: 'Admin one-click offboarding: deactivate user, revoke sessions & OAuth tokens, pause routines, and freeze personal coworkers.',
    inputSchema: {
      type: 'object',
      required: ['userId'],
      properties: { userId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_inspect_effective_permissions',
    description: 'Inspect effective Grantbound permissions for a user across an optional coworker and channel (Effective Permissions Inspector).',
    inputSchema: {
      type: 'object',
      properties: {
        userId: { type: 'string' },
        botId: { type: 'string' },
        channelId: { type: 'string' },
        guardrailOverride: { type: 'boolean' },
      },
    },
  },

  // --- Teams & Groups ---
  {
    name: 'workforce_list_groups',
    description: 'List all workspace teams and groups.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_create_group',
    description: 'Create a new workspace team/group with members and team leads (requires Admin or Team Admin).',
    inputSchema: {
      type: 'object',
      required: ['name'],
      properties: {
        name: { type: 'string' },
        slug: { type: 'string' },
        description: { type: 'string' },
        memberUserIds: { type: 'array', items: { type: 'string' } },
        adminUserIds: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'workforce_update_group',
    description: 'Update a workspace team/group name, description, members, or team leads.',
    inputSchema: {
      type: 'object',
      required: ['groupId'],
      properties: {
        groupId: { type: 'string' },
        name: { type: 'string' },
        description: { type: ['string', 'null'] },
        memberUserIds: { type: 'array', items: { type: 'string' } },
        adminUserIds: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'workforce_delete_group',
    description: 'Delete a non-system workspace team/group (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['groupId'],
      properties: { groupId: { type: 'string' } },
    },
  },

  // --- Coworkers (Bots), YAML, Shares & Sandbox Workspace ---
  {
    name: 'workforce_list_bots',
    description: 'List all AI coworkers visible to the current user.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_create_bot',
    description: 'Create a new AI coworker with Grantbound deny-by-default policies and optional direct chat channel.',
    inputSchema: {
      type: 'object',
      required: ['name'],
      properties: {
        name: { type: 'string' },
        kind: { type: 'string', enum: ['personal', 'specialist'] },
        rolePrompt: { type: 'string' },
        ownerUserId: { type: 'string' },
        modelEndpointId: { type: 'string' },
        egressPolicy: { type: 'string', enum: ['allowlist_only', 'internal_only', 'deny_all'] },
        egressAllowlist: { type: 'array', items: { type: 'string' } },
        allowedCapabilities: { type: 'array', items: { type: 'string' } },
        dailyBudgetUsd: { type: 'number' },
        dailyBudgetTokens: { type: 'number' },
        createDirectChannel: { type: 'boolean' },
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
        modelEndpointId: { type: ['string', 'null'] },
        egressPolicy: { type: 'string', enum: ['allowlist_only', 'internal_only', 'deny_all'] },
        egressAllowlist: { type: 'array', items: { type: 'string' } },
        allowedCapabilities: { type: 'array', items: { type: 'string' } },
        dailyBudgetUsd: { type: 'number' },
        dailyBudgetTokens: { type: 'number' },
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
    name: 'workforce_list_bot_shares',
    description: 'List coworker share grants visible to the caller.',
    inputSchema: {
      type: 'object',
      properties: { botId: { type: 'string' } },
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
    name: 'workforce_export_bot_yaml',
    description: 'Export a coworker configuration as portable .gb-bot.yaml.',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: { botId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_import_bot_yaml',
    description: 'Import a coworker from portable .gb-bot.yaml.',
    inputSchema: {
      type: 'object',
      required: ['yaml'],
      properties: { yaml: { type: 'string' } },
    },
  },
  {
    name: 'workforce_list_workspace_files',
    description: 'List files inside a coworker isolated workspace sandbox (strictly scoped to caller accessible bot & user/channel scope).',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: {
        botId: { type: 'string' },
        scopeKey: { type: 'string', description: 'Optional scopeKey (e.g. "user_<id>" or "channel_<id>"). Defaults to caller personal scope.' },
        channelId: { type: 'string', description: 'Optional channelId shorthand to derive scopeKey.' },
        dir: { type: 'string', description: 'Optional relative subdirectory.' },
      },
    },
  },
  {
    name: 'workforce_read_workspace_file',
    description: 'Read a file from a coworker isolated workspace sandbox (strictly scoped and traversal-protected).',
    inputSchema: {
      type: 'object',
      required: ['botId', 'path'],
      properties: {
        botId: { type: 'string' },
        path: { type: 'string' },
        scopeKey: { type: 'string' },
        channelId: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_upload_workspace_file',
    description: 'Upload or seed a file directly into a coworker isolated workspace sandbox (creates a reversible checkpoint and audit entry).',
    inputSchema: {
      type: 'object',
      required: ['botId', 'path', 'content'],
      properties: {
        botId: { type: 'string' },
        path: { type: 'string' },
        content: { type: 'string' },
        scopeKey: { type: 'string' },
        channelId: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_active_workspaces',
    description: 'List active coworker workspace directories with file counts, total bytes, and last activity timestamps.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_get_workspace_retention',
    description: 'Get the workspace cleanup and archival retention policy (defaults to auto-archiving inactive workspaces after 30 days).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_update_workspace_retention',
    description: 'Update workspace cleanup frequency and inactivity retention window (Admin or Security Admin only).',
    inputSchema: {
      type: 'object',
      properties: {
        enabled: { type: 'boolean', description: 'Enable or pause automatic scheduled workspace archival.' },
        inactiveDaysBeforeArchive: { type: 'number', description: 'Days of inactivity before an active workspace is archived (1-3650, default 30).' },
        cleanupIntervalHours: { type: 'number', description: 'How often the automatic cleanup sweep checks for inactive workspaces in hours (1-720, default 24).' },
      },
    },
  },
  {
    name: 'workforce_run_workspace_cleanup',
    description: 'Run an immediate workspace cleanup sweep to archive inactive workspaces exceeding the configured retention days (Admin or Security Admin only).',
    inputSchema: {
      type: 'object',
      properties: {
        force: { type: 'boolean', description: 'Run sweep even if automatic scheduled cleanup is currently disabled.' },
      },
    },
  },
  {
    name: 'workforce_archive_workspace',
    description: 'Manually archive an active coworker workspace into a compressed searchable bundle and remove it from active workspaces.',
    inputSchema: {
      type: 'object',
      required: ['botId'],
      properties: {
        botId: { type: 'string' },
        scopeKey: { type: 'string' },
        channelId: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_search_workspace_archives',
    description: 'Search archived coworker workspaces by filename, file content, coworker name, or scope (strictly scoped to caller access).',
    inputSchema: {
      type: 'object',
      properties: {
        q: { type: 'string', description: 'Search query matching filenames, indexed text content, coworker name, or scope.' },
        botId: { type: 'string' },
        scopeKey: { type: 'string' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_read_archived_workspace_file',
    description: 'Inspect and read a specific file directly from a compressed workspace archive without restoring the whole workspace.',
    inputSchema: {
      type: 'object',
      required: ['archiveId', 'path'],
      properties: {
        archiveId: { type: 'string' },
        path: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_restore_workspace_archive',
    description: 'Recover an archived workspace back into its active coworker sandbox directory (creates reversible checkpoints).',
    inputSchema: {
      type: 'object',
      required: ['archiveId'],
      properties: {
        archiveId: { type: 'string' },
        overwrite: { type: 'boolean', description: 'Overwrite existing files in the active workspace if present (default true).' },
      },
    },
  },
  {
    name: 'workforce_delete_workspace_archive',
    description: 'Permanently delete a workspace archive bundle and its search index entry (Admin or Security Admin only).',
    inputSchema: {
      type: 'object',
      required: ['archiveId'],
      properties: {
        archiveId: { type: 'string' },
      },
    },
  },

  // --- Channels, Messaging, Events & Approvals ---
  {
    name: 'workforce_list_channels',
    description: 'List direct and team channels accessible to the caller.',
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
        kind: { type: 'string', enum: ['group_multi_bot', 'shared_bot', 'direct'] },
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
        description: { type: ['string', 'null'] },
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
    description: 'Read message history for a channel with optional cursor pagination.',
    inputSchema: {
      type: 'object',
      required: ['channelId'],
      properties: {
        channelId: { type: 'string' },
        limit: { type: 'number' },
        before: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_channel_events',
    description: 'Replay persisted AG-UI run events for a channel.',
    inputSchema: {
      type: 'object',
      required: ['channelId'],
      properties: {
        channelId: { type: 'string' },
        runId: { type: 'string' },
        afterSeq: { type: 'number' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_list_approvals',
    description: 'List pending or resolved human approval requests visible to the caller (with subject-bound actionTokens only when authorized to approve).',
    inputSchema: {
      type: 'object',
      properties: { status: { type: 'string', enum: ['pending', 'approved', 'denied', 'all'] } },
    },
  },
  {
    name: 'workforce_resolve_approval',
    description: 'Approve or deny a pending Grantbound approval request using its HMAC inputHash and actionToken (optionally resuming the paused coworker run).',
    inputSchema: {
      type: 'object',
      required: ['requestId', 'decision', 'actionToken', 'inputHash'],
      properties: {
        requestId: { type: 'string' },
        decision: { type: 'string', enum: ['approve', 'deny'] },
        approverUserId: { type: 'string' },
        actionToken: { type: 'string' },
        inputHash: { type: 'string' },
        resumeRun: { type: 'boolean', description: 'When true and decision is approve, continue the checkpointed coworker turn after tool execution.' },
      },
    },
  },

  // --- AI Models (BYOM) ---
  {
    name: 'workforce_list_models',
    description: 'List configured AI model providers and which one is active.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_test_model',
    description: 'Test connectivity and authentication for an AI model endpoint before saving (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['provider', 'model'],
      properties: {
        provider: { type: 'string' },
        model: { type: 'string' },
        baseUrl: { type: 'string' },
        apiKey: { type: 'string' },
        sovereignVpcOnly: { type: 'boolean' },
      },
    },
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
        costPer1kInputUsd: { type: 'number' },
        costPer1kOutputUsd: { type: 'number' },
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

  // --- Enterprise Connectors & Custom MCP Servers ---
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
    description: 'Grant or revoke a coworker access to a connected app or MCP server (with optional tool allowlist).',
    inputSchema: {
      type: 'object',
      required: ['botId', 'connectorId', 'granted'],
      properties: {
        botId: { type: 'string' },
        connectorId: { type: 'string' },
        granted: { type: 'boolean' },
        allowedTools: { type: 'array', items: { type: 'string' } },
      },
    },
  },
  {
    name: 'workforce_list_connector_access_requests',
    description: 'List connector access requests (Admins see all; members see their own).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_request_connector_access',
    description: 'Submit an access request to enable a connector for a coworker.',
    inputSchema: {
      type: 'object',
      required: ['botId', 'connectorId'],
      properties: {
        botId: { type: 'string' },
        connectorId: { type: 'string' },
        reason: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_approve_connector_access_request',
    description: 'Approve a pending connector access request (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['requestId'],
      properties: { requestId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_deny_connector_access_request',
    description: 'Deny a pending connector access request (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['requestId'],
      properties: { requestId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_discover_mcp_tools',
    description: 'Discover available tools on a remote custom MCP server before registering it (Admin only, SSRF-protected).',
    inputSchema: {
      type: 'object',
      required: ['url'],
      properties: {
        url: { type: 'string' },
        apiKey: { type: 'string' },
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
        tools: { type: 'array', items: { type: 'object' } },
        grantAllBots: { type: 'boolean' },
      },
    },
  },

  // --- Scheduled Automations (Routines) & Typed Handoffs ---
  {
    name: 'workforce_list_routines',
    description: 'List scheduled automations visible to the caller.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_create_routine',
    description: 'Create a scheduled recurring (interval or cron + timezone) or webhook automation for a coworker.',
    inputSchema: {
      type: 'object',
      required: ['name', 'botId', 'channelId', 'prompt'],
      properties: {
        name: { type: 'string' },
        botId: { type: 'string' },
        channelId: { type: 'string' },
        ownerUserId: { type: 'string' },
        triggerKind: { type: 'string', enum: ['interval', 'cron', 'webhook'] },
        intervalMinutes: { type: 'number' },
        cronExpression: { type: 'string', description: '5-field cron expression, e.g. "0 9 * * 1-5"' },
        timezone: { type: 'string', description: 'IANA timezone, e.g. "America/New_York" or "UTC"' },
        webhookSecret: { type: 'string' },
        prompt: { type: 'string' },
        maxDailyUsd: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_update_routine',
    description: 'Update an existing scheduled automation (name, schedule, prompt, budget, or enabled state).',
    inputSchema: {
      type: 'object',
      required: ['routineId'],
      properties: {
        routineId: { type: 'string' },
        name: { type: 'string' },
        prompt: { type: 'string' },
        triggerKind: { type: 'string', enum: ['interval', 'cron', 'webhook'] },
        intervalMinutes: { type: 'number' },
        cronExpression: { type: 'string' },
        timezone: { type: 'string' },
        maxDailyUsd: { type: 'number' },
        enabled: { type: 'boolean' },
      },
    },
  },
  {
    name: 'workforce_delete_routine',
    description: 'Delete a scheduled automation permanently.',
    inputSchema: {
      type: 'object',
      required: ['routineId'],
      properties: { routineId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_run_routine',
    description: 'Run a scheduled automation immediately (with optional webhookPayload).',
    inputSchema: {
      type: 'object',
      required: ['routineId'],
      properties: {
        routineId: { type: 'string' },
        webhookPayload: { type: 'string' },
      },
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
    name: 'workforce_handoff',
    description: 'Delegate a typed sub-task from one coworker to another in a shared channel with attenuated Grantbound permissions and transitive Priority-50 guardrails.',
    inputSchema: {
      type: 'object',
      required: ['channelId', 'fromBotId', 'targetBotId', 'objective'],
      properties: {
        channelId: { type: 'string' },
        fromBotId: { type: 'string' },
        targetBotId: { type: 'string' },
        objective: { type: 'string' },
        constraints: { type: 'array', items: { type: 'string' } },
        expectedOutput: { type: 'string' },
        actorUserId: { type: 'string' },
      },
    },
  },

  // --- Saved Knowledge (Memory) ---
  {
    name: 'workforce_list_memories',
    description: 'List saved knowledge entries visible to the caller across scopes.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_propose_memory',
    description: 'Propose a new saved knowledge entry for review (personal, channel, or org scope).',
    inputSchema: {
      type: 'object',
      required: ['botId', 'scope', 'content'],
      properties: {
        botId: { type: 'string' },
        scope: { type: 'string', enum: ['personal', 'channel', 'org'] },
        channelId: { type: 'string' },
        content: { type: 'string' },
        provenanceSource: { type: 'string' },
        ttlHours: { type: 'number' },
      },
    },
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
    name: 'workforce_delete_memory',
    description: 'Permanently delete a saved knowledge entry (owner or admin).',
    inputSchema: {
      type: 'object',
      required: ['memoryId'],
      properties: { memoryId: { type: 'string' } },
    },
  },

  // --- Policies, Checkpoints, Receipts, Audit & S3 WORM ---
  {
    name: 'workforce_policy_matrix',
    description: 'Inspect the effective Grantbound permission matrix across visible coworkers.',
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
    name: 'workforce_query_audit',
    description: 'Query the paginated, filterable compliance activity log (actor, bot, channel, capability, decision, date range, search query).',
    inputSchema: {
      type: 'object',
      properties: {
        actorId: { type: 'string' },
        botId: { type: 'string' },
        channelId: { type: 'string' },
        capability: { type: 'string' },
        decision: { type: 'string' },
        initiatorKind: { type: 'string' },
        guardrailOnly: { type: 'boolean' },
        q: { type: 'string' },
        from: { type: 'string' },
        to: { type: 'string' },
        beforeSeq: { type: 'number' },
        afterSeq: { type: 'number' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_verify_audit_chain',
    description: 'Verify cryptographic hash-chain integrity of the workspace activity log.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_export_audit_csv',
    description: 'Export the activity log as formula-safe CSV (with optional filters and full hash-chain columns).',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'number' },
        from: { type: 'string' },
        to: { type: 'string' },
        decision: { type: 'string' },
        capability: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_export_audit',
    description: 'Export the complete filtered audit trail as CSV, OCSF 1.3 NDJSON, CEF, or JSON with hash-chain integrity metadata.',
    inputSchema: {
      type: 'object',
      properties: {
        format: { type: 'string', enum: ['csv', 'ocsf', 'cef', 'json'] },
        from: { type: 'string' },
        to: { type: 'string' },
        decision: { type: 'string' },
        capability: { type: 'string' },
        actorId: { type: 'string' },
        botId: { type: 'string' },
        limit: { type: 'number' },
      },
    },
  },
  {
    name: 'workforce_archive_audit_s3',
    description: 'Archive hash-chained audit logs to configured S3/MinIO WORM Object Lock storage (Admin / Auditor export permission).',
    inputSchema: {
      type: 'object',
      properties: { limit: { type: 'number' } },
    },
  },
  {
    name: 'workforce_list_checkpoints',
    description: 'List reversible file write/delete checkpoints visible to the caller.',
    inputSchema: {
      type: 'object',
      properties: { limit: { type: 'number' } },
    },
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
    name: 'workforce_reverse_receipt',
    description: 'Reverse a reversible Grantbound execution receipt natively via gb.reverse().',
    inputSchema: {
      type: 'object',
      required: ['receiptId'],
      properties: { receiptId: { type: 'string' } },
    },
  },

  // --- Isolated Coworker Computers ---
  {
    name: 'workforce_list_computers',
    description: 'List active isolated coworker computers, terminal logs, browser state, and network egress activity.',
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

  // --- Slack & Microsoft Teams Bridges ---
  {
    name: 'workforce_list_bridges',
    description: 'List Slack and Microsoft Teams messaging bridges configured for coworkers.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_configure_bridge',
    description:
      'Connect a coworker to Slack, Microsoft Teams, Email (SMTP/IMAP/Webhook), Telegram, or WhatsApp with encrypted credential storage.',
    inputSchema: {
      type: 'object',
      required: ['provider', 'botId'],
      properties: {
        id: { type: 'string' },
        provider: { type: 'string', enum: ['slack', 'teams', 'email', 'telegram', 'whatsapp'] },
        name: { type: 'string' },
        botId: { type: 'string' },
        targetChannelId: { type: 'string' },
        mode: { type: 'string', enum: ['socket_mode', 'events_api', 'bot_framework', 'webhook', 'smtp_imap'] },
        enabled: { type: 'boolean' },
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
        targetChannelId: { type: 'string' },
        externalSenderPolicy: { type: 'string', enum: ['deny', 'guardrail_p50'] },
        externalChannelAllowlist: { type: 'array', items: { type: 'string' } },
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
  {
    name: 'workforce_test_bridge',
    description: 'Test connectivity and credentials for a configured Slack or Microsoft Teams bridge (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['bridgeId'],
      properties: { bridgeId: { type: 'string' } },
    },
  },
  {
    name: 'workforce_get_bridge_manifest',
    description: 'Generate a ready-to-paste Slack App Manifest YAML or Microsoft Teams App Manifest JSON (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['provider'],
      properties: {
        provider: { type: 'string', enum: ['slack', 'teams'] },
        bridgeId: { type: 'string' },
        botId: { type: 'string' },
        appName: { type: 'string' },
        mode: { type: 'string', enum: ['socket_mode', 'events_api'] },
        appId: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_bridge_channels',
    description: 'List Slack channels accessible to a configured Slack bridge (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['bridgeId'],
      properties: { bridgeId: { type: 'string' } },
    },
  },

  // --- SSO Identity Providers (OIDC / SAML 2.0) ---
  {
    name: 'workforce_list_idp_providers',
    description: 'List configured SSO identity providers (non-secret metadata only).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_register_idp_provider',
    description: 'Register an OIDC or SAML 2.0 enterprise SSO identity provider (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['name', 'issuerUrl', 'emailDomains'],
      properties: {
        id: { type: 'string' },
        name: { type: 'string' },
        protocol: { type: 'string', enum: ['oidc', 'saml2'] },
        issuerUrl: { type: 'string' },
        emailDomains: { type: 'array', items: { type: 'string' } },
        clientId: { type: 'string' },
        clientSecretOrCert: { type: 'string' },
        idpCertificatePem: { type: 'string' },
        samlAudience: { type: 'string' },
        samlAcsUrl: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_update_idp_provider',
    description: 'Update an existing SSO identity provider configuration (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['providerId'],
      properties: {
        providerId: { type: 'string' },
        name: { type: 'string' },
        issuerUrl: { type: 'string' },
        emailDomains: { type: 'array', items: { type: 'string' } },
        clientId: { type: 'string' },
        clientSecretOrCert: { type: 'string' },
        idpCertificatePem: { type: 'string' },
        samlAudience: { type: 'string' },
        samlAcsUrl: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_delete_idp_provider',
    description: 'Delete an SSO identity provider configuration (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['providerId'],
      properties: { providerId: { type: 'string' } },
    },
  },

  // --- Encrypted Backups & KMS Vault Secrets ---
  {
    name: 'workforce_export_backup',
    description: 'Export a portable AES-256-GCM encrypted workspace backup envelope (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['passphrase'],
      properties: { passphrase: { type: 'string', description: 'Passphrase of at least 8 characters.' } },
    },
  },
  {
    name: 'workforce_restore_backup',
    description: 'Restore a portable AES-256-GCM encrypted workspace backup envelope (Admin only).',
    inputSchema: {
      type: 'object',
      required: ['backup', 'passphrase'],
      properties: {
        backup: { type: 'object' },
        passphrase: { type: 'string' },
      },
    },
  },
  {
    name: 'workforce_list_vault_secrets',
    description: 'List encrypted Vault secret metadata (names, allowTargets, KMS provider — NEVER returns plaintext; Security Admin / Admin only).',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'workforce_set_vault_secret',
    description: 'Store an encrypted secret in the KMS Vault scoped to explicit allowTargets (write-only; Security Admin / Admin only).',
    inputSchema: {
      type: 'object',
      required: ['name', 'value', 'allowTargets'],
      properties: {
        name: { type: 'string' },
        value: { type: 'string' },
        allowTargets: { type: 'array', items: { type: 'string' } },
      },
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

function assertWriteWorkspaceMcp(engine: WorkforceEngine, sessionUser: WorkforceUser | undefined, actionLabel: string): void {
  if (sessionUser && !engine.kernel.canWriteWorkspace(sessionUser)) {
    throw new Error(`READ_ONLY_ROLE_DENIED: Read-only roles cannot ${actionLabel}.`);
  }
}

function isScopeVisibleToUser(scopeKey: string, uid: string, visibleChannelIds: Set<string>): boolean {
  if (scopeKey === `user_${uid}`) return true;
  if (scopeKey.startsWith('channel_')) {
    return visibleChannelIds.has(scopeKey.slice('channel_'.length));
  }
  return false;
}

function canUserSeeAuditEvent(
  engine: WorkforceEngine,
  u: WorkforceUser,
  ev: AuditEvent,
  visibleBotIds: Set<string>,
  visibleChannelIds: Set<string>,
): boolean {
  if (engine.kernel.canReadOrgAudit(u)) return true;
  if (ev.actorId === u.id) return true;
  if (ev.channelId) return visibleChannelIds.has(ev.channelId);
  return Boolean(ev.botId && visibleBotIds.has(ev.botId) && ev.initiatorKind !== 'person');
}

function resolveScopeForSandboxAccess(
  engine: WorkforceEngine,
  botId: string,
  args: Record<string, unknown>,
  sessionUser: WorkforceUser | undefined,
  isSecurityAdmin: boolean,
  context: McpExecutionContext | undefined,
): string {
  const bot = engine.store.getBot(botId, engine.orgId);
  if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
  const actorId = sessionUser?.id ?? resolveActorUserId(engine, context, args.userId);
  if (sessionUser && !isSecurityAdmin && !engine.store.canUserAccessBot(sessionUser, bot)) {
    throw new Error(`BOT_ACCESS_DENIED: You do not have access to coworker "${botId}".`);
  }

  let scopeKey = typeof args.scopeKey === 'string' && args.scopeKey.trim() ? args.scopeKey.trim() : '';
  if (!scopeKey && typeof args.channelId === 'string' && args.channelId.trim()) {
    const ch = engine.store.getChannel(args.channelId.trim(), engine.orgId);
    if (!ch) throw new Error(`CHANNEL_NOT_FOUND: ${args.channelId}`);
    scopeKey = ch.kind === 'direct' ? `user_${actorId}` : `channel_${ch.id}`;
  }
  if (!scopeKey) {
    scopeKey = `user_${actorId}`;
  }

  if (sessionUser && !isSecurityAdmin) {
    const visibleChannelIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
    if (!isScopeVisibleToUser(scopeKey, sessionUser.id, visibleChannelIds)) {
      throw new Error(`SANDBOX_SCOPE_DENIED: You do not have access to scope "${scopeKey}".`);
    }
  }
  return scopeKey;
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
  const isOwner = !sessionUser || engine.kernel.isOwner(sessionUser);
  const isAdmin = !sessionUser || engine.kernel.isOrgAdmin(sessionUser);
  const isSecurityAdmin = !sessionUser || engine.kernel.isSecurityAdmin(sessionUser);
  const canReadOrgAudit = !sessionUser || engine.kernel.canReadOrgAudit(sessionUser);
  const canManageGroups = !sessionUser || engine.kernel.canManageGroups(sessionUser);
  const canWriteWorkspace = !sessionUser || engine.kernel.canWriteWorkspace(sessionUser);

  const idpAuthorizeHook = () => {
    if (!sessionUser) return { allowed: true };
    const dec = engine.kernel.authorizeControlPlaneActionSync({ actor: sessionUser, resourceId: 'cp.admin.idp' });
    return { allowed: dec.allowed, reason: dec.allowed ? undefined : 'IDP_ADMIN_ONLY' };
  };

  switch (name) {
    case 'workforce_status': {
      const users = engine.store.listUsers(engine.orgId);
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const bots =
        !sessionUser || isAdmin || canReadOrgAudit
          ? engine.store.listBots(engine.orgId)
          : engine.store.listBots(engine.orgId).filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []));
      const myChIds = sessionUser
        ? new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id))
        : undefined;
      const pendingApprovals = engine.store
        .listPendingApprovals(engine.orgId, 'pending')
        .filter((ap) => !sessionUser || isSecurityAdmin || engine.canUserApprove(sessionUser, ap) || ap.actorUserId === sessionUser.id || Boolean(myChIds?.has(ap.channelId)));
      const activeRuns =
        !sessionUser || isSecurityAdmin
          ? engine.listActiveRuns()
          : engine.listActiveRuns().filter((r) => myChIds?.has(r.channelId));
      return {
        orgId: engine.orgId,
        orgFrozen: engine.killSwitch.isOrgFrozen(engine.orgId),
        usersCount: users.length,
        botsCount: bots.length,
        pendingApprovalsCount: pendingApprovals.length,
        activeRuns,
        auditChain: canReadOrgAudit ? engine.store.getAuditChainSummary(engine.orgId) : { valid: true, checked: 0 },
        models: engine.modelRouter.listEndpoints(),
      };
    }

    case 'workforce_get_state': {
      const rawUsers = engine.store.listUsers(engine.orgId);
      const canSeeAllEmails = isAdmin || canReadOrgAudit || canManageGroups;
      const users = !sessionUser || canSeeAllEmails
        ? rawUsers
        : rawUsers.map((u) => (u.id === sessionUser.id ? u : { ...u, email: '' }));
      const groups = engine.store.listGroups(engine.orgId);
      const allShares = engine.store.listBotShares(engine.orgId);
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const allBots = engine.store.listBots(engine.orgId);
      const bots =
        !sessionUser || isAdmin || canReadOrgAudit
          ? allBots
          : allBots.filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []));
      const visibleBotIds = new Set(bots.map((b) => b.id));
      const channels = sessionUser
        ? engine.store.listChannelsForUser(engine.orgId, sessionUser.id)
        : engine.store.listAllChannels(engine.orgId);
      const visibleChannelIds = new Set(channels.map((c) => c.id));
      const allApprovals = engine.store.listActivePendingApprovals(engine.orgId);
      const approvals = sessionUser
        ? (isSecurityAdmin
            ? allApprovals
            : allApprovals.filter((ap) => ap.actorUserId === sessionUser.id || visibleChannelIds.has(ap.channelId))
          ).map((ap) => engine.presentApprovalForUser(sessionUser, ap))
        : allApprovals;
      const allAuditEvents = engine.store.listAuditEvents(engine.orgId, 150);
      const auditEvents =
        !sessionUser || canReadOrgAudit
          ? allAuditEvents.slice(0, 100)
          : allAuditEvents.filter((ev) => canUserSeeAuditEvent(engine, sessionUser, ev, visibleBotIds, visibleChannelIds)).slice(0, 100);
      const allMemories = engine.store.listMemories(engine.orgId);
      const memories = !sessionUser
        ? allMemories
        : allMemories.filter((m) => {
            if (m.scope === 'personal') return m.ownerUserId === sessionUser.id;
            if (m.scope === 'channel') return isSecurityAdmin || Boolean(m.channelId && visibleChannelIds.has(m.channelId));
            return isSecurityAdmin || visibleBotIds.has(m.botId);
          });
      const shares = !sessionUser || isAdmin || canReadOrgAudit ? allShares : allShares.filter((s) => visibleBotIds.has(s.botId));
      const allComputers = engine.supervisor.listSnapshots(engine.orgId);
      const computers =
        !sessionUser || isSecurityAdmin
          ? allComputers
          : allComputers.filter((c) => visibleBotIds.has(c.botId) && isScopeVisibleToUser(c.scopeKey, sessionUser.id, visibleChannelIds));
      const allRoutines = engine.routines.listRoutines();
      const routines = (
        !sessionUser || isAdmin
          ? allRoutines
          : allRoutines.filter((r) => r.ownerUserId === sessionUser.id || (visibleBotIds.has(r.botId) && visibleChannelIds.has(r.channelId)))
      ).map(({ webhookSecret, ...rest }) => ({ ...rest, hasWebhookSecret: Boolean(webhookSecret) }));
      const allCheckpoints = engine.store.listCheckpointsSummary(engine.orgId, 40);
      const checkpoints =
        !sessionUser || isSecurityAdmin
          ? allCheckpoints
          : allCheckpoints.filter((cp) => visibleBotIds.has(cp.botId) && isScopeVisibleToUser(cp.scopeKey, sessionUser.id, visibleChannelIds));
      const allGuardrails = engine.store.listChannelGuardrails(engine.orgId);
      const channelGuardrails = !sessionUser || isSecurityAdmin ? allGuardrails : allGuardrails.filter((g) => visibleChannelIds.has(g.channelId));
      const uid = sessionUser?.id;
      const connectors = engine.connectors.listConnectors().map((c) => ({
        ...c,
        userConnected: uid ? engine.connectors.isUserConnected(uid, c.id) : false,
        accessByBot: Object.fromEntries(bots.map((b) => [b.id, uid ? engine.connectors.resolveAccessState(uid, b.id, c.id) : 'not_granted'])),
      }));
      const accessRequests = engine.connectors.listAccessRequests(engine.orgId).filter((r) => !sessionUser || isAdmin || r.userId === sessionUser.id);
      const rawUsage = engine.modelRouter.circuitBreaker.snapshot();
      const usage = canReadOrgAudit
        ? rawUsage
        : Object.fromEntries(
            Object.entries(rawUsage).filter(([scopeKey]) => {
              const botIdPart = scopeKey.includes(':') ? scopeKey.split(':')[1] : scopeKey;
              return Boolean(botIdPart && visibleBotIds.has(botIdPart));
            }),
          );
      return {
        orgId: engine.orgId,
        orgFrozen: engine.killSwitch.isOrgFrozen(engine.orgId),
        activeUser: sessionUser,
        permissions: { isOwner, isAdmin, isSecurityAdmin, canReadOrgAudit, canManageGroups, canWriteWorkspace },
        roleDefinitions: WORKFORCE_ROLE_DEFINITIONS,
        users,
        groups,
        bots,
        shares,
        channels,
        approvals,
        memories,
        auditEvents,
        auditChain: canReadOrgAudit ? engine.store.getAuditChainSummary(engine.orgId) : { valid: true, checked: auditEvents.length },
        computers,
        routines,
        checkpoints,
        channelGuardrails,
        policyMatrix: engine.kernel.getPolicyMatrix(bots),
        connectors,
        accessRequests,
        secrets: isSecurityAdmin ? engine.vault.listMetadata(engine.orgId) : [],
        idpProviders: isSecurityAdmin ? engine.identity.listProviders(engine.orgId) : [],
        modelEndpoints: engine.modelRouter.listEndpoints(),
        dlpStats: canReadOrgAudit ? engine.modelRouter.getDlpStats() : { totalRedactions: 0, rulesCount: 0 },
        usage,
        activeRuns: !sessionUser || isSecurityAdmin ? engine.listActiveRuns() : engine.listActiveRuns().filter((r) => visibleChannelIds.has(r.channelId)),
        bridges: isAdmin ? engine.bridges.listSnapshots() : [],
        workspaceRetention: engine.getWorkspaceRetentionPolicy(),
        workspaceArchives: engine.searchWorkspaceArchives(sessionUser?.id, { limit: 50 }),
      };
    }

    case 'workforce_list_roles': {
      return {
        roleDefinitions: WORKFORCE_ROLE_DEFINITIONS,
        callerPermissions: { isOwner, isAdmin, isSecurityAdmin, canReadOrgAudit, canManageGroups, canWriteWorkspace },
        callerRoles: sessionUser?.roles ?? ['owner', 'admin', 'member'],
      };
    }

    case 'workforce_get_spend_summary': {
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => !sessionUser || canReadOrgAudit || engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      const rawUsage = engine.modelRouter.circuitBreaker.snapshot();
      const usage = canReadOrgAudit
        ? rawUsage
        : Object.fromEntries(
            Object.entries(rawUsage).filter(([scopeKey]) => {
              const botIdPart = scopeKey.includes(':') ? scopeKey.split(':')[1] : scopeKey;
              return Boolean(botIdPart && visibleBotIds.has(botIdPart));
            }),
          );
      return {
        usage,
        dlpStats: canReadOrgAudit ? engine.modelRouter.getDlpStats() : { totalRedactions: 0, rulesCount: 0 },
      };
    }

    case 'workforce_list_channel_guardrails': {
      const all = engine.store.listChannelGuardrails(engine.orgId);
      if (!sessionUser || isSecurityAdmin) return { guardrails: all };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      return { guardrails: all.filter((g) => myChIds.has(g.channelId)) };
    }

    case 'workforce_list_users': {
      const users = engine.store.listUsers(engine.orgId);
      if (isAdmin || canReadOrgAudit || canManageGroups) return { users };
      return { users: users.map((u) => (u.id === sessionUser?.id ? u : { ...u, email: '' })) };
    }

    case 'workforce_add_user': {
      await assertAdminMcp(engine, context, 'cp.admin.users');
      const role = typeof args.role === 'string' && args.role.trim() ? args.role.trim() : 'member';
      const roles = Array.isArray(args.roles) && args.roles.length > 0
        ? (args.roles as string[])
        : role === 'owner'
          ? ['owner', 'admin', 'member']
          : role === 'admin'
            ? ['admin', 'member']
            : [role];
      if (sessionUser) {
        engine.validateUserMutation({ actor: sessionUser, nextRoles: roles });
      }
      const password = typeof args.password === 'string' ? args.password : '';
      if (password && password.length < MIN_PASSWORD_LENGTH) {
        throw new Error(`PASSWORD_TOO_SHORT: Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      }
      const groups = Array.isArray(args.groups)
        ? (args.groups as string[])
        : roles.includes('admin') || roles.includes('owner')
          ? ['all-employees', 'approvers']
          : ['all-employees'];
      const user = engine.createUser({
        displayName: String(args.displayName),
        email: String(args.email),
        roles,
        groups,
      });
      if (password) {
        engine.store.setUserPasswordHash(user.id, await hashPasswordAsync(password));
      }
      for (const gSlug of user.groups) {
        const grp = engine.store.getGroup(gSlug, engine.orgId);
        if (grp && !grp.memberUserIds.includes(user.id)) {
          engine.store.saveGroup({ ...grp, memberUserIds: [...grp.memberUserIds, user.id], updatedAt: new Date().toISOString() });
        }
      }
      return { user };
    }

    case 'workforce_update_user': {
      const uid = String(args.userId);
      const existing = engine.store.getUser(uid, engine.orgId);
      if (!existing) throw new Error(`USER_NOT_FOUND: ${uid}`);
      const isSelf = Boolean(sessionUser && uid === sessionUser.id);
      const touchesPrivilegedFields =
        args.role !== undefined ||
        args.roles !== undefined ||
        args.groups !== undefined ||
        args.active !== undefined ||
        (args.email !== undefined && String(args.email).trim() !== existing.email) ||
        args.password !== undefined;

      if (!isSelf || touchesPrivilegedFields) {
        await assertAdminMcp(engine, context, 'cp.admin.users');
      }

      const roleStr = typeof args.role === 'string' && args.role.trim() ? args.role.trim() : undefined;
      const nextRoles =
        isAdmin && Array.isArray(args.roles) && args.roles.length > 0
          ? (args.roles as string[])
          : isAdmin && roleStr
            ? roleStr === 'owner'
              ? ['owner', 'admin', 'member']
              : roleStr === 'admin'
                ? ['admin', 'member']
                : [roleStr]
            : undefined;
      const nextActive = isAdmin && args.active !== undefined ? Boolean(args.active) : undefined;
      if (sessionUser && (!isSelf || touchesPrivilegedFields)) {
        engine.validateUserMutation({
          actor: sessionUser,
          target: existing,
          nextRoles,
          nextActive,
        });
      }
      const updated = {
        ...existing,
        displayName: args.displayName !== undefined ? String(args.displayName).trim() || existing.displayName : existing.displayName,
        email: isAdmin && args.email !== undefined ? String(args.email).trim() || existing.email : existing.email,
        roles: nextRoles ?? existing.roles,
        groups: isAdmin && Array.isArray(args.groups) ? (args.groups as string[]) : existing.groups,
        active: nextActive ?? existing.active,
      };
      engine.store.upsertUser(updated);
      if (isAdmin && Array.isArray(args.groups)) {
        for (const grp of engine.store.listGroups(engine.orgId)) {
          const shouldHave = updated.groups.includes(grp.slug);
          const has = grp.memberUserIds.includes(updated.id);
          if (shouldHave && !has) {
            engine.store.saveGroup({ ...grp, memberUserIds: [...grp.memberUserIds, updated.id], updatedAt: new Date().toISOString() });
          } else if (!shouldHave && has) {
            engine.store.saveGroup({ ...grp, memberUserIds: grp.memberUserIds.filter((id) => id !== updated.id), updatedAt: new Date().toISOString() });
          }
        }
      }
      if (isAdmin && typeof args.password === 'string') {
        if (args.password.length < MIN_PASSWORD_LENGTH) {
          throw new Error(`PASSWORD_TOO_SHORT: Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
        }
        engine.store.setUserPasswordHash(updated.id, await hashPasswordAsync(args.password));
        engine.store.deleteSessionsForUser(updated.id);
      }
      if (!updated.active) {
        await engine.offboardUser(sessionUser?.id ?? 'mcp_admin', updated.id);
      }
      return { user: updated };
    }

    case 'workforce_set_password': {
      const targetUserId =
        typeof args.targetUserId === 'string' && args.targetUserId.trim()
          ? args.targetUserId.trim()
          : resolveActorUserId(engine, context);
      const newPassword = String(args.newPassword ?? '');
      if (newPassword.length < MIN_PASSWORD_LENGTH) {
        throw new Error(`PASSWORD_TOO_SHORT: New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      }
      if (newPassword.length > 128) {
        throw new Error('PASSWORD_TOO_LONG: New password must be at most 128 characters.');
      }
      const isSelf = Boolean(sessionUser && targetUserId === sessionUser.id);
      if (!isSelf) {
        await assertAdminMcp(engine, context, 'cp.admin.users');
      }
      const target = engine.store.getUser(targetUserId, engine.orgId);
      if (!target) throw new Error(`USER_NOT_FOUND: ${targetUserId}`);
      if (sessionUser && !isSelf) {
        engine.validateUserMutation({ actor: sessionUser, target });
      }
      if (isSelf && sessionUser) {
        const existingHash = engine.store.getUserPasswordHash(sessionUser.id);
        if (existingHash) {
          const currentPassword = String(args.currentPassword ?? '');
          if (!(await verifyPasswordAsync(currentPassword, existingHash))) {
            throw new Error('INVALID_PASSWORD: Current password is incorrect.');
          }
        } else if (!isAdmin) {
          const idp = engine.identity.resolveProviderForEmail(sessionUser.email);
          if (idp && idp.orgId === engine.orgId) {
            throw new Error(
              'SSO_ONLY_ACCOUNT: Local password cannot be self-enrolled for SSO-managed accounts. Contact an admin.',
            );
          }
        }
      }
      engine.store.setUserPasswordHash(target.id, await hashPasswordAsync(newPassword));
      if (isSelf && context?.tokenHash) {
        engine.store.deleteSessionsForUserExcept(target.id, context.tokenHash);
      } else {
        engine.store.deleteSessionsForUser(target.id);
      }
      return { ok: true, userId: target.id };
    }

    case 'workforce_list_user_sessions': {
      const uid =
        typeof args.userId === 'string' && args.userId.trim()
          ? args.userId.trim()
          : resolveActorUserId(engine, context);
      if (sessionUser && uid !== sessionUser.id) {
        await assertAdminMcp(engine, context, 'cp.admin.users');
      }
      const sessions = engine.store.listUserSessions(
        engine.orgId,
        uid,
        sessionUser && uid === sessionUser.id ? context?.tokenHash : undefined,
      );
      return { sessions };
    }

    case 'workforce_revoke_user_sessions': {
      const uid =
        typeof args.userId === 'string' && args.userId.trim()
          ? args.userId.trim()
          : resolveActorUserId(engine, context);
      if (sessionUser && uid !== sessionUser.id) {
        await assertAdminMcp(engine, context, 'cp.admin.users');
        const target = engine.store.getUser(uid, engine.orgId);
        if (!target) throw new Error(`USER_NOT_FOUND: ${uid}`);
        engine.validateUserMutation({ actor: sessionUser, target });
      }
      const prefix = typeof args.prefix === 'string' && args.prefix.trim() ? args.prefix.trim() : undefined;
      let revoked = 0;
      if (prefix) {
        revoked = engine.store.revokeUserSessionByPrefix(engine.orgId, uid, prefix);
      } else if (sessionUser && uid === sessionUser.id && context?.tokenHash && args.keepCurrent === true) {
        engine.store.deleteSessionsForUserExcept(uid, context.tokenHash);
        revoked = 1;
      } else {
        engine.store.deleteSessionsForUser(uid);
        engine.realtime.publish('*', 'user_revoked', { userId: uid, actorUserId: sessionUser?.id ?? 'mcp_admin' });
        revoked = 1;
      }
      return { revoked, userId: uid };
    }

    case 'workforce_offboard_user': {
      await assertAdminMcp(engine, context, 'cp.admin.users');
      const uid = String(args.userId);
      const actorId = resolveActorUserId(engine, context);
      if (sessionUser && uid === sessionUser.id) {
        throw new Error('CANNOT_SELF_OFFBOARD: You cannot offboard your own active account.');
      }
      const summary = await engine.offboardUser(actorId, uid);
      engine.store.appendAuditEvent({
        orgId: engine.orgId,
        actorId,
        initiatorKind: 'person',
        credentialKind: 'local_session',
        guardrailTriggered: false,
        capability: 'user.offboard',
        decision: 'killed',
        summary: `Offboarded user ${uid} (${summary.revokedOAuthCount} OAuth revoked, ${summary.pausedRoutinesCount} routines paused, ${summary.frozenBotsCount} personal bots frozen)`,
      });
      return { offboarded: true, userId: uid, ...summary };
    }

    case 'workforce_inspect_effective_permissions': {
      const targetUserId =
        typeof args.userId === 'string' && args.userId.trim()
          ? args.userId.trim()
          : resolveActorUserId(engine, context);
      if (sessionUser && targetUserId !== sessionUser.id && !canReadOrgAudit && !canManageGroups) {
        throw new Error('MCP_FORBIDDEN: Inspecting another user effective permissions requires Admin, Security Admin, Auditor, or Team Admin role.');
      }
      const report = await engine.inspectEffectivePermissions({
        targetUserId,
        botId: typeof args.botId === 'string' && args.botId.trim() ? args.botId.trim() : undefined,
        channelId: typeof args.channelId === 'string' && args.channelId.trim() ? args.channelId.trim() : undefined,
        guardrailOverride: typeof args.guardrailOverride === 'boolean' ? args.guardrailOverride : undefined,
      });
      return { report };
    }

    case 'workforce_list_groups': {
      return { groups: engine.store.listGroups(engine.orgId) };
    }

    case 'workforce_create_group': {
      const actorUserId = resolveActorUserId(engine, context);
      const group = engine.createGroup({
        actorUserId,
        name: String(args.name ?? ''),
        slug: typeof args.slug === 'string' ? args.slug : undefined,
        description: typeof args.description === 'string' ? args.description : undefined,
        memberUserIds: Array.isArray(args.memberUserIds) ? (args.memberUserIds as string[]) : undefined,
        adminUserIds: Array.isArray(args.adminUserIds) ? (args.adminUserIds as string[]) : undefined,
      });
      return { group };
    }

    case 'workforce_update_group': {
      const actorUserId = resolveActorUserId(engine, context);
      const group = engine.updateGroup(String(args.groupId), actorUserId, {
        name: typeof args.name === 'string' ? args.name : undefined,
        description: args.description === null ? null : typeof args.description === 'string' ? args.description : undefined,
        memberUserIds: Array.isArray(args.memberUserIds) ? (args.memberUserIds as string[]) : undefined,
        adminUserIds: Array.isArray(args.adminUserIds) ? (args.adminUserIds as string[]) : undefined,
      });
      return { group };
    }

    case 'workforce_delete_group': {
      const actorUserId = resolveActorUserId(engine, context);
      return { removed: engine.deleteGroup(String(args.groupId), actorUserId), groupId: String(args.groupId) };
    }

    case 'workforce_list_bots': {
      const bots = engine.store.listBots(engine.orgId);
      if (!sessionUser || isAdmin || canReadOrgAudit) return { bots };
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      return { bots: bots.filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? [])) };
    }

    case 'workforce_create_bot': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'create coworkers');
      const ownerUserId = resolveActorUserId(engine, context, args.ownerUserId);
      const requestedKind =
        args.kind === 'personal' || args.kind === 'specialist'
          ? args.kind
          : isAdmin
            ? 'specialist'
            : 'personal';
      const bot = engine.createBot({
        name: String(args.name),
        kind: requestedKind,
        ownerUserId,
        rolePrompt:
          typeof args.rolePrompt === 'string' && args.rolePrompt.trim()
            ? args.rolePrompt.trim()
            : 'You are a helpful AI coworker that asks for approval before sensitive actions.',
        modelEndpointId: typeof args.modelEndpointId === 'string' ? args.modelEndpointId : undefined,
        egressPolicy: (args.egressPolicy as 'allowlist_only' | 'internal_only' | 'deny_all') ?? 'allowlist_only',
        egressAllowlist: Array.isArray(args.egressAllowlist) ? (args.egressAllowlist as string[]) : undefined,
        allowedCapabilities: Array.isArray(args.allowedCapabilities) ? (args.allowedCapabilities as string[]) : undefined,
        dailyBudgetUsd: typeof args.dailyBudgetUsd === 'number' ? args.dailyBudgetUsd : 10,
        dailyBudgetTokens: typeof args.dailyBudgetTokens === 'number' ? args.dailyBudgetTokens : undefined,
      });
      let channel;
      if (args.createDirectChannel !== false) {
        channel = engine.createChannel({
          name: `${bot.name} (Direct)`,
          kind: 'direct',
          createdByUserId: ownerUserId,
          memberUserIds: [ownerUserId],
          botIds: [bot.id],
        });
      }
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
      await assertAdminMcp(engine, context, 'cp.security.kill_org');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return engine.killOrg(actorUserId);
    }

    case 'workforce_resume_all_bots': {
      await assertAdminMcp(engine, context, 'cp.security.resume_all');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const res = engine.resumeOrg(actorUserId);
      return { resumedCount: res.resumedBots, resumedBots: res.resumedBots };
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
        dailyBudgetTokens: typeof args.dailyBudgetTokens === 'number' ? args.dailyBudgetTokens : undefined,
      });
      return { bot };
    }

    case 'workforce_delete_bot': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return { removed: engine.deleteBot(String(args.botId), actorUserId) };
    }

    case 'workforce_list_bot_shares': {
      const botFilter = typeof args.botId === 'string' && args.botId.trim() ? args.botId.trim() : undefined;
      const allShares = engine.store.listBotShares(engine.orgId);
      if (!sessionUser || isAdmin || canReadOrgAudit) {
        return { shares: botFilter ? allShares.filter((s) => s.botId === botFilter) : allShares };
      }
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      return {
        shares: allShares.filter((s) => visibleBotIds.has(s.botId) && (!botFilter || s.botId === botFilter)),
      };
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

    case 'workforce_export_bot_yaml': {
      const botId = String(args.botId);
      const bot = engine.store.getBot(botId, engine.orgId);
      if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
      if (sessionUser && !engine.store.canUserAccessBot(sessionUser, bot)) {
        throw new Error(`BOT_ACCESS_DENIED: You do not have access to export coworker "${botId}".`);
      }
      return { botId, yaml: engine.exportBotYaml(bot.id) };
    }

    case 'workforce_import_bot_yaml': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'import coworkers');
      const ownerUserId = resolveActorUserId(engine, context);
      const bot = engine.importBotYaml(String(args.yaml), ownerUserId);
      return { bot };
    }

    case 'workforce_list_workspace_files': {
      const botId = String(args.botId);
      const scopeKey = resolveScopeForSandboxAccess(engine, botId, args, sessionUser, isSecurityAdmin, context);
      const dir = typeof args.dir === 'string' ? args.dir : '';
      return {
        botId,
        scopeKey,
        files: engine.sandbox.listFiles(botId, scopeKey, dir),
      };
    }

    case 'workforce_read_workspace_file': {
      const botId = String(args.botId);
      const relPath = String(args.path);
      const scopeKey = resolveScopeForSandboxAccess(engine, botId, args, sessionUser, isSecurityAdmin, context);
      return {
        botId,
        scopeKey,
        path: relPath,
        content: engine.sandbox.readFile(botId, scopeKey, relPath),
      };
    }

    case 'workforce_upload_workspace_file': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'upload workspace files');
      const botId = String(args.botId);
      const relPath = String(args.path);
      const content = String(args.content ?? '');
      const scopeKey = resolveScopeForSandboxAccess(engine, botId, args, sessionUser, isSecurityAdmin, context);
      const actorUserId = resolveActorUserId(engine, context);
      return engine.uploadWorkspaceFile({ botId, scopeKey, path: relPath, content, actorUserId });
    }

    case 'workforce_list_active_workspaces': {
      return { workspaces: engine.listActiveWorkspaces(sessionUser?.id) };
    }

    case 'workforce_get_workspace_retention': {
      return { policy: engine.getWorkspaceRetentionPolicy() };
    }

    case 'workforce_update_workspace_retention': {
      if (sessionUser && !isSecurityAdmin && !isAdmin) {
        throw new Error('MCP_FORBIDDEN: Admin or Security Admin role required to update workspace retention policy.');
      }
      const actorUserId = resolveActorUserId(engine, context);
      const policy = engine.updateWorkspaceRetentionPolicy(actorUserId, {
        enabled: typeof args.enabled === 'boolean' ? args.enabled : undefined,
        inactiveDaysBeforeArchive:
          typeof args.inactiveDaysBeforeArchive === 'number' ? args.inactiveDaysBeforeArchive : undefined,
        cleanupIntervalHours:
          typeof args.cleanupIntervalHours === 'number' ? args.cleanupIntervalHours : undefined,
      });
      return { policy };
    }

    case 'workforce_run_workspace_cleanup': {
      if (sessionUser && !isSecurityAdmin && !isAdmin) {
        throw new Error('MCP_FORBIDDEN: Admin or Security Admin role required to run org-wide workspace cleanup.');
      }
      const actorUserId = resolveActorUserId(engine, context);
      return engine.runWorkspaceCleanup({
        actorUserId,
        force: Boolean(args.force),
      });
    }

    case 'workforce_archive_workspace': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'archive workspaces');
      const botId = String(args.botId);
      const scopeKey = resolveScopeForSandboxAccess(engine, botId, args, sessionUser, isSecurityAdmin, context);
      const actorUserId = resolveActorUserId(engine, context);
      const archive = engine.archiveWorkspace(botId, scopeKey, actorUserId, 'manual');
      return { archive };
    }

    case 'workforce_search_workspace_archives': {
      const limit = typeof args.limit === 'number' ? Math.max(1, Math.min(200, Math.round(args.limit))) : 50;
      const archives = engine.searchWorkspaceArchives(sessionUser?.id, {
        q: typeof args.q === 'string' ? args.q : undefined,
        botId: typeof args.botId === 'string' ? args.botId : undefined,
        scopeKey: typeof args.scopeKey === 'string' ? args.scopeKey : undefined,
        limit,
      });
      return { archives };
    }

    case 'workforce_read_archived_workspace_file': {
      const archiveId = String(args.archiveId);
      const relPath = String(args.path);
      const actorUserId = resolveActorUserId(engine, context);
      return engine.readArchivedWorkspaceFile(archiveId, relPath, actorUserId);
    }

    case 'workforce_restore_workspace_archive': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'restore workspace archives');
      const archiveId = String(args.archiveId);
      const actorUserId = resolveActorUserId(engine, context);
      return engine.restoreWorkspaceArchive(archiveId, actorUserId, {
        overwrite: args.overwrite !== false,
      });
    }

    case 'workforce_delete_workspace_archive': {
      if (sessionUser && !isSecurityAdmin && !isAdmin) {
        throw new Error('MCP_FORBIDDEN: Admin or Security Admin role required to delete workspace archives.');
      }
      const archiveId = String(args.archiveId);
      const actorUserId = resolveActorUserId(engine, context);
      const deleted = engine.deleteWorkspaceArchive(archiveId, actorUserId);
      return { deleted, archiveId };
    }

    case 'workforce_list_channels': {
      const uid = resolveActorUserId(engine, context, args.userId);
      return { channels: engine.store.listChannelsForUser(engine.orgId, uid) };
    }

    case 'workforce_create_channel': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'create channels');
      const createdByUserId = resolveActorUserId(engine, context, args.createdByUserId);
      const kind = (args.kind as 'group_multi_bot' | 'shared_bot' | 'direct') ?? 'group_multi_bot';
      const requestedMembers = Array.isArray(args.memberUserIds) ? (args.memberUserIds as string[]) : [];
      const memberUserIds =
        kind === 'direct' ? [createdByUserId] : [...new Set([createdByUserId, ...requestedMembers])];
      const botIds = Array.isArray(args.botIds) ? (args.botIds as string[]) : [];
      const channel = engine.createChannel({
        name: String(args.name),
        description: typeof args.description === 'string' ? args.description : undefined,
        kind,
        createdByUserId,
        memberUserIds,
        botIds,
        permissions:
          args.permissions && typeof args.permissions === 'object'
            ? (args.permissions as Partial<ChannelPermissions>)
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
            ? (args.permissions as Partial<ChannelPermissions>)
            : undefined,
      });
      return { channel };
    }

    case 'workforce_delete_channel': {
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return { removed: engine.deleteChannel(String(args.channelId), actorUserId) };
    }

    case 'workforce_send_message': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'send messages to coworkers');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const res = await engine.sendMessage({
        channelId: String(args.channelId),
        actorUserId,
        content: String(args.content),
        initiatorKind: 'person',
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
      const before = typeof args.before === 'string' && args.before.trim() ? args.before.trim() : undefined;
      return { messages: engine.store.listMessages(channelId, limit, before) };
    }

    case 'workforce_list_channel_events': {
      const channelId = String(args.channelId);
      const ch = engine.store.getChannel(channelId, engine.orgId);
      if (!ch) throw new Error(`CHANNEL_NOT_FOUND: ${channelId}`);
      if (sessionUser && !ch.memberUserIds.includes(sessionUser.id) && !isAdmin) {
        throw new Error('CHANNEL_ACCESS_DENIED: You are not a member of this channel.');
      }
      const events = engine.store.listRunEvents(engine.orgId, {
        channelId,
        runId: typeof args.runId === 'string' && args.runId.trim() ? args.runId.trim() : undefined,
        afterSeq: typeof args.afterSeq === 'number' ? args.afterSeq : undefined,
        limit: typeof args.limit === 'number' ? args.limit : 500,
      });
      return { events };
    }

    case 'workforce_list_approvals': {
      const st = args.status === 'pending' || args.status === 'approved' || args.status === 'denied' ? args.status : undefined;
      const all = engine.store.listPendingApprovals(engine.orgId, st);
      if (sessionUser) {
        const visibleChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
        return {
          approvals: all
            .filter(
              (ap) =>
                isSecurityAdmin ||
                engine.canUserApprove(sessionUser, ap) ||
                ap.actorUserId === sessionUser.id ||
                visibleChIds.has(ap.channelId),
            )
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
        resumeRun: typeof args.resumeRun === 'boolean' ? args.resumeRun : undefined,
      });
    }

    case 'workforce_list_models':
      return { models: engine.modelRouter.listEndpoints() };

    case 'workforce_test_model': {
      await assertAdminMcp(engine, context, 'cp.admin.models');
      return engine.testModelEndpoint({
        provider: String(args.provider ?? 'openai-compat') as ModelProviderKind,
        model: String(args.model ?? ''),
        baseUrl: typeof args.baseUrl === 'string' ? args.baseUrl : undefined,
        apiKey: typeof args.apiKey === 'string' ? args.apiKey : undefined,
        sovereignVpcOnly: typeof args.sovereignVpcOnly === 'boolean' ? args.sovereignVpcOnly : undefined,
      });
    }

    case 'workforce_add_model': {
      await assertAdminMcp(engine, context, 'cp.admin.models');
      const endpoint = await engine.configureModelEndpointAsync({
        id: typeof args.id === 'string' ? args.id : undefined,
        label: typeof args.label === 'string' ? args.label : `${String(args.provider)} (${String(args.model)})`,
        provider: String(args.provider) as ModelProviderKind,
        model: String(args.model),
        baseUrl: typeof args.baseUrl === 'string' ? args.baseUrl : undefined,
        apiKey: typeof args.apiKey === 'string' ? args.apiKey : undefined,
        sovereignVpcOnly: typeof args.sovereignVpcOnly === 'boolean' ? args.sovereignVpcOnly : undefined,
        costPer1kInputUsd: typeof args.costPer1kInputUsd === 'number' ? args.costPer1kInputUsd : undefined,
        costPer1kOutputUsd: typeof args.costPer1kOutputUsd === 'number' ? args.costPer1kOutputUsd : undefined,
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
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const bots = engine.store
        .listBots(engine.orgId)
        .filter((b) => !sessionUser || isAdmin || engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []));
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
      assertWriteWorkspaceMcp(engine, sessionUser, 'connect apps');
      const uid = resolveActorUserId(engine, context, args.userId);
      const cid = String(args.connectorId);
      engine.connectors.connectUserOAuth(uid, cid);
      if (args.grantAllBots !== false) {
        for (const b of engine.store.listBots(engine.orgId)) {
          if (isAdmin || b.ownerUserId === uid) {
            try {
              engine.connectors.grantConnectorToBot(b.id, cid, { enableIfDisabled: isAdmin });
            } catch {
              // skip disabled org connectors for non-admins
            }
          }
        }
      }
      engine.persistConnectorsState();
      return { connected: true, userId: uid, connectorId: cid };
    }

    case 'workforce_disconnect_app': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'disconnect apps');
      const uid = resolveActorUserId(engine, context, args.userId);
      engine.connectors.disconnectUserOAuth(uid, String(args.connectorId));
      engine.persistConnectorsState();
      return { disconnected: true, userId: uid, connectorId: String(args.connectorId) };
    }

    case 'workforce_grant_connector': {
      const botId = String(args.botId);
      const connectorId = String(args.connectorId);
      const bot = engine.store.getBot(botId, engine.orgId);
      if (!bot) throw new Error(`BOT_NOT_FOUND: ${botId}`);
      if (sessionUser) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.connector_grant',
          isResourceOwner: bot.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) throw new Error('CONNECTOR_GRANT_DENIED: Only the bot owner or an admin may change grants.');
      }
      const granted = Boolean(args.granted);
      const allowedTools = Array.isArray(args.allowedTools) ? (args.allowedTools as string[]) : undefined;
      if (granted) engine.connectors.grantConnectorToBot(botId, connectorId, { enableIfDisabled: isAdmin, allowedTools });
      else engine.connectors.revokeConnectorFromBot(botId, connectorId);
      engine.persistConnectorsState();
      return { botId, connectorId, granted };
    }

    case 'workforce_list_connector_access_requests': {
      const all = engine.connectors.listAccessRequests(engine.orgId);
      return {
        requests: !sessionUser || isAdmin ? all : all.filter((r) => r.userId === sessionUser.id),
      };
    }

    case 'workforce_request_connector_access': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'submit connector access requests');
      const uid = resolveActorUserId(engine, context);
      const botId = String(args.botId);
      if (sessionUser && !isAdmin) {
        const b = engine.store.getBot(botId, engine.orgId);
        if (!b || !engine.store.canUserAccessBot(sessionUser, b)) {
          throw new Error(`BOT_ACCESS_DENIED: You do not have access to coworker "${botId}".`);
        }
      }
      const request = engine.connectors.fileAccessRequest(
        engine.orgId,
        uid,
        botId,
        String(args.connectorId),
        typeof args.reason === 'string' && args.reason.trim() ? args.reason.trim() : 'Workspace operational need',
      );
      engine.persistConnectorsState();
      return { request };
    }

    case 'workforce_approve_connector_access_request': {
      await assertAdminMcp(engine, context, 'cp.admin.connectors_approve');
      const request = engine.connectors.approveAccessRequest(String(args.requestId));
      engine.persistConnectorsState();
      return { request };
    }

    case 'workforce_deny_connector_access_request': {
      await assertAdminMcp(engine, context, 'cp.admin.connectors_approve');
      const request = engine.connectors.denyAccessRequest(String(args.requestId));
      engine.persistConnectorsState();
      return { request };
    }

    case 'workforce_discover_mcp_tools': {
      await assertAdminMcp(engine, context, 'cp.admin.connectors_mcp');
      const tools = await discoverCustomMcpTools(
        String(args.url),
        typeof args.apiKey === 'string' && args.apiKey.trim() ? args.apiKey.trim() : undefined,
      );
      return { tools };
    }

    case 'workforce_register_mcp_server': {
      await assertAdminMcp(engine, context, 'cp.admin.connectors_mcp');
      const id = String(args.id).trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-');
      const connector = engine.connectors.registerCustomMcpServer({
        id,
        name: String(args.name),
        url: String(args.url),
        tools: Array.isArray(args.tools)
          ? (args.tools as Array<{ name: string; description: string; effect: 'read' | 'write' }>)
          : [],
      });
      if (typeof args.apiKey === 'string' && args.apiKey.trim()) {
        const secName = `MCP_KEY_${id.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}`;
        await engine.setVaultSecretAsync({
          name: secName,
          plaintext: args.apiKey.trim(),
          allowTargets: [connector.id],
        });
      }
      if (args.grantAllBots !== false) {
        for (const b of engine.store.listBots(engine.orgId)) {
          engine.connectors.grantConnectorToBot(b.id, connector.id, { enableIfDisabled: true });
        }
      }
      engine.persistConnectorsState();
      return { connector };
    }

    case 'workforce_list_routines': {
      const all = engine.routines.listRoutines();
      const sanitize = (list: typeof all) =>
        list.map(({ webhookSecret, ...rest }) => ({ ...rest, hasWebhookSecret: Boolean(webhookSecret) }));
      if (!sessionUser || isAdmin) return { routines: sanitize(all) };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      return {
        routines: sanitize(
          all.filter(
            (r) =>
              r.ownerUserId === sessionUser.id ||
              (myChIds.has(r.channelId) && visibleBotIds.has(r.botId)),
          ),
        ),
      };
    }

    case 'workforce_create_routine': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'create scheduled automations');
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
      const triggerKind =
        args.triggerKind === 'cron' || args.triggerKind === 'webhook'
          ? args.triggerKind
          : typeof args.cronExpression === 'string' && args.cronExpression.trim()
            ? 'cron'
            : 'interval';
      const intervalMs = Math.max(60_000, Math.round((Number(args.intervalMinutes) || 60) * 60_000));
      const routine = engine.routines.registerRoutine({
        name: String(args.name),
        botId,
        channelId,
        ownerUserId,
        triggerKind,
        intervalMs,
        cronExpression: typeof args.cronExpression === 'string' ? args.cronExpression.trim() : undefined,
        timezone: typeof args.timezone === 'string' ? args.timezone.trim() : undefined,
        webhookSecret: typeof args.webhookSecret === 'string' ? args.webhookSecret.trim() : undefined,
        prompt: String(args.prompt),
        maxDailyUsd: Number(args.maxDailyUsd) || 2.0,
      });
      return { routine };
    }

    case 'workforce_update_routine': {
      const rid = String(args.routineId);
      const r = engine.routines.getRoutine(rid);
      if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${rid}`);
      if (sessionUser) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: r.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) throw new Error('ROUTINE_UPDATE_DENIED: Only the routine owner or an admin may update this routine.');
      }
      const routine = engine.routines.updateRoutine(rid, {
        name: typeof args.name === 'string' ? args.name : undefined,
        prompt: typeof args.prompt === 'string' ? args.prompt : undefined,
        triggerKind:
          args.triggerKind === 'interval' || args.triggerKind === 'cron' || args.triggerKind === 'webhook'
            ? args.triggerKind
            : undefined,
        intervalMs:
          typeof args.intervalMinutes === 'number' ? Math.max(60_000, Math.round(args.intervalMinutes * 60_000)) : undefined,
        cronExpression: typeof args.cronExpression === 'string' ? args.cronExpression.trim() : undefined,
        timezone: typeof args.timezone === 'string' ? args.timezone.trim() : undefined,
        maxDailyUsd: typeof args.maxDailyUsd === 'number' ? args.maxDailyUsd : undefined,
        enabled: typeof args.enabled === 'boolean' ? args.enabled : undefined,
      });
      const { webhookSecret: _secret, ...safeRoutine } = routine;
      return { routine: safeRoutine };
    }

    case 'workforce_delete_routine': {
      const rid = String(args.routineId);
      const r = engine.routines.getRoutine(rid);
      if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${rid}`);
      if (sessionUser) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: r.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) throw new Error('ROUTINE_DELETE_DENIED: Only the routine owner or an admin may delete this routine.');
      }
      return { removed: engine.routines.deleteRoutine(rid), routineId: rid };
    }

    case 'workforce_run_routine': {
      const rid = String(args.routineId);
      const r = engine.routines.getRoutine(rid);
      if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${rid}`);
      if (sessionUser) {
        const authz = await engine.kernel.authorizeControlPlaneAction({
          actor: sessionUser,
          resourceId: 'cp.owner.routine_manage',
          isResourceOwner: r.ownerUserId === sessionUser.id,
        });
        if (!authz.allowed) throw new Error('ROUTINE_RUN_DENIED: Only the routine owner or an admin may run this routine.');
      }
      return engine.routines.fireRoutine(rid, typeof args.webhookPayload === 'string' ? args.webhookPayload : undefined);
    }

    case 'workforce_toggle_routine': {
      const rid = String(args.routineId);
      const r = engine.routines.getRoutine(rid);
      if (!r) throw new Error(`ROUTINE_NOT_FOUND: ${rid}`);
      if (sessionUser) {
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

    case 'workforce_handoff': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'initiate coworker handoffs');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      const channelId = String(args.channelId);
      const fromBotId = String(args.fromBotId);
      const targetBotId = String(args.targetBotId);
      const ch = engine.store.getChannel(channelId, engine.orgId);
      if (!ch) {
        throw new Error(`CHANNEL_NOT_FOUND: ${channelId}`);
      }
      if (sessionUser && !isAdmin) {
        if (!ch.memberUserIds.includes(sessionUser.id)) {
          throw new Error('CHANNEL_ACCESS_DENIED: You do not have access to this channel.');
        }
        const fromBot = engine.store.getBot(fromBotId, engine.orgId);
        const targetBot = engine.store.getBot(targetBotId, engine.orgId);
        if (!fromBot || !engine.store.canUserAccessBot(sessionUser, fromBot)) {
          throw new Error(`BOT_ACCESS_DENIED: You do not have access to coworker "${fromBotId}".`);
        }
        if (!targetBot || !engine.store.canUserAccessBot(sessionUser, targetBot)) {
          throw new Error(`BOT_ACCESS_DENIED: You do not have access to coworker "${targetBotId}".`);
        }
        if (!ch.botIds.includes(fromBotId) || !ch.botIds.includes(targetBotId)) {
          throw new Error('CHANNEL_BOT_NOT_MEMBER: Both source and target coworkers must belong to this channel.');
        }
      }
      const liveGuardrail = Boolean(engine.store.getChannelGuardrail(channelId, engine.orgId)?.armed);
      return executeTypedBotHandoff(engine, {
        channelId,
        fromBotId,
        targetBotId,
        actorUserId,
        objective: String(args.objective),
        constraints: Array.isArray(args.constraints) ? args.constraints.map(String) : [],
        expectedOutput: typeof args.expectedOutput === 'string' ? args.expectedOutput : 'Summary',
        externalInputGuardrail: liveGuardrail,
      });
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
          if (m.scope === 'channel') return isSecurityAdmin || Boolean(m.channelId && myChIds.has(m.channelId));
          return isSecurityAdmin || visibleBotIds.has(m.botId);
        }),
      };
    }

    case 'workforce_propose_memory': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'propose saved knowledge');
      const actorUserId = resolveActorUserId(engine, context);
      const botId = String(args.botId);
      const scope = (args.scope === 'channel' || args.scope === 'org' ? args.scope : 'personal') as MemoryScope;
      const channelId = typeof args.channelId === 'string' && args.channelId.trim() ? args.channelId.trim() : undefined;
      if (sessionUser) {
        const bot = engine.store.getBot(botId, engine.orgId);
        if (!bot || !engine.store.canUserAccessBot(sessionUser, bot)) {
          throw new Error(`BOT_ACCESS_DENIED: Cannot propose memory for inaccessible coworker "${botId}".`);
        }
        if (scope === 'channel') {
          const ch = channelId ? engine.store.getChannel(channelId, engine.orgId) : undefined;
          if (!ch || !ch.memberUserIds.includes(sessionUser.id)) {
            throw new Error('CHANNEL_ACCESS_DENIED: Cannot propose channel memory for inaccessible channel.');
          }
        }
      }
      const memory = engine.proposeMemory({
        scope,
        botId,
        ownerUserId: scope === 'personal' ? actorUserId : undefined,
        channelId: scope === 'channel' ? channelId : undefined,
        content: String(args.content),
        provenanceSource: typeof args.provenanceSource === 'string' ? args.provenanceSource : `mcp:${actorUserId}`,
        ttlHours: typeof args.ttlHours === 'number' ? args.ttlHours : undefined,
      });
      return { memory };
    }

    case 'workforce_review_memory': {
      const actorUserId = sessionUser ? sessionUser.id : undefined;
      return {
        memory: engine.reviewMemory(String(args.memoryId), args.status as 'approved' | 'paused' | 'expired', actorUserId),
      };
    }

    case 'workforce_delete_memory': {
      const actorUserId = resolveActorUserId(engine, context);
      const memId = String(args.memoryId);
      const deleted = engine.deleteMemory(memId, actorUserId);
      if (!deleted) throw new Error(`MEMORY_NOT_FOUND: ${memId}`);
      return { deleted: true, memoryId: memId };
    }

    case 'workforce_policy_matrix': {
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const bots = engine.store
        .listBots(engine.orgId)
        .filter((b) => !sessionUser || canReadOrgAudit || engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []));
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
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      return { events: all.filter((ev) => canUserSeeAuditEvent(engine, sessionUser, ev, visibleBotIds, myChIds)) };
    }

    case 'workforce_query_audit': {
      const limit = Math.max(1, Math.min(200, typeof args.limit === 'number' ? args.limit : 50));
      const filters = {
        actorId: typeof args.actorId === 'string' && args.actorId ? args.actorId : undefined,
        botId: typeof args.botId === 'string' && args.botId ? args.botId : undefined,
        channelId: typeof args.channelId === 'string' && args.channelId ? args.channelId : undefined,
        capability: typeof args.capability === 'string' && args.capability ? args.capability : undefined,
        decision: typeof args.decision === 'string' && args.decision ? args.decision : undefined,
        initiatorKind: typeof args.initiatorKind === 'string' && args.initiatorKind ? args.initiatorKind : undefined,
        guardrailOnly: Boolean(args.guardrailOnly),
        q: typeof args.q === 'string' && args.q ? args.q : undefined,
        from: typeof args.from === 'string' && args.from ? args.from : undefined,
        to: typeof args.to === 'string' && args.to ? args.to : undefined,
        beforeSeq: typeof args.beforeSeq === 'number' ? args.beforeSeq : undefined,
        afterSeq: typeof args.afterSeq === 'number' ? args.afterSeq : undefined,
      };
      if (!sessionUser || canReadOrgAudit) {
        return engine.store.queryAuditEvents(engine.orgId, { ...filters, limit });
      }
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      const visibleChannelIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      const collected: AuditEvent[] = [];
      let cursor = filters.beforeSeq;
      let hasMoreDb = true;
      for (let pass = 0; pass < 10 && collected.length <= limit && hasMoreDb; pass++) {
        const page = engine.store.queryAuditEvents(engine.orgId, { ...filters, beforeSeq: cursor, limit: 150 });
        for (const ev of page.events) {
          if (canUserSeeAuditEvent(engine, sessionUser, ev, visibleBotIds, visibleChannelIds)) {
            collected.push(ev);
            if (collected.length > limit) break;
          }
        }
        hasMoreDb = page.hasMore;
        cursor = page.nextBeforeSeq;
      }
      const events = collected.slice(0, limit);
      return {
        events,
        hasMore: collected.length > limit || hasMoreDb,
        nextBeforeSeq: events.length > 0 ? events[events.length - 1]!.seq : cursor,
      };
    }

    case 'workforce_verify_audit_chain': {
      await assertAdminMcp(engine, context, 'cp.audit.read');
      return engine.store.verifyAuditChain(engine.orgId);
    }

    case 'workforce_export_audit_csv': {
      await assertAdminMcp(engine, context, 'cp.audit.export');
      const events: AuditEvent[] = [];
      engine.store.streamAuditEvents(
        engine.orgId,
        {
          from: typeof args.from === 'string' ? args.from : undefined,
          to: typeof args.to === 'string' ? args.to : undefined,
          decision: typeof args.decision === 'string' ? args.decision : undefined,
          capability: typeof args.capability === 'string' ? args.capability : undefined,
          limit: typeof args.limit === 'number' ? args.limit : undefined,
          order: 'asc',
        },
        (batch) => events.push(...batch),
      );
      return { csv: exportAuditCsv(events), count: events.length };
    }

    case 'workforce_export_audit': {
      await assertAdminMcp(engine, context, 'cp.audit.export');
      const format =
        args.format === 'ocsf' || args.format === 'cef' || args.format === 'json' ? args.format : 'csv';
      const events: AuditEvent[] = [];
      engine.store.streamAuditEvents(
        engine.orgId,
        {
          from: typeof args.from === 'string' ? args.from : undefined,
          to: typeof args.to === 'string' ? args.to : undefined,
          decision: typeof args.decision === 'string' ? args.decision : undefined,
          capability: typeof args.capability === 'string' ? args.capability : undefined,
          actorId: typeof args.actorId === 'string' ? args.actorId : undefined,
          botId: typeof args.botId === 'string' ? args.botId : undefined,
          limit: typeof args.limit === 'number' ? args.limit : undefined,
          order: 'asc',
        },
        (batch) => events.push(...batch),
      );
      const data =
        format === 'csv'
          ? exportAuditCsv(events)
          : format === 'ocsf'
            ? exportAuditOcsfNdjson(events)
            : format === 'cef'
              ? exportAuditCef(events)
              : JSON.stringify(
                  {
                    orgId: engine.orgId,
                    exportedAt: new Date().toISOString(),
                    auditChain: engine.store.getAuditChainSummary(engine.orgId),
                    events,
                  },
                  null,
                  2,
                );
      return { format, count: events.length, data };
    }

    case 'workforce_archive_audit_s3': {
      await assertAdminMcp(engine, context, 'cp.audit.export');
      const actorId = resolveActorUserId(engine, context);
      const limit = typeof args.limit === 'number' && Number.isFinite(args.limit) ? args.limit : 5000;
      const archived = await engine.archiveAuditToS3(actorId, limit);
      return { archived };
    }

    case 'workforce_list_checkpoints': {
      const limit = typeof args.limit === 'number' ? args.limit : 40;
      const all = engine.store.listCheckpointsSummary(engine.orgId, limit);
      if (!sessionUser || isSecurityAdmin) return { checkpoints: all };
      const myChIds = new Set(engine.store.listChannelsForUser(engine.orgId, sessionUser.id).map((c) => c.id));
      const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
      const visibleBotIds = new Set(
        engine.store
          .listBots(engine.orgId)
          .filter((b) => engine.store.canUserAccessBot(sessionUser, b, sharesByBot.get(b.id) ?? []))
          .map((b) => b.id),
      );
      return {
        checkpoints: all.filter(
          (cp) => visibleBotIds.has(cp.botId) && isScopeVisibleToUser(cp.scopeKey, sessionUser.id, myChIds),
        ),
      };
    }

    case 'workforce_revert_checkpoint': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'revert checkpoints');
      const actorUserId = resolveActorUserId(engine, context, args.actorUserId);
      return engine.revertCheckpoint(String(args.checkpointId), actorUserId);
    }

    case 'workforce_reverse_receipt': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'reverse receipts');
      const actorUserId = resolveActorUserId(engine, context);
      const receiptId = String(args.receiptId);
      const result = await engine.reverseReceipt(receiptId, actorUserId);
      return { reversed: true, receiptId, result };
    }

    case 'workforce_list_computers': {
      const all = engine.supervisor.listSnapshots(engine.orgId);
      if (!sessionUser || isSecurityAdmin) return { computers: all };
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
            isScopeVisibleToUser(c.scopeKey, sessionUser.id, myChIds),
        ),
      };
    }

    case 'workforce_take_computer_control': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'take control of a coworker computer');
      const uid = resolveActorUserId(engine, context, args.userId);
      return { computer: engine.takeComputerControl(String(args.botId), String(args.scopeKey), uid) };
    }

    case 'workforce_release_computer_control': {
      assertWriteWorkspaceMcp(engine, sessionUser, 'release control of a coworker computer');
      const uid = resolveActorUserId(engine, context, args.userId);
      return { computer: engine.releaseComputerControl(String(args.botId), String(args.scopeKey), uid) };
    }

    case 'workforce_list_bridges': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      return { bridges: engine.bridges.listSnapshots() };
    }

    case 'workforce_configure_bridge': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      const rawProv = String(args.provider ?? 'slack');
      const provider =
        rawProv === 'teams' || rawProv === 'email' || rawProv === 'telegram' || rawProv === 'whatsapp'
          ? rawProv
          : 'slack';
      const bridge = engine.bridges.configureBridge({
        id: typeof args.id === 'string' ? args.id : undefined,
        provider,
        name: typeof args.name === 'string' ? args.name : undefined,
        botId: String(args.botId),
        targetChannelId: typeof args.targetChannelId === 'string' ? args.targetChannelId : undefined,
        mode:
          typeof args.mode === 'string'
            ? (args.mode as 'socket_mode' | 'events_api' | 'bot_framework' | 'webhook' | 'smtp_imap')
            : undefined,
        enabled: args.enabled !== false,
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
        targetChannelId: typeof args.targetChannelId === 'string' ? args.targetChannelId : undefined,
        externalSenderPolicy:
          args.externalSenderPolicy === 'guardrail_p50' || args.externalSenderPolicy === 'deny'
            ? args.externalSenderPolicy
            : undefined,
        externalChannelAllowlist: Array.isArray(args.externalChannelAllowlist)
          ? (args.externalChannelAllowlist as string[])
          : undefined,
      });
      return { bridge };
    }

    case 'workforce_remove_bridge': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      return { removed: engine.bridges.deleteBridge(String(args.bridgeId)) };
    }

    case 'workforce_test_bridge': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      return engine.bridges.testBridge(String(args.bridgeId));
    }

    case 'workforce_get_bridge_manifest': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      const provider = args.provider === 'teams' ? 'teams' : 'slack';
      const bridgeId = typeof args.bridgeId === 'string' ? args.bridgeId : undefined;
      const botId = typeof args.botId === 'string' ? args.botId : undefined;
      const snap = bridgeId ? engine.bridges.listSnapshots().find((b) => b.id === bridgeId) : undefined;
      const targetBot = botId
        ? engine.store.getBot(botId, engine.orgId)
        : snap
          ? engine.store.getBot(snap.botId, engine.orgId)
          : undefined;
      const appName = (typeof args.appName === 'string' && args.appName) || snap?.name || targetBot?.name || 'Grantbound Coworker';
      const publicUrl = process.env.GRANTBOUND_PUBLIC_URL || context?.publicOrigin || 'http://127.0.0.1:4110';
      if (provider === 'slack') {
        const manifest = generateSlackManifestYaml({
          appName,
          publicUrl,
          webhookPath: snap?.webhookPath,
          interactivePath: snap?.interactivePath,
          mode: snap?.mode ?? (args.mode === 'events_api' ? 'events_api' : 'socket_mode'),
        });
        return { provider: 'slack', format: 'yaml', manifest };
      }
      const manifest = generateTeamsManifestJson({
        appName,
        appId: snap?.appId || (typeof args.appId === 'string' ? args.appId : undefined),
        publicUrl,
        webhookPath: snap?.webhookPath,
      });
      return { provider: 'teams', format: 'json', manifest };
    }

    case 'workforce_list_bridge_channels': {
      await assertAdminMcp(engine, context, 'cp.admin.bridges');
      const channels = await engine.bridges.listSlackChannels(String(args.bridgeId));
      return { channels };
    }

    case 'workforce_list_idp_providers': {
      const providers = engine.identity.listProviders(engine.orgId);
      if (isSecurityAdmin || isAdmin) return { providers };
      return {
        providers: providers.map((p) => ({
          id: p.id,
          name: p.name,
          protocol: p.protocol,
          emailDomains: p.emailDomains,
        })),
      };
    }

    case 'workforce_register_idp_provider': {
      await assertAdminMcp(engine, context, 'cp.admin.idp');
      const domains = Array.isArray(args.emailDomains)
        ? (args.emailDomains as string[]).map((s) => s.trim()).filter(Boolean)
        : [];
      const nameStr = String(args.name ?? '').trim();
      const issuerUrl = String(args.issuerUrl ?? '').trim();
      if (!nameStr || !issuerUrl || domains.length === 0) {
        throw new Error('VALIDATION_ERROR: name, issuerUrl, and emailDomains are required.');
      }
      const id =
        typeof args.id === 'string' && args.id.trim()
          ? args.id.trim()
          : `idp_${nameStr.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`;
      const provider = engine.identity.registerProvider({
        id,
        orgId: engine.orgId,
        name: nameStr,
        protocol: args.protocol === 'saml2' ? 'saml2' : 'oidc',
        emailDomains: domains,
        issuerUrl,
        clientId: typeof args.clientId === 'string' ? args.clientId.trim() : undefined,
        clientSecretOrCert: typeof args.clientSecretOrCert === 'string' ? args.clientSecretOrCert.trim() : undefined,
        idpCertificatePem: typeof args.idpCertificatePem === 'string' ? args.idpCertificatePem.trim() : undefined,
        samlAudience: typeof args.samlAudience === 'string' ? args.samlAudience.trim() : undefined,
        samlAcsUrl: typeof args.samlAcsUrl === 'string' ? args.samlAcsUrl.trim() : undefined,
        authorize: idpAuthorizeHook,
      });
      engine.persistIdentityState();
      const { encryptedSecret: _redactedSecret, ...safeProvider } = provider;
      return { provider: safeProvider };
    }

    case 'workforce_update_idp_provider': {
      await assertAdminMcp(engine, context, 'cp.admin.idp');
      const providerId = String(args.providerId);
      const domains = Array.isArray(args.emailDomains)
        ? (args.emailDomains as string[]).map((s) => s.trim()).filter(Boolean)
        : undefined;
      const provider = engine.identity.updateProvider(providerId, {
        orgId: engine.orgId,
        name: typeof args.name === 'string' ? args.name.trim() : undefined,
        emailDomains: domains,
        issuerUrl: typeof args.issuerUrl === 'string' ? args.issuerUrl.trim() : undefined,
        clientId: typeof args.clientId === 'string' ? args.clientId.trim() : undefined,
        clientSecretOrCert: typeof args.clientSecretOrCert === 'string' ? args.clientSecretOrCert.trim() : undefined,
        idpCertificatePem: typeof args.idpCertificatePem === 'string' ? args.idpCertificatePem.trim() : undefined,
        samlAudience: typeof args.samlAudience === 'string' ? args.samlAudience.trim() : undefined,
        samlAcsUrl: typeof args.samlAcsUrl === 'string' ? args.samlAcsUrl.trim() : undefined,
        authorize: idpAuthorizeHook,
      });
      engine.persistIdentityState();
      const { encryptedSecret: _redactedSecret, ...safeProvider } = provider;
      return { provider: safeProvider };
    }

    case 'workforce_delete_idp_provider': {
      await assertAdminMcp(engine, context, 'cp.admin.idp');
      const providerId = String(args.providerId);
      const deleted = engine.identity.deleteProvider(providerId, {
        orgId: engine.orgId,
        authorize: idpAuthorizeHook,
      });
      engine.persistIdentityState();
      if (!deleted) throw new Error(`IDP_NOT_FOUND: ${providerId}`);
      return { deleted: true, providerId };
    }

    case 'workforce_export_backup': {
      await assertAdminMcp(engine, context, 'cp.admin.backup');
      const passphrase = String(args.passphrase ?? '').trim();
      if (passphrase.length < 8) {
        throw new Error('VALIDATION_ERROR: Provide a backup passphrase of at least 8 characters.');
      }
      const backup = await engine.createEncryptedBackupAsync(passphrase);
      engine.store.appendAuditEvent({
        orgId: engine.orgId,
        actorId: sessionUser?.id ?? 'mcp_admin',
        initiatorKind: 'person',
        credentialKind: 'local_session',
        guardrailTriggered: false,
        capability: 'backup.export',
        decision: 'allowed',
        summary: `${sessionUser?.displayName ?? 'MCP Admin'} exported an encrypted workspace backup`,
      });
      return { backup };
    }

    case 'workforce_restore_backup': {
      await assertAdminMcp(engine, context, 'cp.admin.backup');
      const passphrase = String(args.passphrase ?? '').trim();
      const envelope = args.backup as Parameters<WorkforceEngine['restoreEncryptedBackupAsync']>[0] | undefined;
      if (!envelope || !passphrase) {
        throw new Error('VALIDATION_ERROR: backup envelope and passphrase are required.');
      }
      const restored = await engine.restoreEncryptedBackupAsync(envelope, passphrase);
      engine.store.appendAuditEvent({
        orgId: engine.orgId,
        actorId: sessionUser?.id ?? 'mcp_admin',
        initiatorKind: 'person',
        credentialKind: 'local_session',
        guardrailTriggered: false,
        capability: 'backup.restore',
        decision: 'allowed',
        summary: `${sessionUser?.displayName ?? 'MCP Admin'} restored encrypted backup (${restored.restoredBots} coworkers, ${restored.restoredChannels} channels)`,
      });
      return { restored: true, ...restored };
    }

    case 'workforce_list_vault_secrets': {
      if (sessionUser && !isSecurityAdmin) {
        throw new Error('MCP_FORBIDDEN: Security Admin or Admin role required to list encrypted vault secrets.');
      }
      return { secrets: engine.vault.listMetadata(engine.orgId) };
    }

    case 'workforce_set_vault_secret': {
      if (sessionUser && !isSecurityAdmin) {
        throw new Error('MCP_FORBIDDEN: Security Admin or Admin role required to store vault secrets.');
      }
      const secName = String(args.name ?? '').trim();
      const secVal = String(args.value ?? '');
      const targets = Array.isArray(args.allowTargets)
        ? (args.allowTargets as string[]).map((s) => s.trim()).filter(Boolean)
        : [];
      if (!secName || !secVal || targets.length === 0) {
        throw new Error('VALIDATION_ERROR: name, value, and non-empty allowTargets are required.');
      }
      await engine.setVaultSecretAsync({ name: secName, plaintext: secVal, allowTargets: targets });
      const rec = engine.vault.getSecretRecord(engine.orgId, secName);
      const meta = rec
        ? { name: rec.name, orgId: rec.orgId, allowTargets: rec.allowTargets, createdAt: rec.createdAt }
        : { name: secName, orgId: engine.orgId, allowTargets: targets, createdAt: new Date().toISOString() };
      return { secret: meta };
    }

    default:
      throw new Error(`UNKNOWN_MCP_TOOL: ${name}`);
  }
}

const ADMIN_ONLY_MCP_TOOLS = new Set([
  'workforce_add_user',
  'workforce_offboard_user',
  'workforce_delete_group',
  'workforce_provision_setup_architect',
  'workforce_approve_connector_access_request',
  'workforce_deny_connector_access_request',
  'workforce_discover_mcp_tools',
  'workforce_register_mcp_server',
  'workforce_test_model',
  'workforce_add_model',
  'workforce_set_default_model',
  'workforce_remove_model',
  'workforce_detect_local_models',
  'workforce_list_bridges',
  'workforce_configure_bridge',
  'workforce_update_bridge',
  'workforce_remove_bridge',
  'workforce_test_bridge',
  'workforce_get_bridge_manifest',
  'workforce_list_bridge_channels',
  'workforce_register_idp_provider',
  'workforce_update_idp_provider',
  'workforce_delete_idp_provider',
  'workforce_export_backup',
  'workforce_restore_backup',
]);

const SECURITY_ADMIN_MCP_TOOLS = new Set([
  'workforce_pause_all_bots',
  'workforce_resume_all_bots',
  'workforce_list_vault_secrets',
  'workforce_set_vault_secret',
  'workforce_update_workspace_retention',
  'workforce_run_workspace_cleanup',
  'workforce_delete_workspace_archive',
]);

const AUDIT_MCP_TOOLS = new Set([
  'workforce_verify_audit_chain',
  'workforce_export_audit_csv',
  'workforce_export_audit',
  'workforce_archive_audit_s3',
]);

const GROUP_MANAGE_MCP_TOOLS = new Set([
  'workforce_create_group',
  'workforce_update_group',
]);

const WRITE_WORKSPACE_MCP_TOOLS = new Set([
  'workforce_create_bot',
  'workforce_update_bot',
  'workforce_delete_bot',
  'workforce_pause_bot',
  'workforce_resume_bot',
  'workforce_share_bot',
  'workforce_revoke_bot_share',
  'workforce_import_bot_yaml',
  'workforce_upload_workspace_file',
  'workforce_archive_workspace',
  'workforce_restore_workspace_archive',
  'workforce_create_channel',
  'workforce_update_channel',
  'workforce_delete_channel',
  'workforce_send_message',
  'workforce_resolve_approval',
  'workforce_connect_app',
  'workforce_disconnect_app',
  'workforce_grant_connector',
  'workforce_request_connector_access',
  'workforce_create_routine',
  'workforce_update_routine',
  'workforce_delete_routine',
  'workforce_run_routine',
  'workforce_toggle_routine',
  'workforce_handoff',
  'workforce_propose_memory',
  'workforce_review_memory',
  'workforce_delete_memory',
  'workforce_revert_checkpoint',
  'workforce_reverse_receipt',
  'workforce_take_computer_control',
  'workforce_release_computer_control',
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
            serverInfo: { name: 'grantbound-workforce-mcp', version: '0.2.0' },
          },
        };
      case 'notifications/initialized':
        return null;
      case 'ping':
        return { jsonrpc: '2.0', id, result: {} };
      case 'tools/list': {
        const caller = context?.actorUser;
        const allowUnscopedStdio = Boolean(context?.allowStdioOperator || context?.localCli) && !caller;
        const callerIsAdmin = allowUnscopedStdio || Boolean(caller && engine.kernel.isOrgAdmin(caller));
        const callerIsSecAdmin = allowUnscopedStdio || Boolean(caller && engine.kernel.isSecurityAdmin(caller));
        const callerCanAudit = allowUnscopedStdio || Boolean(caller && engine.kernel.canReadOrgAudit(caller));
        const callerCanManageGroups = allowUnscopedStdio || Boolean(caller && engine.kernel.canManageGroups(caller));
        const callerCanWrite = allowUnscopedStdio || Boolean(caller && engine.kernel.canWriteWorkspace(caller));
        const tools = WORKFORCE_MCP_TOOLS.filter((t) => {
          if (ADMIN_ONLY_MCP_TOOLS.has(t.name) && !callerIsAdmin) return false;
          if (SECURITY_ADMIN_MCP_TOOLS.has(t.name) && !callerIsSecAdmin) return false;
          if (AUDIT_MCP_TOOLS.has(t.name) && !callerCanAudit) return false;
          if (GROUP_MANAGE_MCP_TOOLS.has(t.name) && !callerCanManageGroups) return false;
          if (WRITE_WORKSPACE_MCP_TOOLS.has(t.name) && !callerCanWrite) return false;
          return true;
        });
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
