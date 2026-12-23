import type {
  WorkforceAdminHandlers,
  WorkforceAdminHighRiskAction,
  WorkforceAdminReadAction,
  WorkforceAdminRoutineAction,
} from './kernel.js';
import type { WorkforceEngine } from './runtime.js';
import type { BotProfile, Channel, ChannelPermissions, WorkforceRole, WorkforceUser } from './types.js';

const VALID_ROLES = new Set<WorkforceRole>([
  'owner',
  'admin',
  'security_admin',
  'auditor',
  'team_admin',
  'member',
  'viewer',
]);

const ROUTINE_USER_ROLES = new Set<WorkforceRole>(['member', 'viewer']);
const PRIVILEGED_USER_ROLES = new Set<WorkforceRole>(['owner', 'admin', 'security_admin', 'auditor', 'team_admin']);

function asString(v: unknown): string {
  return typeof v === 'string' ? v.trim() : '';
}

function asStringArray(v: unknown): string[] | undefined {
  if (!Array.isArray(v)) return undefined;
  return v.map((x) => String(x).trim()).filter(Boolean);
}

function normalizeRoleList(input: unknown): WorkforceRole[] {
  const raw = Array.isArray(input)
    ? input.map((r) => String(r).trim().toLowerCase())
    : typeof input === 'string' && input.trim()
      ? [input.trim().toLowerCase()]
      : [];
  const valid = raw.filter((r): r is WorkforceRole => VALID_ROLES.has(r as WorkforceRole));
  if (valid.length === 0) return [];
  const out = new Set<WorkforceRole>(valid);
  if (out.has('owner')) {
    out.add('admin');
    out.add('member');
  } else if (out.has('admin') || out.has('security_admin') || out.has('team_admin')) {
    out.add('member');
  }
  return [...out];
}

function resolveUser(engine: WorkforceEngine, p: Record<string, unknown>): WorkforceUser | undefined {
  const id = asString(p.userId);
  if (id) {
    const byId = engine.store.getUser(id, engine.orgId);
    if (byId) return byId;
  }
  const email = asString(p.email).toLowerCase();
  if (email) {
    return engine.store.getUserByEmail(engine.orgId, email);
  }
  return undefined;
}

function resolveBot(engine: WorkforceEngine, p: Record<string, unknown>): BotProfile | undefined {
  const idOrSlug = asString(p.botId) || asString(p.botSlug) || asString(p.slug);
  if (!idOrSlug) return undefined;
  const byId = engine.store.getBot(idOrSlug, engine.orgId);
  if (byId) return byId;
  const lower = idOrSlug.toLowerCase().replace(/^@/, '');
  return engine.store.listBots(engine.orgId).find((b) => b.slug.toLowerCase() === lower || b.name.toLowerCase() === lower);
}

function resolveChannel(engine: WorkforceEngine, p: Record<string, unknown>): Channel | undefined {
  const idOrName = asString(p.channelId) || asString(p.channelName);
  if (!idOrName) return undefined;
  const byId = engine.store.getChannel(idOrName, engine.orgId);
  if (byId) return byId;
  const lower = idOrName.toLowerCase();
  return engine.store.listAllChannels(engine.orgId).find((c) => c.name.toLowerCase() === lower);
}

function resolveGroup(engine: WorkforceEngine, p: Record<string, unknown>) {
  const idOrSlug = asString(p.groupId) || asString(p.teamId) || asString(p.slug);
  if (!idOrSlug) return undefined;
  return engine.store.getGroup(idOrSlug, engine.orgId);
}

/**
 * Creates Grantbound-enforced control-plane handlers for coworkers granted the `workforce_manage` capability.
 *
 * Security Invariants:
 * 1. Every read and mutation checks the messaging user's (`actorUserId`) exact `@grantbound/core` role/ownership policy.
 * 2. Routine mutations (`workforce_admin_routine`) auto-run in clean interactive chats and escalate under Priority-50.
 * 3. High-risk mutations (`workforce_admin_high_risk`) ALWAYS require 1-click HMAC-bound human approval.
 * 4. Both mutation tiers are hard-denied at Priority 49 in unattended routines, webhooks, and bot-to-bot handoffs.
 */
export function createWorkforceAdminHandlers(engine: WorkforceEngine): WorkforceAdminHandlers {
  function requireActor(actorUserId: string): WorkforceUser {
    const actor = engine.store.getUser(actorUserId, engine.orgId);
    if (!actor || !actor.active) {
      throw new Error(`USER_UNAUTHORIZED: Active user "${actorUserId}" is required.`);
    }
    return actor;
  }

  function checkPermission(
    actor: WorkforceUser,
    resourceId: string,
    opts?: { isResourceOwner?: boolean; context?: Record<string, unknown> },
  ): { allowed: boolean; reason: string } {
    const res = engine.kernel.authorizeControlPlaneActionSync({
      actor,
      resourceId,
      isResourceOwner: opts?.isResourceOwner,
      context: opts?.context,
    });
    return { allowed: res.allowed, reason: res.reasonCode };
  }

  function canActorPerform(input: {
    actorUserId: string;
    tier: 'read' | 'routine' | 'high_risk';
    action: string;
    params?: Record<string, unknown>;
  }): { allowed: boolean; reason: string } {
    const actor = engine.store.getUser(input.actorUserId, engine.orgId);
    if (!actor || !actor.active) return { allowed: false, reason: 'USER_UNAUTHORIZED' };
    const p = input.params ?? {};

    if (input.tier === 'read') {
      if (input.action === 'list_bridges') {
        return checkPermission(actor, 'cp.admin.bridges');
      }
      return { allowed: true, reason: 'SCOPED_READ_ALLOWED' };
    }

    if (!engine.kernel.canWriteWorkspace(actor)) {
      return { allowed: false, reason: 'READ_ONLY_ROLE_DENIED' };
    }

    if (input.tier === 'routine') {
      switch (input.action as WorkforceAdminRoutineAction) {
        case 'add_member': {
          const authz = checkPermission(actor, 'cp.admin.users');
          if (!authz.allowed) return authz;
          const requestedRole = (asString(p.role) || 'member').toLowerCase() as WorkforceRole;
          if (!ROUTINE_USER_ROLES.has(requestedRole)) {
            return {
              allowed: false,
              reason: 'USE_HIGH_RISK_FOR_PRIVILEGED_ROLE: Use workforce_admin_high_risk (add_privileged_user) for admin/owner/security_admin/team_admin/auditor roles.',
            };
          }
          return { allowed: true, reason: 'ALLOWED' };
        }
        case 'create_team':
          return checkPermission(actor, 'cp.team.create');
        case 'update_team': {
          const grp = resolveGroup(engine, p);
          const isGroupAdmin = Boolean(grp && grp.adminUserIds.includes(actor.id));
          return checkPermission(actor, 'cp.team.update', { context: { isGroupAdmin } });
        }
        case 'create_bot':
          if (p.kind === 'specialist') {
            return checkPermission(actor, 'cp.admin.users');
          }
          return checkPermission(actor, 'cp.member.write');
        case 'update_bot': {
          const bot = resolveBot(engine, p);
          // H-9: Modifying rolePrompt, modelEndpointId, egressAllowlist, egressPolicy, or capabilities requires explicit human approval
          if (
            p.rolePrompt !== undefined ||
            p.modelEndpointId !== undefined ||
            p.egressAllowlist !== undefined ||
            p.egressPolicy !== undefined ||
            p.allowedCapabilities !== undefined
          ) {
            return {
              allowed: false,
              reason:
                'USE_HIGH_RISK_ACTION: Modifying rolePrompt, modelEndpointId, egressAllowlist, egressPolicy, or allowedCapabilities requires explicit confirmation via workforce_admin_high_risk (update_bot_security).',
            };
          }
          return checkPermission(actor, 'cp.owner.bot_manage', {
            isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
          });
        }
        case 'share_bot': {
          const targetType = p.targetType === 'user' || p.targetType === 'group' ? p.targetType : 'org';
          // H-9: Org-wide sharing requires explicit human approval
          if (targetType === 'org') {
            return {
              allowed: false,
              reason:
                'USE_HIGH_RISK_ACTION: Org-wide bot sharing requires explicit confirmation via workforce_admin_high_risk (share_bot_org).',
            };
          }
          const bot = resolveBot(engine, p);
          return checkPermission(actor, 'cp.owner.bot_manage', {
            isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
          });
        }
        case 'unshare_bot': {
          const bot = resolveBot(engine, p);
          return checkPermission(actor, 'cp.owner.bot_manage', {
            isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
          });
        }
        case 'create_channel':
          return checkPermission(actor, 'cp.member.write');
        case 'update_channel': {
          const ch = resolveChannel(engine, p);
          return checkPermission(actor, 'cp.owner.channel_manage', {
            isResourceOwner: Boolean(ch && ch.createdByUserId === actor.id),
          });
        }
        case 'create_routine':
          return checkPermission(actor, 'cp.member.write');
        case 'update_routine':
        case 'set_routine_enabled': {
          const rid = asString(p.routineId);
          const r = rid ? engine.routines.getRoutine(rid) : undefined;
          return checkPermission(actor, 'cp.owner.routine_manage', {
            isResourceOwner: Boolean(r && r.ownerUserId === actor.id),
          });
        }
        case 'grant_connector': {
          const bot = resolveBot(engine, p);
          const connectorId = asString(p.connectorId);
          const conn = connectorId ? engine.connectors.getConnector(connectorId) : undefined;
          // H-9: Enabling a disabled workspace connector requires explicit confirmation via workforce_admin_high_risk
          if (p.enableIfDisabled === true || (conn && !conn.enabled)) {
            return {
              allowed: false,
              reason:
                'USE_HIGH_RISK_ACTION: Enabling a disabled connector requires explicit confirmation via workforce_admin_high_risk (grant_connector_enable).',
            };
          }
          return checkPermission(actor, 'cp.owner.connector_grant', {
            isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
          });
        }
        case 'revoke_connector': {
          const bot = resolveBot(engine, p);
          return checkPermission(actor, 'cp.owner.connector_grant', {
            isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
          });
        }
        case 'toggle_bridge':
          return checkPermission(actor, 'cp.admin.bridges');
        default: {
          if (input.action === 'register_mcp' || input.action === 'configure_bridge') {
            return {
              allowed: false,
              reason: `USE_HIGH_RISK_ACTION: ${input.action} requires explicit confirmation via workforce_admin_high_risk.`,
            };
          }
          return { allowed: false, reason: `UNKNOWN_ROUTINE_ACTION:${input.action}` };
        }
      }
    }

    // High-risk tier
    switch (input.action as WorkforceAdminHighRiskAction) {
      case 'add_privileged_user': {
        const authz = checkPermission(actor, 'cp.admin.users');
        if (!authz.allowed) return authz;
        const roles = normalizeRoleList(p.roles ?? p.role);
        if (roles.includes('owner') && !engine.kernel.isOwner(actor)) {
          return { allowed: false, reason: 'OWNER_ROLE_REQUIRED' };
        }
        return { allowed: true, reason: 'ALLOWED' };
      }
      case 'update_user_roles': {
        const authz = checkPermission(actor, 'cp.admin.users');
        if (!authz.allowed) return authz;
        const target = resolveUser(engine, p);
        const nextRoles = normalizeRoleList(p.roles ?? p.role);
        const touchesOwner = Boolean(target?.roles.includes('owner')) || nextRoles.includes('owner');
        if (touchesOwner && !engine.kernel.isOwner(actor)) {
          return { allowed: false, reason: 'OWNER_ROLE_REQUIRED' };
        }
        return { allowed: true, reason: 'ALLOWED' };
      }
      case 'set_user_active': {
        const authz = checkPermission(actor, 'cp.admin.users');
        if (!authz.allowed) return authz;
        const target = resolveUser(engine, p);
        if (target?.roles.includes('owner') && !engine.kernel.isOwner(actor)) {
          return { allowed: false, reason: 'OWNER_ROLE_REQUIRED' };
        }
        return { allowed: true, reason: 'ALLOWED' };
      }
      case 'revoke_user_sessions': {
        const target = resolveUser(engine, p);
        if (target && target.id === actor.id) return { allowed: true, reason: 'SELF_SESSION_REVOKE' };
        return checkPermission(actor, 'cp.admin.users');
      }
      case 'delete_team':
        return checkPermission(actor, 'cp.admin.users');
      case 'update_bot_security':
      case 'share_bot_org':
      case 'delete_bot': {
        const bot = resolveBot(engine, p);
        return checkPermission(actor, 'cp.owner.bot_manage', {
          isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
        });
      }
      case 'grant_connector_enable':
        return checkPermission(actor, 'cp.admin.connectors_mcp');
      case 'register_mcp':
        return checkPermission(actor, 'cp.admin.connectors_mcp');
      case 'configure_bridge':
        return checkPermission(actor, 'cp.admin.bridges');
      case 'pause_bot':
      case 'resume_bot': {
        const bot = resolveBot(engine, p);
        const secAuth = checkPermission(actor, 'cp.security.access');
        if (secAuth.allowed) return secAuth;
        return checkPermission(actor, 'cp.owner.kill_bot', {
          isResourceOwner: Boolean(bot && bot.ownerUserId === actor.id),
        });
      }
      case 'update_channel_policy':
      case 'delete_channel': {
        const ch = resolveChannel(engine, p);
        return checkPermission(actor, 'cp.owner.channel_manage', {
          isResourceOwner: Boolean(ch && ch.createdByUserId === actor.id),
        });
      }
      case 'delete_routine': {
        const rid = asString(p.routineId);
        const r = rid ? engine.routines.getRoutine(rid) : undefined;
        return checkPermission(actor, 'cp.owner.routine_manage', {
          isResourceOwner: Boolean(r && r.ownerUserId === actor.id),
        });
      }
      case 'delete_bridge':
        return checkPermission(actor, 'cp.admin.bridges');
      default:
        return { allowed: false, reason: `UNKNOWN_HIGH_RISK_ACTION:${input.action}` };
    }
  }

  function assertAllowed(actorUserId: string, tier: 'read' | 'routine' | 'high_risk', action: string, params?: Record<string, unknown>): WorkforceUser {
    const actor = requireActor(actorUserId);
    const check = canActorPerform({ actorUserId, tier, action, params });
    if (!check.allowed) {
      throw new Error(`WORKFORCE_ADMIN_FORBIDDEN: ${check.reason}`);
    }
    return actor;
  }

  return {
    canActorPerform,

    executeRead({ actorUserId, action }) {
      const actor = assertAllowed(actorUserId, 'read', action);
      const isAdmin = engine.kernel.isOrgAdmin(actor);
      const canAudit = engine.kernel.canReadOrgAudit(actor);

      switch (action) {
        case 'list_users': {
          const users = engine.store.listUsers(engine.orgId).map((u) => ({
            id: u.id,
            displayName: u.displayName,
            email: u.email,
            roles: u.roles,
            groups: u.groups,
            active: u.active,
          }));
          return { action, count: users.length, users };
        }
        case 'list_teams': {
          const teams = engine.store.listGroups(engine.orgId).map((g) => ({
            id: g.id,
            name: g.name,
            slug: g.slug,
            description: g.description,
            memberUserIds: g.memberUserIds,
            adminUserIds: g.adminUserIds,
          }));
          return { action, count: teams.length, teams };
        }
        case 'list_bots': {
          const sharesByBot = engine.store.listBotSharesByBotMap(engine.orgId);
          const allBots = engine.store.listBots(engine.orgId);
          const visible = isAdmin || canAudit
            ? allBots
            : allBots.filter((b) => engine.store.canUserAccessBot(actor, b, sharesByBot.get(b.id) ?? []));
          return {
            action,
            count: visible.length,
            bots: visible.map((b) => ({
              id: b.id,
              name: b.name,
              slug: b.slug,
              kind: b.kind,
              ownerUserId: b.ownerUserId,
              egressPolicy: b.egressPolicy,
              allowedCapabilities: b.allowedCapabilities,
              dailyBudgetUsd: b.dailyBudgetUsd,
              frozen: engine.killSwitch.isFrozen(engine.orgId, b.id),
            })),
          };
        }
        case 'list_channels': {
          const channels = isAdmin || canAudit
            ? engine.store.listAllChannels(engine.orgId)
            : engine.store.listChannelsForUser(engine.orgId, actor.id);
          return {
            action,
            count: channels.length,
            channels: channels.map((c) => ({
              id: c.id,
              name: c.name,
              kind: c.kind,
              memberUserIds: c.memberUserIds,
              botIds: c.botIds,
              permissions: c.permissions,
            })),
          };
        }
        case 'list_routines': {
          const all = engine.routines.listRoutines();
          const visible = isAdmin ? all : all.filter((r) => r.ownerUserId === actor.id);
          return {
            action,
            count: visible.length,
            routines: visible.map((r) => ({
              id: r.id,
              name: r.name,
              botId: r.botId,
              channelId: r.channelId,
              triggerKind: r.triggerKind,
              intervalMs: r.intervalMs,
              cronExpression: r.cronExpression,
              timezone: r.timezone,
              enabled: r.enabled,
              maxDailyUsd: r.maxDailyUsd,
            })),
          };
        }
        case 'list_connectors': {
          const connectors = engine.connectors.listConnectors().map((c) => ({
            id: c.id,
            name: c.name,
            category: c.category,
            enabled: c.enabled,
            authMode: c.authMode,
          }));
          return { action, count: connectors.length, connectors };
        }
        case 'list_bridges': {
          const bridges = engine.bridges.listSnapshots();
          return { action, count: bridges.length, bridges };
        }
        case 'list_models': {
          const endpoints = engine.modelRouter.listEndpoints();
          return { action, count: endpoints.length, endpoints };
        }
        default:
          throw new Error(`UNKNOWN_READ_ACTION: ${String(action)}`);
      }
    },

    executeRoutine({ actorUserId, action, params }) {
      const p = params ?? {};
      const actor = assertAllowed(actorUserId, 'routine', action, p);

      switch (action) {
        case 'add_member': {
          const displayName = asString(p.displayName);
          const email = asString(p.email).toLowerCase();
          if (!displayName || !email) throw new Error('VALIDATION_ERROR: displayName and email are required.');
          const role = (asString(p.role) || 'member').toLowerCase() as WorkforceRole;
          if (!ROUTINE_USER_ROLES.has(role)) {
            throw new Error('USE_HIGH_RISK_FOR_PRIVILEGED_ROLE: Only member/viewer roles can be added without approval.');
          }
          const user = engine.createUser({
            displayName,
            email,
            roles: [role],
            groups: asStringArray(p.groups) ?? ['all-employees'],
          });
          engine.store.appendAuditEvent({
            orgId: engine.orgId,
            actorId: actor.id,
            initiatorKind: 'person',
            credentialKind: 'local_session',
            guardrailTriggered: false,
            capability: 'workforce_admin_routine:add_member',
            decision: 'allowed',
            summary: `Added user "${user.displayName}" (${user.email}) as ${role}`,
          });
          return { ok: true, userId: user.id, displayName: user.displayName, email: user.email, roles: user.roles };
        }
        case 'create_team': {
          const name = asString(p.name);
          if (!name) throw new Error('VALIDATION_ERROR: team name is required.');
          const group = engine.createGroup({
            actorUserId: actor.id,
            name,
            slug: asString(p.slug) || undefined,
            description: asString(p.description) || undefined,
            memberUserIds: asStringArray(p.memberUserIds),
            adminUserIds: asStringArray(p.adminUserIds),
          });
          return { ok: true, group };
        }
        case 'update_team': {
          const grp = resolveGroup(engine, p);
          if (!grp) throw new Error('GROUP_NOT_FOUND: Specify a valid groupId or slug.');
          const updated = engine.updateGroup(grp.id, actor.id, {
            name: asString(p.name) || undefined,
            description: p.description !== undefined ? String(p.description) : undefined,
            memberUserIds: asStringArray(p.memberUserIds),
            adminUserIds: asStringArray(p.adminUserIds),
          });
          return { ok: true, group: updated };
        }
        case 'create_bot': {
          const name = asString(p.name);
          if (!name) throw new Error('VALIDATION_ERROR: coworker name is required.');
          const kind = p.kind === 'specialist' ? 'specialist' : 'personal';
          const bot = engine.createBot({
            name,
            kind,
            ownerUserId: actor.id,
            rolePrompt: asString(p.rolePrompt) || `You are ${name}, a helpful Grantbound AI coworker.`,
            dailyBudgetUsd: typeof p.dailyBudgetUsd === 'number' ? p.dailyBudgetUsd : undefined,
          });
          const channel = engine.createChannel({
            name: `${bot.name} (Direct)`,
            kind: 'direct',
            createdByUserId: actor.id,
            memberUserIds: [actor.id],
            botIds: [bot.id],
          });
          return { ok: true, botId: bot.id, name: bot.name, slug: bot.slug, kind: bot.kind, channelId: channel.id };
        }
        case 'update_bot': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND: Specify a valid botId or slug.');
          // Routine tier only updates non-security metadata (rolePrompt/modelEndpointId/capabilities/egress belong to update_bot_security)
          const updated = engine.updateBot(bot.id, actor.id, {
            name: asString(p.name) || undefined,
            kind: p.kind === 'specialist' || p.kind === 'personal' ? p.kind : undefined,
            dailyBudgetUsd: typeof p.dailyBudgetUsd === 'number' ? p.dailyBudgetUsd : undefined,
          });
          return { ok: true, botId: updated.id, name: updated.name, kind: updated.kind, dailyBudgetUsd: updated.dailyBudgetUsd };
        }
        case 'share_bot': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          const targetType = p.targetType === 'user' || p.targetType === 'group' ? p.targetType : 'org';
          if (targetType === 'org') {
            throw new Error('USE_HIGH_RISK_ACTION: Org-wide bot sharing requires workforce_admin_high_risk (share_bot_org).');
          }
          const targetId = asString(p.targetId);
          if (!targetId) throw new Error('VALIDATION_ERROR: targetId is required when sharing with a user or group.');
          const share = engine.shareBot({
            botId: bot.id,
            targetType,
            targetId,
            grantedByUserId: actor.id,
          });
          return { ok: true, share };
        }
        case 'unshare_bot': {
          const shareId = asString(p.shareId);
          if (!shareId) throw new Error('VALIDATION_ERROR: shareId is required.');
          const removed = engine.revokeBotShare(shareId, actor.id);
          return { ok: true, removed, shareId };
        }
        case 'create_channel': {
          const name = asString(p.name);
          if (!name) throw new Error('VALIDATION_ERROR: channel name is required.');
          const memberUserIds = asStringArray(p.memberUserIds) ?? [actor.id];
          const botIds = asStringArray(p.botIds) ?? [];
          const ch = engine.createChannel({
            name: name.startsWith('#') || p.kind === 'direct' ? name : `#${name}`,
            description: asString(p.description) || undefined,
            kind: p.kind === 'direct' ? 'direct' : 'group_multi_bot',
            createdByUserId: actor.id,
            memberUserIds,
            botIds,
          });
          return { ok: true, channelId: ch.id, name: ch.name, kind: ch.kind };
        }
        case 'update_channel': {
          const ch = resolveChannel(engine, p);
          if (!ch) throw new Error('CHANNEL_NOT_FOUND');
          // Routine tier only updates name/description/members/bots (channel security policies belong to update_channel_policy)
          const updated = engine.updateChannel(ch.id, actor.id, {
            name: asString(p.name) || undefined,
            description: p.description !== undefined ? String(p.description) : undefined,
            memberUserIds: asStringArray(p.memberUserIds),
            botIds: asStringArray(p.botIds),
          });
          return { ok: true, channelId: updated.id, name: updated.name, memberCount: updated.memberUserIds.length, botCount: updated.botIds.length };
        }
        case 'create_routine': {
          const name = asString(p.name);
          const prompt = asString(p.prompt);
          if (!name || !prompt) throw new Error('VALIDATION_ERROR: name and prompt are required.');
          const isAdmin = engine.kernel.isOrgAdmin(actor);
          const bot =
            resolveBot(engine, p) ??
            engine.store.listBots(engine.orgId).find((b) => engine.store.canUserAccessBot(actor, b));
          if (!bot) throw new Error('BOT_NOT_FOUND');
          if (!isAdmin && !engine.store.canUserAccessBot(actor, bot)) {
            throw new Error('BOT_ACCESS_DENIED: You do not have access to this coworker.');
          }
          const ch = resolveChannel(engine, p) ?? engine.store.listChannelsForUser(engine.orgId, actor.id)[0];
          if (!ch) throw new Error('CHANNEL_NOT_FOUND');
          if (!isAdmin && !ch.memberUserIds.includes(actor.id)) {
            throw new Error('CHANNEL_ACCESS_DENIED: You are not a member of this channel.');
          }
          const triggerKind = p.triggerKind === 'cron' || p.triggerKind === 'webhook' ? p.triggerKind : 'interval';
          const routine = engine.routines.registerRoutine({
            name,
            botId: bot.id,
            channelId: ch.id,
            ownerUserId: actor.id,
            triggerKind,
            intervalMs: triggerKind === 'interval' ? Math.max(60_000, Math.round((Number(p.intervalMinutes) || 60) * 60_000)) : undefined,
            cronExpression: triggerKind === 'cron' ? asString(p.cronExpression) || '0 9 * * 1-5' : undefined,
            timezone: asString(p.timezone) || 'UTC',
            prompt,
            maxDailyUsd: typeof p.maxDailyUsd === 'number' ? p.maxDailyUsd : 2.0,
          });
          return { ok: true, routineId: routine.id, name: routine.name, triggerKind: routine.triggerKind, nextRunAt: routine.nextRunAt };
        }
        case 'update_routine': {
          const rid = asString(p.routineId);
          if (!rid) throw new Error('VALIDATION_ERROR: routineId is required.');
          const updated = engine.routines.updateRoutine(rid, {
            name: asString(p.name) || undefined,
            prompt: p.prompt !== undefined ? String(p.prompt) : undefined,
            triggerKind: p.triggerKind === 'cron' || p.triggerKind === 'webhook' || p.triggerKind === 'interval' ? p.triggerKind : undefined,
            intervalMs: typeof p.intervalMinutes === 'number' ? Math.max(60_000, Math.round(p.intervalMinutes * 60_000)) : undefined,
            cronExpression: p.cronExpression !== undefined ? String(p.cronExpression) : undefined,
            timezone: p.timezone !== undefined ? String(p.timezone) : undefined,
            maxDailyUsd: typeof p.maxDailyUsd === 'number' ? p.maxDailyUsd : undefined,
            enabled: typeof p.enabled === 'boolean' ? p.enabled : undefined,
          });
          const { webhookSecret: _secret, ...safeRoutine } = updated;
          return { ok: true, routine: safeRoutine };
        }
        case 'set_routine_enabled': {
          const rid = asString(p.routineId);
          if (!rid) throw new Error('VALIDATION_ERROR: routineId is required.');
          const enabled = Boolean(p.enabled);
          engine.routines.setEnabled(rid, enabled);
          return { ok: true, routineId: rid, enabled };
        }
        case 'grant_connector': {
          const bot = resolveBot(engine, p);
          const connectorId = asString(p.connectorId);
          if (!bot || !connectorId) throw new Error('VALIDATION_ERROR: botId and connectorId are required.');
          // H-9: Routine tier NEVER enables a disabled connector (must use workforce_admin_high_risk:grant_connector_enable)
          engine.connectors.grantConnectorToBot(bot.id, connectorId, {
            enableIfDisabled: false,
            allowedTools: asStringArray(p.allowedTools),
          });
          engine.persistConnectorsState();
          return { ok: true, botId: bot.id, connectorId, granted: true };
        }
        case 'revoke_connector': {
          const bot = resolveBot(engine, p);
          const connectorId = asString(p.connectorId);
          if (!bot || !connectorId) throw new Error('VALIDATION_ERROR: botId and connectorId are required.');
          engine.connectors.revokeConnectorFromBot(bot.id, connectorId);
          engine.persistConnectorsState();
          return { ok: true, botId: bot.id, connectorId, granted: false };
        }
        case 'toggle_bridge': {
          const bridgeId = asString(p.bridgeId);
          if (!bridgeId) throw new Error('VALIDATION_ERROR: bridgeId is required.');
          const existing = engine.store.getMessagingBridge(bridgeId, engine.orgId);
          if (!existing) throw new Error(`BRIDGE_NOT_FOUND: ${bridgeId}`);
          const enabled = typeof p.enabled === 'boolean' ? p.enabled : !existing.enabled;
          const snap = engine.bridges.configureBridge({
            id: existing.id,
            provider: existing.provider,
            botId: existing.botId,
            enabled,
          });
          return { ok: true, bridgeId: snap.id, enabled: snap.enabled };
        }
        default:
          throw new Error(`UNKNOWN_ROUTINE_ACTION: ${String(action)}`);
      }
    },

    async executeHighRisk({ actorUserId, action, params }) {
      const p = params ?? {};
      const actor = assertAllowed(actorUserId, 'high_risk', action, p);

      switch (action) {
        case 'add_privileged_user': {
          const displayName = asString(p.displayName);
          const email = asString(p.email).toLowerCase();
          if (!displayName || !email) throw new Error('VALIDATION_ERROR: displayName and email are required.');
          const roles = normalizeRoleList(p.roles ?? p.role);
          if (roles.length === 0) throw new Error('VALIDATION_ERROR: valid roles are required.');
          if (roles.includes('owner') && !engine.kernel.isOwner(actor)) {
            throw new Error('OWNER_ROLE_REQUIRED: Only a Workspace Owner may add another Owner.');
          }
          const user = engine.createUser({
            displayName,
            email,
            roles,
            groups: asStringArray(p.groups) ?? ['all-employees'],
          });
          engine.store.appendAuditEvent({
            orgId: engine.orgId,
            actorId: actor.id,
            initiatorKind: 'person',
            credentialKind: 'local_session',
            guardrailTriggered: false,
            capability: 'workforce_admin_high_risk:add_privileged_user',
            decision: 'allowed',
            summary: `Added privileged user "${user.displayName}" (${user.email}) with roles [${user.roles.join(', ')}]`,
          });
          return { ok: true, userId: user.id, displayName: user.displayName, email: user.email, roles: user.roles };
        }
        case 'update_user_roles': {
          const target = resolveUser(engine, p);
          if (!target) throw new Error('USER_NOT_FOUND: Specify a valid userId or email.');
          const nextRoles = normalizeRoleList(p.roles ?? p.role);
          if (nextRoles.length === 0) throw new Error('VALIDATION_ERROR: At least one valid role is required.');
          const touchesOwner = target.roles.includes('owner') || nextRoles.includes('owner');
          if (touchesOwner && !engine.kernel.isOwner(actor)) {
            throw new Error('OWNER_ROLE_REQUIRED: Only a Workspace Owner may grant or revoke the Owner role.');
          }
          const wasAdmin = target.roles.includes('admin') || target.roles.includes('owner');
          const willBeAdmin = nextRoles.includes('admin') || nextRoles.includes('owner');
          if (wasAdmin && !willBeAdmin) {
            const otherActiveAdmins = engine.store
              .listUsers(engine.orgId)
              .filter((u) => u.active && u.id !== target.id && (u.roles.includes('admin') || u.roles.includes('owner')));
            if (otherActiveAdmins.length === 0) {
              throw new Error('LAST_ADMIN_PROTECTED: Cannot remove admin access from the last active workspace admin.');
            }
          }
          const updated: WorkforceUser = { ...target, roles: nextRoles };
          engine.store.upsertUser(updated);
          engine.store.appendAuditEvent({
            orgId: engine.orgId,
            actorId: actor.id,
            initiatorKind: 'person',
            credentialKind: 'local_session',
            guardrailTriggered: false,
            capability: 'workforce_admin_high_risk:update_user_roles',
            decision: 'allowed',
            summary: `Updated roles for "${target.displayName}" (${target.email}) to [${nextRoles.join(', ')}]`,
          });
          return { ok: true, userId: updated.id, email: updated.email, roles: updated.roles };
        }
        case 'set_user_active': {
          const target = resolveUser(engine, p);
          if (!target) throw new Error('USER_NOT_FOUND: Specify a valid userId or email.');
          const active = Boolean(p.active);
          if (target.roles.includes('owner') && !engine.kernel.isOwner(actor)) {
            throw new Error('OWNER_ROLE_REQUIRED: Only a Workspace Owner may modify an Owner account.');
          }
          if (!active) {
            if (target.id === actor.id) {
              throw new Error('SELF_DEACTIVATE_DENIED: You cannot deactivate your own account.');
            }
            const isTargetAdmin = target.roles.includes('admin') || target.roles.includes('owner');
            if (isTargetAdmin) {
              const otherActiveAdmins = engine.store
                .listUsers(engine.orgId)
                .filter((u) => u.active && u.id !== target.id && (u.roles.includes('admin') || u.roles.includes('owner')));
              if (otherActiveAdmins.length === 0) {
                throw new Error('LAST_ADMIN_PROTECTED: Cannot deactivate the last active workspace admin.');
              }
            }
            const off = await engine.offboardUser(actor.id, target.id);
            return { ok: true, userId: target.id, active: false, ...off };
          }
          const reactivated: WorkforceUser = { ...target, active: true };
          engine.store.upsertUser(reactivated);
          engine.store.appendAuditEvent({
            orgId: engine.orgId,
            actorId: actor.id,
            initiatorKind: 'person',
            credentialKind: 'local_session',
            guardrailTriggered: false,
            capability: 'workforce_admin_high_risk:set_user_active',
            decision: 'allowed',
            summary: `Reactivated user "${target.displayName}" (${target.email})`,
          });
          return { ok: true, userId: target.id, active: true };
        }
        case 'revoke_user_sessions': {
          const target = resolveUser(engine, p);
          if (!target) throw new Error('USER_NOT_FOUND');
          engine.store.deleteSessionsForUser(target.id);
          engine.store.appendAuditEvent({
            orgId: engine.orgId,
            actorId: actor.id,
            initiatorKind: 'person',
            credentialKind: 'local_session',
            guardrailTriggered: false,
            capability: 'workforce_admin_high_risk:revoke_user_sessions',
            decision: 'allowed',
            summary: `Revoked all active sessions for "${target.displayName}" (${target.email})`,
          });
          return { ok: true, userId: target.id, sessionsRevoked: true };
        }
        case 'delete_team': {
          const grp = resolveGroup(engine, p);
          if (!grp) throw new Error('GROUP_NOT_FOUND');
          const deleted = engine.deleteGroup(grp.id, actor.id);
          return { ok: true, deleted, groupId: grp.id };
        }
        case 'update_bot_security': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          const egressPolicy =
            p.egressPolicy === 'deny_all' || p.egressPolicy === 'allowlist_only' || p.egressPolicy === 'internal_only'
              ? p.egressPolicy
              : undefined;
          const updated = engine.updateBot(bot.id, actor.id, {
            rolePrompt: p.rolePrompt !== undefined ? String(p.rolePrompt) : undefined,
            modelEndpointId:
              p.modelEndpointId !== undefined ? (p.modelEndpointId ? String(p.modelEndpointId) : null) : undefined,
            allowedCapabilities: asStringArray(p.allowedCapabilities),
            egressPolicy,
            egressAllowlist: asStringArray(p.egressAllowlist),
          });
          return {
            ok: true,
            botId: updated.id,
            allowedCapabilities: updated.allowedCapabilities,
            egressPolicy: updated.egressPolicy,
            egressAllowlist: updated.egressAllowlist,
          };
        }
        case 'share_bot_org': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          const share = engine.shareBot({
            botId: bot.id,
            targetType: 'org',
            targetId: engine.orgId,
            grantedByUserId: actor.id,
          });
          return { ok: true, share };
        }
        case 'grant_connector_enable': {
          const bot = resolveBot(engine, p);
          const connectorId = asString(p.connectorId);
          if (!bot || !connectorId) throw new Error('VALIDATION_ERROR: botId and connectorId are required.');
          engine.connectors.grantConnectorToBot(bot.id, connectorId, {
            enableIfDisabled: engine.kernel.isOrgAdmin(actor),
            allowedTools: asStringArray(p.allowedTools),
          });
          engine.persistConnectorsState();
          return { ok: true, botId: bot.id, connectorId, granted: true };
        }
        case 'register_mcp': {
          const id = asString(p.id);
          const name = asString(p.name);
          const url = asString(p.url) || asString(p.baseUrl);
          if (!id || !name || !url) throw new Error('VALIDATION_ERROR: id, name, and url are required.');
          const def = engine.connectors.registerCustomMcpServer({ id, name, url, tools: [] });
          engine.persistConnectorsState();
          return { ok: true, connectorId: def.id, name: def.name };
        }
        case 'configure_bridge': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          const rawProvider = asString(p.provider) || 'slack';
          if (
            rawProvider !== 'slack' &&
            rawProvider !== 'teams' &&
            rawProvider !== 'email' &&
            rawProvider !== 'telegram' &&
            rawProvider !== 'whatsapp'
          ) {
            throw new Error(`VALIDATION_ERROR: Unsupported bridge provider "${rawProvider}".`);
          }
          const snap = engine.bridges.configureBridge({
            id: asString(p.bridgeId) || undefined,
            provider: rawProvider,
            botId: bot.id,
            name: asString(p.name) || undefined,
            mode:
              p.mode === 'events_api' ||
              p.mode === 'socket_mode' ||
              p.mode === 'bot_framework' ||
              p.mode === 'webhook'
                ? p.mode
                : undefined,
            externalSenderPolicy: p.externalSenderPolicy === 'guardrail_p50' ? 'guardrail_p50' : 'deny',
            externalChannelAllowlist: asStringArray(p.externalChannelAllowlist),
            appId: asString(p.appId) || undefined,
            tenantId: asString(p.tenantId) || undefined,
          });
          return { ok: true, bridge: snap };
        }
        case 'pause_bot': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          const result = await engine.killBot(bot.id, actor.id);
          return { ok: true, botId: bot.id, frozen: true, ...result };
        }
        case 'resume_bot': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          engine.unfreezeBot(bot.id, actor.id);
          return { ok: true, botId: bot.id, frozen: false };
        }
        case 'delete_bot': {
          const bot = resolveBot(engine, p);
          if (!bot) throw new Error('BOT_NOT_FOUND');
          const deleted = engine.deleteBot(bot.id, actor.id);
          return { ok: true, deleted, botId: bot.id };
        }
        case 'update_channel_policy': {
          const ch = resolveChannel(engine, p);
          if (!ch) throw new Error('CHANNEL_NOT_FOUND');
          const perms = (p.permissions && typeof p.permissions === 'object' ? p.permissions : p) as Partial<ChannelPermissions>;
          const nextPermissions: ChannelPermissions = {
            approvalPolicy: perms.approvalPolicy ?? ch.permissions?.approvalPolicy ?? 'any_member',
            approverGroupId:
              perms.approverGroupId !== undefined
                ? perms.approverGroupId || undefined
                : ch.permissions?.approverGroupId,
            memoryScope: perms.memoryScope ?? ch.permissions?.memoryScope ?? 'channel',
            allowBotHandoffs:
              perms.allowBotHandoffs !== undefined
                ? Boolean(perms.allowBotHandoffs)
                : (ch.permissions?.allowBotHandoffs ?? true),
            requireApprovalForAllWrites:
              perms.requireApprovalForAllWrites !== undefined
                ? Boolean(perms.requireApprovalForAllWrites)
                : Boolean(ch.permissions?.requireApprovalForAllWrites),
            allowedCapabilities:
              perms.allowedCapabilities !== undefined
                ? perms.allowedCapabilities
                : ch.permissions?.allowedCapabilities,
          };
          const updated = engine.updateChannel(ch.id, actor.id, { permissions: nextPermissions });
          return { ok: true, channelId: updated.id, permissions: updated.permissions };
        }
        case 'delete_channel': {
          const ch = resolveChannel(engine, p);
          if (!ch) throw new Error('CHANNEL_NOT_FOUND');
          const deleted = engine.deleteChannel(ch.id, actor.id);
          return { ok: true, deleted, channelId: ch.id };
        }
        case 'delete_routine': {
          const rid = asString(p.routineId);
          if (!rid) throw new Error('VALIDATION_ERROR: routineId is required.');
          const deleted = engine.routines.deleteRoutine(rid);
          return { ok: true, deleted, routineId: rid };
        }
        case 'delete_bridge': {
          const bridgeId = asString(p.bridgeId);
          if (!bridgeId) throw new Error('VALIDATION_ERROR: bridgeId is required.');
          const deleted = engine.bridges.deleteBridge(bridgeId);
          return { ok: true, deleted, bridgeId };
        }
        default:
          throw new Error(`UNKNOWN_HIGH_RISK_ACTION: ${String(action)}`);
      }
    },
  };
}
