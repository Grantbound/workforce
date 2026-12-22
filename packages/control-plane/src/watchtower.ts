/**
 * Wave 5 Watchtower & 4-Level Visibility Engine.
 *
 * Enforces strict server-side privacy projection across all 4 visibility levels:
 *   - 'none'       : Completely hidden from everyone else's Watchtower (even org admins & bot owners).
 *   - 'metadata'   : Bot owner / authorized admins see ONLY requester, bot, status, capabilities, guardrail state — NEVER message text.
 *   - 'read'       : Viewer can open the thread and read progress, with canReply = false enforced server-side.
 *   - 'read_reply' : Viewer can open the thread and post messages (subject to workspace write role).
 *
 * Always resolves actual named workspace users (never generic "Leads" labels) and generates
 * a concrete "Example — What they see" preview for the selected level.
 */

import type { GrantboundKernel } from './kernel.js';
import type { WorkforceStore } from './store.js';
import type {
  BotProfile,
  Channel,
  SubagentLimitsConfig,
  VisibilityPrincipalEntry,
  VisibilityReport,
  WatchtowerNeedsYouItem,
  WatchtowerOtherWorkItem,
  WatchtowerRunningItem,
  WatchtowerSnapshot,
  WatchtowerVisibility,
  WorkforceUser,
} from './types.js';
import type { ActiveRunState } from './agui.js';

export const VALID_VISIBILITY_LEVELS = new Set<WatchtowerVisibility>(['none', 'metadata', 'read', 'read_reply']);

export const DEFAULT_SUBAGENT_LIMITS: SubagentLimitsConfig = {
  enabled: true,
  maxParallel: 4,
  maxDepth: 0,
  maxTurnsPerSubagent: 6,
  allowReviewerLoop: true,
  maxReviewerRevisions: 2,
};

export function normalizeVisibility(raw: unknown, fallback: WatchtowerVisibility = 'none'): WatchtowerVisibility {
  if (raw === 'none' || raw === 'metadata' || raw === 'read' || raw === 'read_reply') {
    return raw;
  }
  return fallback;
}

export function normalizeSubagentLimits(raw?: Partial<SubagentLimitsConfig>): SubagentLimitsConfig {
  const maxParallelRaw = Number(raw?.maxParallel ?? DEFAULT_SUBAGENT_LIMITS.maxParallel);
  const maxTurnsRaw = Number(raw?.maxTurnsPerSubagent ?? DEFAULT_SUBAGENT_LIMITS.maxTurnsPerSubagent);
  const maxRevRaw = Number(raw?.maxReviewerRevisions ?? DEFAULT_SUBAGENT_LIMITS.maxReviewerRevisions);
  return {
    enabled: raw?.enabled !== false,
    maxParallel: Number.isFinite(maxParallelRaw) ? Math.max(1, Math.min(8, Math.floor(maxParallelRaw))) : 4,
    maxDepth: 0,
    maxTurnsPerSubagent: Number.isFinite(maxTurnsRaw) ? Math.max(1, Math.min(12, Math.floor(maxTurnsRaw))) : 6,
    allowReviewerLoop: raw?.allowReviewerLoop !== false,
    maxReviewerRevisions: Number.isFinite(maxRevRaw) ? Math.max(0, Math.min(3, Math.floor(maxRevRaw))) : 2,
    allowedCapabilities: Array.isArray(raw?.allowedCapabilities)
      ? Array.from(new Set(raw.allowedCapabilities.map(String).filter(Boolean)))
      : undefined,
  };
}

export function formatPrimaryRoleLabel(roles: readonly string[]): string {
  if (roles.includes('owner')) return 'Owner';
  if (roles.includes('admin')) return 'Workspace Admin';
  if (roles.includes('security_admin')) return 'Security Admin';
  if (roles.includes('auditor')) return 'Auditor';
  if (roles.includes('team_admin')) return 'Team Admin';
  if (roles.includes('viewer')) return 'Viewer';
  return 'Member';
}

export interface WatchtowerQueryCache {
  groups?: import('./types.js').WorkforceGroup[];
  sharesByBotId?: Map<string, import('./types.js').BotShare[]>;
  userVisibility?: Map<string, WatchtowerVisibility>;
}

/**
 * Resolves the effective Watchtower visibility for a channel:
 *  - Team channels ('group_multi_bot') default to 'read_reply' among channel members unless explicitly overridden.
 *  - Direct / Task channels follow: explicit channel override -> bot default -> creator's global Watchtower setting -> 'none'.
 */
export function resolveEffectiveChannelVisibility(
  store: WorkforceStore,
  orgId: string,
  channel: Channel,
  bot?: BotProfile,
  cache?: WatchtowerQueryCache,
): { level: WatchtowerVisibility; inheritedFromGlobal: boolean } {
  if (channel.watchtowerVisibility && VALID_VISIBILITY_LEVELS.has(channel.watchtowerVisibility)) {
    return { level: channel.watchtowerVisibility, inheritedFromGlobal: false };
  }
  if (channel.kind === 'group_multi_bot') {
    return { level: 'read_reply', inheritedFromGlobal: false };
  }
  if (bot?.defaultWatchtowerVisibility && VALID_VISIBILITY_LEVELS.has(bot.defaultWatchtowerVisibility)) {
    return { level: bot.defaultWatchtowerVisibility, inheritedFromGlobal: false };
  }
  let creatorGlobal = cache?.userVisibility?.get(channel.createdByUserId);
  if (!creatorGlobal) {
    creatorGlobal = store.getUserWatchtowerVisibility(orgId, channel.createdByUserId);
    cache?.userVisibility?.set(channel.createdByUserId, creatorGlobal);
  }
  return { level: creatorGlobal, inheritedFromGlobal: true };
}

/**
 * Determines whether a non-member user qualifies as an oversight principal for a bot/channel
 * (bot owner, workspace owner/admin, security admin, or team admin of a group sharing the bot).
 */
export function isOversightPrincipalForChannel(
  store: WorkforceStore,
  kernel: GrantboundKernel,
  orgId: string,
  user: WorkforceUser,
  channel: Channel,
  bot?: BotProfile,
  cache?: WatchtowerQueryCache,
): { eligible: boolean; reason: string } {
  if (!user.active) return { eligible: false, reason: 'INACTIVE' };
  if (bot && bot.ownerUserId === user.id) {
    return { eligible: true, reason: `Owner of ${bot.name}` };
  }
  if (kernel.isOrgAdmin(user)) {
    return { eligible: true, reason: formatPrimaryRoleLabel(user.roles) };
  }
  if (kernel.isSecurityAdmin(user)) {
    return { eligible: true, reason: 'Security Admin' };
  }
  const groups = cache?.groups ?? store.listGroups(orgId);
  let shares: import('./types.js').BotShare[] = [];
  if (bot) {
    if (cache?.sharesByBotId) {
      shares = cache.sharesByBotId.get(bot.id) ?? [];
    } else {
      shares = store.listBotShares(orgId, bot.id);
    }
  }
  for (const grp of groups) {
    if (!grp.adminUserIds.includes(user.id)) continue;
    const sharesBotWithGroup = shares.some((s) => s.targetType === 'group' && s.targetId === grp.slug);
    const requesterInGroup = grp.memberUserIds.includes(channel.createdByUserId);
    if (sharesBotWithGroup || requesterInGroup) {
      return { eligible: true, reason: `Team Admin (${grp.name})` };
    }
  }
  return { eligible: false, reason: 'NOT_OVERSIGHT_PRINCIPAL' };
}

/**
 * Authoritative access check for opening or replying to a channel, incorporating 4-level Watchtower visibility.
 * Enforces that 'read' visibility allows viewing messages/tasks/subagents while strictly rejecting replies (canReply: false).
 */
export function evaluateChannelVisibilityAccess(params: {
  store: WorkforceStore;
  kernel: GrantboundKernel;
  orgId: string;
  user: WorkforceUser;
  channel: Channel;
  bot?: BotProfile;
  cache?: WatchtowerQueryCache;
}): {
  canRead: boolean;
  canReply: boolean;
  access: 'member' | 'read' | 'read_reply' | 'none';
  effectiveVisibility: WatchtowerVisibility;
} {
  const { store, kernel, orgId, user, channel, bot, cache } = params;
  const resolvedBot = bot ?? (channel.botIds[0] ? store.getBot(channel.botIds[0], orgId) : undefined);
  const { level } = resolveEffectiveChannelVisibility(store, orgId, channel, resolvedBot, cache);
  const hasWriteRole = kernel.canWriteWorkspace(user);

  if (channel.memberUserIds.includes(user.id)) {
    return {
      canRead: true,
      canReply: hasWriteRole,
      access: 'member',
      effectiveVisibility: level,
    };
  }

  // Non-member access ONLY applies when the thread owner explicitly opted into 'read' or 'read_reply'
  const oversight = isOversightPrincipalForChannel(store, kernel, orgId, user, channel, resolvedBot, cache);
  if (!oversight.eligible) {
    return { canRead: false, canReply: false, access: 'none', effectiveVisibility: level };
  }

  if (level === 'read') {
    return { canRead: true, canReply: false, access: 'read', effectiveVisibility: level };
  }
  if (level === 'read_reply') {
    return { canRead: true, canReply: hasWriteRole, access: 'read_reply', effectiveVisibility: level };
  }
  return { canRead: false, canReply: false, access: 'none', effectiveVisibility: level };
}

export function buildExampleVisibilityPreview(params: {
  level: WatchtowerVisibility;
  actorName: string;
  botName: string;
  channelName: string;
  channelKind: Channel['kind'];
  sampleTitle?: string;
}): string {
  const { level, actorName, botName, channelName, channelKind, sampleTitle } = params;
  const topic = sampleTitle || (channelKind === 'group_multi_bot' ? channelName : 'Q4 task');
  if (level === 'none') {
    return `Hidden from Watchtower. Other teammates and admins do not see "${topic}" in Working for Others and cannot open this chat.`;
  }
  if (level === 'metadata') {
    return `"${botName} · Working for ${actorName} · Status: Running · Tools: workspace_read, workspace_write" (No prompts, messages, or file contents shown; thread cannot be opened.)`;
  }
  if (level === 'read') {
    return `"${botName} · Working for ${actorName} — ${topic}" — Can open the thread and read messages, plan steps, and subagent progress, but the reply box is disabled (cannot post messages or run commands).`;
  }
  return `"${botName} · Working for ${actorName} — ${topic}" — Can open the thread, read full messages and subagent activity, and reply directly in the conversation.`;
}

function buildSharesByBotId(store: WorkforceStore, orgId: string): Map<string, import('./types.js').BotShare[]> {
  const map = new Map<string, import('./types.js').BotShare[]>();
  for (const share of store.listBotShares(orgId)) {
    const list = map.get(share.botId);
    if (list) list.push(share);
    else map.set(share.botId, [share]);
  }
  return map;
}

/**
 * Builds a complete, transparent VisibilityReport naming every real person in the workspace
 * who has (or would have) access at the current setting, plus a live "Example — What they see" preview.
 */
export function buildVisibilityReport(params: {
  store: WorkforceStore;
  kernel: GrantboundKernel;
  orgId: string;
  actor: WorkforceUser;
  channel?: Channel;
}): VisibilityReport {
  const { store, kernel, orgId, actor, channel } = params;
  const allUsers = store.listUsers(orgId).filter((u) => u.active);
  const usersById = new Map(allUsers.map((u) => [u.id, u]));
  const allBots = store.listBots(orgId);
  const allGroups = store.listGroups(orgId);
  const cache: WatchtowerQueryCache = {
    groups: allGroups,
    sharesByBotId: buildSharesByBotId(store, orgId),
    userVisibility: new Map(),
  };

  const canSeeAllEmails =
    kernel.isOrgAdmin(actor) || kernel.isSecurityAdmin(actor) || actor.roles.includes('auditor');
  const visibleEmail = (u: WorkforceUser): string => (canSeeAllEmails || u.id === actor.id ? u.email : '');

  if (channel) {
    const primaryBot = channel.botIds[0] ? allBots.find((b) => b.id === channel.botIds[0]) : undefined;
    const { level, inheritedFromGlobal } = resolveEffectiveChannelVisibility(store, orgId, channel, primaryBot, cache);
    const people: VisibilityPrincipalEntry[] = [];
    const seen = new Set<string>();

    // 1. Direct members of this channel
    for (const uid of channel.memberUserIds) {
      const u = usersById.get(uid);
      if (!u || seen.has(u.id)) continue;
      seen.add(u.id);
      const isCreator = u.id === channel.createdByUserId;
      const canWrite = kernel.canWriteWorkspace(u);
      people.push({
        userId: u.id,
        displayName: u.displayName,
        email: visibleEmail(u),
        roleLabel: formatPrimaryRoleLabel(u.roles),
        reason: isCreator
          ? channel.kind === 'group_multi_bot'
            ? 'Channel creator & member'
            : 'Chat owner (you)'
          : 'Channel member',
        access: isCreator ? 'owner' : canWrite ? 'read_reply' : 'read',
        canReply: canWrite,
        canSeeMessages: true,
        canSeeMetadata: true,
      });
    }

    // 2. Oversight principals (bot owner, workspace admins, security admins, relevant team admins)
    const isChannelOwner = channel.createdByUserId === actor.id;
    for (const u of allUsers) {
      if (seen.has(u.id)) continue;
      const oversight = isOversightPrincipalForChannel(store, kernel, orgId, u, channel, primaryBot, cache);
      if (oversight.eligible) {
        seen.add(u.id);
        const canSeeMessages = level === 'read' || level === 'read_reply';
        const canSeeMetadata = level !== 'none';
        const canReply = level === 'read_reply' && kernel.canWriteWorkspace(u);
        people.push({
          userId: u.id,
          displayName: u.displayName,
          email: isChannelOwner ? u.email : visibleEmail(u),
          roleLabel: formatPrimaryRoleLabel(u.roles),
          reason: oversight.reason,
          access: level,
          canReply,
          canSeeMessages,
          canSeeMetadata,
        });
      } else if (u.roles.includes('auditor')) {
        seen.add(u.id);
        people.push({
          userId: u.id,
          displayName: u.displayName,
          email: visibleEmail(u),
          roleLabel: 'Auditor',
          reason: 'Compliance audit trail only (never sees chat messages)',
          access: 'audit_log_only',
          canReply: false,
          canSeeMessages: false,
          canSeeMetadata: false,
        });
      }
    }

    const botName = primaryBot?.name ?? 'Coworker';
    return {
      scope: 'channel',
      channelId: channel.id,
      channelName: channel.name,
      channelKind: channel.kind,
      level,
      inheritedFromGlobal,
      examplePreview: buildExampleVisibilityPreview({
        level,
        actorName: actor.displayName,
        botName,
        channelName: channel.name,
        channelKind: channel.kind,
        sampleTitle: channel.name,
      }),
      people,
    };
  }

  // Global Visibility Report for `actor`
  const globalLevel = store.getUserWatchtowerVisibility(orgId, actor.id);
  const people: VisibilityPrincipalEntry[] = [
    {
      userId: actor.id,
      displayName: actor.displayName,
      email: actor.email,
      roleLabel: formatPrimaryRoleLabel(actor.roles),
      reason: 'Your account (always has full access to your own chats)',
      access: 'owner',
      canReply: kernel.canWriteWorkspace(actor),
      canSeeMessages: true,
      canSeeMetadata: true,
    },
  ];
  const seen = new Set<string>([actor.id]);

  // Named admins, security admins, team admins of actor's groups, and owners of bots shared with actor
  const accessibleBots = allBots.filter((b) => store.canUserAccessBot(actor, b));
  for (const u of allUsers) {
    if (seen.has(u.id)) continue;
    const reasons: string[] = [];
    if (kernel.isOrgAdmin(u)) reasons.push(formatPrimaryRoleLabel(u.roles));
    else if (kernel.isSecurityAdmin(u)) reasons.push('Security Admin');

    for (const grp of allGroups) {
      if (grp.adminUserIds.includes(u.id) && grp.memberUserIds.includes(actor.id)) {
        reasons.push(`Team Admin (${grp.name})`);
      }
    }
    const ownedSharedBots = accessibleBots.filter((b) => b.ownerUserId === u.id && b.ownerUserId !== actor.id);
    if (ownedSharedBots.length > 0) {
      reasons.push(`Owner of ${ownedSharedBots.map((b) => b.name).join(', ')}`);
    }

    if (reasons.length > 0) {
      seen.add(u.id);
      people.push({
        userId: u.id,
        displayName: u.displayName,
        email: visibleEmail(u),
        roleLabel: formatPrimaryRoleLabel(u.roles),
        reason: Array.from(new Set(reasons)).join(' · '),
        access: globalLevel,
        canReply: globalLevel === 'read_reply' && kernel.canWriteWorkspace(u),
        canSeeMessages: globalLevel === 'read' || globalLevel === 'read_reply',
        canSeeMetadata: globalLevel !== 'none',
      });
    } else if (u.roles.includes('auditor')) {
      seen.add(u.id);
      people.push({
        userId: u.id,
        displayName: u.displayName,
        email: visibleEmail(u),
        roleLabel: 'Auditor',
        reason: 'Compliance audit log only (no chat content)',
        access: 'audit_log_only',
        canReply: false,
        canSeeMessages: false,
        canSeeMetadata: false,
      });
    }
  }

  const ownedBots = allBots.filter((b) => b.ownerUserId === actor.id || kernel.isOrgAdmin(actor));
  return {
    scope: 'global',
    level: globalLevel,
    examplePreview: buildExampleVisibilityPreview({
      level: globalLevel,
      actorName: actor.displayName,
      botName: accessibleBots[0]?.name ?? 'Your Coworker',
      channelName: 'Direct Chat',
      channelKind: 'direct',
    }),
    people,
    botDefaults: ownedBots.map((b) => ({
      botId: b.id,
      botName: b.name,
      visibility: b.defaultWatchtowerVisibility ?? globalLevel,
    })),
  };
}

/**
 * Builds the live Watchtower snapshot for `actor`, strictly enforcing all 4 visibility levels.
 */
export function buildWatchtowerSnapshot(params: {
  store: WorkforceStore;
  kernel: GrantboundKernel;
  orgId: string;
  actor: WorkforceUser;
  activeRuns: readonly ActiveRunState[];
  presentApprovalForUser: (user: WorkforceUser, ap: import('./types.js').PendingApproval) => import('./types.js').PendingApproval;
}): WatchtowerSnapshot {
  const { store, kernel, orgId, actor, activeRuns, presentApprovalForUser } = params;
  const usersById = new Map(store.listUsers(orgId).map((u) => [u.id, u]));
  const botsById = new Map(store.listBots(orgId).map((b) => [b.id, b]));
  const allChannels = store.listAllChannels(orgId);
  const channelsById = new Map(allChannels.map((c) => [c.id, c]));
  const isSecurityAdmin = kernel.isSecurityAdmin(actor);
  const actorCanWrite = kernel.canWriteWorkspace(actor);

  const cache: WatchtowerQueryCache = {
    groups: store.listGroups(orgId),
    sharesByBotId: buildSharesByBotId(store, orgId),
    userVisibility: new Map(),
  };
  const guardrailCache = new Map<string, boolean>();
  const isChannelGuardrailArmed = (channelId: string): boolean => {
    let armed = guardrailCache.get(channelId);
    if (armed === undefined) {
      armed = Boolean(store.getChannelGuardrail(channelId, orgId)?.armed);
      guardrailCache.set(channelId, armed);
    }
    return armed;
  };

  const memberChannelIds = new Set(allChannels.filter((c) => c.memberUserIds.includes(actor.id)).map((c) => c.id));
  const allTasks = store.listTasks(orgId, 200);
  const tasksByChannel = new Map<string, typeof allTasks>();
  for (const t of allTasks) {
    const list = tasksByChannel.get(t.channelId);
    if (list) list.push(t);
    else tasksByChannel.set(t.channelId, [t]);
  }
  const allSubagents = store.listSubagentRuns(orgId, { limit: 300 });
  const subagentsByTask = new Map<string, typeof allSubagents>();
  const subagentsByChannel = new Map<string, typeof allSubagents>();
  for (const sa of allSubagents) {
    if (sa.taskId) {
      const list = subagentsByTask.get(sa.taskId);
      if (list) list.push(sa);
      else subagentsByTask.set(sa.taskId, [sa]);
    }
    const chList = subagentsByChannel.get(sa.channelId);
    if (chList) chList.push(sa);
    else subagentsByChannel.set(sa.channelId, [sa]);
  }

  // 1. Needs You: pending approvals + pending structured decisions + tasks awaiting plan approval
  const needsYou: WatchtowerNeedsYouItem[] = [];

  const allPendingApprovals = store.listPendingApprovals(orgId, 'pending');
  const pendingApprovalChannels = new Set(allPendingApprovals.map((ap) => ap.channelId));
  const pendingApprovals = allPendingApprovals.filter((ap) => {
    if (isSecurityAdmin) return true;
    return ap.actorUserId === actor.id || memberChannelIds.has(ap.channelId);
  });
  for (const ap of pendingApprovals) {
    const ch = channelsById.get(ap.channelId);
    const bot = botsById.get(ap.botId);
    needsYou.push({
      kind: 'approval',
      id: ap.requestId,
      channelId: ap.channelId,
      channelName: ch?.name ?? ap.channelId,
      botId: ap.botId,
      botName: bot?.name ?? 'Coworker',
      botSlug: bot?.slug ?? 'coworker',
      title: `Approve ${ap.capability.replace(/_/g, ' ')}`,
      summary: ap.reason,
      guardrailTriggered: ap.guardrailTriggered,
      createdAt: ap.createdAt,
      approval: presentApprovalForUser(actor, ap),
    });
  }

  const pendingDecisions = store.listHumanDecisions(orgId, { status: 'pending' }).filter((d) => {
    return d.actorUserId === actor.id || memberChannelIds.has(d.channelId);
  });
  for (const dec of pendingDecisions) {
    const ch = channelsById.get(dec.channelId);
    const bot = botsById.get(dec.botId);
    needsYou.push({
      kind: 'decision',
      id: dec.id,
      channelId: dec.channelId,
      channelName: ch?.name ?? dec.channelId,
      botId: dec.botId,
      botName: bot?.name ?? 'Coworker',
      botSlug: bot?.slug ?? 'coworker',
      title: dec.title,
      summary: dec.question,
      guardrailTriggered: isChannelGuardrailArmed(dec.channelId),
      createdAt: dec.createdAt,
      decision: dec,
    });
  }

  for (const task of allTasks) {
    if (task.status !== 'awaiting_plan_approval') continue;
    if (task.createdByUserId !== actor.id && !memberChannelIds.has(task.channelId)) continue;
    const ch = channelsById.get(task.channelId);
    const bot = botsById.get(task.leadBotId);
    needsYou.push({
      kind: 'plan_approval',
      id: task.id,
      channelId: task.channelId,
      channelName: ch?.name ?? task.title,
      botId: task.leadBotId,
      botName: bot?.name ?? 'Coworker',
      botSlug: bot?.slug ?? 'coworker',
      title: `Review plan: ${task.title}`,
      summary: task.planSummary ?? `${task.steps.length} steps proposed`,
      guardrailTriggered: task.guardrailTriggered,
      createdAt: task.updatedAt,
      task,
    });
  }

  const pendingTakeovers = store.listComputerTakeoverRequests(orgId, { status: 'pending' }).filter((t) => {
    return t.actorUserId === actor.id || memberChannelIds.has(t.channelId);
  });
  for (const tk of pendingTakeovers) {
    const ch = channelsById.get(tk.channelId);
    const bot = botsById.get(tk.botId);
    needsYou.push({
      kind: 'computer_takeover',
      id: tk.id,
      channelId: tk.channelId,
      channelName: ch?.name ?? tk.channelId,
      botId: tk.botId,
      botName: bot?.name ?? 'Coworker',
      botSlug: bot?.slug ?? 'coworker',
      title: `Computer needs you: ${bot?.name ?? 'Coworker'}`,
      summary: tk.url ? `${tk.reason} (${tk.url})` : tk.reason,
      guardrailTriggered: isChannelGuardrailArmed(tk.channelId),
      createdAt: tk.createdAt,
      takeover: tk,
    });
  }

  needsYou.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));

  // 2. Running Now: active runs + running tasks in actor's own channels
  const runningNow: WatchtowerRunningItem[] = [];
  const seenRunChannels = new Set<string>();
  const activeRunByChannel = new Map<string, ActiveRunState>();
  for (const run of activeRuns) {
    if (!activeRunByChannel.has(run.channelId)) activeRunByChannel.set(run.channelId, run);
  }

  for (const run of activeRuns) {
    if (!memberChannelIds.has(run.channelId) && run.actorUserId !== actor.id) continue;
    seenRunChannels.add(run.channelId);
    const ch = channelsById.get(run.channelId);
    const linkedTask = tasksByChannel.get(run.channelId)?.find((t) => t.status === 'running');
    const sas = linkedTask ? (subagentsByTask.get(linkedTask.id) ?? []) : (subagentsByChannel.get(run.channelId) ?? []);
    const reqUser = usersById.get(run.actorUserId);
    runningNow.push({
      kind: 'run',
      id: run.runId,
      runId: run.runId,
      taskId: linkedTask?.id,
      channelId: run.channelId,
      channelName: ch?.name ?? run.channelId,
      botId: run.botId,
      botName: run.botName,
      botSlug: run.botSlug,
      actorUserId: run.actorUserId,
      actorName: reqUser?.displayName ?? 'You',
      title: linkedTask?.title ?? ch?.name ?? run.botName,
      currentStep: run.currentStep,
      subagentsActive: sas.filter((s) => s.status === 'running' || s.status === 'revising').length,
      subagentsTotal: sas.length,
      guardrailTriggered: isChannelGuardrailArmed(run.channelId),
      startedAt: run.startedAt,
      canStop: actorCanWrite && (run.actorUserId === actor.id || isSecurityAdmin),
    });
  }

  for (const task of allTasks) {
    if (task.status !== 'running' && task.status !== 'needs_input') continue;
    if (task.createdByUserId !== actor.id && !memberChannelIds.has(task.channelId)) continue;
    if (seenRunChannels.has(task.channelId)) continue;
    const ch = channelsById.get(task.channelId);
    const bot = botsById.get(task.leadBotId);
    const sas = subagentsByTask.get(task.id) ?? [];
    const activeStep = task.steps.find((s) => s.status === 'running') ?? task.steps.find((s) => s.status === 'pending');
    const reqUser = usersById.get(task.createdByUserId);
    runningNow.push({
      kind: 'task',
      id: task.id,
      taskId: task.id,
      channelId: task.channelId,
      channelName: ch?.name ?? task.title,
      botId: task.leadBotId,
      botName: bot?.name ?? 'Coworker',
      botSlug: bot?.slug ?? 'coworker',
      actorUserId: task.createdByUserId,
      actorName: reqUser?.displayName ?? 'You',
      title: task.title,
      currentStep: activeStep ? activeStep.title : task.status === 'needs_input' ? 'Waiting for input' : 'In progress',
      subagentsActive: sas.filter((s) => s.status === 'running' || s.status === 'revising').length,
      subagentsTotal: sas.length,
      guardrailTriggered: task.guardrailTriggered,
      startedAt: task.updatedAt,
      canStop: actorCanWrite && (task.createdByUserId === actor.id || isSecurityAdmin),
    });
  }

  // 3. Working for Others: strictly projected through 4-level Visibility!
  const workingForOthers: WatchtowerOtherWorkItem[] = [];
  const auditEvents = store.listAuditEvents(orgId, 200);
  const auditsByChannel = new Map<string, typeof auditEvents>();
  for (const ev of auditEvents) {
    if (!ev.channelId) continue;
    const list = auditsByChannel.get(ev.channelId);
    if (list) list.push(ev);
    else auditsByChannel.set(ev.channelId, [ev]);
  }

  for (const ch of allChannels) {
    // Only OTHER users' direct/task channels where actor is NOT already a member
    if (ch.kind === 'group_multi_bot') continue;
    if (ch.memberUserIds.includes(actor.id)) continue;
    if (ch.createdByUserId === actor.id) continue;

    const primaryBot = ch.botIds[0] ? botsById.get(ch.botIds[0]) : undefined;
    if (!primaryBot) continue;

    // Must be an oversight principal (bot owner, admin, security_admin, or relevant team admin)
    const oversight = isOversightPrincipalForChannel(store, kernel, orgId, actor, ch, primaryBot, cache);
    if (!oversight.eligible) continue;

    const { level } = resolveEffectiveChannelVisibility(store, orgId, ch, primaryBot, cache);
    // CRITICAL PRIVACY INVARIANT: 'none' MUST NEVER appear in anyone else's Watchtower
    if (level === 'none') continue;

    const requester = usersById.get(ch.createdByUserId);
    const chActiveRun = activeRunByChannel.get(ch.id);
    const chTask = tasksByChannel.get(ch.id)?.[0];
    const chPendingAp = pendingApprovalChannels.has(ch.id);
    const chGuard = isChannelGuardrailArmed(ch.id);
    const chAudits = auditsByChannel.get(ch.id) ?? [];
    const capsUsed = Array.from(new Set(chAudits.map((e) => e.capability))).slice(0, 6);

    const status: WatchtowerOtherWorkItem['status'] = chActiveRun
      ? 'running'
      : chPendingAp || chTask?.status === 'needs_input' || chTask?.status === 'awaiting_plan_approval'
        ? 'waiting'
        : chTask?.status === 'completed'
          ? 'completed'
          : 'idle';

    // CRITICAL PRIVACY INVARIANT: 'metadata' NEVER returns message content or user prompts
    let summary: string | undefined;
    let canOpenThread = false;
    let canReply = false;
    if (level === 'read' || level === 'read_reply') {
      canOpenThread = true;
      canReply = level === 'read_reply' && actorCanWrite;
      const recentMsgs = store.listMessages(ch.id, 1);
      const lastMsg = recentMsgs[recentMsgs.length - 1];
      summary = chTask?.title
        ? `${chTask.title}${lastMsg ? ` — ${lastMsg.content.slice(0, 120)}` : ''}`
        : lastMsg?.content.slice(0, 140);
    }

    const lastActivityAt =
      chActiveRun?.startedAt ??
      chTask?.updatedAt ??
      chAudits[0]?.createdAt ??
      ch.createdAt;

    workingForOthers.push({
      id: ch.id,
      channelId: ch.id,
      channelName: level === 'metadata' ? `${primaryBot.name} · ${requester?.displayName ?? 'Teammate'}` : ch.name,
      channelKind: ch.kind,
      botId: primaryBot.id,
      botName: primaryBot.name,
      botSlug: primaryBot.slug,
      requesterUserId: ch.createdByUserId,
      requesterName: requester?.displayName ?? 'Teammate',
      visibility: level,
      canOpenThread,
      canReply,
      status,
      summary,
      capabilitiesUsed: capsUsed,
      guardrailTriggered: chGuard,
      lastActivityAt,
    });
  }

  workingForOthers.sort((a, b) => Date.parse(b.lastActivityAt) - Date.parse(a.lastActivityAt));

  let globalVisibility = cache.userVisibility?.get(actor.id);
  if (!globalVisibility) {
    globalVisibility = store.getUserWatchtowerVisibility(orgId, actor.id);
  }

  return {
    needsYou,
    runningNow,
    workingForOthers,
    globalVisibility,
    counts: {
      needsYou: needsYou.length,
      runningNow: runningNow.length,
      workingForOthers: workingForOthers.length,
    },
  };
}
