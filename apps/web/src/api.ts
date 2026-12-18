import { getCapabilityMeta } from './friendly';
import type {
  AgUiWireEvent,
  Approval,
  Bot,
  Channel,
  ComputerSnapshot,
  ConnectorItem,
  IdpMeta,
  LiveAgUiRun,
  Message,
  MessagingBridgeSnapshot,
  ModelEndpoint,
  Routine,
  User,
  WorkspaceState,
} from './types';

export interface ApiJsonResult<T = Record<string, unknown>> {
  ok: boolean;
  status: number;
  data: T & { detail?: string; error?: string };
}

export async function apiJson<T = Record<string, unknown>>(
  url: string,
  options?: {
    method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
    body?: unknown;
  },
): Promise<ApiJsonResult<T>> {
  const init: RequestInit = {
    method: options?.method ?? 'GET',
  };
  if (options?.body !== undefined) {
    init.headers = { 'Content-Type': 'application/json' };
    init.body = JSON.stringify(options.body);
  }
  const res = await fetch(url, init);
  const data = (await res.json().catch(() => ({}))) as T & { detail?: string; error?: string };
  return { ok: res.ok, status: res.status, data };
}

export function orgApi(path: string, orgId = 'default'): string {
  const clean = path.startsWith('/') ? path : `/${path}`;
  return `/api/v1/orgs/${encodeURIComponent(orgId)}${clean}`;
}

export const workforceApi = {
  fetchAuthMe: () =>
    apiJson<{ authenticated: boolean; hasUsers: boolean; user?: User; idpProviders?: IdpMeta[] }>(
      orgApi('/auth/me'),
    ),

  logout: () => apiJson(orgApi('/auth/logout'), { method: 'POST' }),

  fetchState: () => apiJson<WorkspaceState>(orgApi('/state')),

  fetchChannelMessages: (channelId: string) =>
    apiJson<{ messages: Message[] }>(orgApi(`/channels/${channelId}/messages`)),

  createDirectChannel: (bot: Bot, userId: string) =>
    apiJson<{ channel?: Channel }>(orgApi('/channels'), {
      method: 'POST',
      body: {
        name: bot.name,
        kind: 'direct',
        createdByUserId: userId,
        memberUserIds: [userId],
        botIds: [bot.id],
      },
    }),

  launchSetupArchitect: (ownerUserId: string) =>
    apiJson<{ channel: Channel }>(orgApi('/setup/architect'), {
      method: 'POST',
      body: { ownerUserId },
    }),

  setDefaultModel: (ep: ModelEndpoint) =>
    apiJson(orgApi(`/models/${encodeURIComponent(ep.id)}/default`), { method: 'POST' }),

  deleteModel: (ep: ModelEndpoint) =>
    apiJson(orgApi(`/models/${encodeURIComponent(ep.id)}`), { method: 'DELETE' }),

  updateUser: (
    targetId: string,
    patch: { displayName?: string; email?: string; roles?: string[]; active?: boolean },
  ) =>
    apiJson(orgApi(`/users/${encodeURIComponent(targetId)}`), {
      method: 'PATCH',
      body: patch,
    }),

  toggleConnector: (c: ConnectorItem, userId: string) =>
    c.userConnected
      ? apiJson(orgApi('/connectors/disconnect'), {
          method: 'POST',
          body: { userId, connectorId: c.id },
        })
      : apiJson(orgApi('/connectors/connect'), {
          method: 'POST',
          body: { userId, connectorId: c.id, grantAllBots: true },
        }),

  setBotConnectorGrant: (botId: string, connectorId: string, granted: boolean) =>
    apiJson(orgApi('/connectors/grant'), {
      method: 'POST',
      body: { botId, connectorId, granted },
    }),

  requestConnectorAccess: (userId: string, botId: string, connectorId: string, reason: string) =>
    apiJson(orgApi('/connectors/access-requests'), {
      method: 'POST',
      body: { userId, botId, connectorId, reason },
    }),

  decideAccessRequest: (reqId: string, action: 'approve' | 'deny') =>
    apiJson(orgApi(`/connectors/access-requests/${reqId}/${action}`), {
      method: 'POST',
      body: {},
    }),

  testBridge: (b: MessagingBridgeSnapshot) =>
    apiJson<{ ok?: boolean; detail?: string; teamName?: string }>(
      orgApi(`/bridges/${encodeURIComponent(b.id)}/test`),
      { method: 'POST' },
    ),

  fetchBridgeManifest: (provider: 'slack' | 'teams', botId?: string) => {
    const qs = botId ? `?botId=${encodeURIComponent(botId)}` : '';
    return apiJson<{ manifest?: string | Record<string, unknown> }>(
      orgApi(`/bridges/manifests/${provider}${qs}`),
    );
  },

  toggleBridge: (b: MessagingBridgeSnapshot) =>
    apiJson(orgApi(`/bridges/${encodeURIComponent(b.id)}`), {
      method: 'PATCH',
      body: { enabled: !b.enabled },
    }),

  deleteBridge: (b: MessagingBridgeSnapshot) =>
    apiJson(orgApi(`/bridges/${encodeURIComponent(b.id)}`), { method: 'DELETE' }),

  deleteRoutine: (r: Routine) =>
    apiJson(orgApi(`/routines/${encodeURIComponent(r.id)}`), { method: 'DELETE' }),

  runRoutineNow: (routineId: string) =>
    apiJson<{ fired: boolean; reason?: string }>(orgApi(`/routines/${routineId}/run`), {
      method: 'POST',
      body: {},
    }),

  toggleRoutine: (r: Routine) =>
    apiJson(orgApi(`/routines/${r.id}/toggle`), {
      method: 'POST',
      body: { enabled: !r.enabled },
    }),

  resolveApproval: (ap: Approval, userId: string, decision: 'approve' | 'deny') =>
    apiJson(orgApi(`/approvals/${ap.requestId}`), {
      method: 'POST',
      body: {
        approverUserId: userId,
        decision,
        actionToken: ap.actionToken,
        inputHash: ap.inputHash,
      },
    }),

  togglePauseBot: (bot: Bot, actorUserId: string) =>
    apiJson(orgApi(`/bots/${bot.id}/${bot.frozen ? 'resume' : 'kill'}`), {
      method: 'POST',
      body: { actorUserId },
    }),

  pauseAllCoworkers: (actorUserId: string) =>
    apiJson(orgApi('/kill-org'), { method: 'POST', body: { actorUserId } }),

  resumeAllCoworkers: (actorUserId: string) =>
    apiJson(orgApi('/resume-all'), { method: 'POST', body: { actorUserId } }),

  toggleTakeControl: (comp: ComputerSnapshot, userId: string) =>
    apiJson(
      orgApi(`/computers/${comp.botId}/${comp.controlledByUserId ? 'release-control' : 'take-control'}`),
      { method: 'POST', body: { scopeKey: comp.scopeKey, userId } },
    ),

  revertCheckpoint: (checkpointId: string, actorUserId: string) =>
    apiJson<{ relPath: string }>(orgApi(`/checkpoints/${checkpointId}/revert`), {
      method: 'POST',
      body: { actorUserId },
    }),

  reviewMemory: (id: string, status: 'approved' | 'paused') =>
    apiJson(orgApi(`/memories/${id}/review`), { method: 'POST', body: { status } }),

  registerPush: (userId: string, isInstalled: boolean) =>
    apiJson(orgApi('/push/subscribe'), {
      method: 'POST',
      body: {
        userId,
        device: isInstalled ? 'Installed App' : 'Web Browser',
        subscribedAt: new Date().toISOString(),
      },
    }),
};

/** Pure state transition for incoming AG-UI wire events per channel. */
export function reduceAgUiRunMap(
  prev: Record<string, LiveAgUiRun>,
  ev: AgUiWireEvent,
): Record<string, LiveAgUiRun> {
  const cid = ev.threadId;
  if (!cid) return prev;

  if (ev.type === 'RUN_STARTED') {
    return {
      ...prev,
      [cid]: {
        runId: ev.runId,
        channelId: cid,
        botId: ev.botId ?? prev[cid]?.botId ?? '',
        botName: ev.botName ?? prev[cid]?.botName ?? 'Coworker',
        botSlug: ev.botSlug ?? prev[cid]?.botSlug ?? 'coworker',
        currentStep: 'Thinking',
        completedSteps: [],
        streamingText: '',
      },
    };
  }
  if (ev.type === 'STEP_STARTED' && ev.stepName) {
    const cur = prev[cid];
    return {
      ...prev,
      [cid]: {
        runId: ev.runId,
        channelId: cid,
        botId: ev.botId ?? cur?.botId ?? '',
        botName: ev.botName ?? cur?.botName ?? 'Coworker',
        botSlug: ev.botSlug ?? cur?.botSlug ?? 'coworker',
        currentStep: ev.stepName,
        completedSteps: cur?.completedSteps ?? [],
        streamingText: cur?.streamingText ?? '',
      },
    };
  }
  if (ev.type === 'STEP_FINISHED' && ev.stepName) {
    const cur = prev[cid];
    if (!cur) return prev;
    const completedSteps = cur.completedSteps.includes(ev.stepName)
      ? cur.completedSteps
      : [...cur.completedSteps, ev.stepName];
    return { ...prev, [cid]: { ...cur, completedSteps } };
  }
  if (ev.type === 'TOOL_CALL_START' && ev.toolCallName) {
    const cur = prev[cid];
    if (!cur) return prev;
    const friendly = getCapabilityMeta(ev.toolCallName).shortLabel;
    return { ...prev, [cid]: { ...cur, currentStep: `Preparing: ${friendly}` } };
  }
  if (ev.type === 'CUSTOM' && ev.name === 'grantbound.policy_check' && ev.value) {
    const cur = prev[cid];
    if (!cur) return prev;
    const requiresApproval = Boolean(ev.value.requiresApproval);
    const effect = String(ev.value.effect ?? 'allow');
    const label =
      effect === 'deny'
        ? 'Blocked by safety rules'
        : requiresApproval
          ? 'Prepared approval card'
          : 'Safety check passed';
    const completedSteps = cur.completedSteps.includes(label)
      ? cur.completedSteps
      : [...cur.completedSteps, label];
    return { ...prev, [cid]: { ...cur, completedSteps } };
  }
  if (ev.type === 'TEXT_MESSAGE_CONTENT' && ev.delta) {
    const cur = prev[cid];
    if (!cur) {
      return {
        ...prev,
        [cid]: {
          runId: ev.runId,
          channelId: cid,
          botId: ev.botId ?? '',
          botName: ev.botName ?? 'Coworker',
          botSlug: ev.botSlug ?? 'coworker',
          currentStep: 'Writing response',
          completedSteps: [],
          streamingText: ev.delta,
        },
      };
    }
    return {
      ...prev,
      [cid]: {
        ...cur,
        currentStep: 'Writing response',
        streamingText: cur.streamingText + ev.delta,
      },
    };
  }
  if (ev.type === 'RUN_FINISHED' || ev.type === 'RUN_ERROR') {
    if (!prev[cid]) return prev;
    const next = { ...prev };
    delete next[cid];
    return next;
  }
  return prev;
}
