import { getCapabilityMeta } from './friendly';
import type {
  ActiveWorkspaceSummary,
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
  WorkspaceArchiveRecord,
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

let activeOrgId = 'default';

export function getActiveOrgId(): string {
  return activeOrgId;
}

export function setActiveOrgId(orgId: string | undefined | null): void {
  const trimmed = typeof orgId === 'string' ? orgId.trim() : '';
  if (trimmed) activeOrgId = trimmed;
}

export function orgApiPath(suffix: string, orgId?: string): string {
  const targetOrg = orgId && orgId.trim() ? orgId.trim() : activeOrgId;
  const clean = suffix.startsWith('/') ? suffix : `/${suffix}`;
  return `/api/v1/orgs/${encodeURIComponent(targetOrg)}${clean}`;
}

export function orgApi(path: string, orgId?: string): string {
  return orgApiPath(path, orgId);
}

function urlBase64ToUint8Array(base64String: string): Uint8Array<ArrayBuffer> {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = atob(base64);
  const buffer = new ArrayBuffer(rawData.length);
  const outputArray = new Uint8Array(buffer);
  for (let i = 0; i < rawData.length; i += 1) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

export const workforceApi = {
  fetchAuthMe: () =>
    apiJson<{ authenticated: boolean; hasUsers: boolean; user?: User; idpProviders?: IdpMeta[] }>(
      orgApiPath('/auth/me'),
    ),

  logout: () => apiJson(orgApiPath('/auth/logout'), { method: 'POST' }),

  fetchState: () => apiJson<WorkspaceState>(orgApiPath('/state')),

  fetchChannelMessages: (channelId: string) =>
    apiJson<{ messages: Message[] }>(orgApiPath(`/channels/${encodeURIComponent(channelId)}/messages`)),

  createDirectChannel: (bot: Bot, userId: string) =>
    apiJson<{ channel?: Channel }>(orgApiPath('/channels'), {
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
    apiJson<{ channel: Channel }>(orgApiPath('/setup/architect'), {
      method: 'POST',
      body: { ownerUserId },
    }),

  setDefaultModel: (ep: ModelEndpoint) =>
    apiJson(orgApiPath(`/models/${encodeURIComponent(ep.id)}/default`), { method: 'POST' }),

  deleteModel: (ep: ModelEndpoint) =>
    apiJson(orgApiPath(`/models/${encodeURIComponent(ep.id)}`), { method: 'DELETE' }),

  updateUser: (
    targetId: string,
    patch: { displayName?: string; email?: string; roles?: string[]; active?: boolean },
  ) =>
    apiJson(orgApiPath(`/users/${encodeURIComponent(targetId)}`), {
      method: 'PATCH',
      body: patch,
    }),

  toggleConnector: (c: ConnectorItem, userId: string) =>
    c.userConnected
      ? apiJson(orgApiPath('/connectors/disconnect'), {
          method: 'POST',
          body: { userId, connectorId: c.id },
        })
      : apiJson(orgApiPath('/connectors/connect'), {
          method: 'POST',
          body: { userId, connectorId: c.id, grantAllBots: true },
        }),

  connectConnector: (params: {
    userId: string;
    connectorId: string;
    grantAllBots?: boolean;
    accessToken?: string;
    instanceUrl?: string;
  }) =>
    apiJson<{ connected: boolean }>(orgApiPath('/connectors/connect'), {
      method: 'POST',
      body: {
        userId: params.userId,
        connectorId: params.connectorId,
        grantAllBots: params.grantAllBots ?? true,
        accessToken: params.accessToken?.trim() || undefined,
        instanceUrl: params.instanceUrl?.trim() || undefined,
      },
    }),

  startConnectorOAuth: (
    connectorId: string,
    params: {
      clientId: string;
      authorizationEndpoint: string;
      tokenEndpoint: string;
      scope?: string;
      redirectUri?: string;
    },
  ) =>
    apiJson<{ authorizeUrl?: string; state?: string }>(
      orgApiPath(`/connectors/${encodeURIComponent(connectorId)}/oauth/start`),
      {
        method: 'POST',
        body: params,
      },
    ),

  discoverMcpTools: (url: string, apiKey?: string) =>
    apiJson<{ tools?: Array<{ name: string; description: string; effect: 'read' | 'write' }> }>(
      orgApiPath('/connectors/mcp/discover'),
      {
        method: 'POST',
        body: { url: url.trim(), apiKey: apiKey?.trim() || undefined },
      },
    ),

  setBotConnectorGrant: (botId: string, connectorId: string, granted: boolean) =>
    apiJson(orgApiPath('/connectors/grant'), {
      method: 'POST',
      body: { botId, connectorId, granted },
    }),

  requestConnectorAccess: (userId: string, botId: string, connectorId: string, reason: string) =>
    apiJson(orgApiPath('/connectors/access-requests'), {
      method: 'POST',
      body: { userId, botId, connectorId, reason },
    }),

  decideAccessRequest: (reqId: string, action: 'approve' | 'deny') =>
    apiJson(orgApiPath(`/connectors/access-requests/${encodeURIComponent(reqId)}/${action}`), {
      method: 'POST',
      body: {},
    }),

  testBridge: (b: MessagingBridgeSnapshot) =>
    apiJson<{ ok?: boolean; detail?: string; teamName?: string }>(
      orgApiPath(`/bridges/${encodeURIComponent(b.id)}/test`),
      { method: 'POST' },
    ),

  fetchBridgeManifest: (provider: 'slack' | 'teams', botId?: string) => {
    const qs = botId ? `?botId=${encodeURIComponent(botId)}` : '';
    return apiJson<{ manifest?: string | Record<string, unknown> }>(
      orgApiPath(`/bridges/manifests/${provider}${qs}`),
    );
  },

  toggleBridge: (b: MessagingBridgeSnapshot) =>
    apiJson(orgApiPath(`/bridges/${encodeURIComponent(b.id)}`), {
      method: 'PATCH',
      body: { enabled: !b.enabled },
    }),

  deleteBridge: (b: MessagingBridgeSnapshot) =>
    apiJson(orgApiPath(`/bridges/${encodeURIComponent(b.id)}`), { method: 'DELETE' }),

  deleteRoutine: (r: Routine) =>
    apiJson(orgApiPath(`/routines/${encodeURIComponent(r.id)}`), { method: 'DELETE' }),

  runRoutineNow: (routineId: string) =>
    apiJson<{ fired: boolean; reason?: string }>(orgApiPath(`/routines/${encodeURIComponent(routineId)}/run`), {
      method: 'POST',
      body: {},
    }),

  toggleRoutine: (r: Routine) =>
    apiJson(orgApiPath(`/routines/${encodeURIComponent(r.id)}/toggle`), {
      method: 'POST',
      body: { enabled: !r.enabled },
    }),

  resolveApproval: (ap: Approval, userId: string, decision: 'approve' | 'deny') =>
    apiJson(orgApiPath(`/approvals/${encodeURIComponent(ap.requestId)}`), {
      method: 'POST',
      body: {
        approverUserId: userId,
        decision,
        actionToken: ap.actionToken,
        inputHash: ap.inputHash,
      },
    }),

  togglePauseBot: (bot: Bot, actorUserId: string) =>
    apiJson(orgApiPath(`/bots/${encodeURIComponent(bot.id)}/${bot.frozen ? 'resume' : 'kill'}`), {
      method: 'POST',
      body: { actorUserId },
    }),

  importBotYaml: (yaml: string) =>
    apiJson<{ bot: Bot }>(orgApiPath('/bots/import-yaml'), {
      method: 'POST',
      body: { yaml },
    }),

  pauseAllCoworkers: (actorUserId: string) =>
    apiJson(orgApiPath('/kill-org'), { method: 'POST', body: { actorUserId } }),

  resumeAllCoworkers: (actorUserId: string) =>
    apiJson(orgApiPath('/resume-all'), { method: 'POST', body: { actorUserId } }),

  toggleTakeControl: (comp: ComputerSnapshot, userId: string) =>
    apiJson(
      orgApiPath(`/computers/${encodeURIComponent(comp.botId)}/${comp.controlledByUserId ? 'release-control' : 'take-control'}`),
      { method: 'POST', body: { scopeKey: comp.scopeKey, userId } },
    ),

  computerInteractiveAction: (
    botId: string,
    action: 'navigate' | 'click' | 'type' | 'screenshot' | 'shell',
    body: { scopeKey: string; url?: string; selector?: string; text?: string; command?: string },
  ) =>
    apiJson<{
      ok?: boolean;
      mimeType?: string;
      dataBase64?: string;
      output?: string;
      exitCode?: number;
      decision?: { allowed?: boolean; reason?: string };
      snapshot?: ComputerSnapshot;
    }>(orgApiPath(`/computers/${encodeURIComponent(botId)}/${action}`), {
      method: 'POST',
      body,
    }),

  revertCheckpoint: (checkpointId: string, actorUserId: string) =>
    apiJson<{ relPath: string }>(orgApiPath(`/checkpoints/${encodeURIComponent(checkpointId)}/revert`), {
      method: 'POST',
      body: { actorUserId },
    }),

  reverseReceipt: (receiptId: string) =>
    apiJson<{ reversed?: boolean; receiptId?: string; result?: Record<string, unknown> }>(
      orgApiPath(`/receipts/${encodeURIComponent(receiptId)}/reverse`),
      { method: 'POST', body: {} },
    ),

  archiveAuditToS3: (limit = 5000) =>
    apiJson<{ archived?: { bucket?: string; key?: string; eventCount?: number; objectLockMode?: string } }>(
      orgApiPath('/audit/archive-s3'),
      { method: 'POST', body: { limit } },
    ),

  reviewMemory: (id: string, status: 'approved' | 'paused') =>
    apiJson(orgApiPath(`/memories/${encodeURIComponent(id)}/review`), { method: 'POST', body: { status } }),

  deleteMemory: (id: string) =>
    apiJson<{ deleted?: boolean; memoryId?: string }>(orgApiPath(`/memories/${encodeURIComponent(id)}`), {
      method: 'DELETE',
    }),

  deleteIdp: (id: string) =>
    apiJson<{ deleted?: boolean; providerId?: string }>(orgApiPath(`/idp/${encodeURIComponent(id)}`), {
      method: 'DELETE',
    }),

  listActiveWorkspaces: () =>
    apiJson<{ workspaces?: ActiveWorkspaceSummary[] }>(orgApiPath('/workspaces/active')),

  archiveWorkspace: (botId: string, scopeKey: string) =>
    apiJson<{ archive?: WorkspaceArchiveRecord }>(orgApiPath('/workspaces/archive'), {
      method: 'POST',
      body: { botId, scopeKey },
    }),

  readArchivedWorkspaceFile: (archiveId: string, relPath: string) =>
    apiJson<{ archiveId: string; path: string; content: string; sizeBytes: number }>(
      orgApiPath(`/workspaces/archives/${encodeURIComponent(archiveId)}/file?path=${encodeURIComponent(relPath)}`),
    ),

  registerPush: async (
    userId: string,
    isInstalled: boolean,
    swRegistration?: ServiceWorkerRegistration | null,
  ) => {
    const basePayload: Record<string, unknown> = {
      userId,
      device: isInstalled ? 'Installed App' : 'Web Browser',
      subscribedAt: new Date().toISOString(),
    };

    try {
      const keyRes = await apiJson<{ publicKey?: string }>(orgApiPath('/push/vapid-public-key'));
      const publicKey = keyRes.ok && typeof keyRes.data.publicKey === 'string' ? keyRes.data.publicKey.trim() : '';
      if (
        publicKey &&
        typeof window !== 'undefined' &&
        'serviceWorker' in navigator &&
        'PushManager' in window
      ) {
        const reg =
          swRegistration ??
          (await navigator.serviceWorker.getRegistration().catch(() => undefined)) ??
          (await Promise.race<ServiceWorkerRegistration | undefined>([
            navigator.serviceWorker.ready,
            new Promise<undefined>((resolve) => setTimeout(() => resolve(undefined), 2000)),
          ]).catch(() => undefined));

        if (reg?.pushManager) {
          let sub = await reg.pushManager.getSubscription().catch(() => null);
          if (!sub) {
            sub = await reg.pushManager
              .subscribe({
                userVisibleOnly: true,
                applicationServerKey: urlBase64ToUint8Array(publicKey),
              })
              .catch(() => null);
          }
          if (sub) {
            const json = sub.toJSON();
            if (json.endpoint && json.keys?.p256dh && json.keys?.auth) {
              basePayload.endpoint = json.endpoint;
              basePayload.keys = { p256dh: json.keys.p256dh, auth: json.keys.auth };
            }
          }
        }
      }
    } catch {
      // Gracefully fall back to non-PushManager registration in headless/HTTP contexts
    }

    return apiJson<{ subscribed?: boolean; persistent?: boolean }>(orgApiPath('/push/subscribe'), {
      method: 'POST',
      body: basePayload,
    });
  },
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
