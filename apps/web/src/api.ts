import { getCapabilityMeta } from './friendly';
import type {
  ActiveWorkspaceSummary,
  AgUiWireEvent,
  Approval,
  Bot,
  Channel,
  ComputerSnapshot,
  ConnectorItem,
  HumanDecision,
  IdpMeta,
  LiveAgUiRun,
  Message,
  MessageAttachment,
  MessagingBridgeSnapshot,
  ModelEndpoint,
  Routine,
  SubagentLimitsConfig,
  SubagentRunRecord,
  User,
  VisibilityReport,
  WatchtowerSnapshot,
  WatchtowerVisibility,
  WorkforceTask,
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
    headers?: Record<string, string>;
    signal?: AbortSignal;
  },
): Promise<ApiJsonResult<T>> {
  const headers: Record<string, string> = { ...(options?.headers ?? {}) };
  const init: RequestInit = {
    method: options?.method ?? 'GET',
    signal: options?.signal,
  };
  if (options?.body !== undefined) {
    headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
    init.body = JSON.stringify(options.body);
  }
  if (Object.keys(headers).length > 0) {
    init.headers = headers;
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

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const comma = result.indexOf(',');
      resolve(comma >= 0 ? result.slice(comma + 1) : result);
    };
    reader.onerror = () => reject(new Error(`Failed to read "${file.name}"`));
    reader.readAsDataURL(file);
  });
}

export const workforceApi = {
  fetchAuthMe: () =>
    apiJson<{
      authenticated: boolean;
      hasUsers: boolean;
      setupTokenRequired?: boolean;
      user?: User;
      idpProviders?: IdpMeta[];
    }>(orgApiPath('/auth/me')),

  logout: () => apiJson(orgApiPath('/auth/logout'), { method: 'POST' }),

  fetchState: () => apiJson<WorkspaceState>(orgApiPath('/state')),

  fetchChannelMessages: (channelId: string) =>
    apiJson<{ messages: Message[]; canReply?: boolean; visibilityAccess?: string }>(
      orgApiPath(`/channels/${encodeURIComponent(channelId)}/messages`),
    ),

  uploadChannelAttachment: async (channelId: string, file: File) => {
    const dataBase64 = await readFileAsBase64(file);
    return apiJson<{ attachment: MessageAttachment }>(
      orgApiPath(`/channels/${encodeURIComponent(channelId)}/attachments`),
      {
        method: 'POST',
        body: {
          name: file.name || 'attachment',
          mimeType: file.type || 'application/octet-stream',
          dataBase64,
        },
      },
    );
  },

  channelAttachmentUrl: (channelId: string, attachmentId: string, opts?: { download?: boolean }) => {
    const base = orgApiPath(
      `/channels/${encodeURIComponent(channelId)}/attachments/${encodeURIComponent(attachmentId)}`,
    );
    return opts?.download ? `${base}?download=1` : base;
  },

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

  // --- Wave 5: Watchtower, Visibility, Tasks, Subagents, Decisions & Single-Run Stop ---

  fetchWatchtower: () => apiJson<{ watchtower: WatchtowerSnapshot }>(orgApiPath('/watchtower')),

  fetchGlobalVisibility: () => apiJson<{ report: VisibilityReport }>(orgApiPath('/visibility')),

  updateGlobalVisibility: (level: WatchtowerVisibility) =>
    apiJson<{ report: VisibilityReport }>(orgApiPath('/visibility'), {
      method: 'PATCH',
      body: { level },
    }),

  fetchChannelVisibility: (channelId: string) =>
    apiJson<{ report: VisibilityReport }>(orgApiPath(`/channels/${encodeURIComponent(channelId)}/visibility`)),

  updateChannelVisibility: (channelId: string, level: WatchtowerVisibility | null) =>
    apiJson<{ report: VisibilityReport }>(orgApiPath(`/channels/${encodeURIComponent(channelId)}/visibility`), {
      method: 'PATCH',
      body: { level },
    }),

  updateBotVisibility: (botId: string, level: WatchtowerVisibility | null) =>
    apiJson<{ bot: Bot }>(orgApiPath(`/bots/${encodeURIComponent(botId)}/visibility`), {
      method: 'PATCH',
      body: { level },
    }),

  updateBotSubagentLimits: (botId: string, limits: Partial<SubagentLimitsConfig>) =>
    apiJson<{ bot: Bot }>(orgApiPath(`/bots/${encodeURIComponent(botId)}/subagent-limits`), {
      method: 'PATCH',
      body: limits,
    }),

  fetchTasks: () => apiJson<{ tasks: WorkforceTask[] }>(orgApiPath('/tasks')),

  createTask: (payload: {
    title: string;
    objective: string;
    leadBotId: string;
    channelId?: string;
    createDedicatedThread?: boolean;
    planSummary?: string;
    requirePlanApproval?: boolean;
    steps?: Array<{
      title: string;
      description?: string;
      assigneeType?: 'lead' | 'subagent';
      assigneeLabel?: string;
    }>;
  }) =>
    apiJson<{ task: WorkforceTask; channel: Channel }>(orgApiPath('/tasks'), {
      method: 'POST',
      body: payload,
    }),

  approveTaskPlan: (taskId: string, opts?: { runNow?: boolean; includeReviewer?: boolean }) =>
    apiJson<{ task: WorkforceTask; subagentRuns: SubagentRunRecord[] }>(
      orgApiPath(`/tasks/${encodeURIComponent(taskId)}/approve-plan`),
      { method: 'POST', body: opts ?? {} },
    ),

  stopTask: (taskId: string) =>
    apiJson<{ task: WorkforceTask }>(orgApiPath(`/tasks/${encodeURIComponent(taskId)}/stop`), {
      method: 'POST',
      body: {},
    }),

  stopSubagent: (subagentRunId: string) =>
    apiJson<{ stopped: boolean; subagent?: SubagentRunRecord; revokedGrantIds: string[] }>(
      orgApiPath(`/subagents/${encodeURIComponent(subagentRunId)}/stop`),
      { method: 'POST', body: {} },
    ),

  stopRun: (runId: string) =>
    apiJson<{ scope: string; abortedRunIds: string[] }>(orgApiPath(`/runs/${encodeURIComponent(runId)}/stop`), {
      method: 'POST',
      body: {},
    }),

  resolveDecision: (
    decisionId: string,
    payload: { selectedOptionId?: string; freeformText?: string; resumeTurn?: boolean },
  ) =>
    apiJson<{ decision: HumanDecision }>(orgApiPath(`/decisions/${encodeURIComponent(decisionId)}/resolve`), {
      method: 'POST',
      body: payload,
    }),

  // Wave 6: First-Class Artifacts, Computer 2.0 Input & Sandbox Files, Proactive Takeover
  fetchArtifacts: (params?: { channelId?: string; kind?: string }) => {
    const qs = new URLSearchParams();
    if (params?.channelId) qs.set('channelId', params.channelId);
    if (params?.kind) qs.set('kind', params.kind);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return apiJson<{ artifacts: import('./types').WorkforceArtifact[] }>(orgApiPath(`/artifacts${suffix}`));
  },

  createArtifact: (payload: {
    channelId: string;
    taskId?: string;
    botId?: string;
    title: string;
    kind: import('./types').ArtifactKind;
    content: string;
    summary?: string;
  }) =>
    apiJson<{ artifact: import('./types').WorkforceArtifact }>(orgApiPath('/artifacts'), {
      method: 'POST',
      body: payload,
    }),

  fetchArtifactDetail: (artifactId: string) =>
    apiJson<{
      artifact: import('./types').WorkforceArtifact;
      versions: import('./types').ArtifactVersion[];
      comments: import('./types').ArtifactComment[];
    }>(orgApiPath(`/artifacts/${encodeURIComponent(artifactId)}`)),

  updateArtifact: (
    artifactId: string,
    payload: { content: string; changeNote?: string; title?: string; summary?: string },
  ) =>
    apiJson<{ artifact: import('./types').WorkforceArtifact }>(
      orgApiPath(`/artifacts/${encodeURIComponent(artifactId)}`),
      { method: 'PATCH', body: payload },
    ),

  addArtifactComment: (artifactId: string, content: string) =>
    apiJson<{ comment: import('./types').ArtifactComment }>(
      orgApiPath(`/artifacts/${encodeURIComponent(artifactId)}/comments`),
      { method: 'POST', body: { content } },
    ),

  artifactRenderUrl: (artifactId: string, version?: number) =>
    orgApiPath(
      `/artifacts/${encodeURIComponent(artifactId)}/render${version ? `?version=${encodeURIComponent(String(version))}` : ''}`,
    ),

  artifactExportUrl: (artifactId: string, format: 'md' | 'html' | 'csv' | 'xls' | 'doc' | 'json') =>
    orgApiPath(`/artifacts/${encodeURIComponent(artifactId)}/export?format=${encodeURIComponent(format)}`),

  computerInput: (
    botId: string,
    payload: {
      scopeKey: string;
      inputKind: 'pointer_click' | 'key_press' | 'type_text' | 'scroll';
      x?: number;
      y?: number;
      key?: string;
      text?: string;
      deltaY?: number;
    },
  ) =>
    apiJson<{ ok?: boolean; detail?: string; error?: string; inputKind?: string }>(
      orgApiPath(`/bots/${encodeURIComponent(botId)}/computer/input`),
      { method: 'POST', body: payload },
    ),

  fetchComputerFiles: (botId: string, scopeKey: string, dir = '') => {
    const qs = new URLSearchParams({ scopeKey });
    if (dir) qs.set('dir', dir);
    return apiJson<{ files: import('./types').ComputerFileEntry[] }>(
      orgApiPath(`/bots/${encodeURIComponent(botId)}/computer/files?${qs.toString()}`),
    );
  },

  readComputerFile: (botId: string, scopeKey: string, path: string) => {
    const qs = new URLSearchParams({ scopeKey, path });
    return apiJson<{ path: string; content: string; sizeBytes: number }>(
      orgApiPath(`/bots/${encodeURIComponent(botId)}/computer/file?${qs.toString()}`),
    );
  },

  uploadWorkspaceFile: (payload: { botId: string; scopeKey: string; path: string; content: string }) =>
    apiJson<{ path: string; checkpointId: string; botId: string; scopeKey: string; detail?: string }>(
      orgApiPath('/workspaces/files'),
      { method: 'POST', body: payload },
    ),

  resolveTakeover: (takeoverId: string, releaseControl = true) =>
    apiJson<{ takeover: import('./types').ComputerTakeoverRequest }>(
      orgApiPath(`/takeovers/${encodeURIComponent(takeoverId)}/resolve`),
      { method: 'POST', body: { releaseControl } },
    ),

  // Wave 7: Skills Registry, Zero-Exposure Browser Login Vault & External AG-UI Agents
  createSkill: (payload: {
    slug: string;
    name: string;
    description?: string;
    instructions: string;
    scope: 'personal' | 'bot' | 'org';
    botId?: string;
  }) =>
    apiJson<{ skill: import('./types').WorkforceSkill }>(orgApiPath('/skills'), {
      method: 'POST',
      body: payload,
    }),

  approveSkill: (skillId: string) =>
    apiJson<{ skill: import('./types').WorkforceSkill }>(
      orgApiPath(`/skills/${encodeURIComponent(skillId)}/approve`),
      { method: 'POST', body: {} },
    ),

  deleteSkill: (skillId: string) =>
    apiJson<{ removed: boolean }>(orgApiPath(`/skills/${encodeURIComponent(skillId)}`), {
      method: 'DELETE',
    }),

  createBrowserLogin: (payload: {
    label: string;
    hostname: string;
    username: string;
    password: string;
    botId?: string;
    usernameSelector?: string;
    passwordSelector?: string;
    submitSelector?: string;
  }) =>
    apiJson<{ login: import('./types').BrowserLoginEntry }>(orgApiPath('/browser-logins'), {
      method: 'POST',
      body: payload,
    }),

  deleteBrowserLogin: (loginId: string) =>
    apiJson<{ removed: boolean }>(orgApiPath(`/browser-logins/${encodeURIComponent(loginId)}`), {
      method: 'DELETE',
    }),

  fillBrowserLogin: (loginId: string, botId: string, scopeKey: string) =>
    apiJson<{ ok: boolean; hostname: string; username: string; submitted: boolean; zeroExposure: boolean }>(
      orgApiPath(`/browser-logins/${encodeURIComponent(loginId)}/fill`),
      { method: 'POST', body: { botId, scopeKey } },
    ),

  testRemoteAgui: (endpointUrl: string, allowPrivateLoopback = false) =>
    apiJson<{ allowed: boolean; reason?: string; normalizedUrl?: string; hostname?: string }>(
      orgApiPath('/remote-agui/test'),
      { method: 'POST', body: { endpointUrl, allowPrivateLoopback } },
    ),

  registerRemoteAguiBot: (payload: {
    name: string;
    rolePrompt: string;
    endpointUrl: string;
    frameworkLabel?: string;
    allowPrivateLoopback?: boolean;
    dailyBudgetUsd?: number;
  }) =>
    apiJson<{ bot: Bot; channel?: Channel }>(orgApiPath('/bots'), {
      method: 'POST',
      body: {
        name: payload.name,
        rolePrompt: payload.rolePrompt,
        kind: 'personal',
        dailyBudgetUsd: payload.dailyBudgetUsd ?? 5,
        runtimeKind: 'remote_agui',
        remoteAguiConfig: {
          endpointUrl: payload.endpointUrl,
          frameworkLabel: payload.frameworkLabel || 'External AG-UI',
          allowPrivateLoopback: payload.allowPrivateLoopback === true,
        },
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
