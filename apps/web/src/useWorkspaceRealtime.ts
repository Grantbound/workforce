import { useCallback, useEffect, useRef, useState } from 'react';
import { orgApiPath, reduceAgUiRunMap, workforceApi } from './api';
import { getCapabilityMeta } from './friendly';
import type { AgUiWireEvent, Bot, Channel, LiveAgUiRun, Message, User } from './types';

export interface UseWorkspaceRealtimeOptions {
  authenticated: boolean;
  isOnline: boolean;
  orgId?: string;
  activeChannelId: string;
  userId: string;
  channels?: Channel[];
  bots?: Bot[];
  activeUser?: User;
  onRefreshState: (uid?: string) => Promise<void>;
  onNotify: (msg: string) => void;
  onSessionRevoked?: () => void;
}

export function useWorkspaceRealtime(opts: UseWorkspaceRealtimeOptions) {
  const {
    authenticated,
    isOnline,
    orgId,
    activeChannelId,
    userId,
    channels,
    bots,
    activeUser,
    onRefreshState,
    onNotify,
    onSessionRevoked,
  } = opts;

  const [messagesByChannel, setMessagesByChannel] = useState<Record<string, Message[]>>({});
  const [channelCanReplyByChannel, setChannelCanReplyByChannel] = useState<Record<string, boolean>>({});
  const [liveRunsByChannel, setLiveRunsByChannel] = useState<Record<string, LiveAgUiRun>>({});
  const [sendingChannels, setSendingChannels] = useState<Record<string, boolean>>({});
  const [sseConnected, setSseConnected] = useState(false);

  const activeChannelIdRef = useRef<string>(activeChannelId);
  const userIdRef = useRef<string>(userId);
  const activePostStreamsRef = useRef<Set<string>>(new Set());
  const activeReadersRef = useRef<Set<ReadableStreamDefaultReader<Uint8Array>>>(new Set());
  const activeAbortControllersRef = useRef<Set<AbortController>>(new Set());
  const msgReqSeqByChannelRef = useRef<Map<string, number>>(new Map());
  const onRefreshStateRef = useRef(onRefreshState);
  onRefreshStateRef.current = onRefreshState;
  const onSessionRevokedRef = useRef(onSessionRevoked);
  onSessionRevokedRef.current = onSessionRevoked;

  useEffect(() => {
    activeChannelIdRef.current = activeChannelId;
  }, [activeChannelId]);

  useEffect(() => {
    userIdRef.current = userId;
  }, [userId]);

  useEffect(() => {
    return () => {
      for (const ctrl of activeAbortControllersRef.current) ctrl.abort();
      activeAbortControllersRef.current.clear();
      for (const reader of activeReadersRef.current) {
        void reader.cancel().catch(() => {});
      }
      activeReadersRef.current.clear();
    };
  }, []);

  const refreshMessages = useCallback(async (cid: string) => {
    if (!cid) return;
    const seq = (msgReqSeqByChannelRef.current.get(cid) ?? 0) + 1;
    msgReqSeqByChannelRef.current.set(cid, seq);
    try {
      const { ok, data } = await workforceApi.fetchChannelMessages(cid);
      if (msgReqSeqByChannelRef.current.get(cid) !== seq) return;
      if (ok) {
        setMessagesByChannel((prev) => ({ ...prev, [cid]: data.messages }));
        if (typeof data.canReply === 'boolean') {
          setChannelCanReplyByChannel((prev) => ({ ...prev, [cid]: data.canReply as boolean }));
        }
      }
    } catch {
      // Offline
    }
  }, []);

  const resetRealtimeState = useCallback(() => {
    msgReqSeqByChannelRef.current.clear();
    setMessagesByChannel({});
    setChannelCanReplyByChannel({});
    setLiveRunsByChannel({});
  }, []);

  const hydrateActiveRuns = useCallback(
    (runs?: Array<{ runId: string; channelId: string; botId: string; botName: string; botSlug: string; currentStep: string }>) => {
      if (!Array.isArray(runs) || runs.length === 0) return;
      setLiveRunsByChannel((prev) => {
        const next = { ...prev };
        for (const run of runs) {
          if (!next[run.channelId]) {
            next[run.channelId] = {
              runId: run.runId,
              channelId: run.channelId,
              botId: run.botId,
              botName: run.botName,
              botSlug: run.botSlug,
              currentStep: run.currentStep,
              completedSteps: [],
              streamingText: '',
            };
          }
        }
        return next;
      });
    },
    [],
  );

  const applyAgUiEvent = useCallback(
    (ev: AgUiWireEvent, source: 'post' | 'sse' = 'post') => {
      const cid = ev.threadId;
      if (!cid || (source === 'sse' && activePostStreamsRef.current.has(cid))) return;
      setLiveRunsByChannel((prev) => reduceAgUiRunMap(prev, ev));
      if (ev.type === 'RUN_ERROR' && ev.message) onNotify(`Coworker error: ${ev.message}`);
      if ((ev.type === 'RUN_FINISHED' || ev.type === 'RUN_ERROR') && source === 'sse') {
        void refreshMessages(cid);
        void onRefreshStateRef.current(userIdRef.current);
      }
    },
    [onNotify, refreshMessages],
  );

  useEffect(() => {
    if (authenticated && activeChannelId) void refreshMessages(activeChannelId);
  }, [authenticated, activeChannelId, refreshMessages]);

  // Single stable SSE connection — gated on authenticated + orgId, never torn down on channel switch
  useEffect(() => {
    if (!isOnline || !authenticated || !orgId) return;
    const es = new EventSource(orgApiPath('/events?channelId=*', orgId));
    es.onopen = () => setSseConnected(true);
    es.onerror = () => setSseConnected(false);

    let stateDebounce: ReturnType<typeof setTimeout> | undefined;
    const pendingMsgChannels = new Set<string>();
    const scheduleRefresh = (channelToRefresh?: string) => {
      if (channelToRefresh) pendingMsgChannels.add(channelToRefresh);
      if (stateDebounce) return;
      stateDebounce = setTimeout(() => {
        stateDebounce = undefined;
        void onRefreshStateRef.current(userIdRef.current);
        for (const cid of pendingMsgChannels) void refreshMessages(cid);
        pendingMsgChannels.clear();
      }, 250);
    };

    es.addEventListener('agui_event', (raw) => {
      try {
        const envelope = JSON.parse((raw as MessageEvent).data) as { payload?: { event?: AgUiWireEvent } };
        if (envelope.payload?.event) applyAgUiEvent(envelope.payload.event, 'sse');
      } catch {
        // ignore malformed event
      }
    });

    es.addEventListener('user_revoked', (raw) => {
      try {
        const envelope = JSON.parse((raw as MessageEvent).data) as { payload?: { userId?: string } };
        if (!envelope.payload?.userId || envelope.payload.userId === userIdRef.current) {
          es.close();
          setSseConnected(false);
          onSessionRevokedRef.current?.();
        }
      } catch {
        es.close();
        setSseConnected(false);
        onSessionRevokedRef.current?.();
      }
    });

    const onWorkspaceEvent = (raw: Event) => {
      try {
        const envelope = JSON.parse((raw as MessageEvent).data) as {
          channelId?: string;
          type?: string;
          payload?: { capability?: string };
        };
        if (
          envelope.type === 'approval_required' &&
          typeof Notification !== 'undefined' &&
          Notification.permission === 'granted' &&
          document.visibilityState !== 'visible'
        ) {
          const capLabel = envelope.payload?.capability
            ? getCapabilityMeta(envelope.payload.capability).title
            : 'Action awaiting approval';
          try {
            new Notification('Grantbound Approval Needed', {
              body: capLabel,
              icon: '/icons/icon-192.png',
              tag: 'grantbound-approval',
            });
          } catch {
            // ignore browser notification errors
          }
        }
        const evCid = envelope.channelId;
        scheduleRefresh(evCid && evCid !== '*' ? evCid : activeChannelIdRef.current || undefined);
      } catch {
        scheduleRefresh();
      }
    };

    for (const t of [
      'message_created',
      'approval_required',
      'approval_resolved',
      'guardrail_armed',
      'run_started',
      'run_completed',
      'run_killed',
      'run_stopped',
      'org_resumed',
      'computer_updated',
      'checkpoint_reverted',
      'memory_proposed',
      'group_updated',
      'task_updated',
      'subagent_updated',
      'decision_required',
      'decision_resolved',
      'visibility_updated',
      'artifact_created',
      'artifact_updated',
      'takeover_required',
      'takeover_resolved',
      'skill_updated',
      'browser_login_updated',
      'workspace_archived',
      'workspace_restored',
    ]) {
      es.addEventListener(t, onWorkspaceEvent);
    }
    return () => {
      if (stateDebounce) clearTimeout(stateDebounce);
      es.close();
      setSseConnected(false);
    };
  }, [isOnline, authenticated, orgId, applyAgUiEvent, refreshMessages]);

  const sendMessage = useCallback(
    async (text: string) => {
      const targetChannelId = activeChannelIdRef.current;
      const senderId = userIdRef.current;
      if (!text || !targetChannelId || activePostStreamsRef.current.has(targetChannelId)) return;

      const targetChan = channels?.find((c) => c.id === targetChannelId);
      const targetBot = targetChan?.botIds[0] ? bots?.find((b) => b.id === targetChan.botIds[0]) : undefined;

      activePostStreamsRef.current.add(targetChannelId);
      setSendingChannels((prev) => ({ ...prev, [targetChannelId]: true }));
      setMessagesByChannel((prev) => ({
        ...prev,
        [targetChannelId]: [
          ...(prev[targetChannelId] ?? []),
          {
            id: `opt_${Date.now()}`,
            authorId: senderId,
            authorName: activeUser?.displayName ?? 'You',
            authorType: 'human',
            content: text,
            createdAt: new Date().toISOString(),
          },
        ],
      }));

      setLiveRunsByChannel((prev) => ({
        ...prev,
        [targetChannelId]: {
          runId: `pending_${Date.now()}`,
          channelId: targetChannelId,
          botId: targetBot?.id ?? '',
          botName: targetBot?.name ?? 'Coworker',
          botSlug: targetBot?.slug ?? 'coworker',
          currentStep: 'Thinking',
          completedSteps: [],
          streamingText: '',
        },
      }));

      const abortController = new AbortController();
      activeAbortControllersRef.current.add(abortController);
      let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
      try {
        const res = await fetch(orgApiPath(`/channels/${encodeURIComponent(targetChannelId)}/agui`, orgId), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'text/event-stream' },
          body: JSON.stringify({ actorUserId: senderId, content: text }),
          signal: abortController.signal,
        });
        if (!res.ok) {
          const err = (await res.json().catch(() => ({}))) as { detail?: string; error?: string };
          onNotify(`Could not send message: ${err.detail ?? err.error ?? `HTTP ${res.status}`}`);
        } else if (res.body) {
          reader = res.body.getReader();
          activeReadersRef.current.add(reader);
          const decoder = new TextDecoder();
          let buf = '';
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            const frames = buf.split('\n\n');
            buf = frames.pop() ?? '';
            for (const frame of frames) {
              const dataLine = frame.split('\n').find((l) => l.startsWith('data: '));
              if (!dataLine) continue;
              try {
                applyAgUiEvent(JSON.parse(dataLine.slice(6)) as AgUiWireEvent, 'post');
              } catch {
                // ignore non-JSON frame
              }
            }
          }
        }
        await Promise.all([refreshMessages(targetChannelId), onRefreshStateRef.current(userIdRef.current)]);
      } catch (err) {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          onNotify(`Send failed: ${err instanceof Error ? err.message : 'Network error'}`);
          await refreshMessages(targetChannelId);
        }
      } finally {
        activeAbortControllersRef.current.delete(abortController);
        if (reader) {
          activeReadersRef.current.delete(reader);
          void reader.cancel().catch(() => {});
        }
        activePostStreamsRef.current.delete(targetChannelId);
        setSendingChannels((prev) => {
          const next = { ...prev };
          delete next[targetChannelId];
          return next;
        });
        setLiveRunsByChannel((prev) => {
          if (!prev[targetChannelId]) return prev;
          const next = { ...prev };
          delete next[targetChannelId];
          return next;
        });
      }
    },
    [orgId, channels, bots, activeUser?.displayName, onNotify, applyAgUiEvent, refreshMessages],
  );

  return {
    messagesByChannel,
    channelCanReplyByChannel,
    liveRunsByChannel,
    sendingChannels,
    sseConnected,
    refreshMessages,
    resetRealtimeState,
    hydrateActiveRuns,
    sendMessage,
  };
}
