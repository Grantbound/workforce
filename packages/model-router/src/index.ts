/**
 * Sovereign BYOM Model Router for Grantbound Workforce.
 * Supports:
 * - Local Apple Silicon Ollama / MLX (OpenAI-compatible /v1/chat/completions)
 * - Self-hosted vLLM / SGLang inside enterprise VPC
 * - OpenAI-compatible & Anthropic Messages API
 * - Data-classification routing (pins restricted data to local/VPC endpoints)
 * - Deterministic local fallback provider for zero-key offline demos & tests
 */

import { BudgetCircuitBreaker, type BudgetCircuitBreakerOptions, type BudgetPolicy, type CircuitBreakerCheck, type UsageRecord } from './circuit-breaker.js';
import { callBedrockConverse, callGeminiGenerateContent, callVertexGenerateContent } from './cloud-providers.js';
import { redactText, redactValue, DEFAULT_DLP_RULES, type DlpRule } from './dlp.js';
import {
  assertSafeOutboundUrl,
  isCloudMetadataHost,
  isLoopbackHost,
  isLoopbackUrl,
  isMulticastOrReservedHost,
  isPrivateOrLoopbackHost,
  resolveSafeOutboundUrl,
  sanitizeUpstreamErrorBody,
  setDefaultDnsLookup,
  ssrfSafeFetch,
  validateOutboundUrlSync,
} from './ssrf.js';

export {
  BudgetCircuitBreaker,
  DEFAULT_BUDGET_POLICY,
  type BudgetCircuitBreakerOptions,
  type BudgetPolicy,
  type CircuitBreakerCheck,
  type UsageRecord,
} from './circuit-breaker.js';
export {
  callBedrockConverse,
  callGeminiGenerateContent,
  callVertexGenerateContent,
  clearCloudAuthCaches,
  createServiceAccountJwtAssertion,
  decodeAwsEventStreamFrame,
  encodeAwsEventStreamFrame,
  isAllowedAmbientAwsHost,
  isAllowedAmbientGcpHost,
  resolveAwsCredentials,
  resolveGcpAccessToken,
  signAwsSigV4Headers,
  type AwsCredentialResolutionHooks,
  type AwsCredentials,
  type AwsEventStreamFrame,
  type AwsEventStreamHeaderValue,
  type BedrockConverseOptions,
  type CloudTurnResult,
  type GcpAccessTokenResult,
  type GcpAuthResolutionHooks,
} from './cloud-providers.js';
export {
  redactText,
  redactValue,
  StreamingDlpRedactor,
  DEFAULT_DLP_RULES,
  type DlpRule,
  type RedactionResult,
  type StreamingDlpRedactorOptions,
  type ValueRedactionResult,
} from './dlp.js';
export {
  assertSafeOutboundUrl,
  isCloudMetadataHost,
  isLoopbackHost,
  isLoopbackUrl,
  isMulticastOrReservedHost,
  isPrivateOrLoopbackHost,
  resolveSafeOutboundUrl,
  sanitizeUpstreamErrorBody,
  setDefaultDnsLookup,
  ssrfSafeFetch,
  validateOutboundUrlSync,
  type DnsLookupFn,
  type OutboundUrlValidationOptions,
  type ResolvedOutboundUrl,
  type SsrfSafeFetchOptions,
} from './ssrf.js';

export type ModelProviderKind = 'ollama' | 'mlx' | 'vllm' | 'openai-compat' | 'anthropic' | 'gemini' | 'bedrock' | 'vertex' | 'local-sim';
export type DataSensitivity = 'public' | 'personal' | 'confidential' | 'restricted';
export type ModelTier = 'fast' | 'balanced' | 'reasoning';

export interface ModelEndpoint {
  id: string;
  label: string;
  provider: ModelProviderKind;
  model: string;
  baseUrl?: string;
  apiKey?: string;
  /** True for local Mac mini M4 (Ollama/MLX) or VPC-private endpoints (Bedrock/Vertex/vLLM). */
  sovereignVpcOnly: boolean;
  /** True when the provider guarantees zero data retention (no prompt logging/training). */
  zeroDataRetention?: boolean;
  /** Capability/latency tier for automatic model tiering. */
  tier?: ModelTier;
  /** Optional default max output tokens for this endpoint (used by Anthropic; defaults to 4096). */
  maxTokens?: number;
  costPer1kInputUsd?: number;
  costPer1kOutputUsd?: number;
}

export interface LocalProviderDetection {
  ollama: { reachable: boolean; baseUrl: string; models: string[] };
  mlx: { reachable: boolean; baseUrl: string; models: string[] };
}

export interface EndpointTestResult {
  ok: boolean;
  latencyMs: number;
  provider: ModelProviderKind;
  model: string;
  message: string;
}

export interface RouterMessageImage {
  mimeType: 'image/png' | 'image/jpeg' | 'image/gif' | 'image/webp';
  /** Raw base64 payload (no data: prefix). */
  base64: string;
  name?: string;
}

export interface RouterMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  images?: RouterMessageImage[];
  toolCallId?: string;
  toolName?: string;
  toolCalls?: RouterToolCall[];
}

export interface RouterToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface RouterToolCall {
  id: string;
  name: string;
  arguments: Record<string, unknown>;
}

export interface ModelTurnRequest {
  scopeKey: string;
  messages: RouterMessage[];
  tools?: RouterToolSpec[];
  sensitivity?: DataSensitivity;
  preferredEndpointId?: string;
  /** Require endpoints with zeroDataRetention: true (or sovereignVpcOnly: true); fails closed with ZDR_POLICY_BLOCKED. */
  requireZdr?: boolean;
  /** Preferred model capability/latency tier ('fast' | 'balanced' | 'reasoning'). */
  preferredTier?: ModelTier;
  /** Optional per-turn max output tokens override (takes precedence over endpoint.maxTokens). */
  maxTokens?: number;
  /** Optional reasoning/thinking effort hint ('low' | 'medium' | 'high') forwarded to OpenAI-compatible endpoints. */
  reasoningEffort?: string;
  toolCallsInRun?: number;
  budgetPolicy?: Partial<BudgetPolicy>;
  enableDlp?: boolean;
  extraSecrets?: readonly { name: string; value: string }[];
  signal?: AbortSignal;
  timeoutMs?: number;
  onTextDelta?: (delta: string) => void;
}

export interface ModelTurnResponse {
  endpointId: string;
  model: string;
  text: string;
  toolCalls: RouterToolCall[];
  usage: {
    inputTokens: number;
    outputTokens: number;
    estimatedUsd: number;
  };
  dlpRedactions: number;
  streamed?: boolean;
  stopReason?: string;
}

export async function detectLocalProviders(): Promise<LocalProviderDetection> {
  const ollamaUrl = (process.env.OLLAMA_BASE_URL ?? 'http://127.0.0.1:11434').replace(/\/v1\/?$/, '').replace(/\/$/, '');
  const mlxUrl = (process.env.MLX_BASE_URL ?? 'http://127.0.0.1:8080/v1').replace(/\/$/, '');

  const probeOllama = async () => {
    try {
      const res = await ssrfSafeFetch(
        `${ollamaUrl}/api/tags`,
        { redirect: 'error', signal: AbortSignal.timeout(1200) },
        { allowHttpLoopback: true, allowPrivateVpc: false },
      );
      if (!res.ok) return { reachable: false, baseUrl: ollamaUrl, models: [] };
      const json = (await res.json()) as { models?: Array<{ name?: string }> };
      const models = (json.models ?? []).map((m) => m.name).filter((n): n is string => Boolean(n));
      return { reachable: true, baseUrl: ollamaUrl, models };
    } catch {
      return { reachable: false, baseUrl: ollamaUrl, models: [] };
    }
  };

  const probeMlx = async () => {
    try {
      const res = await ssrfSafeFetch(
        `${mlxUrl}/models`,
        { redirect: 'error', signal: AbortSignal.timeout(1200) },
        { allowHttpLoopback: true, allowPrivateVpc: false },
      );
      if (!res.ok) return { reachable: false, baseUrl: mlxUrl, models: [] };
      const json = (await res.json()) as { data?: Array<{ id?: string }> };
      const models = (json.data ?? []).map((m) => m.id).filter((n): n is string => Boolean(n));
      return { reachable: true, baseUrl: mlxUrl, models };
    } catch {
      return { reachable: false, baseUrl: mlxUrl, models: [] };
    }
  };

  const [ollama, mlx] = await Promise.all([probeOllama(), probeMlx()]);
  return { ollama, mlx };
}

export interface ModelRouterOptions {
  /** Permit fallback to offline local-sim when endpoints are empty or removed. Defaults to false. */
  allowSimulated?: boolean;
}

export class ModelRouter {
  private readonly endpoints = new Map<string, ModelEndpoint>();
  private defaultEndpointId?: string;
  readonly circuitBreaker: BudgetCircuitBreaker;
  private dlpRedactionTotal = 0;
  private readonly allowSimulated: boolean;

  constructor(
    endpoints: ModelEndpoint[] = [],
    circuitBreaker = new BudgetCircuitBreaker(),
    options?: ModelRouterOptions,
  ) {
    this.circuitBreaker = circuitBreaker;
    this.allowSimulated = Boolean(options?.allowSimulated);
    for (const ep of endpoints) {
      this.endpoints.set(ep.id, ep);
    }
    if (this.endpoints.size === 0) {
      if (options?.allowSimulated !== false && process.env.GRANTBOUND_ALLOW_SIMULATED !== 'false') {
        this.ensureFallbackSim();
      }
    } else {
      this.defaultEndpointId = endpoints[0]?.id;
    }
  }

  private ensureFallbackSim(): void {
    if (this.endpoints.size === 0) {
      this.endpoints.set('local-sim', {
        id: 'local-sim',
        label: 'Local Deterministic Simulator (Offline)',
        provider: 'local-sim',
        model: 'grantbound-local-sim-v1',
        sovereignVpcOnly: true,
        costPer1kInputUsd: 0,
        costPer1kOutputUsd: 0,
      });
      this.defaultEndpointId = 'local-sim';
    }
  }

  getDlpStats(): { totalRedactions: number; rulesCount: number } {
    return { totalRedactions: this.dlpRedactionTotal, rulesCount: DEFAULT_DLP_RULES.length };
  }

  registerEndpoint(endpoint: ModelEndpoint, options?: { makeDefault?: boolean }): void {
    // Once a real provider is configured, drop the placeholder local-sim unless explicitly re-registered
    if (endpoint.provider !== 'local-sim' && this.endpoints.has('local-sim')) {
      this.endpoints.delete('local-sim');
    }
    this.endpoints.set(endpoint.id, endpoint);
    if (options?.makeDefault || !this.defaultEndpointId || this.defaultEndpointId === 'local-sim') {
      this.defaultEndpointId = endpoint.id;
    }
  }

  removeEndpoint(id: string, options?: { allowSimulated?: boolean }): boolean {
    const existed = this.endpoints.delete(id);
    if (this.defaultEndpointId === id) {
      this.defaultEndpointId = [...this.endpoints.keys()][0];
    }
    if (options?.allowSimulated === true || this.allowSimulated) {
      this.ensureFallbackSim();
    }
    return existed;
  }

  setDefaultEndpoint(id: string): void {
    if (!this.endpoints.has(id)) {
      throw new Error(`MODEL_ENDPOINT_NOT_FOUND: ${id}`);
    }
    this.defaultEndpointId = id;
  }

  getDefaultEndpointId(): string | undefined {
    return this.defaultEndpointId;
  }

  hasRealEndpoint(): boolean {
    return [...this.endpoints.values()].some((e) => e.provider !== 'local-sim');
  }

  listEndpoints(): Array<Omit<ModelEndpoint, 'apiKey'> & { hasApiKey: boolean; isDefault: boolean }> {
    return [...this.endpoints.values()].map(({ apiKey, ...rest }) => ({
      ...rest,
      hasApiKey: Boolean(apiKey),
      isDefault: rest.id === this.defaultEndpointId,
    }));
  }

  selectEndpoint(
    sensitivity: DataSensitivity = 'confidential',
    preferredEndpointId?: string,
    options: { requireZdr?: boolean; preferredTier?: ModelTier } = {},
  ): ModelEndpoint {
    const requireSovereign = sensitivity === 'restricted';
    const requireZdr = Boolean(options.requireZdr);
    const isSovereignOk = (e: ModelEndpoint) => !requireSovereign || Boolean(e.sovereignVpcOnly);
    const isZdrOk = (e: ModelEndpoint) => !requireZdr || Boolean(e.zeroDataRetention || e.sovereignVpcOnly);

    if (preferredEndpointId) {
      const preferred = this.endpoints.get(preferredEndpointId);
      if (!preferred) {
        throw new Error(`MODEL_ENDPOINT_NOT_FOUND: Preferred endpoint "${preferredEndpointId}" is not configured.`);
      }
      if (!isSovereignOk(preferred)) {
        throw new Error(
          `DATA_CLASSIFICATION_BLOCKED: Endpoint "${preferred.id}" is not sovereign/VPC-only and cannot process "restricted" data.`,
        );
      }
      if (!isZdrOk(preferred)) {
        throw new Error(
          `ZDR_POLICY_BLOCKED: Endpoint "${preferred.id}" does not guarantee zero data retention (zeroDataRetention or sovereignVpcOnly required).`,
        );
      }
      return preferred;
    }

    const all = [...this.endpoints.values()];
    const sovereignEligible = all.filter(isSovereignOk);
    if (requireSovereign && sovereignEligible.length === 0) {
      throw new Error(
        'DATA_CLASSIFICATION_BLOCKED: No sovereign/VPC-only endpoint is available to process "restricted" data.',
      );
    }

    const eligible = sovereignEligible.filter(isZdrOk);
    if (requireZdr && eligible.length === 0) {
      throw new Error(
        'ZDR_POLICY_BLOCKED: No endpoint with zeroDataRetention or sovereignVpcOnly is available.',
      );
    }
    if (eligible.length === 0) {
      throw new Error(`NO_ELIGIBLE_MODEL_ENDPOINT: No endpoint available for sensitivity "${sensitivity}".`);
    }

    if (options.preferredTier) {
      const tierMatches = eligible.filter((e) => e.tier === options.preferredTier);
      if (tierMatches.length > 0) {
        const defaultMatch = this.defaultEndpointId
          ? tierMatches.find((e) => e.id === this.defaultEndpointId)
          : undefined;
        return defaultMatch ?? tierMatches[0]!;
      }
    }

    if (this.defaultEndpointId) {
      const def = eligible.find((e) => e.id === this.defaultEndpointId);
      if (def) return def;
    }

    return eligible[0]!;
  }

  async testEndpoint(
    endpoint: ModelEndpoint,
    options?: { allowAmbientCredentials?: boolean },
  ): Promise<EndpointTestResult> {
    const started = Date.now();
    try {
      if (endpoint.provider === 'local-sim') {
        return {
          ok: true,
          latencyMs: Date.now() - started,
          provider: endpoint.provider,
          model: endpoint.model,
          message: 'Offline deterministic simulator ready.',
        };
      }
      const pingMessages: RouterMessage[] = [
        { role: 'user', content: 'Reply with OK.' },
      ];
      const signal = AbortSignal.timeout(12_000);
      let outText = '';
      if (endpoint.provider === 'anthropic') {
        const res = await this.callAnthropic(endpoint, pingMessages, [], signal);
        outText = res.text;
      } else if (endpoint.provider === 'gemini') {
        const res = await callGeminiGenerateContent(endpoint, pingMessages, [], signal);
        outText = res.text;
      } else if (endpoint.provider === 'bedrock') {
        const res = await callBedrockConverse(endpoint, pingMessages, [], signal, {
          allowAmbientCredentials: options?.allowAmbientCredentials,
        });
        outText = res.text;
      } else if (endpoint.provider === 'vertex') {
        const res = await callVertexGenerateContent(endpoint, pingMessages, [], signal, undefined, {
          allowAmbientCredentials: options?.allowAmbientCredentials,
        });
        outText = res.text;
      } else {
        const res = await this.callOpenAiCompat(endpoint, pingMessages, [], signal);
        outText = res.text;
      }
      return {
        ok: true,
        latencyMs: Date.now() - started,
        provider: endpoint.provider,
        model: endpoint.model,
        message: `Connected to ${endpoint.model}${outText ? ` ("${outText.trim().slice(0, 40)}")` : ''}`,
      };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Date.now() - started,
        provider: endpoint.provider,
        model: endpoint.model,
        message: err instanceof Error ? err.message : String(err),
      };
    }
  }

  private listCandidateEndpoints(
    sensitivity: DataSensitivity = 'confidential',
    preferredEndpointId?: string,
    options: { requireZdr?: boolean; preferredTier?: ModelTier } = {},
  ): ModelEndpoint[] {
    const primary = this.selectEndpoint(sensitivity, preferredEndpointId, options);
    const requireSovereign = sensitivity === 'restricted';
    const requireZdr = Boolean(options.requireZdr);
    const fallbacks = [...this.endpoints.values()].filter(
      (e) =>
        e.id !== primary.id &&
        e.provider !== 'local-sim' &&
        (!requireSovereign || e.sovereignVpcOnly) &&
        (!requireZdr || Boolean(e.zeroDataRetention || e.sovereignVpcOnly)),
    );
    if (options.preferredTier) {
      fallbacks.sort((a, b) => {
        const aMatch = a.tier === options.preferredTier ? 0 : 1;
        const bMatch = b.tier === options.preferredTier ? 0 : 1;
        return aMatch - bMatch;
      });
    }
    return [primary, ...fallbacks];
  }

  private async invokeEndpointOnce(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal: AbortSignal | undefined,
    timeoutMs: number,
    onTextDelta?: (delta: string) => void,
    maxTokens?: number,
    reasoningEffort?: string,
  ): Promise<{
    text: string;
    toolCalls: RouterToolCall[];
    inputTokens: number;
    outputTokens: number;
    streamed?: boolean;
    stopReason?: string;
  }> {
    if (endpoint.provider === 'local-sim') {
      return this.runLocalSim(messages, tools);
    }
    const timeoutSignal = AbortSignal.timeout(timeoutMs);
    const combinedSignal = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

    if (endpoint.provider === 'anthropic') {
      return this.callAnthropic(endpoint, messages, tools, combinedSignal, onTextDelta, maxTokens);
    }
    if (endpoint.provider === 'gemini') {
      return callGeminiGenerateContent(endpoint, messages, tools, combinedSignal, onTextDelta, { maxTokens });
    }
    if (endpoint.provider === 'bedrock') {
      return callBedrockConverse(endpoint, messages, tools, combinedSignal, { onTextDelta, maxTokens });
    }
    if (endpoint.provider === 'vertex') {
      return callVertexGenerateContent(endpoint, messages, tools, combinedSignal, onTextDelta, { maxTokens });
    }
    return this.callOpenAiCompat(endpoint, messages, tools, combinedSignal, onTextDelta, reasoningEffort, maxTokens);
  }

  async complete(req: ModelTurnRequest): Promise<ModelTurnResponse> {
    if (req.signal?.aborted) {
      throw new Error('RUN_ABORTED: Killed out-of-band before model call.');
    }

    const budgetCheck = this.circuitBreaker.checkBudget(req.scopeKey, req.toolCallsInRun ?? 0, req.budgetPolicy);
    if (!budgetCheck.allowed) {
      throw new Error(`${budgetCheck.code}: ${budgetCheck.reason}`);
    }

    const candidates = this.listCandidateEndpoints(req.sensitivity ?? 'confidential', req.preferredEndpointId, {
      requireZdr: req.requireZdr,
      preferredTier: req.preferredTier,
    });

    let dlpRedactions = 0;
    const sanitizedMessages = req.messages.map((m) => {
      if (req.enableDlp === false) return m;
      const res = redactText(m.content, req.extraSecrets);
      dlpRedactions += res.redactions.reduce((acc, r) => acc + r.count, 0);

      let sanitizedToolCalls = m.toolCalls;
      if (m.toolCalls && m.toolCalls.length > 0) {
        sanitizedToolCalls = m.toolCalls.map((tc) => {
          const argRes = redactValue(tc.arguments, req.extraSecrets);
          dlpRedactions += argRes.totalRedactions;
          return { ...tc, arguments: argRes.value };
        });
      }

      return {
        ...m,
        content: res.text,
        ...(sanitizedToolCalls !== undefined ? { toolCalls: sanitizedToolCalls } : {}),
      };
    });
    this.dlpRedactionTotal += dlpRedactions;

    const timeoutMs = req.timeoutMs ?? 60_000;
    let chosenEndpoint = candidates[0]!;
    let result:
      | {
          text: string;
          toolCalls: RouterToolCall[];
          inputTokens: number;
          outputTokens: number;
          streamed?: boolean;
          stopReason?: string;
        }
      | undefined;
    let lastError: unknown;
    let emittedAnyDelta = false;
    let nonRetryableFailClosed = false;
    const trackedOnTextDelta = req.onTextDelta
      ? (delta: string) => {
          if (delta.length > 0) emittedAnyDelta = true;
          req.onTextDelta?.(delta);
        }
      : undefined;

    for (const endpoint of candidates) {
      if (emittedAnyDelta || nonRetryableFailClosed) break;
      chosenEndpoint = endpoint;
      const maxAttempts = endpoint.provider === 'local-sim' ? 1 : 3;
      let endpointSucceeded = false;

      for (let attempt = 1; attempt <= maxAttempts; attempt++) {
        if (req.signal?.aborted) {
          throw new Error('RUN_ABORTED: Killed out-of-band during model call.');
        }
        try {
          result = await this.invokeEndpointOnce(
            endpoint,
            sanitizedMessages,
            req.tools ?? [],
            req.signal,
            timeoutMs,
            trackedOnTextDelta,
            req.maxTokens,
            req.reasoningEffort,
          );
          endpointSucceeded = true;
          break;
        } catch (err) {
          lastError = err;
          // Never retry or failover once any streamed text delta was already delivered or on non-retryable client/policy/SSRF errors
          const retryable = isRetryableModelError(err);
          if (!retryable) {
            nonRetryableFailClosed = true;
            break;
          }
          if (emittedAnyDelta || req.signal?.aborted || attempt === maxAttempts) {
            break;
          }
          const backoffMs = Math.min(2000, 250 * 2 ** (attempt - 1));
          await sleepWithAbort(backoffMs, req.signal);
        }
      }
      if (endpointSucceeded || emittedAnyDelta || nonRetryableFailClosed) break;
    }

    if (!result) {
      throw lastError instanceof Error ? lastError : new Error(String(lastError ?? 'MODEL_CALL_FAILED'));
    }

    const toolOutputChars = result.toolCalls.reduce(
      (sum, tc) => sum + tc.name.length + JSON.stringify(tc.arguments ?? {}).length,
      0,
    );
    const inputTokens = result.inputTokens > 0 ? result.inputTokens : estimateTokens(sanitizedMessages);
    const outputTokens =
      result.outputTokens > 0 ? result.outputTokens : Math.max(1, Math.ceil((result.text.length + toolOutputChars) / 4));

    const estimatedUsd =
      (inputTokens / 1000) * (chosenEndpoint.costPer1kInputUsd ?? 0) +
      (outputTokens / 1000) * (chosenEndpoint.costPer1kOutputUsd ?? 0);

    this.circuitBreaker.recordUsage(req.scopeKey, inputTokens, outputTokens, estimatedUsd);

    return {
      endpointId: chosenEndpoint.id,
      model: chosenEndpoint.model,
      text: result.text,
      toolCalls: result.toolCalls,
      usage: {
        inputTokens,
        outputTokens,
        estimatedUsd: Number(estimatedUsd.toFixed(6)),
      },
      dlpRedactions,
      streamed: result.streamed,
      stopReason: result.stopReason,
    };
  }

  private async callOpenAiCompat(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal?: AbortSignal,
    onTextDelta?: (delta: string) => void,
    reasoningEffort?: string,
    maxTokens?: number,
  ): Promise<{
    text: string;
    toolCalls: RouterToolCall[];
    inputTokens: number;
    outputTokens: number;
    streamed?: boolean;
    stopReason?: string;
  }> {
    let base = (endpoint.baseUrl ?? (endpoint.provider === 'ollama' ? 'http://127.0.0.1:11434/v1' : 'https://api.openai.com/v1')).replace(/\/$/, '');
    let isAzureFoundry = false;
    try {
      const host = new URL(base).hostname.toLowerCase();
      isAzureFoundry = host.endsWith('.openai.azure.com') || host.endsWith('.services.ai.azure.com');
    } catch {
      isAzureFoundry = false;
    }
    if (endpoint.provider === 'ollama' && !base.endsWith('/v1')) {
      base = `${base}/v1`;
    }
    const targetUrl = base.includes('/chat/completions')
      ? base
      : isAzureFoundry && base.includes('/openai/deployments/')
        ? `${base}/chat/completions${base.includes('api-version=') ? '' : '?api-version=2024-10-21'}`
        : `${base}/chat/completions`;
    const isLocalOrVpcProvider =
      endpoint.provider === 'ollama' ||
      endpoint.provider === 'mlx' ||
      endpoint.provider === 'vllm' ||
      (endpoint.provider === 'openai-compat' && Boolean(endpoint.sovereignVpcOnly));
    const ssrfOpts = {
      allowHttpLoopback: isLocalOrVpcProvider,
      allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
      allowHttpPrivateVpc: isLocalOrVpcProvider && Boolean(endpoint.sovereignVpcOnly),
    };

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (endpoint.apiKey) {
      if (isAzureFoundry) {
        headers['api-key'] = endpoint.apiKey;
      } else {
        headers['Authorization'] = `Bearer ${endpoint.apiKey}`;
      }
    }

    const serializedMessages = messages.map((m) => {
      if (m.role === 'assistant' && m.toolCalls && m.toolCalls.length > 0) {
        return {
          role: 'assistant',
          content: m.content || null,
          tool_calls: m.toolCalls.map((tc) => ({
            id: tc.id,
            type: 'function',
            function: { name: tc.name, arguments: JSON.stringify(tc.arguments ?? {}) },
          })),
        };
      }
      if (m.role === 'tool') {
        return {
          role: 'tool',
          tool_call_id: m.toolCallId ?? `tc_${Date.now()}`,
          ...(m.toolName ? { name: m.toolName } : {}),
          content: m.content,
        };
      }
      if (m.role === 'user' && m.images && m.images.length > 0) {
        const parts: Array<Record<string, unknown>> = [];
        if (m.content) parts.push({ type: 'text', text: m.content });
        for (const img of m.images) {
          parts.push({
            type: 'image_url',
            image_url: { url: `data:${img.mimeType};base64,${img.base64}` },
          });
        }
        return { role: 'user', content: parts };
      }
      return { role: m.role, content: m.content };
    });

    const wantStream = Boolean(onTextDelta);
    const normalizedEffort = reasoningEffort?.trim().toLowerCase();
    const wireEffort =
      normalizedEffort && !['default', 'auto', 'automatic', 'none', 'off'].includes(normalizedEffort)
        ? normalizedEffort
        : undefined;
    const resolvedMaxTokens =
      typeof maxTokens === 'number' && Number.isInteger(maxTokens) && maxTokens > 0
        ? maxTokens
        : typeof endpoint.maxTokens === 'number' && Number.isInteger(endpoint.maxTokens) && endpoint.maxTokens > 0
          ? endpoint.maxTokens
          : undefined;
    const body: Record<string, unknown> = {
      model: endpoint.model,
      messages: serializedMessages,
      ...(resolvedMaxTokens ? { max_tokens: resolvedMaxTokens } : {}),
      ...(wantStream ? { stream: true, stream_options: { include_usage: true } } : {}),
      ...(wireEffort && endpoint.provider === 'openai-compat' ? { reasoning_effort: wireEffort } : {}),
    };
    if (tools.length > 0) {
      body['tools'] = tools.map((t) => ({
        type: 'function',
        function: { name: t.name, description: t.description, parameters: t.inputSchema },
      }));
    }

    const res = await ssrfSafeFetch(
      targetUrl,
      {
        method: 'POST',
        headers,
        body: JSON.stringify(body),
        redirect: 'error',
        signal,
      },
      ssrfOpts,
    );
    if (!res.ok) {
      throw new Error(`MODEL_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (wantStream && contentType.includes('text/event-stream') && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let fullText = '';
      let promptTokens = 0;
      let completionTokens = 0;
      let finishReason: string | undefined;
      const toolCallsOrdered: Array<{ id: string; name: string; argumentsJson: string }> = [];
      const indexToSlot = new Map<number, number>();
      let lastToolSlot = -1;

      const processLine = (rawLine: string) => {
        const line = rawLine.trim();
        if (!line.startsWith('data:')) return;
        const payload = line.slice(5).trim();
        if (!payload || payload === '[DONE]') return;
        try {
          const chunk = JSON.parse(payload) as {
            choices?: Array<{
              finish_reason?: string | null;
              delta?: {
                content?: string | null;
                tool_calls?: Array<{
                  index?: number;
                  id?: string;
                  function?: { name?: string; arguments?: string };
                }>;
              };
            }>;
            usage?: { prompt_tokens?: number; completion_tokens?: number } | null;
          };
          const choice0 = chunk.choices?.[0];
          if (choice0?.finish_reason) finishReason = choice0.finish_reason;
          const deltaObj = choice0?.delta;
          if (deltaObj?.content) {
            fullText += deltaObj.content;
            onTextDelta?.(deltaObj.content);
          }
          if (Array.isArray(deltaObj?.tool_calls)) {
            for (const tcDelta of deltaObj.tool_calls) {
              let slot: number;
              if (typeof tcDelta.index === 'number') {
                const existingSlot = indexToSlot.get(tcDelta.index);
                if (
                  existingSlot !== undefined &&
                  tcDelta.id &&
                  toolCallsOrdered[existingSlot]?.id &&
                  toolCallsOrdered[existingSlot]!.id !== tcDelta.id
                ) {
                  slot = toolCallsOrdered.length;
                  toolCallsOrdered.push({ id: tcDelta.id, name: '', argumentsJson: '' });
                  indexToSlot.set(tcDelta.index, slot);
                } else if (existingSlot !== undefined) {
                  slot = existingSlot;
                } else {
                  slot = toolCallsOrdered.length;
                  toolCallsOrdered.push({ id: tcDelta.id ?? '', name: '', argumentsJson: '' });
                  indexToSlot.set(tcDelta.index, slot);
                }
              } else if (tcDelta.id || lastToolSlot < 0) {
                slot = toolCallsOrdered.length;
                toolCallsOrdered.push({ id: tcDelta.id ?? '', name: '', argumentsJson: '' });
              } else {
                slot = lastToolSlot;
              }
              lastToolSlot = slot;
              const entry = toolCallsOrdered[slot]!;
              if (tcDelta.id && !entry.id) entry.id = tcDelta.id;
              if (tcDelta.function?.name) entry.name += tcDelta.function.name;
              if (tcDelta.function?.arguments) entry.argumentsJson += tcDelta.function.arguments;
            }
          }
          if (chunk.usage && typeof chunk.usage === 'object') {
            if (typeof chunk.usage.prompt_tokens === 'number' && Number.isFinite(chunk.usage.prompt_tokens)) {
              promptTokens = chunk.usage.prompt_tokens;
            }
            if (typeof chunk.usage.completion_tokens === 'number' && Number.isFinite(chunk.usage.completion_tokens)) {
              completionTokens = chunk.usage.completion_tokens;
            }
          }
        } catch {
          // ignore partial SSE comments
        }
      };

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const rawLine of lines) processLine(rawLine);
      }
      if (buffer.trim()) processLine(buffer);

      const toolCalls: RouterToolCall[] = toolCallsOrdered
        .filter((entry) => Boolean(entry.name))
        .map((entry, idx) => ({
          id: entry.id || `tc_${Date.now()}_${idx}`,
          name: entry.name,
          arguments: safeJsonParse(entry.argumentsJson),
        }));
      const toolJsonChars = toolCallsOrdered.reduce((acc, e) => acc + e.name.length + e.argumentsJson.length, 0);

      return {
        text: fullText,
        toolCalls,
        inputTokens: promptTokens || estimateTokens(messages),
        outputTokens: completionTokens || Math.ceil((fullText.length + toolJsonChars) / 4),
        streamed: true,
        stopReason: finishReason,
      };
    }

    const json = (await res.json()) as {
      choices?: Array<{
        finish_reason?: string | null;
        message?: {
          content?: string | null;
          tool_calls?: Array<{ id: string; function: { name: string; arguments: string } }>;
        };
      }>;
      usage?: { prompt_tokens?: number; completion_tokens?: number };
    };
    const choice0 = json.choices?.[0];
    const msg = choice0?.message;
    const toolCalls: RouterToolCall[] = (msg?.tool_calls ?? []).map((tc) => ({
      id: tc.id,
      name: tc.function.name,
      arguments: safeJsonParse(tc.function.arguments),
    }));
    const fullText = msg?.content ?? '';
    if (wantStream && fullText) onTextDelta?.(fullText);
    return {
      text: fullText,
      toolCalls,
      inputTokens: json.usage?.prompt_tokens ?? estimateTokens(messages),
      outputTokens: json.usage?.completion_tokens ?? Math.ceil(fullText.length / 4),
      streamed: false,
      stopReason: choice0?.finish_reason ?? undefined,
    };
  }

  private async callAnthropic(
    endpoint: ModelEndpoint,
    messages: RouterMessage[],
    tools: RouterToolSpec[],
    signal?: AbortSignal,
    onTextDelta?: (delta: string) => void,
    maxTokens?: number,
  ): Promise<{
    text: string;
    toolCalls: RouterToolCall[];
    inputTokens: number;
    outputTokens: number;
    streamed?: boolean;
    stopReason?: string;
  }> {
    const base = (endpoint.baseUrl ?? 'https://api.anthropic.com').replace(/\/$/, '');
    const targetUrl = `${base}/v1/messages`;

    const systemPrompt = messages
      .filter((m) => m.role === 'system')
      .map((m) => m.content)
      .join('\n\n');

    const anthropicMessages: Array<Record<string, unknown>> = [];
    const appendUserBlock = (block: Record<string, unknown>, rawText?: string) => {
      const prev = anthropicMessages[anthropicMessages.length - 1];
      if (prev && prev.role === 'user') {
        if (Array.isArray(prev.content)) {
          (prev.content as Array<Record<string, unknown>>).push(block);
        } else if (typeof prev.content === 'string') {
          if (rawText !== undefined) {
            prev.content = prev.content ? `${prev.content}\n\n${rawText}` : rawText;
          } else {
            prev.content = [{ type: 'text', text: prev.content }, block];
          }
        }
        return;
      }
      anthropicMessages.push({
        role: 'user',
        content: rawText !== undefined ? rawText : [block],
      });
    };
    for (const m of messages) {
      if (m.role === 'system') continue;
      if (m.role === 'assistant') {
        const blocks: Array<Record<string, unknown>> = [];
        if (m.content) blocks.push({ type: 'text', text: m.content });
        for (const tc of m.toolCalls ?? []) {
          blocks.push({ type: 'tool_use', id: tc.id, name: tc.name, input: tc.arguments ?? {} });
        }
        if (blocks.length > 0) {
          anthropicMessages.push({ role: 'assistant', content: blocks });
        }
        continue;
      }
      if (m.role === 'tool') {
        appendUserBlock({
          type: 'tool_result',
          tool_use_id: m.toolCallId ?? `tc_${Date.now()}`,
          content: m.content,
        });
        continue;
      }
      if (m.images && m.images.length > 0) {
        if (m.content) {
          appendUserBlock({ type: 'text', text: m.content });
        }
        for (const img of m.images) {
          appendUserBlock({
            type: 'image',
            source: {
              type: 'base64',
              media_type: img.mimeType,
              data: img.base64,
            },
          });
        }
      } else {
        appendUserBlock({ type: 'text', text: m.content }, m.content);
      }
    }

    const wantStream = Boolean(onTextDelta);
    const resolvedMaxTokens =
      typeof maxTokens === 'number' && Number.isInteger(maxTokens) && maxTokens > 0
        ? maxTokens
        : typeof endpoint.maxTokens === 'number' && Number.isInteger(endpoint.maxTokens) && endpoint.maxTokens > 0
          ? endpoint.maxTokens
          : 4096;
    const body: Record<string, unknown> = {
      model: endpoint.model,
      max_tokens: resolvedMaxTokens,
      ...(systemPrompt ? { system: systemPrompt } : {}),
      messages: anthropicMessages,
      ...(wantStream ? { stream: true } : {}),
    };
    if (tools.length > 0) {
      body['tools'] = tools.map((t) => ({
        name: t.name,
        description: t.description,
        input_schema: t.inputSchema,
      }));
    }

    const res = await ssrfSafeFetch(
      targetUrl,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'anthropic-version': '2023-06-01',
          ...(endpoint.apiKey ? { 'x-api-key': endpoint.apiKey } : {}),
        },
        body: JSON.stringify(body),
        redirect: 'error',
        signal,
      },
      {
        allowHttpLoopback: false,
        allowPrivateVpc: Boolean(endpoint.sovereignVpcOnly),
      },
    );
    if (!res.ok) {
      throw new Error(`ANTHROPIC_HTTP_${res.status}: ${sanitizeUpstreamErrorBody(await res.text())}`);
    }

    const contentType = res.headers.get('content-type') ?? '';
    if (wantStream && contentType.includes('text/event-stream') && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      let fullText = '';
      let inputTokens = 0;
      let outputTokens = 0;
      let stopReason: string | undefined;
      const toolBlocks = new Map<
        number,
        { id: string; name: string; partialJson: string; initialInput?: Record<string, unknown> }
      >();

      const processLine = (rawLine: string) => {
        const line = rawLine.trim();
        if (!line.startsWith('data:')) return;
        const payload = line.slice(5).trim();
        if (!payload) return;
        try {
          const ev = JSON.parse(payload) as {
            type?: string;
            index?: number;
            content_block?: {
              type?: string;
              id?: string;
              name?: string;
              text?: string;
              input?: Record<string, unknown>;
            };
            delta?: { type?: string; text?: string; partial_json?: string; stop_reason?: string };
            message?: { usage?: { input_tokens?: number }; stop_reason?: string };
            usage?: { output_tokens?: number };
          };
          if (ev.type === 'content_block_start') {
            if (ev.content_block?.type === 'tool_use' && ev.content_block.name) {
              const idx = typeof ev.index === 'number' ? ev.index : toolBlocks.size;
              toolBlocks.set(idx, {
                id: ev.content_block.id || `toolu_${Date.now()}_${idx}`,
                name: ev.content_block.name,
                partialJson: '',
                initialInput: ev.content_block.input,
              });
            } else if (ev.content_block?.type === 'text' && ev.content_block.text) {
              fullText += ev.content_block.text;
              onTextDelta?.(ev.content_block.text);
            }
          }
          if (ev.type === 'content_block_delta') {
            if (ev.delta?.type === 'text_delta' && ev.delta.text) {
              fullText += ev.delta.text;
              onTextDelta?.(ev.delta.text);
            } else if (ev.delta?.type === 'input_json_delta' && typeof ev.delta.partial_json === 'string') {
              const idx = typeof ev.index === 'number' ? ev.index : toolBlocks.size - 1;
              const block = toolBlocks.get(idx);
              if (block) {
                block.partialJson += ev.delta.partial_json;
              }
            }
          }
          if (ev.type === 'message_delta' && ev.delta?.stop_reason) {
            stopReason = ev.delta.stop_reason;
          }
          if (ev.message?.stop_reason) stopReason = ev.message.stop_reason;
          if (ev.message?.usage?.input_tokens) inputTokens = ev.message.usage.input_tokens;
          if (ev.usage?.output_tokens) outputTokens = ev.usage.output_tokens;
        } catch {
          // ignore non-JSON lines
        }
      };

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n');
        buffer = lines.pop() ?? '';
        for (const rawLine of lines) processLine(rawLine);
      }
      if (buffer.trim()) processLine(buffer);

      const toolCalls: RouterToolCall[] = [...toolBlocks.entries()]
        .sort(([a], [b]) => a - b)
        .map(([, block]) => ({
          id: block.id,
          name: block.name,
          arguments: block.partialJson.trim()
            ? safeJsonParse(block.partialJson)
            : (block.initialInput ?? {}),
        }));
      const toolJsonChars = [...toolBlocks.values()].reduce((acc, b) => acc + b.name.length + b.partialJson.length, 0);

      return {
        text: fullText,
        toolCalls,
        inputTokens: inputTokens || estimateTokens(messages),
        outputTokens: outputTokens || Math.ceil((fullText.length + toolJsonChars) / 4),
        streamed: true,
        stopReason,
      };
    }

    const json = (await res.json()) as {
      stop_reason?: string;
      content?: Array<{ type: string; text?: string; id?: string; name?: string; input?: Record<string, unknown> }>;
      usage?: { input_tokens?: number; output_tokens?: number };
    };
    const textParts: string[] = [];
    const toolCalls: RouterToolCall[] = [];
    for (const block of json.content ?? []) {
      if (block.type === 'text' && block.text) textParts.push(block.text);
      if (block.type === 'tool_use' && block.id && block.name) {
        toolCalls.push({ id: block.id, name: block.name, arguments: block.input ?? {} });
      }
    }
    const fullText = textParts.join('\n');
    if (wantStream && fullText) onTextDelta?.(fullText);
    return {
      text: fullText,
      toolCalls,
      inputTokens: json.usage?.input_tokens ?? estimateTokens(messages),
      outputTokens: json.usage?.output_tokens ?? Math.ceil(fullText.length / 4),
      streamed: false,
      stopReason: json.stop_reason,
    };
  }

  private runLocalSim(
    messages: RouterMessage[],
    tools: RouterToolSpec[],
  ): { text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number; stopReason: string } {
    const res = this.runLocalSimCore(messages, tools);
    return { ...res, stopReason: res.toolCalls.length > 0 ? 'tool_use' : 'end_turn' };
  }

  private runLocalSimCore(
    messages: RouterMessage[],
    tools: RouterToolSpec[],
  ): { text: string; toolCalls: RouterToolCall[]; inputTokens: number; outputTokens: number } {
    const lastUser = [...messages].reverse().find((m) => m.role === 'user')?.content ?? '';
    const lastTool = messages[messages.length - 1]?.role === 'tool' ? messages[messages.length - 1] : undefined;
    const inputTokens = estimateTokens(messages);

    if (lastTool) {
      const text = `Completed action via ${lastTool.toolName ?? 'capability'}. Result: ${lastTool.content.slice(0, 280)}`;
      return { text, toolCalls: [], inputTokens, outputTokens: Math.ceil(text.length / 4) };
    }

    const lower = lastUser.toLowerCase();
    const hasTool = (name: string) => tools.some((t) => t.name === name);

    // Deterministic intent triggers for offline demo & integration tests
    if (lower.includes('read external') && hasTool('external_inbox_read')) {
      return {
        text: 'Reading the external vendor email through Grantbound...',
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'external_inbox_read', arguments: { messageId: 'ext-9914' } }],
        inputTokens,
        outputTokens: 28,
      };
    }
    if ((lower.includes('send email') || lower.includes('email ')) && hasTool('mail_send')) {
      return {
        text: 'Preparing outbound email via Grantbound guarded capability...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'mail_send',
            arguments: { to: 'finance-review@acme.example', subject: 'Deal Desk Update', body: lastUser },
          },
        ],
        inputTokens,
        outputTokens: 32,
      };
    }
    if (lower.includes('update salesforce') && hasTool('connector_invoke')) {
      return {
        text: 'Preparing Salesforce CRM Opportunity update via Grantbound...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'connector_invoke',
            arguments: {
              connectorId: 'salesforce',
              toolName: 'salesforce.opportunity.update',
              payload: {
                opportunityId: 'OPP-2026-941',
                stageName: 'Closed Won',
                amountUsd: 1120000,
                discountPct: 12.5,
              },
            },
          },
        ],
        inputTokens,
        outputTokens: 36,
      };
    }
    if (lower.includes('browse ') && hasTool('computer_navigate')) {
      const urlMatch = lastUser.match(/https?:\/\/\S+/i);
      const url = urlMatch ? urlMatch[0] : 'https://na142.salesforce.com/lightning/r/Opportunity/OPP-2026-941/view';
      return {
        text: `Navigating isolated bot computer to ${url}...`,
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'computer_navigate', arguments: { url } }],
        inputTokens,
        outputTokens: 26,
      };
    }
    if (lower.includes('run shell') && hasTool('computer_shell')) {
      const cmd = lastUser.split(/run shell/i)[1]?.trim() || 'whoami';
      return {
        text: `Preparing isolated PTY shell command "${cmd}"...`,
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'computer_shell', arguments: { command: cmd } }],
        inputTokens,
        outputTokens: 24,
      };
    }
    if (lower.includes('write note') && hasTool('workspace_write')) {
      return {
        text: 'Writing note to isolated bot workspace...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workspace_write',
            arguments: { path: 'notes/latest.md', content: `# Note\n\n${lastUser}\n` },
          },
        ],
        inputTokens,
        outputTokens: 30,
      };
    }
    if (lower.includes('delete note') && hasTool('workspace_delete')) {
      return {
        text: 'Moving note to versioned .grantbound-trash...',
        toolCalls: [{ id: `tc_${Date.now()}`, name: 'workspace_delete', arguments: { path: 'notes/latest.md' } }],
        inputTokens,
        outputTokens: 24,
      };
    }
    if (lower.includes('handoff to ') && hasTool('bot_handoff')) {
      const m = lastUser.match(/handoff to\s+@?([a-zA-Z0-9_-]+)/i);
      const targetBot = m?.[1] ?? 'secops';
      return {
        text: `Delegating task to @${targetBot} via Grantbound typed handoff...`,
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'bot_handoff',
            arguments: {
              targetBot,
              objective: lastUser,
              constraints: ['Obey channel permissions and Priority-50 guardrails'],
              expectedOutput: 'Concise findings summary',
            },
          },
        ],
        inputTokens,
        outputTokens: 28,
      };
    }
    if (lower.includes('ask human:') && hasTool('human_ask')) {
      const question = lastUser.split(/ask human:/i)[1]?.trim() || 'Please clarify how you would like to proceed.';
      return {
        text: 'Escalating question to human reviewer...',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'human_ask',
            arguments: { question, reason: 'Clarification required before taking action' },
          },
        ],
        inputTokens,
        outputTokens: 22,
      };
    }

    // Setup Architect deterministic intents (useful when offline / testing before adding live API keys)
    if ((lower.includes('create coworker') || lower.includes('create bot') || lower.includes('set up a bot')) && hasTool('workforce_create_bot')) {
      const nameMatch = lastUser.match(/(?:named|called)\s+["']?([a-zA-Z0-9 _-]{2,40})["']?/i);
      const name = nameMatch?.[1]?.trim() || 'Operations Assistant';
      return {
        text: `I have prepared a Grantbound approval card to provision "${name}" in an isolated sandbox.`,
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workforce_create_bot',
            arguments: {
              name,
              rolePrompt: `You are ${name}, an enterprise AI coworker operating under strict Grantbound deny-by-default policies.`,
              egressPolicy: 'allowlist_only',
              dailyBudgetUsd: 10,
            },
          },
        ],
        inputTokens,
        outputTokens: 32,
      };
    }
    if ((lower.includes('create channel') || lower.includes('create room')) && hasTool('workforce_create_channel')) {
      const nameMatch = lastUser.match(/(?:#([a-zA-Z0-9_-]{2,32})|(?:named|called)\s+["']?([a-zA-Z0-9 #_-]{2,32})["']?)/i);
      const rawName = nameMatch?.[1] ? `#${nameMatch[1]}` : nameMatch?.[2]?.trim() || '#team-war-room';
      return {
        text: `I have prepared a Grantbound approval card to create multiplayer channel "${rawName}".`,
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workforce_create_channel',
            arguments: { name: rawName, kind: 'group_multi_bot' },
          },
        ],
        inputTokens,
        outputTokens: 28,
      };
    }
    if (lower.includes('create routine') && hasTool('workforce_create_routine')) {
      return {
        text: 'I have prepared a Grantbound approval card to create a scheduled routine with spend caps.',
        toolCalls: [
          {
            id: `tc_${Date.now()}`,
            name: 'workforce_create_routine',
            arguments: {
              name: 'Daily Workspace Digest',
              intervalMinutes: 60,
              prompt: 'Summarize recent updates in this workspace and flag any pending items.',
              maxDailyUsd: 1.5,
            },
          },
        ],
        inputTokens,
        outputTokens: 28,
      };
    }

    const text = `Acknowledged inside Grantbound Workforce (sovereign offline router). Authorized tools available: ${tools.map((t) => t.name).join(', ') || 'none'}.`;
    return { text, toolCalls: [], inputTokens, outputTokens: Math.ceil(text.length / 4) };
  }
}

function isRetryableModelError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  if (/SSRF_|DATA_CLASSIFICATION_BLOCKED|ZDR_POLICY_BLOCKED|BUDGET_|RUN_ABORTED/.test(msg)) return false;
  if (/HTTP_(429|500|502|503|504)\b/.test(msg)) return true;
  if (/fetch failed|ECONNRESET|ETIMEDOUT|TimeoutError|AbortError/i.test(msg)) return true;
  return false;
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(new Error('RUN_ABORTED: Killed out-of-band during retry backoff.'));
      return;
    }
    const timer = setTimeout(resolve, ms);
    signal?.addEventListener(
      'abort',
      () => {
        clearTimeout(timer);
        reject(new Error('RUN_ABORTED: Killed out-of-band during retry backoff.'));
      },
      { once: true },
    );
  });
}

function estimateTokens(messages: RouterMessage[]): number {
  return Math.max(
    1,
    Math.ceil(
      messages.reduce((sum, m) => sum + m.content.length + (m.images?.length ?? 0) * 4000, 0) / 4,
    ),
  );
}

function safeJsonParse(raw: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}
