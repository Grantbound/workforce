import { useEffect, useState } from 'react';

export type ProviderPreset = 'openai-compat' | 'anthropic' | 'gemini' | 'ollama' | 'mlx' | 'bedrock' | 'vertex';

export interface ProviderDraft {
  provider: ProviderPreset;
  label: string;
  model: string;
  baseUrl: string;
  apiKey: string;
  sovereignVpcOnly: boolean;
}

interface LocalDetection {
  ollama: { reachable: boolean; baseUrl: string; models: string[] };
  mlx: { reachable: boolean; baseUrl: string; models: string[] };
}

interface TestResult {
  ok: boolean;
  latencyMs: number;
  message: string;
}

const PROVIDER_DEFAULTS: Record<ProviderPreset, { label: string; model: string; baseUrl: string; sovereign: boolean; needsKey: boolean; hint: string }> = {
  'openai-compat': {
    label: 'OpenAI / OpenAI-Compatible',
    model: 'gpt-4.1-mini',
    baseUrl: 'https://api.openai.com/v1',
    sovereign: false,
    needsKey: true,
    hint: 'Works with OpenAI, OpenRouter, Azure OpenAI, vLLM, or any /v1/chat/completions endpoint.',
  },
  anthropic: {
    label: 'Anthropic (Claude API)',
    model: 'claude-sonnet-4-20250514',
    baseUrl: 'https://api.anthropic.com',
    sovereign: false,
    needsKey: true,
    hint: 'Direct Anthropic Messages API with tool calling.',
  },
  gemini: {
    label: 'Google Gemini API',
    model: 'gemini-2.5-flash',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    sovereign: false,
    needsKey: true,
    hint: 'Google AI Studio Gemini API (gemini-2.5-flash, gemini-2.5-pro).',
  },
  ollama: {
    label: 'Local Ollama',
    model: 'qwen2.5:14b',
    baseUrl: 'http://127.0.0.1:11434',
    sovereign: true,
    needsKey: false,
    hint: '100% local sovereign inference on Apple Silicon or Linux (no API key required).',
  },
  mlx: {
    label: 'Apple Silicon MLX',
    model: 'mlx-community/Qwen2.5-14B-Instruct-4bit',
    baseUrl: 'http://127.0.0.1:8080/v1',
    sovereign: true,
    needsKey: false,
    hint: 'Local MLX server on Mac mini M4 / MacBook Apple Silicon.',
  },
  bedrock: {
    label: 'AWS Bedrock (VPC)',
    model: 'anthropic.claude-3-7-sonnet-20250219-v1:0',
    baseUrl: 'https://bedrock-runtime.us-east-1.amazonaws.com',
    sovereign: true,
    needsKey: true,
    hint: 'AWS Bedrock Converse API over PrivateLink or bearer/IAM proxy.',
  },
  vertex: {
    label: 'Google Vertex AI (VPC)',
    model: 'gemini-2.5-pro',
    baseUrl: 'https://us-central1-aiplatform.googleapis.com/v1',
    sovereign: true,
    needsKey: true,
    hint: 'Vertex AI GenerateContent over Private Service Connect.',
  },
};

export function ModelProviderForm(props: {
  draft: ProviderDraft;
  onChange: (next: ProviderDraft) => void;
}) {
  const { draft, onChange } = props;
  const [detecting, setDetecting] = useState(false);
  const [detected, setDetected] = useState<LocalDetection | null>(null);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestResult | null>(null);

  const meta = PROVIDER_DEFAULTS[draft.provider];

  function selectProvider(p: ProviderPreset) {
    const def = PROVIDER_DEFAULTS[p];
    setTestResult(null);
    onChange({
      provider: p,
      label: def.label,
      model: def.model,
      baseUrl: def.baseUrl,
      apiKey: p === 'ollama' || p === 'mlx' ? '' : draft.apiKey,
      sovereignVpcOnly: def.sovereign,
    });
  }

  async function detectLocal() {
    setDetecting(true);
    try {
      const res = await fetch('/api/v1/orgs/default/models/detect-local');
      if (res.ok) {
        const data = (await res.json()) as LocalDetection;
        setDetected(data);
        if (draft.provider === 'ollama' && data.ollama.reachable && data.ollama.models.length > 0) {
          onChange({ ...draft, baseUrl: data.ollama.baseUrl, model: data.ollama.models[0]! });
        } else if (draft.provider === 'mlx' && data.mlx.reachable && data.mlx.models.length > 0) {
          onChange({ ...draft, baseUrl: data.mlx.baseUrl, model: data.mlx.models[0]! });
        }
      }
    } finally {
      setDetecting(false);
    }
  }

  useEffect(() => {
    if (draft.provider === 'ollama' || draft.provider === 'mlx') {
      void detectLocal();
    }
  }, [draft.provider]);

  async function runConnectionTest() {
    setTesting(true);
    setTestResult(null);
    try {
      const res = await fetch('/api/v1/orgs/default/models/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          provider: draft.provider,
          model: draft.model,
          baseUrl: draft.baseUrl || undefined,
          apiKey: draft.apiKey || undefined,
          sovereignVpcOnly: draft.sovereignVpcOnly,
        }),
      });
      const data = (await res.json()) as TestResult;
      setTestResult(data);
    } catch (err) {
      setTestResult({ ok: false, latencyMs: 0, message: err instanceof Error ? err.message : 'Connection failed' });
    } finally {
      setTesting(false);
    }
  }

  const localModels =
    draft.provider === 'ollama'
      ? detected?.ollama.models ?? []
      : draft.provider === 'mlx'
        ? detected?.mlx.models ?? []
        : [];

  return (
    <div className="modal-form" style={{ marginTop: 8 }}>
      <div className="provider-grid">
        {(
          [
            ['openai-compat', 'OpenAI / Compat'],
            ['anthropic', 'Anthropic'],
            ['gemini', 'Google Gemini'],
            ['ollama', 'Local Ollama'],
            ['mlx', 'Apple MLX'],
            ['bedrock', 'AWS Bedrock'],
            ['vertex', 'Vertex AI'],
          ] as Array<[ProviderPreset, string]>
        ).map(([key, name]) => (
          <button
            key={key}
            type="button"
            className={`provider-pill ${draft.provider === key ? 'active' : ''}`}
            onClick={() => selectProvider(key)}
          >
            {name}
          </button>
        ))}
      </div>

      <div style={{ fontSize: 12, color: '#6b7280' }}>{meta.hint}</div>

      {(draft.provider === 'ollama' || draft.provider === 'mlx') && (
        <div className="detect-box">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 600 }}>
              {detecting
                ? 'Scanning local endpoints…'
                : localModels.length > 0
                  ? `Detected ${localModels.length} local model(s)`
                  : `No running ${draft.provider.toUpperCase()} server detected yet`}
            </span>
            <button type="button" className="btn btn-secondary btn-sm" disabled={detecting} onClick={() => void detectLocal()}>
              {detecting ? 'Scanning…' : 'Detect Local Models'}
            </button>
          </div>
          {localModels.length > 0 && (
            <div className="quick-chips" style={{ marginTop: 8 }}>
              {localModels.slice(0, 8).map((m) => (
                <button
                  key={m}
                  type="button"
                  className="chip"
                  style={draft.model === m ? { borderColor: '#4f46e5', color: '#4f46e5', background: '#eef2ff' } : undefined}
                  onClick={() => onChange({ ...draft, model: m })}
                >
                  {m}
                </button>
              ))}
            </div>
          )}
        </div>
      )}

      <label className="field-label">
        Model ID
        <input
          className="field-input"
          required
          value={draft.model}
          onChange={(e) => onChange({ ...draft, model: e.target.value })}
          placeholder={meta.model}
        />
      </label>

      <label className="field-label">
        Endpoint Base URL
        <input
          className="field-input"
          value={draft.baseUrl}
          onChange={(e) => onChange({ ...draft, baseUrl: e.target.value })}
          placeholder={meta.baseUrl}
        />
      </label>

      {meta.needsKey && (
        <label className="field-label">
          {draft.provider === 'bedrock' || draft.provider === 'vertex' ? 'Bearer / Access Token' : 'API Key'}
          <input
            className="field-input"
            type="password"
            autoComplete="off"
            value={draft.apiKey}
            onChange={(e) => onChange({ ...draft, apiKey: e.target.value })}
            placeholder="Stored AES-256-GCM encrypted in Control Plane Vault"
          />
        </label>
      )}

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
        <span style={{ fontSize: 11.5, color: '#4b5563' }}>
          🔒 Encrypted at rest (AES-256-GCM in <code>~/.grantbound-workforce</code>). Sandboxes never see raw keys.
        </span>
        <button
          type="button"
          className="btn btn-secondary btn-sm"
          disabled={testing || !draft.model.trim()}
          onClick={() => void runConnectionTest()}
        >
          {testing ? 'Testing…' : 'Test Connection'}
        </button>
      </div>

      {testResult && (
        <div
          style={{
            padding: '8px 10px',
            borderRadius: 7,
            fontSize: 12,
            background: testResult.ok ? '#ecfdf5' : '#fef2f2',
            border: `1px solid ${testResult.ok ? '#a7f3d0' : '#fecaca'}`,
            color: testResult.ok ? '#065f46' : '#991b1b',
          }}
        >
          <strong>{testResult.ok ? `✓ Connected (${testResult.latencyMs}ms)` : '✕ Connection Failed'}:</strong>{' '}
          {testResult.message}
        </div>
      )}
    </div>
  );
}

export function SetupWizard(props: {
  onComplete: (result: { userId: string; channelId?: string; message: string }) => Promise<void>;
}) {
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Step 1: Admin Account
  const [adminName, setAdminName] = useState('');
  const [adminEmail, setAdminEmail] = useState('');

  // Step 2: Model Provider
  const [skipModel, setSkipModel] = useState(false);
  const [providerDraft, setProviderDraft] = useState<ProviderDraft>({
    provider: 'openai-compat',
    label: 'OpenAI / OpenAI-Compatible',
    model: 'gpt-4.1-mini',
    baseUrl: 'https://api.openai.com/v1',
    apiKey: '',
    sovereignVpcOnly: false,
  });

  // Step 3: Architect vs Manual
  const [setupMode, setSetupMode] = useState<'architect' | 'manual'>('architect');
  const [manualBotName, setManualBotName] = useState('');
  const [manualBotPrompt, setManualBotPrompt] = useState(
    'You are a helpful AI coworker operating under strict Grantbound deny-by-default policies.',
  );
  const [manualBotEgress, setManualBotEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>('allowlist_only');

  async function finishSetup() {
    setBusy(true);
    setError(null);
    try {
      // 1. Create Admin user
      const uRes = await fetch('/api/v1/orgs/default/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          displayName: adminName.trim(),
          email: adminEmail.trim(),
          roles: ['admin', 'member'],
          groups: ['all-employees', 'approvers'],
        }),
      });
      if (!uRes.ok) {
        const err = (await uRes.json()) as { detail?: string };
        throw new Error(err.detail ?? 'Failed to create admin user');
      }
      const { user } = (await uRes.json()) as { user: { id: string; displayName: string } };

      // 2. Save encrypted BYOM model endpoint (if not skipped)
      if (!skipModel && providerDraft.model.trim()) {
        const mRes = await fetch('/api/v1/orgs/default/models', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            label: providerDraft.label,
            provider: providerDraft.provider,
            model: providerDraft.model.trim(),
            baseUrl: providerDraft.baseUrl.trim() || undefined,
            apiKey: providerDraft.apiKey.trim() || undefined,
            sovereignVpcOnly: providerDraft.sovereignVpcOnly,
            makeDefault: true,
          }),
        });
        if (!mRes.ok) {
          const err = (await mRes.json()) as { detail?: string };
          throw new Error(err.detail ?? 'Failed to save model provider');
        }
      }

      // 3. Provision Setup Architect OR optional manual coworker
      let channelId: string | undefined;
      let msg = `Workspace ready for ${user.displayName}.`;
      if (setupMode === 'architect') {
        const aRes = await fetch('/api/v1/orgs/default/setup/architect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ownerUserId: user.id }),
        });
        if (aRes.ok) {
          const provisioned = (await aRes.json()) as { channel: { id: string } };
          channelId = provisioned.channel.id;
          msg = 'Setup Architect is ready — describe your team and approve proposed changes via HMAC cards.';
        }
      } else if (manualBotName.trim()) {
        const bRes = await fetch('/api/v1/orgs/default/bots', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: manualBotName.trim(),
            kind: 'specialist',
            ownerUserId: user.id,
            rolePrompt: manualBotPrompt.trim(),
            egressPolicy: manualBotEgress,
            createDirectChannel: true,
          }),
        });
        if (bRes.ok) {
          const created = (await bRes.json()) as { channel?: { id: string } };
          channelId = created.channel?.id;
        }
      }

      await props.onComplete({ userId: user.id, channelId, message: msg });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="setup-shell">
      <div className="setup-card setup-card-wide">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 14 }}>
          <div className="brand-mark" aria-hidden="true">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="11" width="18" height="11" rx="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <div>
            <h1>Set up Grantbound Workforce</h1>
            <p className="setup-sub">Clean local instance · Encrypted Control Plane Vault · Zero telemetry</p>
          </div>
        </div>

        {/* Step Indicator */}
        <div className="wizard-steps">
          <div className={`wizard-step ${step === 1 ? 'active' : step > 1 ? 'done' : ''}`}>1. Admin Account</div>
          <div className={`wizard-step ${step === 2 ? 'active' : step > 2 ? 'done' : ''}`}>2. Model Provider (BYOM)</div>
          <div className={`wizard-step ${step === 3 ? 'active' : ''}`}>3. Setup Mode</div>
        </div>

        {error && (
          <div style={{ marginBottom: 12, padding: '8px 10px', borderRadius: 7, background: '#fef2f2', border: '1px solid #fecaca', color: '#991b1b', fontSize: 12.5 }}>
            {error}
          </div>
        )}

        {/* STEP 1: ADMIN ACCOUNT */}
        {step === 1 && (
          <form
            className="modal-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (adminName.trim() && adminEmail.trim()) setStep(2);
            }}
          >
            <label className="field-label">
              Admin Full Name
              <input
                className="field-input"
                required
                placeholder="e.g. Alex Rivera"
                value={adminName}
                onChange={(e) => setAdminName(e.target.value)}
              />
            </label>
            <label className="field-label">
              Admin Email
              <input
                className="field-input"
                type="email"
                required
                placeholder="alex@company.com"
                value={adminEmail}
                onChange={(e) => setAdminEmail(e.target.value)}
              />
            </label>
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 8 }}>
              <button type="submit" className="btn btn-primary">
                Next: Model Provider →
              </button>
            </div>
          </form>
        )}

        {/* STEP 2: MODEL PROVIDER */}
        {step === 2 && (
          <div>
            <ModelProviderForm draft={providerDraft} onChange={setProviderDraft} />
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 16, gap: 8, flexWrap: 'wrap' }}>
              <button type="button" className="btn btn-secondary" onClick={() => setStep(1)}>
                ← Back
              </button>
              <div style={{ display: 'flex', gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => {
                    setSkipModel(true);
                    setStep(3);
                  }}
                >
                  Skip for now
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!providerDraft.model.trim()}
                  onClick={() => {
                    setSkipModel(false);
                    setStep(3);
                  }}
                >
                  Next: Choose Setup Mode →
                </button>
              </div>
            </div>
          </div>
        )}

        {/* STEP 3: ARCHITECT BOT OR MANUAL */}
        {step === 3 && (
          <div className="modal-form">
            <div className="mode-cards">
              <button
                type="button"
                className={`mode-card ${setupMode === 'architect' ? 'active' : ''}`}
                onClick={() => setSetupMode('architect')}
              >
                <div className="mode-card-head">
                  <strong>✨ Launch Setup Architect Bot</strong>
                  <span className="pill pill-blue">Recommended</span>
                </div>
                <p>
                  Chat with a Grantbound-governed Setup Architect to build your coworkers, channels, routines, and MCP connectors.
                  Every proposed change renders an <strong>HMAC-SHA256 Approval Card</strong> before anything takes effect.
                </p>
              </button>

              <button
                type="button"
                className={`mode-card ${setupMode === 'manual' ? 'active' : ''}`}
                onClick={() => setSetupMode('manual')}
              >
                <div className="mode-card-head">
                  <strong>🛠 Set Up Manually</strong>
                  <span className="pill pill-slate">Blank Workspace</span>
                </div>
                <p>
                  Start with an empty workspace (or create your first coworker below) and configure coworkers, channels, connectors, and policies yourself. You can summon the Setup Architect anytime later.
                </p>
              </button>
            </div>

            {setupMode === 'manual' && (
              <div style={{ padding: 12, borderRadius: 10, background: '#f9fafb', border: '1px solid #e5e7eb', display: 'flex', flexDirection: 'column', gap: 10 }}>
                <label className="field-label">
                  Optional First Coworker Name (leave blank to start empty)
                  <input
                    className="field-input"
                    placeholder="e.g. Operations Assistant"
                    value={manualBotName}
                    onChange={(e) => setManualBotName(e.target.value)}
                  />
                </label>
                {manualBotName.trim() && (
                  <>
                    <label className="field-label">
                      Role Prompt
                      <input
                        className="field-input"
                        value={manualBotPrompt}
                        onChange={(e) => setManualBotPrompt(e.target.value)}
                      />
                    </label>
                    <label className="field-label">
                      Sandbox Egress Policy
                      <select
                        className="field-select"
                        value={manualBotEgress}
                        onChange={(e) => setManualBotEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}
                      >
                        <option value="allowlist_only">allowlist_only</option>
                        <option value="internal_only">internal_only</option>
                        <option value="deny_all">deny_all (air-gapped)</option>
                      </select>
                    </label>
                  </>
                )}
              </div>
            )}

            <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 8 }}>
              <button type="button" className="btn btn-secondary" onClick={() => setStep(2)}>
                ← Back
              </button>
              <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void finishSetup()}>
                {busy
                  ? 'Initializing Workspace…'
                  : setupMode === 'architect'
                    ? 'Launch Setup Architect →'
                    : 'Enter Workspace →'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
