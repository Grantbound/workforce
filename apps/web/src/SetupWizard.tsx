import { useEffect, useState } from 'react';
import { orgApiPath } from './api';

export type ProviderPreset =
  | 'openai-compat'
  | 'anthropic'
  | 'gemini'
  | 'azure-foundry'
  | 'ollama'
  | 'mlx'
  | 'bedrock'
  | 'vertex';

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
    hint: 'Works with OpenAI, OpenRouter, vLLM, or any /v1/chat/completions endpoint.',
  },
  anthropic: {
    label: 'Anthropic (Claude API)',
    model: 'claude-sonnet-4-20250514',
    baseUrl: 'https://api.anthropic.com',
    sovereign: false,
    needsKey: true,
    hint: 'Direct Anthropic Messages API with multi-step tool calling.',
  },
  gemini: {
    label: 'Google Gemini API',
    model: 'gemini-2.5-flash',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    sovereign: false,
    needsKey: true,
    hint: 'Google AI Studio Gemini API (gemini-2.5-flash, gemini-2.5-pro).',
  },
  'azure-foundry': {
    label: 'Azure AI Foundry / Azure OpenAI',
    model: 'gpt-4.1',
    baseUrl: 'https://YOUR-RESOURCE.openai.azure.com/openai/deployments/gpt-4.1',
    sovereign: true,
    needsKey: true,
    hint: 'Connect to Azure AI Foundry or Azure OpenAI using api-key authentication and private endpoints.',
  },
  ollama: {
    label: 'Local Ollama',
    model: 'qwen2.5:14b',
    baseUrl: 'http://127.0.0.1:11434',
    sovereign: true,
    needsKey: false,
    hint: 'Runs 100% locally on your computer (Mac or Linux) with no API key required.',
  },
  mlx: {
    label: 'Apple Silicon MLX',
    model: 'mlx-community/Qwen2.5-14B-Instruct-4bit',
    baseUrl: 'http://127.0.0.1:8080/v1',
    sovereign: true,
    needsKey: false,
    hint: 'Runs locally on Apple Silicon Macs (M1/M2/M3/M4).',
  },
  bedrock: {
    label: 'AWS Bedrock (Private Cloud)',
    model: 'anthropic.claude-3-7-sonnet-20250219-v1:0',
    baseUrl: 'https://bedrock-runtime.us-east-1.amazonaws.com',
    sovereign: true,
    needsKey: true,
    hint: 'Connect to AWS Bedrock via SigV4 (IAM/VPC PrivateLink) or bearer token.',
  },
  vertex: {
    label: 'Google Vertex AI (Private Cloud)',
    model: 'gemini-2.5-pro',
    baseUrl: 'https://us-central1-aiplatform.googleapis.com/v1',
    sovereign: true,
    needsKey: true,
    hint: 'Connect to Google Cloud Vertex AI via Private Service Connect or IAM access token.',
  },
};

export function ModelProviderForm(props: {
  draft: ProviderDraft;
  onChange: (next: ProviderDraft) => void;
  setupToken?: string;
}) {
  const { draft, onChange, setupToken } = props;
  const [detecting, setDetecting] = useState(false);
  const [detected, setDetected] = useState<LocalDetection | null>(null);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<TestResult | null>(null);

  const meta = PROVIDER_DEFAULTS[draft.provider] ?? PROVIDER_DEFAULTS['openai-compat'];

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
      const headers: Record<string, string> = {};
      if (setupToken?.trim()) headers['X-Grantbound-Setup-Token'] = setupToken.trim();
      const res = await fetch(orgApiPath('/models/detect-local'), { headers });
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
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (setupToken?.trim()) headers['X-Grantbound-Setup-Token'] = setupToken.trim();
      const res = await fetch(orgApiPath('/models/test'), {
        method: 'POST',
        headers,
        body: JSON.stringify({
          provider: draft.provider,
          model: draft.model.trim(),
          baseUrl: draft.baseUrl.trim() || undefined,
          apiKey: draft.apiKey.trim() || undefined,
          sovereignVpcOnly: draft.sovereignVpcOnly,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as Partial<TestResult> & { detail?: string };
      if (!res.ok) {
        setTestResult({
          ok: false,
          latencyMs: 0,
          message: data.detail ?? data.message ?? `Connection test failed (HTTP ${res.status})`,
        });
      } else {
        setTestResult({
          ok: Boolean(data.ok),
          latencyMs: Number(data.latencyMs ?? 0),
          message: data.message ?? (data.ok ? 'Connected' : 'Connection failed'),
        });
      }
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
            ['azure-foundry', 'Azure Foundry'],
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

      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{meta.hint}</div>

      {(draft.provider === 'ollama' || draft.provider === 'mlx') && (
        <div className="detect-box">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 12, fontWeight: 600 }}>
              {detecting
                ? 'Looking for local models…'
                : localModels.length > 0
                  ? `Found ${localModels.length} local model(s)`
                  : `No running ${draft.provider.toUpperCase()} server found yet`}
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
        Model Name
        <input
          className="field-input"
          required
          value={draft.model}
          onChange={(e) => onChange({ ...draft, model: e.target.value })}
          placeholder={meta.model}
        />
      </label>

      <label className="field-label">
        API URL
        <input
          className="field-input"
          value={draft.baseUrl}
          onChange={(e) => onChange({ ...draft, baseUrl: e.target.value })}
          placeholder={meta.baseUrl}
        />
      </label>

      {meta.needsKey && (
        <label className="field-label">
          {draft.provider === 'bedrock' || draft.provider === 'vertex' ? 'Access Token / Credentials' : 'API Key'}
          <input
            className="field-input"
            type="password"
            autoComplete="off"
            value={draft.apiKey}
            onChange={(e) => onChange({ ...draft, apiKey: e.target.value })}
            placeholder="Paste your API key (saved encrypted on this machine)"
          />
        </label>
      )}

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, flexWrap: 'wrap' }}>
        <span style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>
          🔒 Your key is encrypted locally and never shared with coworkers.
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
          role="status"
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
  setupTokenRequired?: boolean;
  onComplete: (result: { userId: string; channelId?: string; message: string }) => Promise<void>;
}) {
  const { setupTokenRequired = false } = props;
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Idempotency markers so retrying Step 3 never duplicates user or model creation
  const [createdUser, setCreatedUser] = useState<{ id: string; displayName: string } | null>(null);
  const [modelSaved, setModelSaved] = useState(false);

  // Step 1: Admin Account
  const [adminName, setAdminName] = useState('');
  const [adminEmail, setAdminEmail] = useState('');
  const [setupToken, setSetupToken] = useState('');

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
  const [adminPassword, setAdminPassword] = useState('');
  const [setupMode, setSetupMode] = useState<'architect' | 'manual'>('architect');
  const [manualBotName, setManualBotName] = useState('');
  const [manualBotPrompt, setManualBotPrompt] = useState(
    'You are a helpful AI coworker that asks for approval before sensitive actions.',
  );
  const [manualBotEgress, setManualBotEgress] = useState<'allowlist_only' | 'internal_only' | 'deny_all'>('allowlist_only');

  async function finishSetup() {
    setBusy(true);
    setError(null);
    try {
      // 1. Create initial Owner/Admin user (sets HttpOnly session cookie automatically for first user)
      let user = createdUser;
      if (!user) {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        if (setupToken.trim()) headers['X-Grantbound-Setup-Token'] = setupToken.trim();
        const uRes = await fetch(orgApiPath('/users'), {
          method: 'POST',
          headers,
          body: JSON.stringify({
            displayName: adminName.trim(),
            email: adminEmail.trim(),
            password: adminPassword,
            roles: ['owner', 'admin', 'member'],
            groups: ['all-employees', 'approvers'],
          }),
        });
        if (!uRes.ok) {
          const err = (await uRes.json().catch(() => ({}))) as { detail?: string };
          throw new Error(err.detail ?? 'Failed to create owner account');
        }
        const created = (await uRes.json()) as { user: { id: string; displayName: string } };
        user = created.user;
        setCreatedUser(user);
      }

      // 2. Save encrypted model endpoint (if not skipped and not already saved)
      if (!skipModel && !modelSaved && providerDraft.model.trim()) {
        const mRes = await fetch(orgApiPath('/models'), {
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
          const err = (await mRes.json().catch(() => ({}))) as { detail?: string };
          throw new Error(err.detail ?? 'Failed to save AI model');
        }
        setModelSaved(true);
      }

      // 3. Provision Setup Architect OR optional manual coworker
      let channelId: string | undefined;
      let msg = `Workspace ready for ${user.displayName}.`;
      if (setupMode === 'architect') {
        const aRes = await fetch(orgApiPath('/setup/architect'), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ownerUserId: user.id }),
        });
        if (!aRes.ok) {
          const err = (await aRes.json().catch(() => ({}))) as { detail?: string };
          throw new Error(err.detail ?? 'Failed to launch Setup Architect');
        }
        const provisioned = (await aRes.json()) as { channel: { id: string } };
        channelId = provisioned.channel.id;
        msg = 'Setup Architect is ready — describe your team and approve any suggested changes below.';
      } else if (manualBotName.trim()) {
        const bRes = await fetch(orgApiPath('/bots'), {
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
        if (!bRes.ok) {
          const err = (await bRes.json().catch(() => ({}))) as { detail?: string };
          throw new Error(err.detail ?? 'Failed to create initial coworker');
        }
        const created = (await bRes.json()) as { channel?: { id: string } };
        channelId = created.channel?.id;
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
            <p className="setup-sub">Private local workspace · Encrypted keys · No tracking or telemetry</p>
          </div>
        </div>

        {/* Step Indicator */}
        <div className="wizard-steps">
          <div className={`wizard-step ${step === 1 ? 'active' : step > 1 ? 'done' : ''}`}>1. Your Account</div>
          <div className={`wizard-step ${step === 2 ? 'active' : step > 2 ? 'done' : ''}`}>2. AI Model</div>
          <div className={`wizard-step ${step === 3 ? 'active' : ''}`}>3. Get Started</div>
        </div>

        {error && (
          <div role="alert" style={{ marginBottom: 12, padding: '8px 10px', borderRadius: 7, background: '#fef2f2', border: '1px solid #fecaca', color: '#991b1b', fontSize: 12.5 }}>
            {error}
          </div>
        )}

        {/* STEP 1: ADMIN ACCOUNT */}
        {step === 1 && (
          <form
            className="modal-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (!adminName.trim()) {
                setError('Please enter your full name.');
                return;
              }
              if (!adminEmail.trim() || !adminEmail.includes('@')) {
                setError('Please enter a valid email address.');
                return;
              }
              if (adminPassword.length < 8) {
                setError('Password must be at least 8 characters.');
                return;
              }
              if (setupTokenRequired && !setupToken.trim()) {
                setError('A bootstrap Setup Token (GRANTBOUND_SETUP_TOKEN) is required by this deployment.');
                return;
              }
              setError(null);
              setStep(2);
            }}
          >
            <label className="field-label">
              Your Full Name
              <input
                className="field-input"
                required
                placeholder="e.g. Alex Rivera"
                value={adminName}
                onChange={(e) => setAdminName(e.target.value)}
              />
            </label>
            <label className="field-label">
              Your Email
              <input
                className="field-input"
                type="email"
                required
                placeholder="alex@company.com"
                value={adminEmail}
                onChange={(e) => setAdminEmail(e.target.value)}
              />
            </label>
            <label className="field-label">
              Password (at least 8 characters)
              <input
                className="field-input"
                type="password"
                required
                minLength={8}
                autoComplete="new-password"
                placeholder="Choose a login password"
                value={adminPassword}
                onChange={(e) => setAdminPassword(e.target.value)}
              />
            </label>
            {setupTokenRequired && (
              <label className="field-label">
                Bootstrap Setup Token (required)
                <input
                  className="field-input"
                  type="password"
                  required
                  autoComplete="off"
                  placeholder="Enter GRANTBOUND_SETUP_TOKEN from your deployment"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                />
              </label>
            )}
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 8 }}>
              <button type="submit" className="btn btn-primary">
                Next: Choose AI Model →
              </button>
            </div>
          </form>
        )}

        {/* STEP 2: AI MODEL */}
        {step === 2 && (
          <div>
            <ModelProviderForm draft={providerDraft} onChange={setProviderDraft} setupToken={setupToken} />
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
                    setError(null);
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
                    setError(null);
                    setStep(3);
                  }}
                >
                  Next: Choose Setup Style →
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
                  <strong>✨ Guided Setup with Setup Architect</strong>
                  <span className="pill pill-blue">Recommended</span>
                </div>
                <p>
                  Tell the Setup Architect about your team in plain English and it will propose coworkers, channels, automations, and connected tools.
                  Nothing changes until you click <strong>Approve</strong>.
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
                  Start with an empty workspace (or create your first coworker below) and configure everything yourself. You can open the Setup Architect anytime later.
                </p>
              </button>
            </div>

            {setupMode === 'manual' && (
              <div className="perm-box">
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
                      Instructions
                      <input
                        className="field-input"
                        value={manualBotPrompt}
                        onChange={(e) => setManualBotPrompt(e.target.value)}
                      />
                    </label>
                    <label className="field-label">
                      Web Access
                      <select
                        className="field-select"
                        value={manualBotEgress}
                        onChange={(e) => setManualBotEgress(e.target.value as 'allowlist_only' | 'internal_only' | 'deny_all')}
                      >
                        <option value="allowlist_only">Allowed websites only</option>
                        <option value="internal_only">Internal network only</option>
                        <option value="deny_all">No internet access</option>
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
                  ? 'Setting up your workspace…'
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
