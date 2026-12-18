import { useState } from 'react';
import type { IdpMeta, User } from '../types';

export interface AuthViewProps {
  idpProviders: IdpMeta[];
  onSignedIn: (user: User) => Promise<void>;
}

export function AuthView(props: AuthViewProps) {
  const { idpProviders, onSignedIn } = props;
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!email.trim() || !password) return;
    setBusy(true);
    setError(null);
    try {
      const res = await fetch('/api/v1/orgs/default/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: email.trim(), password }),
      });
      const data = (await res.json().catch(() => ({}))) as { user?: User; detail?: string };
      if (!res.ok || !data.user) {
        setError(data.detail ?? 'Invalid email or password.');
        return;
      }
      setPassword('');
      setError(null);
      await onSignedIn(data.user);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="setup-shell">
      <div className="setup-card" style={{ maxWidth: 420 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 18 }}>
          <div className="brand-mark" aria-hidden="true">
            <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="3" y="11" width="18" height="11" rx="2" />
              <path d="M7 11V7a5 5 0 0 1 10 0v4" />
            </svg>
          </div>
          <div>
            <h1 style={{ margin: 0, fontSize: 19 }}>Sign in to Grantbound Workforce</h1>
            <p className="setup-sub" style={{ margin: '2px 0 0' }}>
              Enter your workspace email and password
            </p>
          </div>
        </div>

        {error && (
          <div
            role="alert"
            style={{
              marginBottom: 12,
              padding: '9px 11px',
              borderRadius: 8,
              background: '#fef2f2',
              border: '1px solid #fecaca',
              color: '#991b1b',
              fontSize: 12.5,
            }}
          >
            {error}
          </div>
        )}

        <form className="modal-form" onSubmit={(e) => void handleSubmit(e)}>
          <label className="field-label">
            Email Address
            <input
              className="field-input"
              type="email"
              required
              autoComplete="username"
              placeholder="you@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </label>
          <label className="field-label">
            Password
            <input
              className="field-input"
              type="password"
              required
              autoComplete="current-password"
              placeholder="Enter your password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <button type="submit" className="btn btn-primary" style={{ width: '100%' }} disabled={busy}>
            {busy ? 'Signing in…' : 'Sign In'}
          </button>
        </form>

        <div style={{ marginTop: 12, fontSize: 11.5, color: '#6b7280', lineHeight: 1.5 }}>
          Need workspace access or a password reset? Contact your workspace administrator.
        </div>

        {idpProviders.length > 0 && (
          <div style={{ marginTop: 14, paddingTop: 12, borderTop: '1px solid var(--border-subtle)' }}>
            <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-secondary)', marginBottom: 6 }}>
              Single Sign-On (SSO)
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {idpProviders.map((idp) =>
                idp.protocol === 'oidc' ? (
                  <a
                    key={idp.id}
                    href={`/api/v1/orgs/default/auth/oidc/${encodeURIComponent(idp.id)}/start`}
                    className="btn btn-secondary"
                    style={{ width: '100%', justifyContent: 'space-between', fontSize: 12 }}
                  >
                    <span>
                      Continue with <strong>{idp.name}</strong>
                    </span>
                    <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>({idp.emailDomains.join(', ')})</span>
                  </a>
                ) : (
                  <div
                    key={idp.id}
                    style={{
                      fontSize: 12,
                      padding: '6px 10px',
                      borderRadius: 7,
                      background: '#eff6ff',
                      border: '1px solid #bfdbfe',
                      color: '#1e40af',
                    }}
                  >
                    <strong>{idp.name}</strong> ({idp.emailDomains.join(', ')})
                  </div>
                ),
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
