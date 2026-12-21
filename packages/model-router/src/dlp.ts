/**
 * Inline DLP & secret redaction middleware for Grantbound Workforce BYOM Router.
 * Runs inside the enterprise firewall before prompts leave the VPC or enter logs.
 *
 * All built-in regular expressions are strictly linear-time (no catastrophic backtracking / ReDoS).
 */

export interface DlpRule {
  id: string;
  label: string;
  pattern: RegExp;
  replacement: string;
  validateMatch?: (match: string) => boolean;
}

function passesLuhn(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (digit < 0 || digit > 9) return false;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * ISO 13616 / MOD-97-10 IBAN check to eliminate false positives on arbitrary alphanumeric IDs.
 */
function passesIbanMod97(raw: string): boolean {
  const compact = raw.replace(/[\s-]+/g, '').toUpperCase();
  if (compact.length < 15 || compact.length > 34) return false;
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]+$/.test(compact)) return false;

  const rearranged = compact.slice(4) + compact.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55; // A=10 .. Z=35
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}

export const DEFAULT_DLP_RULES: readonly DlpRule[] = [
  {
    id: 'ssn',
    label: 'US SSN',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: '[REDACTED:SSN]',
  },
  {
    id: 'dob',
    label: 'Date of Birth',
    pattern: /\b(?:DOB|date\s+of\s+birth|birth\s*date)\s*[:=#-]?\s*(?:\d{4}-\d{2}-\d{2}|\d{1,2}[/-]\d{1,2}[/-]\d{2,4})\b/gi,
    replacement: '[REDACTED:DOB]',
  },
  {
    id: 'aws_access_key',
    label: 'AWS Access Key',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]',
  },
  {
    id: 'azure_storage_key',
    label: 'Azure Storage Account Key',
    pattern: /\bAccountKey=[A-Za-z0-9+/]{40,128}={0,2}/g,
    replacement: '[REDACTED:AZURE_KEY]',
  },
  {
    id: 'azure_sas_token',
    label: 'Azure SAS Token',
    pattern: /(?:SharedAccessSignature\s+[^\s"'<>]{10,512}|[?&]sv=\d{4}-\d{2}-\d{2}&[A-Za-z0-9_=&%.:+-]{1,400}&sig=[A-Za-z0-9%+/=_-]{16,128})/g,
    replacement: '[REDACTED:AZURE_SAS]',
  },
  {
    id: 'gcp_api_key',
    label: 'GCP API Key',
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: '[REDACTED:GCP_API_KEY]',
  },
  {
    id: 'gitlab_pat',
    label: 'GitLab Personal Access Token',
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
    replacement: '[REDACTED:GITLAB_TOKEN]',
  },
  {
    id: 'npm_token',
    label: 'npm Access Token',
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
    replacement: '[REDACTED:NPM_TOKEN]',
  },
  {
    id: 'slack_token',
    label: 'Slack Token',
    pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: '[REDACTED:SLACK_TOKEN]',
  },
  {
    id: 'db_connection_string',
    label: 'Database Connection String with Credentials',
    pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^:\s/@"']+:[^@\s"']+@[^\s"'<>]+/gi,
    replacement: '[REDACTED:DB_URI]',
  },
  {
    id: 'private_key_pem',
    label: 'PEM Private Key',
    pattern: /-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----[\s\S]{0,8192}?-----END [A-Z ]{0,32}PRIVATE KEY-----/g,
    replacement: '[REDACTED:PRIVATE_KEY]',
  },
  {
    id: 'bearer_token',
    label: 'Bearer / API Secret',
    pattern:
      /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g,
    replacement: '[REDACTED:API_SECRET]',
  },
  {
    id: 'jwt_token',
    label: 'JWT Bearer Token',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]',
  },
  {
    id: 'iban',
    label: 'International Bank Account Number (IBAN)',
    pattern: /\b[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b/g,
    replacement: '[REDACTED:IBAN]',
    validateMatch: passesIbanMod97,
  },
  {
    id: 'credit_card',
    label: 'Payment Card',
    pattern: /\b(?:\d{4}(?:[ -]\d{4}){2,3}|\d{13,16})\b/g,
    replacement: '[REDACTED:CARD]',
    validateMatch: passesLuhn,
  },
];

export interface RedactionResult {
  text: string;
  redactions: Array<{ ruleId: string; count: number }>;
}

export function redactText(
  input: string,
  extraSecrets: readonly { name: string; value: string }[] = [],
  rules: readonly DlpRule[] = DEFAULT_DLP_RULES,
): RedactionResult {
  let text = input;
  const redactions: Array<{ ruleId: string; count: number }> = [];

  for (const secret of extraSecrets) {
    if (!secret.value || secret.value.length < 4) continue;
    const escaped = secret.value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(escaped, 'g');
    let count = 0;
    text = text.replace(re, () => {
      count += 1;
      return `[REDACTED:SECRET:${secret.name}]`;
    });
    if (count > 0) {
      redactions.push({ ruleId: `secret:${secret.name}`, count });
    }
  }

  for (const rule of rules) {
    // Reset lastIndex instead of recompiling RegExp on every message
    rule.pattern.lastIndex = 0;
    let count = 0;
    text = text.replace(rule.pattern, (match) => {
      if (rule.validateMatch && !rule.validateMatch(match)) {
        return match;
      }
      count += 1;
      return rule.replacement;
    });
    if (count > 0) {
      redactions.push({ ruleId: rule.id, count });
    }
  }

  return { text, redactions };
}

export interface ValueRedactionResult<T = unknown> {
  value: T;
  redactions: Array<{ ruleId: string; count: number }>;
  totalRedactions: number;
}

const MAX_REDACT_DEPTH = 32;

/**
 * Recursively redacts secrets and PII inside arbitrary JSON-like values
 * (strings, arrays, and plain objects such as `toolCalls[].arguments`) without mutating the input.
 */
export function redactValue<T>(
  input: T,
  extraSecrets: readonly { name: string; value: string }[] = [],
  rules: readonly DlpRule[] = DEFAULT_DLP_RULES,
): ValueRedactionResult<T> {
  const counts = new Map<string, number>();
  const active = new WeakSet<object>();

  const walk = (val: unknown, depth: number): unknown => {
    if (typeof val === 'string') {
      const res = redactText(val, extraSecrets, rules);
      for (const r of res.redactions) {
        counts.set(r.ruleId, (counts.get(r.ruleId) ?? 0) + r.count);
      }
      return res.text;
    }
    if (val === null || typeof val !== 'object') {
      return val;
    }
    if (depth >= MAX_REDACT_DEPTH) {
      return val;
    }
    if (active.has(val)) {
      return '[REDACTED:CIRCULAR]';
    }
    active.add(val);
    try {
      if (Array.isArray(val)) {
        return val.map((item) => walk(item, depth + 1));
      }
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
        out[k] = walk(v, depth + 1);
      }
      return out;
    } finally {
      active.delete(val);
    }
  };

  const value = walk(input, 0) as T;
  const redactions = [...counts.entries()].map(([ruleId, count]) => ({ ruleId, count }));
  const totalRedactions = redactions.reduce((acc, r) => acc + r.count, 0);
  return { value, redactions, totalRedactions };
}

