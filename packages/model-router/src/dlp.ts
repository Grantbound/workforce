/**
 * Inline DLP & secret redaction middleware for Grantbound Workforce BYOM Router.
 * Runs inside the enterprise firewall before prompts leave the VPC or enter logs.
 */

export interface DlpRule {
  id: string;
  label: string;
  pattern: RegExp;
  replacement: string;
}

export const DEFAULT_DLP_RULES: readonly DlpRule[] = [
  {
    id: 'ssn',
    label: 'US SSN',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: '[REDACTED:SSN]',
  },
  {
    id: 'aws_access_key',
    label: 'AWS Access Key',
    pattern: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    replacement: '[REDACTED:AWS_KEY]',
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
      /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b/g,
    replacement: '[REDACTED:API_SECRET]',
  },
  {
    id: 'jwt_token',
    label: 'JWT Bearer Token',
    pattern: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED:JWT]',
  },
  {
    id: 'credit_card',
    label: 'Payment Card',
    pattern: /\b(?:\d{4}(?:[ -]\d{4}){2,3}|\d{13,16})\b/g,
    replacement: '[REDACTED:CARD]',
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
    const re = new RegExp(rule.pattern.source, rule.pattern.flags);
    let count = 0;
    text = text.replace(re, () => {
      count += 1;
      return rule.replacement;
    });
    if (count > 0) {
      redactions.push({ ruleId: rule.id, count });
    }
  }

  return { text, redactions };
}
