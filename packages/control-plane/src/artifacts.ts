/**
 * Wave 6 First-Class Artifacts Renderer & Air-Gapped Exporter.
 *
 * Security invariants:
 * - Zero-exfil CSP (`default-src 'none'; connect-src 'none'; form-action 'none'; img-src data: blob:;`)
 *   so rendered HTML artifacts/dashboards can NEVER phone home or exfiltrate workspace data.
 * - External media URLs (`http://`, `https://`) in HTML/Markdown artifacts are neutralized into
 *   non-fetching placeholders so untrusted images/scripts never auto-fetch.
 * - 100% air-gapped MIT exports (`.html`, `.md`, `.csv`, `.xls`, `.doc`, `.json`) with zero SaaS/CDN dependencies.
 */

import type { ArtifactKind, WorkforceArtifact } from './types.js';

export const ARTIFACT_SANDBOX_CSP =
  "default-src 'none'; sandbox allow-scripts; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; frame-ancestors 'self'; base-uri 'none'";

/** Meta-tag CSP omits `frame-ancestors` and `sandbox` (enforced via HTTP header; disallowed in `<meta>` per CSP3 spec). */
export const ARTIFACT_SANDBOX_META_CSP =
  "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

export const VALID_ARTIFACT_KINDS = new Set<ArtifactKind>([
  'document',
  'slide_deck',
  'spreadsheet',
  'dashboard',
  'html_app',
  'diagram',
  'code_bundle',
]);

export function normalizeArtifactKind(raw: unknown): ArtifactKind {
  const s = String(raw ?? '').trim().toLowerCase();
  if (VALID_ARTIFACT_KINDS.has(s as ArtifactKind)) return s as ArtifactKind;
  return 'document';
}

export function defaultMimeForArtifactKind(kind: ArtifactKind): string {
  switch (kind) {
    case 'html_app':
    case 'dashboard':
      return 'text/html; charset=utf-8';
    case 'spreadsheet':
      return 'text/csv; charset=utf-8';
    case 'diagram':
      return 'text/plain; charset=utf-8';
    case 'code_bundle':
      return 'application/json; charset=utf-8';
    case 'slide_deck':
    case 'document':
    default:
      return 'text/markdown; charset=utf-8';
  }
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Neutralizes external network references (`<script src=...>`, `<link href=...>`, `<img src=...>`,
 * `<iframe>`, `<object>`, `<embed>`, `<video>`, `<audio>`, `<source>`, `<meta http-equiv="refresh">`,
 * protocol-relative `//` URLs, and unquoted attribute values) inside raw HTML artifacts so they work
 * offline and never auto-fetch or redirect to remote origins.
 */
export function stripExternalMediaFromHtml(html: string): string {
  const extUrl = String.raw`(?:https?:)?\/\/`;
  const attrVal = (attr: string) =>
    String.raw`\b${attr}\s*=\s*(?:"(${extUrl}[^"]*)"|'(${extUrl}[^']*)'|(${extUrl}[^\s"'=<>` + '`' + String.raw`]+))`;
  return html
    .replace(new RegExp(`<script\\b[^>]*${attrVal('src')}[^>]*>[\\s\\S]*?<\\/script>`, 'gi'), '<!-- external script blocked by Grantbound zero-exfil sandbox -->')
    .replace(new RegExp(`<script\\b[^>]*${attrVal('src')}[^>]*\\/?>`, 'gi'), '<!-- external script blocked by Grantbound zero-exfil sandbox -->')
    .replace(new RegExp(`<link\\b[^>]*${attrVal('href')}[^>]*\\/?>`, 'gi'), '<!-- external stylesheet blocked by Grantbound zero-exfil sandbox -->')
    .replace(/<base\b[^>]*\/?>/gi, '<!-- base tag blocked by Grantbound zero-exfil sandbox -->')
    .replace(/<meta\b[^>]*\bhttp-equiv\s*=\s*(?:"refresh"|'refresh'|refresh)[^>]*\/?>/gi, '<!-- meta refresh blocked by Grantbound zero-exfil sandbox -->')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, '<!-- iframe blocked by Grantbound zero-exfil sandbox -->')
    .replace(/<iframe\b[^>]*\/?>/gi, '<!-- iframe blocked by Grantbound zero-exfil sandbox -->')
    .replace(/<object\b[^>]*>[\s\S]*?<\/object>/gi, '<!-- object blocked by Grantbound zero-exfil sandbox -->')
    .replace(/<embed\b[^>]*\/?>/gi, '<!-- embed blocked by Grantbound zero-exfil sandbox -->')
    .replace(new RegExp(`<(?:video|audio)\\b[^>]*${attrVal('(?:src|poster)')}[^>]*>[\\s\\S]*?<\\/(?:video|audio)>`, 'gi'), '<!-- external media blocked by Grantbound zero-exfil sandbox -->')
    .replace(new RegExp(`<(?:video|audio|source)\\b[^>]*${attrVal('(?:src|poster|srcset)')}[^>]*\\/?>`, 'gi'), '<!-- external media blocked by Grantbound zero-exfil sandbox -->')
    .replace(
      new RegExp(`<img\\b[^>]*?${attrVal('(?:src|srcset)')}[^>]*>`, 'gi'),
      (_m, u1, u2, u3) => {
        const url = String(u1 || u2 || u3 || '');
        return `<span style="display:inline-block;padding:6px 10px;border:1px dashed #94a3b8;border-radius:6px;font-size:12px;color:#475569;">External image blocked (${escapeHtml(url)})</span>`;
      },
    );
}

function parseCsvRows(csvText: string): string[][] {
  return csvText
    .replace(/\r\n/g, '\n')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const cells: string[] = [];
      let cur = '';
      let inQuotes = false;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i]!;
        if (ch === '"') {
          if (inQuotes && line[i + 1] === '"') {
            cur += '"';
            i++;
          } else {
            inQuotes = !inQuotes;
          }
        } else if (ch === ',' && !inQuotes) {
          cells.push(cur.trim());
          cur = '';
        } else {
          cur += ch;
        }
      }
      cells.push(cur.trim());
      return cells;
    });
}

function renderBasicMarkdownToHtml(md: string): string {
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  const out: string[] = [];
  let inList = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) {
      if (inList) {
        out.push('</ul>');
        inList = false;
      }
      continue;
    }
    if (trimmed.startsWith('### ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h3>${escapeHtml(trimmed.slice(4))}</h3>`);
    } else if (trimmed.startsWith('## ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h2>${escapeHtml(trimmed.slice(3))}</h2>`);
    } else if (trimmed.startsWith('# ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h1>${escapeHtml(trimmed.slice(2))}</h1>`);
    } else if (/^[-*]\s+/.test(trimmed)) {
      if (!inList) {
        out.push('<ul>');
        inList = true;
      }
      out.push(`<li>${escapeHtml(trimmed.replace(/^[-*]\s+/, ''))}</li>`);
    } else {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<p>${escapeHtml(trimmed)}</p>`);
    }
  }
  if (inList) out.push('</ul>');
  return out.join('\n');
}

/**
 * Renders any WorkforceArtifact into a self-contained, zero-exfil HTML document
 * suitable for `<iframe sandbox="allow-scripts">` preview.
 */
export function renderArtifactHtml(artifact: WorkforceArtifact): string {
  const cspMeta = `<meta http-equiv="Content-Security-Policy" content="${escapeHtml(ARTIFACT_SANDBOX_META_CSP)}">`;

  if (artifact.kind === 'html_app' || artifact.kind === 'dashboard') {
    const cleaned = stripExternalMediaFromHtml(artifact.content);
    if (/<head[\s>]/i.test(cleaned)) {
      return cleaned.replace(/<head([^>]*)>/i, `<head$1>\n${cspMeta}`);
    }
    return `<!doctype html><html><head><meta charset="utf-8">${cspMeta}<title>${escapeHtml(artifact.title)}</title><style>body{font-family:system-ui,-apple-system,sans-serif;margin:0;padding:24px;color:#0f172a;background:#fff;line-height:1.5;}</style></head><body>${cleaned}</body></html>`;
  }

  let bodyHtml = '';
  if (artifact.kind === 'spreadsheet') {
    const rows = parseCsvRows(artifact.content);
    const header = rows[0] ?? [];
    const dataRows = rows.slice(1);
    bodyHtml = `<h1>${escapeHtml(artifact.title)}</h1><div style="overflow:auto"><table><thead><tr>${header
      .map((h) => `<th>${escapeHtml(h)}</th>`)
      .join('')}</tr></thead><tbody>${dataRows
      .map((r) => `<tr>${r.map((c) => `<td>${escapeHtml(c)}</td>`).join('')}</tr>`)
      .join('')}</tbody></table></div>`;
  } else if (artifact.kind === 'slide_deck') {
    const slides = artifact.content.split(/\n---+\n/).map((s) => s.trim()).filter(Boolean);
    bodyHtml = slides
      .map(
        (slide, idx) =>
          `<section class="slide"><div class="slide-num">Slide ${idx + 1} of ${slides.length}</div>${renderBasicMarkdownToHtml(slide)}</section>`,
      )
      .join('\n');
  } else if (artifact.kind === 'diagram' || artifact.kind === 'code_bundle') {
    bodyHtml = `<h1>${escapeHtml(artifact.title)}</h1><pre class="code-box">${escapeHtml(artifact.content)}</pre>`;
  } else {
    bodyHtml = renderBasicMarkdownToHtml(artifact.content);
  }

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
${cspMeta}
<title>${escapeHtml(artifact.title)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; padding: 28px 32px; color: #0f172a; background: #ffffff; line-height: 1.6; }
  h1 { font-size: 22px; margin: 0 0 12px; }
  h2 { font-size: 17px; margin: 20px 0 8px; }
  h3 { font-size: 14.5px; margin: 16px 0 6px; }
  p { margin: 0 0 10px; font-size: 14px; }
  ul { margin: 0 0 12px; padding-left: 20px; font-size: 14px; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; }
  th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }
  th { background: #f8fafc; font-weight: 600; }
  .slide { border: 1px solid #e2e8f0; border-radius: 10px; padding: 24px 28px; margin-bottom: 18px; background: #f8fafc; }
  .slide-num { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 10px; }
  .code-box { background: #0f172a; color: #e2e8f0; padding: 16px; border-radius: 8px; overflow: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
</style>
</head>
<body>${bodyHtml}</body>
</html>`;
}

export type ArtifactExportFormat = 'md' | 'html' | 'csv' | 'xls' | 'doc' | 'json';

export function exportArtifact(
  artifact: WorkforceArtifact,
  format: ArtifactExportFormat,
): { filename: string; contentType: string; body: string } {
  const safeBase = artifact.title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'artifact';

  if (format === 'html') {
    return {
      filename: `${safeBase}.html`,
      contentType: 'text/html; charset=utf-8',
      body: renderArtifactHtml(artifact),
    };
  }

  if (format === 'csv') {
    const rows = parseCsvRows(artifact.content);
    const safeCsv = rows
      .map((r) =>
        r
          .map((cell) => {
            const neutralized = /^[\s\t\r\n]*[=+\-@|]|^[\t\r]/.test(cell) ? `'${cell}` : cell;
            return /[",\r\n]/.test(neutralized) ? `"${neutralized.replace(/"/g, '""')}"` : neutralized;
          })
          .join(','),
      )
      .join('\r\n');
    return {
      filename: `${safeBase}.csv`,
      contentType: 'text/csv; charset=utf-8',
      body: safeCsv ? `${safeCsv}\r\n` : '',
    };
  }

  if (format === 'xls') {
    // Air-gapped Excel-compatible SpreadsheetML XML (opens natively in Excel/LibreOffice/Numbers)
    const rows = parseCsvRows(artifact.content);
    const xmlRows = rows
      .map(
        (r) =>
          `<Row>${r
            .map((cell) => {
              const isNum = cell !== '' && !Number.isNaN(Number(cell)) && !/^[=+\-@|\t\r]/.test(cell);
              const safeCell = !isNum && (/^[\s\t\r\n]*[=+\-@|]|^[\t\r]/.test(cell)) ? `'${cell}` : cell;
              return `<Cell><Data ss:Type="${isNum ? 'Number' : 'String'}">${escapeHtml(safeCell)}</Data></Cell>`;
            })
            .join('')}</Row>`,
      )
      .join('\n');
    const body = `<?xml version="1.0"?>
<Workbook xmlns="urn:schemas-microsoft-com:office:spreadsheet" xmlns:ss="urn:schemas-microsoft-com:office:spreadsheet">
  <Worksheet ss:Name="${escapeHtml(artifact.title.slice(0, 30) || 'Sheet1')}">
    <Table>
${xmlRows}
    </Table>
  </Worksheet>
</Workbook>`;
    return {
      filename: `${safeBase}.xls`,
      contentType: 'application/vnd.ms-excel; charset=utf-8',
      body,
    };
  }

  if (format === 'doc') {
    // Word-compatible HTML document export
    return {
      filename: `${safeBase}.doc`,
      contentType: 'application/msword; charset=utf-8',
      body: renderArtifactHtml(artifact),
    };
  }

  if (format === 'json') {
    return {
      filename: `${safeBase}.json`,
      contentType: 'application/json; charset=utf-8',
      body: JSON.stringify(
        {
          id: artifact.id,
          title: artifact.title,
          kind: artifact.kind,
          version: artifact.currentVersion,
          summary: artifact.summary,
          content: artifact.content,
          updatedAt: artifact.updatedAt,
        },
        null,
        2,
      ),
    };
  }

  // Default: Markdown (.md)
  return {
    filename: `${safeBase}.md`,
    contentType: 'text/markdown; charset=utf-8',
    body: artifact.content,
  };
}
