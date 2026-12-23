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

/** Downloaded HTML/DOC exports disable inline scripts completely so opening on file:// cannot run JS. */
export const ARTIFACT_EXPORT_META_CSP =
  "default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data: blob:; font-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'";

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
 * CSS `url(...)`/`@import`, SVG `<image>`/`<feImage>`/`<use>`, protocol-relative `//` URLs, and
 * unquoted attribute values) inside raw HTML artifacts. Strips HTML comments first so fake
 * `<!-- <head> -->` comments cannot hijack CSP meta injection, and when `stripScripts` is true
 * (used for downloaded exports), strips inline `<script>` tags and `on*` event handlers.
 */
export function stripExternalMediaFromHtml(
  html: string,
  options: { stripScripts?: boolean } = {},
): string {
  const extUrl = String.raw`(?:https?:)?\/\/`;
  const attrVal = (attr: string) =>
    String.raw`\b${attr}\s*=\s*(?:"(${extUrl}[^"]*)"|'(${extUrl}[^']*)'|(${extUrl}[^\s"'=<>` + '`' + String.raw`]+))`;

  // M-1: Strip HTML comments first so `<!-- <head> -->` cannot trick CSP `<head>` injection
  let out = html
    .replace(/<!--[\s\S]*?-->/g, '')
    // Strip any author-supplied CSP or refresh meta tags
    .replace(/<meta\b[^>]*\bhttp-equiv\s*=\s*(?:"(?:refresh|content-security-policy)"|'(?:refresh|content-security-policy)'|(?:refresh|content-security-policy))[^>]*\/?>/gi, '')
    .replace(new RegExp(`<script\\b[^>]*${attrVal('src')}[^>]*>[\\s\\S]*?<\\/script>`, 'gi'), '')
    .replace(new RegExp(`<script\\b[^>]*${attrVal('src')}[^>]*\\/?>`, 'gi'), '')
    .replace(new RegExp(`<link\\b[^>]*${attrVal('href')}[^>]*\\/?>`, 'gi'), '')
    .replace(/<base\b[^>]*\/?>/gi, '')
    .replace(/<iframe\b[^>]*>[\s\S]*?<\/iframe>/gi, '')
    .replace(/<iframe\b[^>]*\/?>/gi, '')
    .replace(/<object\b[^>]*>[\s\S]*?<\/object>/gi, '')
    .replace(/<embed\b[^>]*\/?>/gi, '')
    .replace(new RegExp(`<(?:video|audio)\\b[^>]*${attrVal('(?:src|poster)')}[^>]*>[\\s\\S]*?<\\/(?:video|audio)>`, 'gi'), '')
    .replace(new RegExp(`<(?:video|audio|source)\\b[^>]*${attrVal('(?:src|poster|srcset)')}[^>]*\\/?>`, 'gi'), '')
    // SVG external image / feImage / use references
    .replace(new RegExp(`<(?:image|feImage|use)\\b[^>]*${attrVal('(?:xlink:href|href)')}[^>]*>[\\s\\S]*?<\\/(?:image|feImage|use)>`, 'gi'), '')
    .replace(new RegExp(`<(?:image|feImage|use)\\b[^>]*${attrVal('(?:xlink:href|href)')}[^>]*\\/?>`, 'gi'), '')
    // CSS @import and url(...) pointing to external origins
    .replace(/@import\s+(?:url\(\s*)?(?:"(?:https?:)?\/\/[^"]*"|'(?:https?:)?\/\/[^']*'|(?:https?:)?\/\/[^);\s]+)\s*\)?[^;]*;?/gi, '')
    .replace(/url\(\s*(?:"(?:https?:)?\/\/[^"]*"|'(?:https?:)?\/\/[^']*'|(?:https?:)?\/\/[^)\s]+)\s*\)/gi, 'url("about:blank")')
    // External form action exfiltration
    .replace(new RegExp(`(<form\\b[^>]*?)\\baction\\s*=\\s*(?:"${extUrl}[^"]*"|'${extUrl}[^']*'|${extUrl}[^\\s"'=<>` + '`' + String.raw`]+)`, 'gi'), '$1action="about:blank"')
    .replace(
      new RegExp(`<img\\b[^>]*?${attrVal('(?:src|srcset)')}[^>]*>`, 'gi'),
      (_m, u1, u2, u3) => {
        const url = String(u1 || u2 || u3 || '');
        return `<span style="display:inline-block;padding:6px 10px;border:1px dashed #94a3b8;border-radius:6px;font-size:12px;color:#475569;">External image blocked (${escapeHtml(url)})</span>`;
      },
    );

  if (options.stripScripts) {
    out = out
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '')
      .replace(/<script\b[^>]*\/?>/gi, '')
      .replace(/\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+)/gi, '')
      .replace(/\b(?:href|src|action|xlink:href)\s*=\s*(?:"\s*(?:javascript|vbscript):[^"]*"|'\s*(?:javascript|vbscript):[^']*'|(?:\s*(?:javascript|vbscript):[^\s"'=<>`]+))/gi, 'href="about:blank"');
  }

  return out;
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

function renderInlineMarkdownToHtml(raw: string): string {
  // Tokenize raw text so inline code is never recursively formatted and every text segment is HTML-escaped.
  const tokenRe = /(`[^`]+`|!\[([^\]]*)\]\(([^)\s]+)\)|\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)|\*\*([^*]+)\*\*|~~([^~]+)~~|\*([^*]+)\*)/g;
  let out = '';
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(raw)) !== null) {
    if (m.index > last) {
      out += escapeHtml(raw.slice(last, m.index));
    }
    const token = m[0];
    if (token.startsWith('`')) {
      out += `<code class="inline-code">${escapeHtml(token.slice(1, -1))}</code>`;
    } else if (m[3] !== undefined) {
      const alt = m[2] ?? '';
      const src = m[3];
      if (/^data:image\/(?:png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]+$/i.test(src)) {
        out += `<img src="${escapeHtml(src)}" alt="${escapeHtml(alt)}" style="max-width:100%;border-radius:6px;">`;
      } else {
        out += `<span class="ext-img-blocked">External image blocked (${escapeHtml(alt || src)})</span>`;
      }
    } else if (m[4] !== undefined && m[5] !== undefined) {
      out += `<a href="${escapeHtml(m[5])}" target="_blank" rel="noopener noreferrer">${escapeHtml(m[4])}</a>`;
    } else if (m[6] !== undefined) {
      out += `<strong>${renderInlineMarkdownToHtml(m[6])}</strong>`;
    } else if (m[7] !== undefined) {
      out += `<del>${renderInlineMarkdownToHtml(m[7])}</del>`;
    } else if (m[8] !== undefined) {
      out += `<em>${renderInlineMarkdownToHtml(m[8])}</em>`;
    } else {
      out += escapeHtml(token);
    }
    last = m.index + token.length;
  }
  if (last < raw.length) {
    out += escapeHtml(raw.slice(last));
  }
  return out;
}

function parseMdTableRow(line: string): string[] {
  return line
    .trim()
    .replace(/^\|/, '')
    .replace(/\|$/, '')
    .split('|')
    .map((c) => c.trim());
}

function isMdTableSeparator(line: string): boolean {
  const trimmed = line.trim();
  if (!trimmed.includes('-')) return false;
  const cells = parseMdTableRow(trimmed);
  return cells.length > 0 && cells.every((c) => /^:?-{2,}:?$/.test(c));
}

function renderBasicMarkdownToHtml(md: string): string {
  const lines = md.replace(/\r\n/g, '\n').split('\n');
  const out: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed) {
      i++;
      continue;
    }

    // Fenced code block
    const fence = trimmed.match(/^```([a-zA-Z0-9_+-]*)\s*$/);
    if (fence) {
      const lang = fence[1] ?? '';
      i++;
      const codeLines: string[] = [];
      while (i < lines.length && !lines[i]!.trim().startsWith('```')) {
        codeLines.push(lines[i]!);
        i++;
      }
      if (i < lines.length) i++;
      const langBadge = lang ? `<div class="code-lang">${escapeHtml(lang)}</div>` : '';
      out.push(`<div class="code-wrap">${langBadge}<pre class="code-box"><code>${escapeHtml(codeLines.join('\n'))}</code></pre></div>`);
      continue;
    }

    // Horizontal rule
    if (/^([-*_])\1\1+$/.test(trimmed)) {
      out.push('<hr>');
      i++;
      continue;
    }

    // Headings h1-h6
    const heading = trimmed.match(/^(#{1,6})\s+(.+)$/);
    if (heading) {
      const level = heading[1]!.length;
      out.push(`<h${level}>${renderInlineMarkdownToHtml(heading[2]!)}</h${level}>`);
      i++;
      continue;
    }

    // Blockquote
    if (/^>\s?/.test(trimmed)) {
      const quoteLines: string[] = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i]!)) {
        quoteLines.push(lines[i]!.replace(/^\s*>\s?/, ''));
        i++;
      }
      out.push(`<blockquote>${quoteLines.map((q) => renderInlineMarkdownToHtml(q)).join('<br>')}</blockquote>`);
      continue;
    }

    // GFM table
    if (trimmed.includes('|') && i + 1 < lines.length && isMdTableSeparator(lines[i + 1]!)) {
      const headers = parseMdTableRow(trimmed);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i]!.trim().includes('|') && !lines[i]!.trim().startsWith('```')) {
        bodyRows.push(parseMdTableRow(lines[i]!));
        i++;
      }
      out.push(
        `<div style="overflow:auto"><table><thead><tr>${headers
          .map((h) => `<th>${renderInlineMarkdownToHtml(h)}</th>`)
          .join('')}</tr></thead><tbody>${bodyRows
          .map(
            (r) =>
              `<tr>${headers.map((_, cIdx) => `<td>${renderInlineMarkdownToHtml(r[cIdx] ?? '')}</td>`).join('')}</tr>`,
          )
          .join('')}</tbody></table></div>`,
      );
      continue;
    }

    // Unordered list
    if (/^\s*[-*+]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*+]\s+/.test(lines[i]!)) {
        items.push(`<li>${renderInlineMarkdownToHtml(lines[i]!.replace(/^\s*[-*+]\s+/, ''))}</li>`);
        i++;
      }
      out.push(`<ul>${items.join('')}</ul>`);
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i]!)) {
        items.push(`<li>${renderInlineMarkdownToHtml(lines[i]!.replace(/^\s*\d+\.\s+/, ''))}</li>`);
        i++;
      }
      out.push(`<ol>${items.join('')}</ol>`);
      continue;
    }

    // Paragraph (preserve intentional single newlines with <br>)
    const paraLines: string[] = [];
    while (i < lines.length) {
      const cur = lines[i]!;
      const curTrim = cur.trim();
      if (
        !curTrim ||
        curTrim.startsWith('```') ||
        /^#{1,6}\s+/.test(curTrim) ||
        /^([-*_])\1\1+$/.test(curTrim) ||
        /^\s*>\s?/.test(cur) ||
        /^\s*[-*+]\s+/.test(cur) ||
        /^\s*\d+\.\s+/.test(cur) ||
        (curTrim.includes('|') && i + 1 < lines.length && isMdTableSeparator(lines[i + 1]!))
      ) {
        break;
      }
      paraLines.push(cur);
      i++;
    }
    out.push(`<p>${paraLines.map((p) => renderInlineMarkdownToHtml(p)).join('<br>')}</p>`);
  }

  return out.join('\n');
}

/**
 * Renders any WorkforceArtifact into a self-contained, zero-exfil HTML document
 * suitable for `<iframe sandbox="allow-scripts">` preview.
 */
export function renderArtifactHtml(
  artifact: WorkforceArtifact,
  options: { forDownload?: boolean } = {},
): string {
  const cspValue = options.forDownload ? ARTIFACT_EXPORT_META_CSP : ARTIFACT_SANDBOX_META_CSP;
  const cspMeta = `<meta http-equiv="Content-Security-Policy" content="${escapeHtml(cspValue)}">`;

  if (artifact.kind === 'html_app' || artifact.kind === 'dashboard') {
    const cleaned = stripExternalMediaFromHtml(artifact.content, { stripScripts: options.forDownload });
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
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; padding: 28px 32px; color: #0f172a; background: #ffffff; line-height: 1.65; }
  h1 { font-size: 23px; margin: 0 0 14px; letter-spacing: -0.015em; }
  h2 { font-size: 18px; margin: 22px 0 9px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  h3 { font-size: 15px; margin: 18px 0 6px; }
  h4, h5, h6 { font-size: 13.5px; margin: 14px 0 5px; color: #334155; }
  p { margin: 0 0 11px; font-size: 14px; }
  ul, ol { margin: 0 0 12px; padding-left: 22px; font-size: 14px; }
  li { margin: 3px 0; }
  blockquote { margin: 12px 0; padding: 8px 14px; border-left: 3px solid #cbd5e1; background: #f8fafc; color: #334155; border-radius: 0 6px 6px 0; font-size: 13.5px; }
  hr { border: none; border-top: 1px solid #e2e8f0; margin: 18px 0; }
  a { color: #c84b3b; text-decoration: underline; }
  code.inline-code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; background: #f1f5f9; border: 1px solid #e2e8f0; border-radius: 4px; padding: 1px 5px; }
  .code-wrap { margin: 12px 0; }
  .code-lang { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #94a3b8; background: #1e293b; padding: 4px 12px; border-radius: 8px 8px 0 0; }
  .code-wrap .code-lang + .code-box { border-radius: 0 0 8px 8px; margin-top: 0; }
  table { border-collapse: collapse; width: 100%; font-size: 13px; margin: 12px 0; }
  th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }
  th { background: #f8fafc; font-weight: 600; }
  .slide { border: 1px solid #e2e8f0; border-radius: 10px; padding: 24px 28px; margin-bottom: 18px; background: #f8fafc; }
  .slide-num { font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748b; margin-bottom: 10px; }
  .code-box { background: #0f172a; color: #e2e8f0; padding: 14px 16px; border-radius: 8px; overflow: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; margin: 10px 0; }
  .ext-img-blocked { display: inline-block; padding: 4px 8px; border: 1px dashed #94a3b8; border-radius: 6px; font-size: 12px; color: #475569; }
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
      body: renderArtifactHtml(artifact, { forDownload: true }),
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
    // Word-compatible HTML document export (scripts stripped for safe offline viewing)
    return {
      filename: `${safeBase}.doc`,
      contentType: 'application/msword; charset=utf-8',
      body: renderArtifactHtml(artifact, { forDownload: true }),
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
