import { memo, useState, type ReactNode } from 'react';

function isSafeHref(href: string): boolean {
  const trimmed = href.trim().toLowerCase();
  return trimmed.startsWith('https://') || trimmed.startsWith('http://') || trimmed.startsWith('mailto:');
}

function getHostname(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return 'external host';
  }
}

const SAFE_DATA_IMAGE_RE = /^data:image\/(?:png|jpeg|jpg|gif|webp);base64,[A-Za-z0-9+/=]+$/i;
const SAFE_ATTACHMENT_IMAGE_RE =
  /^\/api\/v1\/orgs\/[A-Za-z0-9._-]+\/channels\/[A-Za-z0-9._-]+\/attachments\/[A-Za-z0-9._-]+$/;
const SAFE_ICON_IMAGE_RE = /^\/icons\/[A-Za-z0-9._/-]+$/;

export function isSafeAutoLoadImageSrc(src: string): boolean {
  const trimmed = src.trim();
  if (!trimmed || trimmed.startsWith('//') || trimmed.includes('..') || trimmed.includes('\\')) {
    return false;
  }
  if (SAFE_DATA_IMAGE_RE.test(trimmed)) return true;
  if (SAFE_ATTACHMENT_IMAGE_RE.test(trimmed)) return true;
  if (SAFE_ICON_IMAGE_RE.test(trimmed)) return true;
  return false;
}

function ExternalImageGate(props: { alt: string; src: string }) {
  const [loaded, setLoaded] = useState(false);
  const trimmed = props.src.trim();

  // M-2: Only auto-load strictly allowlisted local attachment/icon paths and base64 raster data URIs.
  // Protocol-relative `//evil.test/...`, `data:image/svg+xml`, and arbitrary relative paths are NEVER auto-loaded.
  if (isSafeAutoLoadImageSrc(trimmed)) {
    return (
      <img
        src={trimmed}
        alt={props.alt || 'Image'}
        style={{ maxWidth: '100%', borderRadius: 6, marginTop: 6, display: 'block' }}
      />
    );
  }
  if (
    trimmed.startsWith('//') ||
    (!trimmed.toLowerCase().startsWith('https://') && !trimmed.toLowerCase().startsWith('http://'))
  ) {
    return <span>{props.alt}</span>;
  }
  if (!loaded) {
    const host = getHostname(trimmed);
    return (
      <span className="w6-media-gate">
        <span className="w6-media-gate-text">
          External image hidden ({host}){props.alt ? ` · ${props.alt}` : ''}
        </span>
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => setLoaded(true)}>
          Load External Image
        </button>
      </span>
    );
  }
  return (
    <span style={{ display: 'block', marginTop: 6 }}>
      <img
        src={trimmed}
        alt={props.alt || 'External image'}
        referrerPolicy="no-referrer"
        style={{ maxWidth: '100%', borderRadius: 6, border: '1px solid var(--border-subtle)', display: 'block' }}
      />
    </span>
  );
}

function isHorizontalRule(line: string): boolean {
  return /^(\*\s*){3,}$|^(-\s*){3,}$|^(_\s*){3,}$/.test(line.trim());
}

function isTableStart(lines: string[], i: number): boolean {
  return (
    i + 1 < lines.length &&
    lines[i]!.includes('|') &&
    /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1]!)
  );
}

/**
 * H-16: Linear-time O(n) scanner for Markdown `![alt](url)` and `[label](url)` tokens
 * supporting balanced parentheses inside URLs without nested-quantifier regex backtracking.
 */
function scanMarkdownLinkOrImage(
  text: string,
  start: number,
): { isImage: boolean; label: string; url: string; end: number } | null {
  const isImage = text[start] === '!' && text[start + 1] === '[';
  const openBracket = isImage ? start + 1 : start;
  if (text[openBracket] !== '[') return null;

  const closeBracket = text.indexOf(']', openBracket + 1);
  if (closeBracket === -1 || text[closeBracket + 1] !== '(') return null;
  if (!isImage && closeBracket === openBracket + 1) return null; // empty link label

  let pos = closeBracket + 2;
  let parenDepth = 0;
  while (pos < text.length) {
    const ch = text[pos]!;
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') return null;
    if (ch === '(') {
      parenDepth += 1;
      if (parenDepth > 8) return null;
    } else if (ch === ')') {
      if (parenDepth === 0) {
        if (pos === closeBracket + 2) return null; // empty URL
        return {
          isImage,
          label: text.slice(openBracket + 1, closeBracket),
          url: text.slice(closeBracket + 2, pos),
          end: pos + 1,
        };
      }
      parenDepth -= 1;
    }
    pos += 1;
  }
  return null;
}

// Non-link inline formatting tokens strictly free of nested quantifiers (O(n) linear matching)
const INLINE_FORMAT_RE =
  /(`[^`\n]+`|\*\*[^*\n]+\*\*|__[^_\n]+__|~~[^~\n]+~~|\*[^*\n]+\*|(?<![a-zA-Z0-9_])_[^_\n]+_(?![a-zA-Z0-9_]))/g;

function renderInlineFormattingOnly(text: string, keyPrefix: string, depth: number): ReactNode[] {
  if (!text) return [];
  if (depth > 4) return [text];
  const nodes: ReactNode[] = [];
  INLINE_FORMAT_RE.lastIndex = 0;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = INLINE_FORMAT_RE.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const tok = match[0];
    const key = `${keyPrefix}-f${idx++}`;
    if (tok.startsWith('`') && tok.endsWith('`')) {
      nodes.push(
        <code key={key} className="md-inline-code">
          {tok.slice(1, -1)}
        </code>,
      );
    } else if ((tok.startsWith('**') && tok.endsWith('**')) || (tok.startsWith('__') && tok.endsWith('__'))) {
      nodes.push(<strong key={key}>{renderInline(tok.slice(2, -2), key, depth + 1)}</strong>);
    } else if (tok.startsWith('~~') && tok.endsWith('~~')) {
      nodes.push(<del key={key}>{renderInline(tok.slice(2, -2), key, depth + 1)}</del>);
    } else if ((tok.startsWith('*') && tok.endsWith('*')) || (tok.startsWith('_') && tok.endsWith('_'))) {
      nodes.push(<em key={key}>{renderInline(tok.slice(1, -1), key, depth + 1)}</em>);
    } else {
      nodes.push(tok);
    }
    lastIndex = match.index + tok.length;
  }

  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

function renderInline(text: string, keyPrefix: string, depth = 0): ReactNode[] {
  if (depth > 4) return [text];
  const nodes: ReactNode[] = [];
  let i = 0;
  let plainStart = 0;
  let idx = 0;

  while (i < text.length) {
    const ch = text[i]!;
    // Skip inline code spans so `[a](b)` inside backticks isn't parsed as a link
    if (ch === '`') {
      const closeTick = text.indexOf('`', i + 1);
      if (closeTick !== -1 && text.indexOf('\n', i + 1) === -1) {
        i = closeTick + 1;
        continue;
      }
    }
    if ((ch === '!' && text[i + 1] === '[') || ch === '[') {
      const parsed = scanMarkdownLinkOrImage(text, i);
      if (parsed) {
        if (i > plainStart) {
          nodes.push(...renderInlineFormattingOnly(text.slice(plainStart, i), `${keyPrefix}-p${idx++}`, depth));
        }
        const key = `${keyPrefix}-l${idx++}`;
        if (parsed.isImage) {
          nodes.push(<ExternalImageGate key={key} alt={parsed.label} src={parsed.url} />);
        } else if (isSafeHref(parsed.url)) {
          nodes.push(
            <a key={key} href={parsed.url} target="_blank" rel="noopener noreferrer" className="md-link">
              {renderInline(parsed.label, key, depth + 1)}
            </a>,
          );
        } else {
          nodes.push(renderInline(parsed.label, key, depth + 1));
        }
        i = parsed.end;
        plainStart = i;
        continue;
      }
    }
    i += 1;
  }

  if (plainStart < text.length) {
    nodes.push(...renderInlineFormattingOnly(text.slice(plainStart), `${keyPrefix}-t${idx++}`, depth));
  }
  return nodes;
}

function MarkdownTextInner(props: { content: string }) {
  const lines = props.content.replace(/\r\n/g, '\n').split('\n');
  const blocks: ReactNode[] = [];
  let i = 0;
  let blockKey = 0;

  while (i < lines.length) {
    const line = lines[i]!;

    // Fenced code block (supports languages like c++, c#, objective-c, ts+jsx, etc.)
    const fenceMatch = line.match(/^```([^\s`]*)\s*$/);
    if (fenceMatch) {
      const lang = fenceMatch[1] || '';
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i]!.startsWith('```')) {
        codeLines.push(lines[i]!);
        i++;
      }
      if (i < lines.length && lines[i]!.startsWith('```')) i++;
      blocks.push(
        <div key={`b-${blockKey++}`} className="md-code-block">
          {lang && <div className="md-code-lang">{lang}</div>}
          <pre>
            <code>{codeLines.join('\n')}</code>
          </pre>
        </div>,
      );
      continue;
    }

    // Blank line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Headings (# through ######)
    const headingMatch = line.match(/^(#{1,6})\s+(.+)$/);
    if (headingMatch) {
      const level = headingMatch[1]!.length;
      const text = headingMatch[2]!;
      const k = `b-${blockKey++}`;
      if (level === 1) blocks.push(<h3 key={k} className="md-h1">{renderInline(text, k)}</h3>);
      else if (level === 2) blocks.push(<h4 key={k} className="md-h2">{renderInline(text, k)}</h4>);
      else blocks.push(<h5 key={k} className="md-h3">{renderInline(text, k)}</h5>);
      i++;
      continue;
    }

    // Horizontal rule
    if (isHorizontalRule(line)) {
      blocks.push(<hr key={`b-${blockKey++}`} className="md-hr" />);
      i++;
      continue;
    }

    // Blockquote
    if (line.trimStart().startsWith('> ')) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.trimStart().startsWith('> ')) {
        quoteLines.push(lines[i]!.trimStart().slice(2));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <blockquote key={k} className="md-quote">
          {renderInline(quoteLines.join(' '), k)}
        </blockquote>,
      );
      continue;
    }

    // Markdown table
    if (isTableStart(lines, i)) {
      const parseRow = (row: string) =>
        row
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((cell) => cell.trim());
      const headers = parseRow(line);
      i += 2;
      const rows: string[][] = [];
      while (i < lines.length && lines[i]!.includes('|') && lines[i]!.trim() !== '') {
        rows.push(parseRow(lines[i]!));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <div key={k} className="table-scroll" style={{ margin: '6px 0' }}>
          <table className="md-table">
            <thead>
              <tr>
                {headers.map((h, hi) => (
                  <th key={`${k}-h-${hi}`}>{renderInline(h, `${k}-h-${hi}`)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((r, ri) => (
                <tr key={`${k}-r-${ri}`}>
                  {headers.map((_, ci) => (
                    <td key={`${k}-c-${ri}-${ci}`}>{renderInline(r[ci] ?? '', `${k}-c-${ri}-${ci}`)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>,
      );
      continue;
    }

    // Unordered list (- / * / •)
    if (/^\s*[-*•]\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i]!)) {
        items.push(lines[i]!.replace(/^\s*[-*•]\s+/, ''));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <ul key={k} className="md-list">
          {items.map((item, idx) => (
            <li key={`${k}-li-${idx}`}>{renderInline(item, `${k}-li-${idx}`)}</li>
          ))}
        </ul>,
      );
      continue;
    }

    // Ordered list (1. / 2.)
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: string[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i]!)) {
        items.push(lines[i]!.replace(/^\s*\d+\.\s+/, ''));
        i++;
      }
      const k = `b-${blockKey++}`;
      blocks.push(
        <ol key={k} className="md-list">
          {items.map((item, idx) => (
            <li key={`${k}-ol-${idx}`}>{renderInline(item, `${k}-ol-${idx}`)}</li>
          ))}
        </ol>,
      );
      continue;
    }

    // Paragraph (group consecutive non-special lines; stop cleanly before tables, HRs, headings, lists, fences, quotes)
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i]!.trim() !== '' &&
      !lines[i]!.startsWith('```') &&
      !/^#{1,6}\s+/.test(lines[i]!) &&
      !isHorizontalRule(lines[i]!) &&
      !isTableStart(lines, i) &&
      !/^\s*[-*•]\s+/.test(lines[i]!) &&
      !/^\s*\d+\.\s+/.test(lines[i]!) &&
      !lines[i]!.trimStart().startsWith('> ')
    ) {
      paraLines.push(lines[i]!);
      i++;
    }
    const k = `b-${blockKey++}`;
    blocks.push(
      <p key={k} className="md-p">
        {paraLines.map((pl, idx) => (
          <span key={`${k}-ln-${idx}`}>
            {idx > 0 && <br />}
            {renderInline(pl, `${k}-ln-${idx}`)}
          </span>
        ))}
      </p>,
    );
  }

  return <div className="md-root">{blocks}</div>;
}

export const MarkdownText = memo(MarkdownTextInner);
