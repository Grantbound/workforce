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

function ExternalImageGate(props: { alt: string; src: string }) {
  const [loaded, setLoaded] = useState(false);
  const trimmed = props.src.trim();
  const isDataOrRelative =
    trimmed.startsWith('data:image/') || trimmed.startsWith('/') || trimmed.startsWith('./');

  if (isDataOrRelative) {
    return (
      <img
        src={trimmed}
        alt={props.alt || 'Image'}
        style={{ maxWidth: '100%', borderRadius: 6, marginTop: 6, display: 'block' }}
      />
    );
  }
  if (!trimmed.toLowerCase().startsWith('https://') && !trimmed.toLowerCase().startsWith('http://')) {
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

function renderInline(text: string, keyPrefix: string, depth = 0): ReactNode[] {
  if (depth > 4) return [text];
  const nodes: ReactNode[] = [];
  // Matches: ![alt](url), `code`, **bold**, __bold__, ~~strike~~, *italic*, _italic_, [label](url)
  const tokenRe =
    /(!\[[^\]]*\]\((?:[^()\s]+|\([^()\s]*\))+\)|`[^`]+`|\*\*[^*\n]+\*\*|__[^_\n]+__|~~[^~\n]+~~|\*[^*\n]+\*|(?<![a-zA-Z0-9_])_[^_\n]+_(?![a-zA-Z0-9_])|\[[^\]]+\]\((?:[^()\s]+|\([^()\s]*\))+\))/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let idx = 0;

  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const tok = match[0];
    const key = `${keyPrefix}-${idx++}`;
    if (tok.startsWith('![')) {
      const closeBracket = tok.indexOf('](');
      const alt = tok.slice(2, closeBracket);
      const src = tok.slice(closeBracket + 2, -1);
      nodes.push(<ExternalImageGate key={key} alt={alt} src={src} />);
    } else if (tok.startsWith('`') && tok.endsWith('`')) {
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
    } else if (tok.startsWith('[')) {
      const closeBracket = tok.indexOf('](');
      const label = tok.slice(1, closeBracket);
      const href = tok.slice(closeBracket + 2, -1);
      if (isSafeHref(href)) {
        nodes.push(
          <a key={key} href={href} target="_blank" rel="noopener noreferrer" className="md-link">
            {renderInline(label, key, depth + 1)}
          </a>,
        );
      } else {
        nodes.push(renderInline(label, key, depth + 1));
      }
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
