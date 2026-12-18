const BOT_ACCENTS = ['#4f46e5', '#059669', '#0284c7', '#7c3aed', '#d97706', '#e11d48', '#0d9488'];

export function getBotAccent(slug: string): string {
  if (slug.includes('architect')) return '#4f46e5';
  if (slug.includes('deal')) return '#059669';
  if (slug.includes('secops')) return '#d97706';
  if (slug.includes('release')) return '#0284c7';
  if (slug.includes('finance')) return '#0d9488';
  if (slug.includes('helpdesk') || slug.includes('support') || slug.includes('it')) return '#7c3aed';
  let hash = 0;
  for (let i = 0; i < slug.length; i++) hash = (hash * 31 + slug.charCodeAt(i)) >>> 0;
  return BOT_ACCENTS[hash % BOT_ACCENTS.length]!;
}

export function getInitials(name: string): string {
  // Strip parenthetical labels like "Alice Chen (Admin)" -> "Alice Chen" -> "AC"
  const cleaned = name.replace(/\s*\([^)]*\)\s*/g, ' ').trim();
  const parts = cleaned.split(/\s+/).filter(Boolean);
  if (parts.length === 0) return '?';
  if (parts.length === 1) return parts[0]!.slice(0, 2).toUpperCase();
  return `${parts[0]![0] ?? ''}${parts[parts.length - 1]![0] ?? ''}`.toUpperCase();
}

export function renderBotIconSvg(slug: string, size = 15) {
  if (slug.includes('architect')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2z" />
      </svg>
    );
  }
  if (slug.includes('secops')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      </svg>
    );
  }
  if (slug.includes('release')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z" />
        <path d="M12 15l-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z" />
      </svg>
    );
  }
  if (slug.includes('deal') || slug.includes('sales') || slug.includes('finance')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <rect x="2" y="7" width="20" height="14" rx="2" />
        <path d="M16 7V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v2" />
      </svg>
    );
  }
  if (slug.includes('helpdesk') || slug.includes('support') || slug.includes('it')) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        <path d="M3 18v-6a9 9 0 0 1 18 0v6" />
        <path d="M21 19a2 2 0 0 1-2 2h-1a2 2 0 0 1-2-2v-3a2 2 0 0 1 2-2h3zM3 19a2 2 0 0 0 2 2h1a2 2 0 0 0 2-2v-3a2 2 0 0 0-2-2H3z" />
      </svg>
    );
  }
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="8" width="18" height="12" rx="3" />
      <path d="M12 2v6" />
      <circle cx="9" cy="14" r="1.2" fill="currentColor" />
      <circle cx="15" cy="14" r="1.2" fill="currentColor" />
    </svg>
  );
}

export function BotAvatar(props: { slug: string; name?: string; size?: 'sm' | 'md'; pulse?: boolean }) {
  const { slug, name, size = 'md', pulse = false } = props;
  return (
    <span
      className={`msg-avatar ${size === 'sm' ? 'sm' : ''} ${pulse ? 'working-pulse' : ''}`}
      style={{ background: getBotAccent(slug) }}
      title={name}
      aria-hidden="true"
    >
      {renderBotIconSvg(slug, size === 'sm' ? 14 : 16)}
    </span>
  );
}
