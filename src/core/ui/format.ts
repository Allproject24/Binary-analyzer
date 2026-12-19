export function formatHex(addr: number, pad = 8): string {
  if (!Number.isFinite(addr) || addr < 0) return '0x0';
  return `0x${Math.floor(addr).toString(16).padStart(pad, '0')}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(2)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

export function formatNumber(n: number): string {
  return n.toLocaleString('id-ID');
}

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function parseAddressInput(raw: string): number | null {
  const cleaned = raw.trim().toLowerCase();
  const match = cleaned.match(/0x([0-9a-f]+)/i) ?? cleaned.match(/^([0-9a-f]{4,16})$/i);
  if (!match) return null;
  const val = Number.parseInt(match[1], 16);
  return Number.isFinite(val) && val > 0 ? val : null;
}

export function sourceBadgeClass(source: string): string {
  switch (source) {
    case 'gopclntab':
      return 'badge badge-go';
    case 'dynsym':
      return 'badge badge-dyn';
    case 'symtab':
      return 'badge badge-dyn';
    case 'plt':
      return 'badge badge-plt';
    case 'unwind':
      return 'badge badge-unwind';
    case 'bl-target':
      return 'badge badge-bl';
    default:
      return 'badge';
  }
}

export function shortPkgName(pkg: string): string {
  if (!pkg) return 'unknown';
  const parts = pkg.split('/');
  if (parts.length <= 2) return pkg;
  return `…/${parts.slice(-2).join('/')}`;
}
