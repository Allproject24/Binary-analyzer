import type { UnifiedSymbol } from '../../core/types/elf';
import type { GoAnalysisSummary } from '../types';

export const DEFAULT_MAX_PRIORITY_FUNCS = 2000;
export const DEFAULT_MAX_PRIORITY_INSNS = 80_000;
export const DEFAULT_MAX_INSNS_PER_FUNC = 240;

const PRIORITY_PKG_EXACT = new Set([
  'main',
  'net',
  'net/http',
  'crypto/tls',
  'net/http/internal/http2',
]);

const PRIORITY_PKG_PREFIXES = [
  'github.com/xtaci/kcp-go/v5',
  'github.com/refraction-networking/utls',
  'github.com/flynn/noise',
  'github.com/andybalholm/brotli',
  'github.com/cloudflare/circl',
  'dnstt',
];

const PROTOCOL_STRING_RE =
  /\b(tls|noise|kcp|dns|doh|dot|http|http2|quic|key|cipher|handshake|secret|pubkey|privkey|token|auth|header|user-agent|content-type|upgrade|cookie|bearer|proto|tunnel|utls|brotli|circl|ed25519|curve25519|x25519|chacha|aes|sha256|hmac|nonce|salt|cert|x509|txt|cname|ns)\b/i;

function isExecutableAligned(sym: UnifiedSymbol, summary: GoAnalysisSummary): boolean {
  if (sym.size < 4 || sym.address <= 0 || sym.address % 4 !== 0) return false;
  for (const ph of summary.programHeaders) {
    // PT_LOAD = 1, PF_X = 1
    if (ph.type === 1 && (ph.flags & 0x1) !== 0) {
      if (sym.address >= ph.vaddr && sym.address < ph.vaddr + ph.filesz) {
        return true;
      }
    }
  }
  return false;
}

export function isPriorityGoPackage(pkgName: string, mainPath: string): boolean {
  if (!pkgName) return false;
  if (PRIORITY_PKG_EXACT.has(pkgName)) return true;
  if (mainPath && (pkgName === mainPath || pkgName.startsWith(`${mainPath}/`))) return true;
  if (pkgName.includes('/dnstt') || pkgName.startsWith('dnstt/')) return true;
  for (const prefix of PRIORITY_PKG_PREFIXES) {
    if (pkgName === prefix || pkgName.startsWith(`${prefix}/`)) return true;
  }
  return false;
}

export interface PrioritySelectionResult {
  addresses: number[];
  coreCount: number;
  stringRefCount: number;
  depth1Count: number;
  truncated: boolean;
  warning?: string;
}

/**
 * Select Go functions to auto-disassemble during export:
 *  a) Protocol/crypto/application packages (main, dnstt, kcp-go/v5, utls, noise, brotli, circl, net, net/http, crypto/tls, http2)
 *  b) Functions referencing crypto/header/protocol strings (via stringXrefGroups)
 *  c) Top remaining functions ranked by (refStrings * 3 + callees + callers)
 *  d) Depth-1 callers & callees of (a)–(c)
 * Enforces PF_X + 4-byte alignment guards and caps at maxFuncs.
 */
export function selectPriorityGoFunctions(
  summary: GoAnalysisSummary,
  cachedAddrs: Iterable<number>,
  maxFuncs = DEFAULT_MAX_PRIORITY_FUNCS,
): PrioritySelectionResult {
  const symByAddr = new Map<number, UnifiedSymbol>();
  for (const s of summary.symbols) {
    symByAddr.set(s.address, s);
  }

  const refStringCount = new Map<number, number>();
  const protoStringFuncs = new Set<number>();

  for (const grp of summary.stringXrefGroups) {
    const isProto = PROTOCOL_STRING_RE.test(grp.string);
    for (const fn of grp.functions) {
      refStringCount.set(fn.addr, (refStringCount.get(fn.addr) ?? 0) + 1);
      if (isProto) {
        protoStringFuncs.add(fn.addr);
      }
    }
  }

  const selected = new Set<number>();
  const addIfValid = (addr: number): boolean => {
    if (selected.size >= maxFuncs) return false;
    if (selected.has(addr)) return false;
    const sym = symByAddr.get(addr);
    if (!sym || !isExecutableAligned(sym, summary)) return false;
    selected.add(addr);
    return true;
  };

  // Preserve already-cached functions first
  for (const addr of cachedAddrs) {
    addIfValid(addr);
  }

  const coreSeed = new Set<number>();
  let coreCount = 0;

  // (a) Priority protocol/crypto/application packages
  for (const sym of summary.symbols) {
    if (selected.size >= maxFuncs) break;
    if (isPriorityGoPackage(sym.pkgName, summary.buildInfo.mainPath)) {
      if (addIfValid(sym.address)) {
        coreSeed.add(sym.address);
        coreCount++;
      } else if (selected.has(sym.address)) {
        coreSeed.add(sym.address);
      }
    }
  }

  // (b) Functions referencing crypto/header/protocol strings
  let stringRefCountAdded = 0;
  for (const addr of protoStringFuncs) {
    if (selected.size >= maxFuncs) break;
    if (addIfValid(addr)) {
      coreSeed.add(addr);
      stringRefCountAdded++;
    } else if (selected.has(addr)) {
      coreSeed.add(addr);
    }
  }

  // (d) Depth-1 callers and callees of (a)+(b)
  let depth1Count = 0;
  const { callers, callees } = summary.callGraph;
  for (const addr of coreSeed) {
    if (selected.size >= maxFuncs) break;
    const out = callees[addr];
    if (out) {
      for (const t of out) {
        if (selected.size >= maxFuncs) break;
        if (addIfValid(t)) depth1Count++;
      }
    }
    const inc = callers[addr];
    if (inc) {
      for (const t of inc) {
        if (selected.size >= maxFuncs) break;
        if (addIfValid(t)) depth1Count++;
      }
    }
  }

  // (c) Top priority by score: refStrings * 3 + callees + callers
  if (selected.size < maxFuncs) {
    const scored: Array<{ addr: number; score: number }> = [];
    for (const sym of summary.symbols) {
      if (selected.has(sym.address)) continue;
      if (!isExecutableAligned(sym, summary)) continue;
      const rs = refStringCount.get(sym.address) ?? 0;
      const out = callees[sym.address]?.length ?? 0;
      const inc = callers[sym.address]?.length ?? 0;
      const score = rs * 3 + out + inc;
      if (score > 0) {
        scored.push({ addr: sym.address, score });
      }
    }
    scored.sort((a, b) => b.score - a.score || a.addr - b.addr);
    for (const item of scored) {
      if (selected.size >= maxFuncs) break;
      addIfValid(item.addr);
    }
  }

  // Fallback if still empty (minimal binaries)
  if (selected.size === 0) {
    for (const sym of summary.symbols.slice(0, 60)) {
      addIfValid(sym.address);
    }
  }

  const totalEligible = summary.symbols.filter((s) => isExecutableAligned(s, summary)).length;
  const truncated = selected.size >= maxFuncs && totalEligible > maxFuncs;
  const warning = truncated
    ? `Auto-disasm prioritas Go mencapai batas ${maxFuncs} fungsi (dari ${totalEligible} fungsi executable); sebagian fungsi lain tidak disertakan.`
    : undefined;

  return {
    addresses: Array.from(selected),
    coreCount,
    stringRefCount: stringRefCountAdded,
    depth1Count,
    truncated,
    warning,
  };
}
