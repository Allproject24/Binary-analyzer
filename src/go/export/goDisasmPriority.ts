import type { UnifiedSymbol } from '../../core/types/elf';
import type { GoAnalysisSummary, GoModuleDep } from '../types';

export const DEFAULT_MAX_PRIORITY_FUNCS = 25_000;
export const DEFAULT_MAX_PRIORITY_INSNS = 500_000;
export const MAX_TIER1_SAFE_INSNS = 2_000_000;
export const DEFAULT_MAX_INSNS_PER_FUNC = 512;
export const DEFAULT_MAX_TIER1_INSNS_PER_FUNC = 4_000;
export const MAX_TARGET_PKG_INSNS_PER_FUNC = 100_000;

export function matchesTargetPackage(pkgName: string, targetPackages: string[] = []): boolean {
  if (!pkgName || targetPackages.length === 0) return false;
  return targetPackages.some((raw) => {
    const t = raw.trim().replace(/\/+$/, '');
    return t.length > 0 && (pkgName === t || pkgName.startsWith(`${t}/`));
  });
}

const TIER2_PKG_EXACT = new Set([
  'net',
  'net/http',
  'net/http/internal/http2',
  'crypto',
  'encoding',
  'compress',
]);

const TIER2_PKG_PREFIXES = ['crypto/', 'encoding/', 'compress/'];

const KNOWN_STDLIB_ROOTS = new Set([
  'archive', 'bufio', 'builtin', 'bytes', 'cmp', 'compress', 'container', 'context',
  'crypto', 'database', 'debug', 'embed', 'encoding', 'errors', 'expvar', 'flag',
  'fmt', 'go', 'hash', 'html', 'image', 'index', 'internal', 'io', 'iter', 'log',
  'maps', 'math', 'mime', 'net', 'os', 'path', 'plugin', 'reflect', 'regexp',
  'runtime', 'slices', 'sort', 'strconv', 'strings', 'sync', 'syscall', 'testing',
  'text', 'time', 'unicode', 'unique', 'unsafe', 'weak', 'vendor',
  'type:', 'dynsym', 'plt', 'unwind', 'bl-target', 'unknown', 'global',
]);

export type GoDisasmTier = 1 | 2 | 3;
export type GoDisasmSubTier = '1a' | '1b' | '2' | '3';

export function isExecutableAligned(sym: UnifiedSymbol, summary: GoAnalysisSummary): boolean {
  if (sym.size < 4 || sym.address <= 0 || sym.address % 4 !== 0) return false;
  for (const ph of summary.programHeaders) {
    if (ph.type === 1 && (ph.flags & 0x1) !== 0) {
      if (sym.address >= ph.vaddr && sym.address < ph.vaddr + ph.filesz) {
        return true;
      }
    }
  }
  return false;
}

export function extractLocalModulePrefixes(
  mainPath: string,
  modules: GoModuleDep[] = [],
): string[] {
  const prefixes = new Set<string>();
  if (mainPath) prefixes.add(mainPath);
  for (const m of modules) {
    if (m.kind === 'replace' && m.path) prefixes.add(m.path);
    if (
      m.replacePath &&
      (m.replacePath.startsWith('.') || m.replacePath.startsWith('/') || !m.replaceVersion)
    ) {
      if (m.path) prefixes.add(m.path);
    }
    if (m.kind === 'mod' && m.path) prefixes.add(m.path);
  }
  return Array.from(prefixes);
}

/**
 * Generic sub-tier classifier (zero hardcoded package/symbol/protocol names):
 *  - '1a': package `main`, `mainPath`, replace/local modules from buildInfo, or non-domain custom packages
 *  - '1b': third-party non-stdlib dependencies (first segment contains '.' and not local/replace)
 *  - '2' : relevant stdlib (net, net/http, http2, crypto/*, encoding/*, compress/*)
 *  - '3' : runtime, internal/*, sync/*, os/*, fmt, io, and remaining stdlib
 */
export function classifyGoPackageSubTier(
  pkgName: string,
  mainPath = '',
  modules: GoModuleDep[] = [],
): GoDisasmSubTier {
  if (!pkgName) return '3';
  if (pkgName === 'main') return '1a';
  if (mainPath && (pkgName === mainPath || pkgName.startsWith(`${mainPath}/`))) return '1a';

  for (const m of modules) {
    const isLocalReplace =
      m.kind === 'replace' ||
      m.kind === 'mod' ||
      (m.replacePath && (m.replacePath.startsWith('.') || m.replacePath.startsWith('/') || !m.replaceVersion));
    if (isLocalReplace && m.path && (pkgName === m.path || pkgName.startsWith(`${m.path}/`))) {
      return '1a';
    }
  }

  const firstSeg = pkgName.split('/')[0];
  if (firstSeg.includes('.')) return '1b';

  if (TIER2_PKG_EXACT.has(pkgName)) return '2';
  for (const prefix of TIER2_PKG_PREFIXES) {
    if (pkgName.startsWith(prefix)) return '2';
  }

  if (
    KNOWN_STDLIB_ROOTS.has(firstSeg) ||
    pkgName.startsWith('runtime/') ||
    pkgName.startsWith('internal/') ||
    pkgName.startsWith('type:') ||
    pkgName.startsWith('go:')
  ) {
    return '3';
  }

  return '1a';
}

export function classifyGoPackageTier(
  pkgName: string,
  mainPath = '',
  modules: GoModuleDep[] = [],
): GoDisasmTier {
  const st = classifyGoPackageSubTier(pkgName, mainPath, modules);
  if (st === '1a' || st === '1b') return 1;
  if (st === '2') return 2;
  return 3;
}

export function isPriorityGoPackage(
  pkgName: string,
  mainPath = '',
  modules: GoModuleDep[] = [],
): boolean {
  return classifyGoPackageTier(pkgName, mainPath, modules) <= 2;
}

export interface TieredPrioritySelection {
  tier1a: number[];
  tier1b: number[];
  tier1: number[];
  tier2: number[];
  tier3: number[];
  tier1aEligible: number;
  tier1bEligible: number;
  tier1Eligible: number;
  tier2Eligible: number;
  tier3Eligible: number;
  tier1Cached: number;
  addresses: number[];
  warning?: string;
}

export function selectTieredGoFunctions(
  summary: GoAnalysisSummary,
  cachedAddrs: Iterable<number>,
  maxTotalFuncs = DEFAULT_MAX_PRIORITY_FUNCS,
  targetPackages: string[] = [],
): TieredPrioritySelection {
  const mainPath = summary.buildInfo.mainPath || '';
  const modules = summary.buildInfo.modules ?? [];

  const refStringCount = new Map<number, number>();
  for (const grp of summary.stringXrefGroups) {
    for (const fn of grp.functions) {
      refStringCount.set(fn.addr, (refStringCount.get(fn.addr) ?? 0) + 1);
    }
  }

  const { callers, callees } = summary.callGraph;
  const scoreOf = (addr: number): number => {
    const rs = refStringCount.get(addr) ?? 0;
    const out = callees[addr]?.length ?? 0;
    const inc = callers[addr]?.length ?? 0;
    return rs * 3 + out + inc;
  };

  const cachedSet = new Set<number>();
  for (const a of cachedAddrs) cachedSet.add(a);

  const tier1aSyms: UnifiedSymbol[] = [];
  const tier1bSyms: UnifiedSymbol[] = [];
  const tier2Syms: UnifiedSymbol[] = [];
  const tier3Syms: UnifiedSymbol[] = [];

  const hasTargets = targetPackages.length > 0;
  for (const sym of summary.symbols) {
    if (!isExecutableAligned(sym, summary)) continue;
    if (hasTargets) {
      if (matchesTargetPackage(sym.pkgName, targetPackages)) {
        tier1aSyms.push(sym);
      }
      continue;
    }
    const st = classifyGoPackageSubTier(sym.pkgName, mainPath, modules);
    if (st === '1a') tier1aSyms.push(sym);
    else if (st === '1b') tier1bSyms.push(sym);
    else if (st === '2') tier2Syms.push(sym);
    else tier3Syms.push(sym);
  }

  // Within Tier 1a: `main` first, then local/replace by address
  tier1aSyms.sort((a, b) => {
    const ma = a.pkgName === 'main' ? 0 : 1;
    const mb = b.pkgName === 'main' ? 0 : 1;
    if (ma !== mb) return ma - mb;
    return a.address - b.address;
  });

  // Within Tier 1b: prioritize third-party functions directly called by Tier 1a
  const calledBy1a = new Set<number>();
  for (const s of tier1aSyms) {
    const outs = callees[s.address];
    if (outs) {
      for (const t of outs) calledBy1a.add(t);
    }
  }
  tier1bSyms.sort((a, b) => {
    const ca = calledBy1a.has(a.address) ? 1 : 0;
    const cb = calledBy1a.has(b.address) ? 1 : 0;
    if (ca !== cb) return cb - ca;
    return scoreOf(b.address) - scoreOf(a.address) || a.address - b.address;
  });

  tier2Syms.sort((a, b) => scoreOf(b.address) - scoreOf(a.address) || a.address - b.address);
  tier3Syms.sort((a, b) => {
    const ca = cachedSet.has(a.address) ? 1 : 0;
    const cb = cachedSet.has(b.address) ? 1 : 0;
    if (ca !== cb) return cb - ca;
    return scoreOf(b.address) - scoreOf(a.address) || a.address - b.address;
  });

  const tier1a = tier1aSyms.map((s) => s.address);
  const tier1b = tier1bSyms.map((s) => s.address);
  const tier1 = [...tier1a, ...tier1b];
  const tier1Cached = tier1.filter((a) => cachedSet.has(a)).length;

  const remainingForT23 = Math.max(0, maxTotalFuncs - tier1.length);
  const tier2 = tier2Syms.slice(0, remainingForT23).map((s) => s.address);
  const remainingForT3 = Math.max(0, remainingForT23 - tier2.length);
  const tier3 = tier3Syms.slice(0, remainingForT3).map((s) => s.address);

  const addresses = [...tier1a, ...tier1b, ...tier2, ...tier3];

  let warning: string | undefined;
  if (tier2.length < tier2Syms.length || tier3.length < tier3Syms.length) {
    const skipped = (tier2Syms.length - tier2.length) + (tier3Syms.length - tier3.length);
    warning = `Seleksi auto-disasm dibatasi pada ${addresses.length} fungsi (1a: ${tier1a.length}, 1b: ${tier1b.length}, T2: ${tier2.length}/${tier2Syms.length}, T3: ${tier3.length}/${tier3Syms.length}; ${skipped} fungsi belum dipilih).`;
  }

  return {
    tier1a,
    tier1b,
    tier1,
    tier2,
    tier3,
    tier1aEligible: tier1aSyms.length,
    tier1bEligible: tier1bSyms.length,
    tier1Eligible: tier1.length,
    tier2Eligible: tier2Syms.length,
    tier3Eligible: tier3Syms.length,
    tier1Cached,
    addresses,
    warning,
  };
}
