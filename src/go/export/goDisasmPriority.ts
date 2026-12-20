import type { UnifiedSymbol } from '../../core/types/elf';
import type { GoAnalysisSummary, GoModuleDep } from '../types';

export const DEFAULT_MAX_PRIORITY_FUNCS = 2000;
export const DEFAULT_MAX_PRIORITY_INSNS = 80_000;
export const MAX_TIER1_SAFE_INSNS = 400_000;
export const DEFAULT_MAX_INSNS_PER_FUNC = 240;
export const DEFAULT_MAX_TIER1_INSNS_PER_FUNC = 600;

const TIER2_PKG_EXACT = new Set([
  'net',
  'net/http',
  'net/http/internal/http2',
  'crypto',
  'encoding',
  'compress',
]);

const TIER2_PKG_PREFIXES = [
  'crypto/',
  'encoding/',
  'compress/',
];

const KNOWN_STDLIB_ROOTS = new Set([
  'archive',
  'bufio',
  'builtin',
  'bytes',
  'cmp',
  'compress',
  'container',
  'context',
  'crypto',
  'database',
  'debug',
  'embed',
  'encoding',
  'errors',
  'expvar',
  'flag',
  'fmt',
  'go',
  'hash',
  'html',
  'image',
  'index',
  'internal',
  'io',
  'iter',
  'log',
  'maps',
  'math',
  'mime',
  'net',
  'os',
  'path',
  'plugin',
  'reflect',
  'regexp',
  'runtime',
  'slices',
  'sort',
  'strconv',
  'strings',
  'sync',
  'syscall',
  'testing',
  'text',
  'time',
  'unicode',
  'unique',
  'unsafe',
  'weak',
  'vendor',
  'type:',
  'dynsym',
  'plt',
  'unwind',
  'bl-target',
  'unknown',
  'global',
]);

export type GoDisasmTier = 1 | 2 | 3;

export function isExecutableAligned(sym: UnifiedSymbol, summary: GoAnalysisSummary): boolean {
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

/**
 * Extract local/replace module prefixes from build info metadata.
 * A replace entry without a remote version (or starting with '.' / '/') indicates a local module.
 */
export function extractLocalModulePrefixes(
  mainPath: string,
  modules: GoModuleDep[] = [],
): string[] {
  const prefixes = new Set<string>();
  if (mainPath) prefixes.add(mainPath);
  for (const m of modules) {
    if (m.kind === 'replace' && m.path) {
      prefixes.add(m.path);
    }
    if (
      m.replacePath &&
      (m.replacePath.startsWith('.') || m.replacePath.startsWith('/') || !m.replaceVersion)
    ) {
      if (m.path) prefixes.add(m.path);
    }
    if (m.kind === 'mod' && m.path) {
      prefixes.add(m.path);
    }
  }
  return Array.from(prefixes);
}

/**
 * Generic heuristic classifier for Go packages (no hardcoded project/library names):
 *  Tier 1: package `main`, `mainPath`, replace/local modules from buildInfo,
 *          or any non-stdlib package (first path segment contains '.' OR not in stdlib/runtime/internal roots).
 *  Tier 2: relevant stdlib (`net`, `net/http`, `net/http/internal/http2`, `crypto/*`, `encoding/*`, `compress/*`).
 *  Tier 3: remaining stdlib/runtime/internal packages (`runtime`, `internal/*`, `sync/*`, `os/*`, `fmt`, `io`, etc.).
 */
export function classifyGoPackageTier(
  pkgName: string,
  mainPath = '',
  modules: GoModuleDep[] = [],
): GoDisasmTier {
  if (!pkgName) return 3;
  if (pkgName === 'main') return 1;
  if (mainPath && (pkgName === mainPath || pkgName.startsWith(`${mainPath}/`))) return 1;

  for (const m of modules) {
    if (m.kind === 'replace' || m.replacePath || m.kind === 'mod') {
      if (m.path && (pkgName === m.path || pkgName.startsWith(`${m.path}/`))) {
        return 1;
      }
    }
  }

  // Non-stdlib domain module path rule (e.g. example.com/pkg)
  const firstSeg = pkgName.split('/')[0];
  if (firstSeg.includes('.')) return 1;

  // Relevant stdlib (networking, crypto, encoding, compression)
  if (TIER2_PKG_EXACT.has(pkgName)) return 2;
  for (const prefix of TIER2_PKG_PREFIXES) {
    if (pkgName.startsWith(prefix)) return 2;
  }

  // Synthetic/runtime/internal/known stdlib roots -> Tier 3
  if (
    KNOWN_STDLIB_ROOTS.has(firstSeg) ||
    pkgName.startsWith('runtime/') ||
    pkgName.startsWith('internal/') ||
    pkgName.startsWith('type:') ||
    pkgName.startsWith('go:')
  ) {
    return 3;
  }

  // Any other unrecognized top-level package path is treated as local/non-stdlib (Tier 1)
  return 1;
}

export function isPriorityGoPackage(
  pkgName: string,
  mainPath = '',
  modules: GoModuleDep[] = [],
): boolean {
  return classifyGoPackageTier(pkgName, mainPath, modules) <= 2;
}

export interface TieredPrioritySelection {
  tier1: number[];
  tier2: number[];
  tier3: number[];
  tier1Eligible: number;
  tier2Eligible: number;
  tier3Eligible: number;
  tier1Cached: number;
  addresses: number[];
  warning?: string;
}

/**
 * Select Go functions in strict generic tier order:
 *  1. Tier 1 (`main`, local/replace modules, non-stdlib): never capped by `maxTotalFuncs`.
 *  2. Tier 2 (relevant stdlib: net, http, crypto/*, encoding/*, compress/*): uses remaining budget.
 *  3. Tier 3 (remaining runtime/internal/stdlib): ordered by string xref + callgraph degree.
 */
export function selectTieredGoFunctions(
  summary: GoAnalysisSummary,
  cachedAddrs: Iterable<number>,
  maxTotalFuncs = DEFAULT_MAX_PRIORITY_FUNCS,
): TieredPrioritySelection {
  const mainPath = summary.buildInfo.mainPath || '';
  const modules = summary.buildInfo.modules ?? [];
  const localPrefixes = extractLocalModulePrefixes(mainPath, modules);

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

  const tier1Syms: UnifiedSymbol[] = [];
  const tier2Syms: UnifiedSymbol[] = [];
  const tier3Syms: UnifiedSymbol[] = [];

  for (const sym of summary.symbols) {
    if (!isExecutableAligned(sym, summary)) continue;
    const tier = classifyGoPackageTier(sym.pkgName, mainPath, modules);
    if (tier === 1) tier1Syms.push(sym);
    else if (tier === 2) tier2Syms.push(sym);
    else tier3Syms.push(sym);
  }

  // Within Tier 1: `main` first, then local/replace modules, then other non-stdlib packages by address
  const tier1SubRank = (pkg: string): number => {
    if (pkg === 'main') return 0;
    for (const prefix of localPrefixes) {
      if (pkg === prefix || pkg.startsWith(`${prefix}/`)) return 1;
    }
    return 2;
  };
  tier1Syms.sort(
    (a, b) =>
      tier1SubRank(a.pkgName) - tier1SubRank(b.pkgName) ||
      a.address - b.address,
  );

  // Within Tier 2 & 3: prioritize functions with higher string xref & callgraph degree
  tier2Syms.sort((a, b) => scoreOf(b.address) - scoreOf(a.address) || a.address - b.address);
  tier3Syms.sort((a, b) => {
    const ca = cachedSet.has(a.address) ? 1 : 0;
    const cb = cachedSet.has(b.address) ? 1 : 0;
    if (ca !== cb) return cb - ca;
    return scoreOf(b.address) - scoreOf(a.address) || a.address - b.address;
  });

  // Tier 1 is never truncated by maxTotalFuncs
  const tier1 = tier1Syms.map((s) => s.address);
  const tier1Cached = tier1.filter((a) => cachedSet.has(a)).length;

  const remainingForT23 = Math.max(0, maxTotalFuncs - tier1.length);
  const tier2 = tier2Syms.slice(0, remainingForT23).map((s) => s.address);

  const remainingForT3 = Math.max(0, remainingForT23 - tier2.length);
  const tier3 = tier3Syms.slice(0, remainingForT3).map((s) => s.address);

  const addresses = [...tier1, ...tier2, ...tier3];

  if (addresses.length === 0) {
    for (const sym of summary.symbols.slice(0, 60)) {
      if (isExecutableAligned(sym, summary)) addresses.push(sym.address);
    }
  }

  let warning: string | undefined;
  if (tier2.length < tier2Syms.length || tier3.length < tier3Syms.length) {
    const skipped =
      (tier2Syms.length - tier2.length) + (tier3Syms.length - tier3.length);
    warning = `Seleksi auto-disasm dibatasi pada ${addresses.length} fungsi (Tier 1: ${tier1.length}, Tier 2: ${tier2.length}/${tier2Syms.length}, Tier 3: ${tier3.length}/${tier3Syms.length}; ${skipped} fungsi belum dipilih).`;
  }

  return {
    tier1,
    tier2,
    tier3,
    tier1Eligible: tier1Syms.length,
    tier2Eligible: tier2Syms.length,
    tier3Eligible: tier3Syms.length,
    tier1Cached,
    addresses,
    warning,
  };
}
