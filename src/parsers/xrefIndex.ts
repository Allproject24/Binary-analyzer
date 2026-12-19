import type {
  CallGraphSummary,
  StringXrefGroupEntry,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from './elfParser';
import { vaddrToOffset } from './elfParser';
import { resolveDataAtVaddr } from '../disasm/strings';
import {
  ALL_GPR_MASK,
  decodeBranch,
  findExplicitLen,
  gprWriteMask,
  isTerminator,
} from '../disasm/regtrack';
import { SymbolResolver } from '../disasm/symbolResolver';

function signExtend(val: number, bits: number): number {
  const shift = 32 - bits;
  return (val << shift) >> shift;
}

function derivePkgGroup(pkgName: string, mainPath: string): string {
  if (!pkgName || pkgName === 'unknown' || pkgName === 'global') return 'other';
  if (mainPath && pkgName.startsWith(mainPath)) {
    const rest = pkgName.slice(mainPath.length).replace(/^\/+/, '');
    if (!rest) return mainPath;
    const firstSeg = rest.split('/')[0];
    return `${mainPath}/${firstSeg}`;
  }
  const parts = pkgName.split('/');
  if (parts.length >= 3) {
    return parts.slice(0, 3).join('/');
  }
  return pkgName;
}

/**
 * Binary search for the symbol containing targetAddr in [address, endAddress).
 */
export function findContainingSymbol(
  sortedSymbols: UnifiedSymbol[],
  targetAddr: number,
): UnifiedSymbol | null {
  let lo = 0;
  let hi = sortedSymbols.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const s = sortedSymbols[mid];
    if (targetAddr >= s.address && targetAddr < s.endAddress) {
      return s;
    }
    if (targetAddr < s.address) {
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  return null;
}

export interface BinaryXrefIndexResult {
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
}

/**
 * Fix Bug 3 & Bug 4:
 * - Uses full executable scan budget (2.5M instructions, up to 8 KB/func)
 *   so 40+ MB ET_DYN Go libraries produce thousands of call graph edges.
 * - Resolves BL/B targets via range binary search [entry, endAddress) in
 *   addition to exact entry lookup.
 * - Tracks MOVZ immediates to detect Go (ptr, len) string pairs and pass
 *   explicitLen to resolveDataAtVaddr to avoid packed .rodata blobs.
 */
export function buildBinaryXrefAndCallGraph(
  elf: ParsedElfFile,
  symbols: UnifiedSymbol[],
  symbolByAddr: Map<number, UnifiedSymbol>,
  mainPath: string,
): BinaryXrefIndexResult {
  const { bytes, view, header, programHeaders, sections } = elf;
  const le = header.littleEndian;

  const callersMap = new Map<number, Set<number>>();
  const calleesMap = new Map<number, Set<number>>();
  const edgeNodes = new Set<number>();
  let edgeCount = 0;

  interface StrAcc {
    addr: number;
    value: string;
    section: string;
    pkgGroup: string;
    truncated: boolean;
    raw: boolean;
    funcSet: Set<string>;
    functions: Array<{ file: string; name: string; addr: number }>;
    instructions: Array<{ func: string; pc: number }>;
  }
  const strMap = new Map<number, StrAcc>();

  const maxTotalInsns = 2_500_000;
  let scannedInsns = 0;

  // Resolver yang sama dengan anotasi disasm (range lookup entry <= target < entry+size).
  const resolver = new SymbolResolver(symbols, symbolByAddr);
  const resolveBranchTarget = (target: number): UnifiedSymbol | null =>
    resolver.resolve(target)?.symbol ?? null;

  const recordEdge = (fromAddr: number, toAddr: number) => {
    if (fromAddr === toAddr) return;
    let outSet = calleesMap.get(fromAddr);
    if (!outSet) {
      outSet = new Set<number>();
      calleesMap.set(fromAddr, outSet);
    }
    if (!outSet.has(toAddr)) {
      outSet.add(toAddr);
      edgeCount++;
      edgeNodes.add(fromAddr);
      edgeNodes.add(toAddr);
    }
    let inSet = callersMap.get(toAddr);
    if (!inSet) {
      inSet = new Set<number>();
      callersMap.set(toAddr, inSet);
    }
    inSet.add(fromAddr);
  };

  const recordString = (
    targetAddr: number,
    sym: UnifiedSymbol,
    pc: number,
    explicitLen?: number,
  ) => {
    if (targetAddr <= 0) return;
    let acc = strMap.get(targetAddr);
    if (!acc || (acc.raw && explicitLen !== undefined)) {
      if (!acc && strMap.size >= 4000) return;
      const resolved = resolveDataAtVaddr(elf, targetAddr, 120, explicitLen);
      // Nol / data biner / hex bukan string: jangan masuk strings_xref.
      if (
        !resolved ||
        resolved.nonString ||
        resolved.encoding === 'hex' ||
        resolved.value.length < 3
      ) {
        return;
      }
      if (!acc) {
        acc = {
          addr: targetAddr,
          value: resolved.value,
          section: resolved.section,
          pkgGroup: derivePkgGroup(sym.pkgName, mainPath),
          truncated: resolved.truncated,
          raw: Boolean(resolved.raw),
          funcSet: new Set(),
          functions: [],
          instructions: [],
        };
        strMap.set(targetAddr, acc);
      } else if (!resolved.raw) {
        // Panjang eksplisit tiba belakangan: ganti blob raw dengan string tepat.
        acc.value = resolved.value;
        acc.section = resolved.section;
        acc.truncated = resolved.truncated;
        acc.raw = false;
      }
    }
    const funcKey = `${sym.address}`;
    if (!acc.funcSet.has(funcKey) && acc.functions.length < 40) {
      acc.funcSet.add(funcKey);
      acc.functions.push({
        file: sym.sourceFile || '',
        name: sym.fullName,
        addr: sym.address,
      });
    }
    if (acc.instructions.length < 80) {
      acc.instructions.push({ func: sym.fullName, pc });
    }
  };

  // Register tracking: nilai halaman/alamat hanya berlaku sampai register ditulis ulang.
  const regVal = new Float64Array(32);
  const regPc = new Float64Array(32);
  const targetFlags = new Uint8Array(2050);

  const clearAll = (): void => {
    regPc.fill(-1);
  };
  const clearMask = (mask: number): void => {
    if (mask === ALL_GPR_MASK) {
      regPc.fill(-1);
      return;
    }
    let m = mask;
    while (m !== 0) {
      const bit = m & -m;
      regPc[31 - Math.clz32(bit)] = -1;
      m &= m - 1;
    }
  };

  for (const sym of symbols) {
    if (scannedInsns >= maxTotalInsns) break;
    if (sym.size < 4 || sym.endAddress <= sym.address) continue;

    const fileOff = vaddrToOffset(sym.address, programHeaders, sections);
    if (fileOff === null || fileOff < 0 || fileOff + 4 > bytes.length) continue;

    const maxBytes = Math.min(sym.size, 8192, bytes.length - fileOff);
    const insnCount = Math.floor(maxBytes / 4);
    if (insnCount <= 0) continue;

    clearAll();

    const wordAt = (k: number): number | null =>
      k >= 0 && k < insnCount ? view.getUint32(fileOff + k * 4, le) >>> 0 : null;
    const isTargetIdx = (k: number): boolean => k >= 0 && k < insnCount && targetFlags[k] === 1;

    // Pra-pindai: branch target di dalam fungsi = titik temu aliran (state tidak pasti).
    targetFlags.fill(0, 0, insnCount);
    for (let i = 0; i < insnCount; i++) {
      const w = view.getUint32(fileOff + i * 4, le) >>> 0;
      const br = decodeBranch(w, sym.address + i * 4);
      if (br && br.kind !== 'call' && br.target !== undefined) {
        const rel = br.target - sym.address;
        if (rel >= 0 && rel % 4 === 0 && rel / 4 < insnCount) targetFlags[rel / 4] = 1;
      }
    }

    for (let i = 0; i < insnCount; i++) {
      if (scannedInsns >= maxTotalInsns) break;
      scannedInsns++;

      const off = fileOff + i * 4;
      const pc = sym.address + i * 4;
      const u = view.getUint32(off, le) >>> 0;

      if (targetFlags[i] === 1) clearAll();

      // Pemakai state (sebelum penulisan oleh instruksi ini diterapkan).
      let newReg = -1;
      let newVal = 0;
      let newPc = 0;

      const br = decodeBranch(u, pc);
      if (br && (br.kind === 'call' || br.kind === 'jump') && br.target !== undefined) {
        // BL / B imm26
        const targetSym = resolveBranchTarget(br.target);
        if (targetSym) {
          recordEdge(sym.address, targetSym.address);
        }
      } else if ((u & 0x9f000000) >>> 0 === 0x10000000) {
        // ADR
        const immlo = (u >>> 29) & 0x3;
        const immhi = (u >>> 5) & 0x7ffff;
        const imm = signExtend((immhi << 2) | immlo, 21);
        const rd = u & 0x1f;
        recordString(pc + imm, sym, pc, findExplicitLen(wordAt, isTargetIdx, insnCount, i, rd));
      } else if ((u & 0xff800000) >>> 0 === 0x91000000) {
        // ADD immediate (64-bit) paired with ADRP
        const sh = (u >>> 22) & 1;
        const imm12 = (u >>> 10) & 0xfff;
        const rn = (u >>> 5) & 0x1f;
        const rd = u & 0x1f;
        if (rn < 31 && rd < 31 && regPc[rn] >= 0 && pc - regPc[rn] <= 64) {
          const val = sh ? imm12 * 4096 : imm12;
          const full = regVal[rn] + val;
          recordString(full, sym, pc, findExplicitLen(wordAt, isTargetIdx, insnCount, i, rd));
          newReg = rd;
          newVal = full;
          newPc = regPc[rn];
        }
      } else if ((u & 0xbf000000) >>> 0 === 0x18000000) {
        // LDR literal (32/64-bit)
        const imm19 = signExtend((u >>> 5) & 0x7ffff, 19);
        recordString(pc + imm19 * 4, sym, pc);
      } else if ((u & 0x9f000000) >>> 0 === 0x90000000) {
        // ADRP: halaman baru untuk Rd (diset setelah pembersihan di bawah)
        const immlo = (u >>> 29) & 0x3;
        const immhi = (u >>> 5) & 0x7ffff;
        const imm = signExtend((immhi << 2) | immlo, 21);
        const rd = u & 0x1f;
        if (rd < 31) {
          newReg = rd;
          newVal = Math.floor(pc / 4096) * 4096 + imm * 4096;
          newPc = pc;
        }
      }

      // Setiap penulisan register (ldr/ldp/mov/movk/add/sub/logical/csel/... dan bl/blr)
      // menghapus pelacakan register tujuan.
      clearMask(gprWriteMask(u));
      if (newReg >= 0) {
        regVal[newReg] = newVal;
        regPc[newReg] = newPc;
      }

      if (isTerminator(br)) clearAll();
    }
  }

  const callers: Record<number, number[]> = {};
  for (const [k, v] of callersMap.entries()) {
    callers[k] = Array.from(v);
  }
  const callees: Record<number, number[]> = {};
  for (const [k, v] of calleesMap.entries()) {
    callees[k] = Array.from(v);
  }

  const stringXrefGroups: StringXrefGroupEntry[] = Array.from(strMap.values())
    .sort((a, b) => b.functions.length - a.functions.length || a.pkgGroup.localeCompare(b.pkgGroup))
    .map((acc) => ({
      string: acc.value,
      addr: acc.addr,
      section: acc.section,
      pkgGroup: acc.pkgGroup,
      truncated: acc.truncated,
      raw: acc.raw ? true : undefined,
      functions: acc.functions,
      instructions: acc.instructions,
    }));

  return {
    callGraph: {
      nodeCount: edgeNodes.size,
      edgeCount,
      callers,
      callees,
    },
    stringXrefGroups,
  };
}
