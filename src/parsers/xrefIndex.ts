import type {
  CallGraphSummary,
  StringXrefGroupEntry,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from './elfParser';
import { vaddrToOffset } from './elfParser';
import { resolveDataAtVaddr } from '../disasm/strings';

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

  const resolveBranchTarget = (target: number): UnifiedSymbol | null => {
    const exact = symbolByAddr.get(target);
    if (exact) return exact;
    return findContainingSymbol(symbols, target);
  };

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
    if (!acc) {
      if (strMap.size >= 4000) return;
      const resolved = resolveDataAtVaddr(elf, targetAddr, 120, explicitLen);
      if (!resolved || resolved.encoding === 'hex' || resolved.value.length < 3) {
        return;
      }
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

  const adrpPage = new Float64Array(32);
  const adrpPc = new Float64Array(32);
  const movzImm = new Int32Array(32);
  const movzPc = new Float64Array(32);

  for (const sym of symbols) {
    if (scannedInsns >= maxTotalInsns) break;
    if (sym.size < 4 || sym.endAddress <= sym.address) continue;

    const fileOff = vaddrToOffset(sym.address, programHeaders, sections);
    if (fileOff === null || fileOff < 0 || fileOff + 4 > bytes.length) continue;

    const maxBytes = Math.min(sym.size, 8192, bytes.length - fileOff);
    const insnCount = Math.floor(maxBytes / 4);
    if (insnCount <= 0) continue;

    adrpPage.fill(-1);
    adrpPc.fill(-1);
    movzImm.fill(-1);
    movzPc.fill(-1);

    // Look ahead (up to 6 words) for `mov/movz x<lenReg>, #imm` right after an ADD/ADR.
    const peekLenAhead = (i: number, lenReg: number): number | undefined => {
      if (lenReg < 0) return undefined;
      for (let k = 1; k <= 6 && i + k < insnCount; k++) {
        const w = view.getUint32(fileOff + (i + k) * 4, le) >>> 0;
        if ((w & 0x7f800000) !== 0x52800000) continue;
        if (((w >>> 21) & 3) !== 0 || (w & 0x1f) !== lenReg) continue;
        const imm = (w >>> 5) & 0xffff;
        if (imm >= 1 && imm <= 4096) return imm;
      }
      return undefined;
    };

    for (let i = 0; i < insnCount; i++) {
      if (scannedInsns >= maxTotalInsns) break;
      scannedInsns++;

      const off = fileOff + i * 4;
      const pc = sym.address + i * 4;
      const u = view.getUint32(off, le) >>> 0;

      // BL / B imm26
      if ((u & 0xfc000000) === 0x94000000 || (u & 0xfc000000) === 0x14000000) {
        const imm26 = signExtend(u & 0x03ffffff, 26);
        const target = pc + imm26 * 4;
        const targetSym = resolveBranchTarget(target);
        if (targetSym) {
          recordEdge(sym.address, targetSym.address);
        }
        continue;
      }

      // MOVZ (64/32-bit, hw=0) -> capture small string length candidates
      if ((u & 0x7f800000) === 0x52800000) {
        const hw = (u >>> 21) & 3;
        const imm16 = (u >>> 5) & 0xffff;
        const rd = u & 0x1f;
        if (hw === 0 && imm16 >= 1 && imm16 <= 4096 && rd < 31) {
          movzImm[rd] = imm16;
          movzPc[rd] = pc;
        }
        continue;
      }

      // ADRP
      if ((u & 0x9f000000) === 0x90000000) {
        const immlo = (u >>> 29) & 0x3;
        const immhi = (u >>> 5) & 0x7ffff;
        const imm = signExtend((immhi << 2) | immlo, 21);
        const rd = u & 0x1f;
        adrpPage[rd] = Math.floor(pc / 4096) * 4096 + imm * 4096;
        adrpPc[rd] = pc;
        continue;
      }

      // ADR
      if ((u & 0x9f000000) === 0x10000000) {
        const immlo = (u >>> 29) & 0x3;
        const immhi = (u >>> 5) & 0x7ffff;
        const imm = signExtend((immhi << 2) | immlo, 21);
        const rd = u & 0x1f;
        const lenReg = rd + 1 < 31 ? rd + 1 : -1;
        const explicitLen =
          lenReg >= 0 && movzImm[lenReg] > 0 && pc - movzPc[lenReg] <= 24
            ? movzImm[lenReg]
            : peekLenAhead(i, lenReg);
        recordString(pc + imm, sym, pc, explicitLen);
        continue;
      }

      // ADD immediate (64-bit) paired with ADRP
      if ((u & 0xff800000) === 0x91000000) {
        const sh = (u >>> 22) & 1;
        const imm12 = (u >>> 10) & 0xfff;
        const rn = (u >>> 5) & 0x1f;
        const rd = u & 0x1f;
        const prevPage = adrpPage[rn];
        if (prevPage >= 0 && pc - adrpPc[rn] <= 64) {
          const val = sh ? imm12 << 12 : imm12;
          const lenReg = rd + 1 < 31 ? rd + 1 : -1;
          const explicitLen =
            lenReg >= 0 && movzImm[lenReg] > 0 && pc - movzPc[lenReg] <= 24
              ? movzImm[lenReg]
              : peekLenAhead(i, lenReg);
          recordString(prevPage + val, sym, pc, explicitLen);
        }
        continue;
      }

      // LDR literal (32/64-bit)
      if ((u & 0xbf000000) === 0x18000000) {
        const imm19 = signExtend((u >>> 5) & 0x7ffff, 19);
        const target = pc + imm19 * 4;
        recordString(target, sym, pc);
      }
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
