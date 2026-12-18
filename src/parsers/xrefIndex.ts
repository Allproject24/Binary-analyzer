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

export interface BinaryXrefIndexResult {
  callGraph: CallGraphSummary;
  stringXrefGroups: StringXrefGroupEntry[];
}

/**
 * Fast linear ARM64 scan over indexed symbols to build:
 *  - Caller/Callee adjacency lists from resolved BL/B targets
 *  - String XREF groups from ADRP+ADD, ADR, and LDR literal
 *
 * Uses raw 32-bit opcode decoding so 10–50 MB Go binaries finish quickly
 * inside the Web Worker without initializing Capstone for every function.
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
    funcSet: Set<string>;
    functions: Array<{ file: string; name: string; addr: number }>;
    instructions: Array<{ func: string; pc: number }>;
  }
  const strMap = new Map<number, StrAcc>();

  // Prioritize Go symbols first and cap total scanned instructions for smooth responsiveness
  const maxTotalInsns = 220_000;
  let scannedInsns = 0;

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
  ) => {
    if (targetAddr <= 0) return;
    let acc = strMap.get(targetAddr);
    if (!acc) {
      if (strMap.size >= 3500) return;
      const resolved = resolveDataAtVaddr(elf, targetAddr, 120);
      if (!resolved || resolved.encoding === 'hex' || resolved.value.length < 3) {
        return;
      }
      acc = {
        addr: targetAddr,
        value: resolved.value,
        section: resolved.section,
        pkgGroup: derivePkgGroup(sym.pkgName, mainPath),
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

  // Track ADRP page base per register (x0..x31) within each function
  const adrpPage = new Float64Array(32);
  const adrpPc = new Float64Array(32);

  for (const sym of symbols) {
    if (scannedInsns >= maxTotalInsns) break;
    if (sym.size < 4 || sym.endAddress <= sym.address) continue;

    const fileOff = vaddrToOffset(sym.address, programHeaders, sections);
    if (fileOff === null || fileOff < 0 || fileOff + 4 > bytes.length) continue;

    const maxBytes = Math.min(sym.size, 2048, bytes.length - fileOff);
    const insnCount = Math.floor(maxBytes / 4);
    if (insnCount <= 0) continue;

    adrpPage.fill(-1);
    adrpPc.fill(-1);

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
        if (symbolByAddr.has(target)) {
          recordEdge(sym.address, target);
        }
        continue;
      }

      // ADRP: 1 immlo[30:29] 10000 immhi[23:5] Rd[4:0]
      if ((u & 0x9f000000) === 0x90000000) {
        const immlo = (u >>> 29) & 0x3;
        const immhi = (u >>> 5) & 0x7ffff;
        const imm = signExtend((immhi << 2) | immlo, 21);
        const rd = u & 0x1f;
        adrpPage[rd] = Math.floor(pc / 4096) * 4096 + imm * 4096;
        adrpPc[rd] = pc;
        continue;
      }

      // ADR: 0 immlo[30:29] 10000 immhi[23:5] Rd[4:0]
      if ((u & 0x9f000000) === 0x10000000) {
        const immlo = (u >>> 29) & 0x3;
        const immhi = (u >>> 5) & 0x7ffff;
        const imm = signExtend((immhi << 2) | immlo, 21);
        const target = pc + imm;
        recordString(target, sym, pc);
        continue;
      }

      // ADD immediate (64-bit) paired with ADRP
      if ((u & 0xff800000) === 0x91000000) {
        const sh = (u >>> 22) & 1;
        const imm12 = (u >>> 10) & 0xfff;
        const rn = (u >>> 5) & 0x1f;
        const prevPage = adrpPage[rn];
        if (prevPage >= 0 && pc - adrpPc[rn] <= 64) {
          const val = sh ? imm12 << 12 : imm12;
          recordString(prevPage + val, sym, pc);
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
