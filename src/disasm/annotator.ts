import type {
  CallGraphRef,
  DisasmFunctionResult,
  DisasmInstruction,
  StringXref,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from '../parsers/elfParser';
import { PT_LOAD } from '../parsers/elfParser';
import { disassembleArm64 } from './capstoneBridge';
import { resolveDataAtVaddr } from './strings';

function parseHexImmediate(token: string): number | null {
  const cleaned = token.trim().replace(/^#/, '');
  if (/^0x[0-9a-f]+$/i.test(cleaned)) {
    const val = Number.parseInt(cleaned, 16);
    return Number.isFinite(val) ? val : null;
  }
  if (/^-?[0-9]+$/.test(cleaned)) {
    const val = Number.parseInt(cleaned, 10);
    return Number.isFinite(val) ? val : null;
  }
  return null;
}

function normalizeReg(reg: string): string {
  return reg.trim().toLowerCase();
}

/**
 * VA -> file offset strictly via PT_LOAD: p_vaddr <= VA < p_vaddr + p_filesz,
 * file_offset = p_offset + (VA - p_vaddr). Section offsets are never used (ET_DYN safe).
 * Also returns how many bytes remain inside that segment's file-backed range.
 */
function ptLoadOffset(
  vaddr: number,
  elf: ParsedElfFile,
): { offset: number; remaining: number } | null {
  for (const ph of elf.programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (vaddr >= ph.vaddr && vaddr < ph.vaddr + ph.filesz) {
      return {
        offset: ph.offset + (vaddr - ph.vaddr),
        remaining: ph.vaddr + ph.filesz - vaddr,
      };
    }
  }
  return null;
}

function regNumber(token: string | undefined): number | null {
  const m = /^[xw](\d+)$/i.exec((token ?? '').trim());
  if (!m) return null;
  const n = Number.parseInt(m[1], 10);
  return n >= 0 && n < 31 ? n : null;
}

/**
 * Look for `mov/movz x(N+1), #imm` within a few instructions around an ADRP+ADD / ADR
 * that loads into xN: the Go (ptr, len) pair. Returns imm if 0 < imm <= 4096.
 */
function findExplicitLenSafe(
  insns: Array<{ mnemonic: string; opStr: string }>,
  idx: number,
  destToken: string | undefined,
): number | undefined {
  const dest = regNumber(destToken);
  if (dest === null || dest + 1 > 30) return undefined;
  const lenReg = dest + 1;
  const lo = Math.max(0, idx - 6);
  const hi = Math.min(insns.length - 1, idx + 6);
  for (let k = hi; k >= lo; k--) {
    if (k === idx) continue;
    const mn = insns[k].mnemonic.toLowerCase();
    if (mn !== 'mov' && mn !== 'movz') continue;
    const parts = insns[k].opStr.split(',');
    if (regNumber(parts[0]) !== lenReg) continue;
    const imm = parseHexImmediate(parts[1] ?? '');
    if (imm !== null && imm > 0 && imm <= 4096) return imm;
  }
  return undefined;
}

export async function disassembleAndAnnotateFunction(
  fileId: string,
  elf: ParsedElfFile,
  symbol: UnifiedSymbol,
  symbolByAddr: Map<number, UnifiedSymbol>,
  maxInstructions = 2000,
  knownCallers: CallGraphRef[] = [],
  knownCallees: CallGraphRef[] = [],
): Promise<DisasmFunctionResult> {
  const warnings: string[] = [];
  const startAddr = symbol.address;
  const rangeSize = symbol.endAddress > symbol.address ? symbol.endAddress - symbol.address : 0;
  // Declared function size: prefer symbol.size, fall back to the address range, else 64 B.
  const declaredSize = Math.max(symbol.size > 0 ? symbol.size : 0, rangeSize) || 64;
  const endAddr = startAddr + declaredSize;
  const rawSize = Math.max(4, Math.min(declaredSize, maxInstructions * 4));

  const loc = ptLoadOffset(startAddr, elf);
  if (loc === null || loc.offset >= elf.bytes.length) {
    return {
      fileId,
      symbolAddress: startAddr,
      symbolName: symbol.fullName,
      pkgName: symbol.pkgName,
      sourceFile: symbol.sourceFile,
      lineStart: symbol.lineStart,
      lineEnd: symbol.lineEnd,
      endAddress: endAddr,
      size: symbol.size,
      insnCount: 0,
      engine: 'fallback',
      instructions: [],
      stringsXref: [],
      callers: knownCallers,
      callees: knownCallees,
      warnings: [
        `Alamat 0x${startAddr.toString(16)} tidak berada di segmen PT_LOAD mana pun (p_filesz).`,
      ],
    };
  }

  const fileOffset = loc.offset;
  const available = Math.min(rawSize, loc.remaining, elf.bytes.length - fileOffset);
  const codeSlice = elf.bytes.subarray(fileOffset, fileOffset + available);
  const { engine, instructions: rawInsns, warning } = await disassembleArm64(
    codeSlice,
    startAddr,
    maxInstructions,
  );

  if (warning) warnings.push(warning);

  const adrpPages = new Map<string, { page: number; insnAddr: number }>();
  const annotated: DisasmInstruction[] = [];
  const stringsXref: StringXref[] = [];
  const seenStringAddrs = new Set<number>();

  const calleeMap = new Map<number, CallGraphRef>();
  for (const c of knownCallees) calleeMap.set(c.addr, c);

  const recordString = (
    targetAddr: number,
    fromAddr: number,
    explicitLen?: number,
  ): { value: string; encoding: 'ascii' | 'utf8' | 'hex' } | null => {
    const resolved = resolveDataAtVaddr(elf, targetAddr, 120, explicitLen);
    if (!resolved) return null;
    if (!seenStringAddrs.has(targetAddr)) {
      seenStringAddrs.add(targetAddr);
      stringsXref.push({
        address: targetAddr,
        value: resolved.value,
        encoding: resolved.encoding,
        section: resolved.section,
        fromFunc: symbol.fullName,
        fromAddr,
        fromFile: symbol.sourceFile,
        truncated: resolved.truncated,
        raw: resolved.raw ? true : undefined,
      });
    }
    return resolved;
  };

  for (let insnIdx = 0; insnIdx < rawInsns.length; insnIdx++) {
    const insn = rawInsns[insnIdx];
    const mn = insn.mnemonic.toLowerCase();
    const ops = insn.opStr;
    let annotation = '';
    let targetAddr: number | undefined;
    let targetSymbol: string | undefined;
    let refStringAddr: number | undefined;
    let refString: string | undefined;
    let refEncoding: 'ascii' | 'utf8' | 'hex' | undefined;

    if (mn === 'bl' || mn === 'b' || mn.startsWith('b.')) {
      const target = parseHexImmediate(ops);
      if (target !== null) {
        targetAddr = target;
        const sym = symbolByAddr.get(target);
        if (sym) {
          targetSymbol = sym.fullName;
          annotation = `→ ${sym.fullName}`;
          if ((mn === 'bl' || mn === 'b') && target !== startAddr && !calleeMap.has(target)) {
            calleeMap.set(target, {
              addr: target,
              name: sym.fullName,
              pkg: sym.pkgName,
              file: sym.sourceFile,
            });
          }
        } else {
          annotation = `→ 0x${target.toString(16)}`;
        }
      }
    } else if (mn === 'cbz' || mn === 'cbnz' || mn === 'tbz' || mn === 'tbnz') {
      const parts = ops.split(',');
      const last = parts[parts.length - 1];
      if (last) {
        const target = parseHexImmediate(last);
        if (target !== null) {
          targetAddr = target;
          const sym = symbolByAddr.get(target);
          if (sym) {
            targetSymbol = sym.fullName;
            annotation = `→ ${sym.fullName}`;
          }
        }
      }
    } else if (mn === 'adrp') {
      const parts = ops.split(',');
      if (parts.length >= 2) {
        const reg = normalizeReg(parts[0]);
        const page = parseHexImmediate(parts[1]);
        if (page !== null) {
          adrpPages.set(reg, { page, insnAddr: insn.address });
        }
      }
    } else if (mn === 'adr') {
      const parts = ops.split(',');
      if (parts.length >= 2) {
        const target = parseHexImmediate(parts[1]);
        if (target !== null) {
          refStringAddr = target;
          const res = recordString(
            target,
            insn.address,
            findExplicitLenSafe(rawInsns, insnIdx, parts[0]),
          );
          if (res) {
            refString = res.value;
            refEncoding = res.encoding;
            annotation =
              res.encoding === 'hex'
                ? `data @0x${target.toString(16)}: ${res.value}`
                : `"${res.value}"`;
          }
        }
      }
    } else if (mn === 'add') {
      const parts = ops.split(',');
      if (parts.length >= 3) {
        const rn = normalizeReg(parts[1]);
        const imm = parseHexImmediate(parts[2]);
        const prev = adrpPages.get(rn);
        if (prev && imm !== null && insn.address - prev.insnAddr <= 64) {
          const fullAddr = prev.page + imm;
          refStringAddr = fullAddr;
          const res = recordString(
            fullAddr,
            insn.address,
            findExplicitLenSafe(rawInsns, insnIdx, parts[0]),
          );
          if (res) {
            refString = res.value;
            refEncoding = res.encoding;
            annotation =
              res.encoding === 'hex'
                ? `0x${fullAddr.toString(16)} (${res.value})`
                : `0x${fullAddr.toString(16)} "${res.value}"`;
          } else {
            annotation = `0x${fullAddr.toString(16)}`;
          }
        }
      }
    } else if (mn === 'ldr' || mn === 'ldrb' || mn === 'ldrh') {
      const bracketIdx = ops.indexOf('[');
      if (bracketIdx >= 0) {
        const inside = ops.slice(bracketIdx + 1).replace(/\]!?.*$/, '');
        const innerParts = inside.split(',');
        const baseReg = normalizeReg(innerParts[0] ?? '');
        const offImm = innerParts[1] ? parseHexImmediate(innerParts[1]) ?? 0 : 0;
        const prev = adrpPages.get(baseReg);
        if (prev && insn.address - prev.insnAddr <= 64) {
          const fullAddr = prev.page + offImm;
          refStringAddr = fullAddr;
          const res = recordString(fullAddr, insn.address);
          if (res) {
            refString = res.value;
            refEncoding = res.encoding;
            annotation =
              res.encoding === 'hex'
                ? `mem @0x${fullAddr.toString(16)}: ${res.value}`
                : `"${res.value}"`;
          }
        }
      } else {
        const parts = ops.split(',');
        if (parts.length >= 2) {
          const target = parseHexImmediate(parts[1]);
          if (target !== null) {
            refStringAddr = target;
            const res = recordString(target, insn.address);
            if (res) {
              refString = res.value;
              refEncoding = res.encoding;
              annotation =
                res.encoding === 'hex'
                  ? `lit @0x${target.toString(16)}: ${res.value}`
                  : `"${res.value}"`;
            }
          }
        }
      }
    }

    annotated.push({
      address: insn.address,
      bytesHex: insn.bytesHex,
      mnemonic: insn.mnemonic,
      opStr: insn.opStr,
      annotation,
      targetAddr,
      targetSymbol,
      refStringAddr,
      refString,
      refEncoding,
      engine: insn.engine,
    });
  }

  return {
    fileId,
    symbolAddress: startAddr,
    symbolName: symbol.fullName,
    pkgName: symbol.pkgName,
    sourceFile: symbol.sourceFile,
    lineStart: symbol.lineStart,
    lineEnd: symbol.lineEnd,
    endAddress: endAddr,
    size: available,
    insnCount: annotated.length,
    engine,
    instructions: annotated,
    stringsXref,
    callers: knownCallers,
    callees: Array.from(calleeMap.values()),
    warnings,
  };
}
