import type {
  CallGraphRef,
  DisasmFunctionResult,
  DisasmInstruction,
  StringXref,
  UnifiedSymbol,
} from '../types/elf';
import type { ParsedElfFile } from '../parsers/elfParser';
import { vaddrToOffset } from '../parsers/elfParser';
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
  const endAddr =
    symbol.endAddress > symbol.address
      ? symbol.endAddress
      : symbol.address + 64;
  const rawSize = Math.max(4, Math.min(endAddr - startAddr, maxInstructions * 4));

  const fileOffset = vaddrToOffset(startAddr, elf.programHeaders, elf.sections);
  if (fileOffset === null || fileOffset >= elf.bytes.length) {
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
        `Alamat 0x${startAddr.toString(16)} tidak dapat dipetakan ke offset berkas ELF.`,
      ],
    };
  }

  const available = Math.min(rawSize, elf.bytes.length - fileOffset);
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
  ): { value: string; encoding: 'ascii' | 'utf8' | 'hex' } | null => {
    const resolved = resolveDataAtVaddr(elf, targetAddr, 120);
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
      });
    }
    return resolved;
  };

  for (const insn of rawInsns) {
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
          const res = recordString(target, insn.address);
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
          const res = recordString(fullAddr, insn.address);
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
