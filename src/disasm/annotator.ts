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
import { resolveDataAtVaddr, type ResolvedDataValue } from './strings';
import {
  ALL_GPR_MASK,
  decodeBranch,
  findExplicitLen,
  gprWriteMask,
  isTerminator,
  wordFromBytesHex,
} from './regtrack';
import { SymbolResolver } from './symbolResolver';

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

/** Nilai yang dilacak untuk sebuah register: halaman ADRP atau alamat hasil ADRP+ADD. */
interface TrackedReg {
  value: number;
  /** Alamat ADRP asal; dipakai sebagai jendela jarak (<= 64 byte). */
  originPc: number;
}

export async function disassembleAndAnnotateFunction(
  fileId: string,
  elf: ParsedElfFile,
  symbol: UnifiedSymbol,
  symbolByAddr: Map<number, UnifiedSymbol>,
  maxInstructions = 2000,
  knownCallers: CallGraphRef[] = [],
  knownCallees: CallGraphRef[] = [],
  resolverIn?: SymbolResolver,
): Promise<DisasmFunctionResult> {
  const resolver =
    resolverIn ?? new SymbolResolver(Array.from(symbolByAddr.values()), symbolByAddr);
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

  const annotated: DisasmInstruction[] = [];
  const stringsXref: StringXref[] = [];
  const xrefIndexByAddr = new Map<number, number>();

  // Word mentah tiap instruksi (dari bytesHex) -> dasar pelacakan register & branch.
  const insnCount = rawInsns.length;
  const words: Array<number | null> = rawInsns.map((r) => wordFromBytesHex(r.bytesHex));
  const baseAddr = insnCount > 0 ? rawInsns[0].address : startAddr;

  // Branch target di dalam fungsi = titik temu aliran: state register di sana tidak pasti.
  const targetFlags = new Uint8Array(insnCount + 1);
  for (let i = 0; i < insnCount; i++) {
    const w = words[i];
    if (w === null) continue;
    const br = decodeBranch(w, rawInsns[i].address);
    if (br && br.target !== undefined && br.kind !== 'call') {
      const rel = br.target - baseAddr;
      if (rel >= 0 && rel % 4 === 0 && rel / 4 < insnCount) targetFlags[rel / 4] = 1;
    }
  }
  const isTargetIdx = (k: number): boolean => k >= 0 && k < insnCount && targetFlags[k] === 1;
  const wordAt = (k: number): number | null => (k >= 0 && k < insnCount ? words[k] : null);

  // Register tracking: hanya nilai yang PASTI. Setiap tulisan ke register menghapusnya.
  const regs: Array<TrackedReg | null> = new Array<TrackedReg | null>(31).fill(null);
  const clearAll = (): void => {
    for (let r = 0; r < 31; r++) regs[r] = null;
  };
  const clearMask = (mask: number): void => {
    if (mask === ALL_GPR_MASK) {
      clearAll();
      return;
    }
    let m = mask;
    while (m !== 0) {
      const bit = m & -m;
      regs[31 - Math.clz32(bit)] = null;
      m &= m - 1;
    }
  };
  const live = (reg: string, pc: number): TrackedReg | null => {
    const n = regNumber(reg);
    if (n === null || reg.trim().toLowerCase().startsWith('w')) return null;
    const t = regs[n];
    return t && pc - t.originPc <= 64 ? t : null;
  };

  const calleeMap = new Map<number, CallGraphRef>();
  for (const c of knownCallees) calleeMap.set(c.addr, c);

  const recordString = (
    targetAddr: number,
    fromAddr: number,
    explicitLen?: number,
  ): ResolvedDataValue | null => {
    const resolved = resolveDataAtVaddr(elf, targetAddr, 120, explicitLen);
    if (!resolved) return null;
    // Nol / data biner bukan string: tidak masuk Referensi String.
    if (resolved.nonString) return resolved;
    const entry: StringXref = {
      address: targetAddr,
      value: resolved.value,
      encoding: resolved.encoding,
      section: resolved.section,
      fromFunc: symbol.fullName,
      fromAddr,
      fromFile: symbol.sourceFile,
      truncated: resolved.truncated,
      raw: resolved.raw ? true : undefined,
    };
    const existing = xrefIndexByAddr.get(targetAddr);
    if (existing === undefined) {
      xrefIndexByAddr.set(targetAddr, stringsXref.length);
      stringsXref.push(entry);
    } else if (stringsXref[existing].raw && !resolved.raw) {
      // Panjang eksplisit tiba belakangan: ganti blob raw dengan string tepat.
      stringsXref[existing] = entry;
    }
    return resolved;
  };

  for (let insnIdx = 0; insnIdx < insnCount; insnIdx++) {
    const insn = rawInsns[insnIdx];
    const mn = insn.mnemonic.toLowerCase();
    const ops = insn.opStr;
    const word = words[insnIdx];
    let annotation = '';
    let targetAddr: number | undefined;
    let targetSymbol: string | undefined;
    let refStringAddr: number | undefined;
    let refString: string | undefined;
    let refEncoding: 'ascii' | 'utf8' | 'hex' | undefined;
    // Nilai register tujuan yang baru (diset sesudah state lama dibersihkan).
    let newTracked: { reg: number; value: number; originPc: number } | null = null;

    // Titik temu aliran: jangan percaya state dari jalur lain.
    if (word === null || isTargetIdx(insnIdx)) clearAll();

    const lenFor = (destToken: string | undefined): number | undefined => {
      const dest = regNumber(destToken);
      if (dest === null) return undefined;
      return findExplicitLen(wordAt, isTargetIdx, insnCount, insnIdx, dest);
    };

    const applyString = (
      addr: number,
      res: ResolvedDataValue | null,
      kind: 'adr' | 'add' | 'ldr' | 'lit',
    ): void => {
      refStringAddr = addr;
      const hexAddr = `0x${addr.toString(16)}`;
      if (!res) {
        if (kind === 'add') annotation = hexAddr;
        return;
      }
      if (res.nonString) {
        // "(zero)" / "(raw .data.rel.ro)": inline saja, bukan referensi string.
        if (kind === 'add') annotation = `${hexAddr} ${res.value}`;
        else if (kind === 'adr') annotation = `data @${hexAddr}: ${res.value}`;
        else if (kind === 'ldr') annotation = `mem @${hexAddr}: ${res.value}`;
        else annotation = `lit @${hexAddr}: ${res.value}`;
        return;
      }
      refString = res.value;
      refEncoding = res.encoding;
      annotation = kind === 'add' ? `${hexAddr} "${res.value}"` : `"${res.value}"`;
    };

    if (mn === 'bl' || mn === 'b' || mn.startsWith('b.')) {
      const target = parseHexImmediate(ops);
      if (target !== null) {
        targetAddr = target;
        const internal = mn !== 'bl' && target >= startAddr && target < endAddr;
        if (internal) {
          annotation = `→ 0x${target.toString(16)}`;
        } else {
          const hit = resolver.resolve(target);
          annotation = `→ ${resolver.nameFor(target)}`;
          if (hit) {
            targetSymbol = annotation.slice(2);
            if (
              (mn === 'bl' || mn === 'b') &&
              hit.symbol.address !== startAddr &&
              !calleeMap.has(hit.symbol.address)
            ) {
              calleeMap.set(hit.symbol.address, {
                addr: hit.symbol.address,
                name: hit.symbol.fullName,
                pkg: hit.symbol.pkgName,
                file: hit.symbol.sourceFile,
              });
            }
          }
        }
      }
    } else if (mn === 'cbz' || mn === 'cbnz' || mn === 'tbz' || mn === 'tbnz') {
      const parts = ops.split(',');
      const last = parts[parts.length - 1];
      if (last) {
        const target = parseHexImmediate(last);
        if (target !== null) {
          targetAddr = target;
          if (target < startAddr || target >= endAddr) {
            const hit = resolver.resolve(target);
            annotation = `→ ${resolver.nameFor(target)}`;
            if (hit) targetSymbol = annotation.slice(2);
          }
        }
      }
    } else if (mn === 'adr') {
      const parts = ops.split(',');
      if (parts.length >= 2) {
        const target = parseHexImmediate(parts[1]);
        if (target !== null) {
          applyString(target, recordString(target, insn.address, lenFor(parts[0])), 'adr');
        }
      }
    } else if (mn === 'add') {
      const parts = ops.split(',');
      if (parts.length >= 3) {
        const prev = live(parts[1], insn.address);
        let imm = parseHexImmediate(parts[2]);
        if (parts.length >= 4) {
          // add xd, xn, #imm, lsl #12 — bentuk shift lain dianggap tidak pasti.
          const sh = /^\s*lsl\s+#?(\S+)\s*$/i.exec(parts[3]);
          const shAmt = sh ? parseHexImmediate(sh[1]) : null;
          imm = imm !== null && shAmt === 12 ? imm * 4096 : null;
        }
        const rd = regNumber(parts[0]);
        if (prev && imm !== null && rd !== null && !parts[0].trim().toLowerCase().startsWith('w')) {
          const fullAddr = prev.value + imm;
          applyString(fullAddr, recordString(fullAddr, insn.address, lenFor(parts[0])), 'add');
          // Pertahankan origin ADRP agar jendela 64 byte tetap terhitung dari ADRP.
          newTracked = { reg: rd, value: fullAddr, originPc: prev.originPc };
        }
      }
    } else if (mn === 'ldr' || mn === 'ldrb' || mn === 'ldrh') {
      const bracketIdx = ops.indexOf('[');
      if (bracketIdx >= 0) {
        const inside = ops.slice(bracketIdx + 1).replace(/\]!?.*$/, '');
        const innerParts = inside.split(',');
        const prev = live(innerParts[0] ?? '', insn.address);
        const offToken = innerParts[1];
        const offImm = offToken === undefined ? 0 : parseHexImmediate(offToken);
        if (prev && offImm !== null) {
          const fullAddr = prev.value + offImm;
          applyString(fullAddr, recordString(fullAddr, insn.address), 'ldr');
        }
      } else {
        const parts = ops.split(',');
        if (parts.length >= 2) {
          const target = parseHexImmediate(parts[1]);
          if (target !== null) {
            applyString(target, recordString(target, insn.address), 'lit');
          }
        }
      }
    }

    // ADRP: catat halaman baru (diset sesudah pembersihan di bawah).
    let adrpSet: { reg: number; page: number } | null = null;
    if (mn === 'adrp') {
      const parts = ops.split(',');
      if (parts.length >= 2) {
        const rd = regNumber(parts[0]);
        const page = parseHexImmediate(parts[1]);
        if (rd !== null && page !== null && !parts[0].trim().toLowerCase().startsWith('w')) {
          adrpSet = { reg: rd, page };
        }
      }
    }

    // Semua instruksi yang MENULIS register membersihkan pelacakan register itu
    // (ldr/ldp/mov/movk/add/sub/logical/csel/... , plus bl/blr membersihkan semuanya).
    if (word === null) {
      clearAll();
    } else {
      clearMask(gprWriteMask(word));
    }
    if (adrpSet) regs[adrpSet.reg] = { value: adrpSet.page, originPc: insn.address };
    if (newTracked) {
      regs[newTracked.reg] = { value: newTracked.value, originPc: newTracked.originPc };
    }

    // Setelah b/br/ret aliran lurus berakhir; instruksi berikutnya hanya dicapai lewat target.
    if (word !== null && isTerminator(decodeBranch(word, insn.address))) clearAll();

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
