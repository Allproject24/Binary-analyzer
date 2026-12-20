import type { ParsedElfFile } from '../../core/elf';
import type { UnifiedSymbol } from '../../core/types/elf';
import type {
  GoFuncSignature,
  GoFuncSignatureParam,
  GoStructType,
  GoTypesParseResult,
  GopclntabMeta,
} from '../types';
import { GoMemory, PF_R, buildPieRelocMap } from './goReloc';
import { inspectType } from './goRuntimeLocate';

const KIND_ARRAY = 17;
const KIND_CHAN = 18;
const KIND_FUNC = 19;
const KIND_INTERFACE = 20;
const KIND_MAP = 21;
const KIND_PTR = 22;
const KIND_SLICE = 23;
const KIND_STRUCT = 25;
const TFLAG_UNCOMMON = 1 << 0;
const TFLAG_EXTRA_STAR = 1 << 1;

const KIND_NAMES: Record<number, string> = {
  1: 'bool',
  2: 'int',
  3: 'int8',
  4: 'int16',
  5: 'int32',
  6: 'int64',
  7: 'uint',
  8: 'uint8',
  9: 'uint16',
  10: 'uint32',
  11: 'uint64',
  12: 'uintptr',
  13: 'float32',
  14: 'float64',
  15: 'complex64',
  16: 'complex128',
  17: 'array',
  18: 'chan',
  19: 'func',
  20: 'interface',
  21: 'map',
  22: 'ptr',
  23: 'slice',
  24: 'string',
  25: 'struct',
  26: 'unsafe.Pointer',
};

function fixedTypeHeaderSize(kind: number): number {
  switch (kind) {
    case KIND_STRUCT:
      return 80;
    case KIND_INTERFACE:
      return 80;
    case KIND_MAP:
      return 88;
    case KIND_ARRAY:
      return 72;
    case KIND_CHAN:
    case KIND_FUNC:
    case KIND_PTR:
    case KIND_SLICE:
      return 56;
    default:
      return 48;
  }
}

/**
 * Recursively format a Go runtime `_type` descriptor into readable Go syntax
 * (`*T`, `[]T`, `[N]T`, `map[K]V`, `chan T`, `func(...)`, `interface{}`, `struct{}`).
 * Resolves all child pointers through `GoMemory` (PIE relocations).
 */
function formatGoTypeName(
  mem: GoMemory,
  typesBase: number,
  etypes: number,
  typeVa: number,
  depth = 0,
  visited = new Set<number>(),
): string | null {
  if (depth > 4 || typeVa < typesBase || typeVa >= etypes || !mem.isIn(typeVa, PF_R)) {
    return null;
  }
  if (visited.has(typeVa)) return null;
  visited.add(typeVa);

  const insp = inspectType(mem, typesBase, typeVa, false);
  if (insp.failure) return null;

  // Prefer explicit decoded name when non-empty and meaningful
  if (insp.name) {
    const clean =
      (insp.tflag & TFLAG_EXTRA_STAR) !== 0 && insp.name.startsWith('*')
        ? insp.name.slice(1)
        : insp.name;
    if (clean && !clean.startsWith('kind_')) {
      return clean;
    }
  }

  switch (insp.kind) {
    case KIND_PTR: {
      const elemPtr = mem.ptr(typeVa + 48);
      if (elemPtr && elemPtr > 0) {
        const inner = formatGoTypeName(mem, typesBase, etypes, elemPtr, depth + 1, visited);
        if (inner) return `*${inner}`;
      }
      return '*unsafe.Pointer';
    }
    case KIND_SLICE: {
      const elemPtr = mem.ptr(typeVa + 48);
      if (elemPtr && elemPtr > 0) {
        const inner = formatGoTypeName(mem, typesBase, etypes, elemPtr, depth + 1, visited);
        if (inner) return `[]${inner}`;
      }
      return '[]unknown';
    }
    case KIND_ARRAY: {
      const elemPtr = mem.ptr(typeVa + 48);
      const len = mem.rawU64(typeVa + 64);
      if (elemPtr && elemPtr > 0 && len !== null && len >= 0 && len <= 1_000_000) {
        const inner = formatGoTypeName(mem, typesBase, etypes, elemPtr, depth + 1, visited);
        if (inner) return `[${len}]${inner}`;
      }
      return '[...]unknown';
    }
    case KIND_MAP: {
      const keyPtr = mem.ptr(typeVa + 48);
      const elemPtr = mem.ptr(typeVa + 56);
      const kName = keyPtr ? formatGoTypeName(mem, typesBase, etypes, keyPtr, depth + 1, visited) : null;
      const eName = elemPtr ? formatGoTypeName(mem, typesBase, etypes, elemPtr, depth + 1, visited) : null;
      if (kName && eName) return `map[${kName}]${eName}`;
      return 'map[unknown]unknown';
    }
    case KIND_CHAN: {
      const elemPtr = mem.ptr(typeVa + 48);
      if (elemPtr && elemPtr > 0) {
        const inner = formatGoTypeName(mem, typesBase, etypes, elemPtr, depth + 1, visited);
        if (inner) return `chan ${inner}`;
      }
      return 'chan unknown';
    }
    case KIND_INTERFACE:
      return 'interface{}';
    case KIND_STRUCT:
      return 'struct{}';
    case KIND_FUNC:
      return 'func';
    default:
      return KIND_NAMES[insp.kind] ?? `unknown(${insp.size}B)`;
  }
}

interface FuncTypeDecoded {
  params: GoFuncSignatureParam[];
  returns: Array<{ typ: string }>;
  variadic: boolean;
  reason?: string;
}

/**
 * Decode a Go 64-bit runtime.funcType at `funcTypeVa`:
 *   +0..+47 : abi.Type
 *   +48     : InCount  (uint16)
 *   +50     : OutCount (uint16, bit 15 = variadic)
 *   +52     : padding  (4 bytes)
 *   +56     : [InCount + OutCountReal] *abi.Type (shifted +16 if TFLAG_UNCOMMON)
 */
function decodeFuncType(
  mem: GoMemory,
  typesBase: number,
  etypes: number,
  funcTypeVa: number,
): { decoded: FuncTypeDecoded | null; error?: string } {
  if (funcTypeVa < typesBase || funcTypeVa >= etypes || !mem.isIn(funcTypeVa, PF_R)) {
    return { decoded: null, error: 'funcType tidak ditemukan' };
  }
  const insp = inspectType(mem, typesBase, funcTypeVa, false);
  if (insp.failure || insp.kind !== KIND_FUNC) {
    return { decoded: null, error: 'funcType tidak ditemukan' };
  }

  const inCount = mem.u16(funcTypeVa + 48);
  const outCountRaw = mem.u16(funcTypeVa + 50);
  if (inCount === null || outCountRaw === null) {
    return { decoded: null, error: 'layout versi tidak didukung' };
  }

  const variadic = (outCountRaw & 0x8000) !== 0;
  const outCount = outCountRaw & 0x7fff;
  if (inCount > 32 || outCount > 32) {
    return { decoded: null, error: 'outCount tidak valid' };
  }

  const hasUncommon = (insp.tflag & TFLAG_UNCOMMON) !== 0;
  const total = inCount + outCount;
  // Try candidate pointer array offsets for Go 1.17-1.27+ layout resilience
  const candidateOffsets = hasUncommon ? [72, 56, 64] : [56, 64, 72];
  let arrStart = funcTypeVa + candidateOffsets[0];
  if (total > 0) {
    let picked = -1;
    for (const off of candidateOffsets) {
      const cand = funcTypeVa + off;
      if (!mem.isIn(cand, PF_R)) continue;
      const p0 = mem.ptr(cand);
      if (p0 !== null && p0 >= typesBase && p0 < etypes && mem.isIn(p0, PF_R)) {
        picked = cand;
        break;
      }
    }
    if (picked < 0) {
      return { decoded: null, error: 'layout versi tidak didukung' };
    }
    arrStart = picked;
  }

  const params: GoFuncSignatureParam[] = [];
  const returns: Array<{ typ: string }> = [];
  let unresolvedCount = 0;

  for (let i = 0; i < total; i++) {
    const elemPtr = mem.ptr(arrStart + i * 8);
    let tName: string | null = null;
    if (elemPtr !== null && elemPtr > 0) {
      tName = formatGoTypeName(mem, typesBase, etypes, elemPtr);
    }
    if (!tName) {
      unresolvedCount++;
      tName = 'unknown';
    }
    if (i < inCount) {
      const isVarArg = variadic && i === inCount - 1;
      params.push({
        name: `arg${i}`,
        typ: isVarArg ? `...${tName.replace(/^\[\]/, '')}` : tName,
      });
    } else {
      returns.push({ typ: tName });
    }
  }

  const reason =
    unresolvedCount > 0
      ? `${unresolvedCount} tipe parameter/return tidak dapat di-resolve dari _type`
      : undefined;

  return {
    decoded: { params, returns, variadic, reason },
  };
}

/**
 * Walk typelinks -> uncommonType -> method[] tables to map concrete function
 * entry addresses (`textStart + method.tfn` / `textStart + method.ifn`) directly
 * to their exact runtime.funcType signature (params + returns).
 */
function buildMethodFuncTypeMap(
  elf: ParsedElfFile | undefined,
  meta: GopclntabMeta | undefined,
  goTypes: GoTypesParseResult | undefined,
): Map<number, FuncTypeDecoded> {
  const result = new Map<number, FuncTypeDecoded>();
  const diag = goTypes?.diagnostics;
  if (
    !elf ||
    !meta ||
    !meta.found ||
    meta.textStart <= 0 ||
    !diag ||
    !diag.typesVaddr ||
    !diag.etypesVaddr ||
    !diag.typelinksVaddr ||
    diag.typelinkEntries <= 0
  ) {
    return result;
  }

  const reloc = buildPieRelocMap(elf);
  const mem = new GoMemory(elf, reloc.map);
  const typesBase = diag.typesVaddr;
  const etypes = diag.etypesVaddr;
  const tlVa = diag.typelinksVaddr;
  const tlCount = Math.min(diag.typelinkEntries, 50_000);
  const textStart = meta.textStart;

  if (!mem.isIn(tlVa, PF_R)) return result;

  const seenType = new Set<number>();

  for (let i = 0; i < tlCount; i++) {
    const rel = mem.i32(tlVa + i * 4);
    if (rel === null) continue;
    const typeVa = typesBase + rel;
    if (typeVa < typesBase || typeVa >= etypes || seenType.has(typeVa)) continue;
    seenType.add(typeVa);

    const insp = inspectType(mem, typesBase, typeVa, false);
    if (insp.failure || (insp.tflag & TFLAG_UNCOMMON) === 0) continue;

    const uVa = typeVa + fixedTypeHeaderSize(insp.kind);
    if (!mem.isIn(uVa, PF_R)) continue;

    const mcount = mem.u16(uVa + 4);
    const moff = mem.u32(uVa + 8);
    if (mcount === null || moff === null || mcount === 0 || mcount > 512) continue;

    const methodsVa = uVa + moff;
    if (!mem.isIn(methodsVa, PF_R)) continue;

    const recvName =
      formatGoTypeName(mem, typesBase, etypes, typeVa) ||
      KIND_NAMES[insp.kind] ||
      `type_${rel.toString(16)}`;

    for (let m = 0; m < mcount; m++) {
      const entVa = methodsVa + m * 16;
      const mtypOff = mem.i32(entVa + 4);
      const ifnOff = mem.i32(entVa + 8);
      const tfnOff = mem.i32(entVa + 12);
      if (mtypOff === null || mtypOff <= 0) continue;

      const mtypVa = typesBase + mtypOff;
      const { decoded } = decodeFuncType(mem, typesBase, etypes, mtypVa);
      if (!decoded) continue;

      const fullDecoded: FuncTypeDecoded = {
        params: [{ name: 'recv', typ: recvName }, ...decoded.params],
        returns: decoded.returns,
        variadic: decoded.variadic,
        reason: decoded.reason,
      };

      if (ifnOff !== null && ifnOff > 0) {
        const ifnAddr = textStart + ifnOff;
        if (!result.has(ifnAddr)) result.set(ifnAddr, fullDecoded);
      }
      if (tfnOff !== null && tfnOff > 0) {
        const tfnAddr = textStart + tfnOff;
        if (!result.has(tfnAddr)) result.set(tfnAddr, fullDecoded);
      }
    }
  }

  return result;
}

/**
 * Read _func.args (argsSize in bytes) from .gopclntab for Go 1.18–1.27+ binaries.
 */
function extractArgsSizeFromGopclntab(
  elf: ParsedElfFile | undefined,
  meta: GopclntabMeta | undefined,
): { argsByAddr: Map<number, number>; warning?: string } {
  const argsByAddr = new Map<number, number>();
  if (!elf || !meta || !meta.found || meta.nfunc <= 0) {
    return { argsByAddr };
  }

  if (meta.goFormat === 'unknown') {
    return {
      argsByAddr,
      warning: 'Format .gopclntab tidak dikenal; argsSize signature tidak dapat dipulihkan dari _func.',
    };
  }

  const base = meta.offset;
  const end = Math.min(elf.bytes.length, base + meta.size);
  const pclnAbs = base + meta.pclnOffset;
  if (pclnAbs < base || pclnAbs >= end) {
    return {
      argsByAddr,
      warning: 'Offset pclnOffset di .gopclntab berada di luar rentang berkas.',
    };
  }

  const le = elf.header.littleEndian;
  const textStart = meta.textStart;
  const count = Math.min(meta.nfunc, 200_000);

  for (let i = 0; i < count; i++) {
    const ftEntry = pclnAbs + i * 8;
    if (ftEntry + 8 > end) break;
    const entryOff = elf.view.getUint32(ftEntry, le);
    const funcOff = elf.view.getUint32(ftEntry + 4, le);
    const funcAbs = pclnAbs + funcOff;
    if (funcAbs < pclnAbs || funcAbs + 12 > end) continue;

    const rawArgs = elf.view.getInt32(funcAbs + 8, le);
    if (rawArgs >= 0 && rawArgs <= 65536) {
      const addr = textStart + entryOff;
      if (addr > 0) {
        argsByAddr.set(addr, rawArgs);
      }
    }
  }

  return { argsByAddr };
}

/**
 * Extract Go function signatures using:
 *  1. Exact uncommonType -> method -> funcType decoding (full Go type syntax for params & returns)
 *  2. _func.args (argsSize) from .gopclntab (Go 1.18–1.27+)
 *  3. Method receiver types matched against recovered runtime structs
 *
 * When outCount = 0 is confirmed from funcType, returns is `[]` (valid).
 * When returns cannot be recovered, returns is `null` with an explicit `reason`.
 */
export function buildGoFuncSignatures(
  symbols: UnifiedSymbol[],
  structs: GoStructType[],
  elf?: ParsedElfFile,
  gopclntab?: GopclntabMeta,
  goTypes?: GoTypesParseResult,
): { signatures: GoFuncSignature[]; causeBreakdown: Record<string, number>; warning?: string } {
  const { argsByAddr, warning } = extractArgsSizeFromGopclntab(elf, gopclntab);
  const methodTypeByAddr = buildMethodFuncTypeMap(elf, gopclntab, goTypes);

  const structByFull = new Map<string, GoStructType>();
  const structByShort = new Map<string, GoStructType[]>();

  for (const st of structs) {
    structByFull.set(st.fullName, st);
    const short = st.name.includes('.') ? st.name.split('.').pop() || st.name : st.name;
    let list = structByShort.get(short);
    if (!list) {
      list = [];
      structByShort.set(short, list);
    }
    list.push(st);
  }

  const out: GoFuncSignature[] = [];
  const causeBreakdown: Record<string, number> = {};
  const bumpCause = (key: string) => { causeBreakdown[key] = (causeBreakdown[key] ?? 0) + 1; };

  for (const sym of symbols) {
    if (sym.source !== 'gopclntab') continue;

    const argsSize = argsByAddr.has(sym.address) ? argsByAddr.get(sym.address)! : null;
    const related = new Set<string>();
    const sources: string[] = [];

    if (argsSize !== null) sources.push('_func.args');

    // 1. Exact method signature from uncommonType -> funcType (includes BOTH params & returns)
    const exactMethod = methodTypeByAddr.get(sym.address);
    if (exactMethod) {
      sources.push('funcType');
      const recvTyp = exactMethod.params[0]?.typ.replace(/^\*/, '');
      if (recvTyp && structByFull.has(recvTyp)) related.add(recvTyp);
      bumpCause(exactMethod.reason ? 'resolved_partial' : 'resolved');
      out.push({
        func: sym.fullName,
        pkg: sym.pkgName,
        addr: sym.address,
        argsSize,
        params: exactMethod.params,
        returns: exactMethod.returns, // [] is valid when outCount == 0
        relatedTypes: Array.from(related),
        source: sources.join('+'),
        ...(exactMethod.reason ? { reason: exactMethod.reason } : {}),
      });
      continue;
    }

    // 2. Fallback: receiver pattern from symbol name
    const params: GoFuncSignatureParam[] = [];
    const recvMatch = /^\(\*?([^)]+)\)\./.exec(sym.funcName);
    if (recvMatch) {
      const recvName = recvMatch[1];
      const fullCandidate = `${sym.pkgName}.${recvName}`;
      const isPtr = sym.funcName.startsWith('(*');
      const hit = structByFull.get(fullCandidate) ?? structByShort.get(recvName)?.[0];
      params.push({
        name: 'recv',
        typ: `${isPtr ? '*' : ''}${hit ? hit.fullName : recvName}`,
      });
      sources.push('receiver');
      if (hit) related.add(hit.fullName);
    }

    if (sym.pkgName && related.size === 0) {
      for (const st of structs) {
        if (st.pkgPath === sym.pkgName && st.name.length >= 3 && sym.funcName.includes(st.name)) {
          related.add(st.fullName);
          if (related.size >= 4) break;
        }
      }
    }

    const hasReceiverOrParams = params.length > 0;
    const confirmedZeroArgs = argsSize === 0 && !hasReceiverOrParams;

    let finalParams: GoFuncSignatureParam[] | null;
    let finalReturns: Array<{ typ: string }> | null = null;
    let reason: string | undefined;

    if (hasReceiverOrParams) {
      finalParams = params;
      finalReturns = null;
      reason = 'funcType tidak ditemukan';
    } else if (confirmedZeroArgs) {
      finalParams = [];
      finalReturns = null;
      reason = 'funcType tidak ditemukan (argsSize=0 dari _func)';
    } else if (argsSize !== null && argsSize > 0) {
      finalParams = [{ name: 'arg0', typ: 'unknown' }];
      finalReturns = null;
      reason = `funcType tidak ditemukan (argsSize=${argsSize}B dari _func)`;
    } else {
      finalParams = null;
      finalReturns = null;
      reason = 'signature tidak tersedia';
    }

    bumpCause(reason || 'signature tidak tersedia');
    out.push({
      func: sym.fullName,
      pkg: sym.pkgName,
      addr: sym.address,
      argsSize,
      params: finalParams,
      returns: finalReturns,
      relatedTypes: Array.from(related),
      source: sources.length > 0 ? sources.join('+') : undefined,
      reason,
    });
  }

  return { signatures: out, causeBreakdown, warning };
}
