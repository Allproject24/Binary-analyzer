import type { ParsedElfFile } from '../../core/elf';
import type {
  GoItabAndExtrasResult,
  GoItabEntry,
  GoNonStructType,
  GoTypesParseResult,
} from '../types';
import { GoMemory, PF_R, buildPieRelocMap } from './goReloc';
import { inspectType } from './goRuntimeLocate';

const KIND_FUNC = 19;
const KIND_INTERFACE = 20;
const KIND_STRUCT = 25;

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

const MAX_ITABS = 2000;
const MAX_NON_STRUCT_TYPES = 1500;

/**
 * Best-effort read-only recovery of Go itablinks (interface -> concrete type)
 * and non-struct named/func types without modifying goTypes.ts.
 */
export function extractGoItabAndNonStructTypes(
  elf: ParsedElfFile,
  goTypes: GoTypesParseResult,
): GoItabAndExtrasResult {
  const diag = goTypes.diagnostics;
  if (!diag || !diag.moduledataVaddr || !diag.typesVaddr || !diag.etypesVaddr) {
    return {
      itabs: [],
      nonStructTypes: [],
      itabAvailable: false,
      warning: 'itab tidak tersedia: metadata moduledata/types belum ditemukan.',
    };
  }

  const reloc = buildPieRelocMap(elf);
  const mem = new GoMemory(elf, reloc.map);
  const typesBase = diag.typesVaddr;
  const etypes = diag.etypesVaddr;
  const modVa = diag.moduledataVaddr;

  const itabs: GoItabEntry[] = [];
  const seenItab = new Set<number>();

  // Scan moduledata window for a plausible itablinks []*itab slice:
  // Each *itab points to { inter *interfacetype, typ *_type, hash uint32, _ [4]byte, fun [1]uintptr }
  const maxModScan = 80;
  for (let slot = 16; slot < maxModScan; slot++) {
    const sliceVa = modVa + slot * 8;
    const ptr = mem.ptr(sliceVa);
    const len = mem.rawU64(sliceVa + 8);
    const cap = mem.rawU64(sliceVa + 16);
    if (
      ptr === null ||
      len === null ||
      cap === null ||
      ptr <= 0 ||
      len < 4 ||
      len > 20000 ||
      cap < len ||
      cap > 40000 ||
      !mem.isIn(ptr, PF_R)
    ) {
      continue;
    }

    // Probe first few entries to ensure strict itab validity
    const probeCount = Math.min(len, 6);
    let validProbes = 0;
    for (let i = 0; i < probeCount; i++) {
      const itabPtr = mem.ptr(ptr + i * 8);
      if (itabPtr === null || itabPtr <= 0 || !mem.isIn(itabPtr, PF_R)) break;
      const interPtr = mem.ptr(itabPtr);
      const typPtr = mem.ptr(itabPtr + 8);
      if (
        interPtr === null ||
        typPtr === null ||
        interPtr < typesBase ||
        interPtr >= etypes ||
        typPtr < typesBase ||
        typPtr >= etypes
      ) {
        break;
      }
      const interInsp = inspectType(mem, typesBase, interPtr, false);
      const typInsp = inspectType(mem, typesBase, typPtr, false);
      if (!interInsp.failure && !typInsp.failure && interInsp.kind === KIND_INTERFACE) {
        validProbes++;
      } else {
        break;
      }
    }

    if (validProbes >= Math.min(3, probeCount)) {
      const take = Math.min(len, MAX_ITABS);
      for (let i = 0; i < take; i++) {
        const itabPtr = mem.ptr(ptr + i * 8);
        if (itabPtr === null || itabPtr <= 0 || seenItab.has(itabPtr) || !mem.isIn(itabPtr, PF_R)) {
          continue;
        }
        const interPtr = mem.ptr(itabPtr);
        const typPtr = mem.ptr(itabPtr + 8);
        const hash = mem.u32(itabPtr + 16);
        if (
          interPtr === null ||
          typPtr === null ||
          interPtr < typesBase ||
          interPtr >= etypes ||
          typPtr < typesBase ||
          typPtr >= etypes
        ) {
          continue;
        }
        const interInsp = inspectType(mem, typesBase, interPtr, false);
        const typInsp = inspectType(mem, typesBase, typPtr, false);
        if (interInsp.failure || typInsp.failure || interInsp.kind !== KIND_INTERFACE) continue;
        // Count methods on interfacetype (slice len at offset 48+16 for common Go 1.18+ layout)
        const mLen = mem.rawU64(interPtr + 56 + 8);
        const methodCount = mLen !== null && mLen >= 0 && mLen <= 256 ? mLen : 0;

        seenItab.add(itabPtr);
        itabs.push({
          addr: itabPtr,
          interfaceName: interInsp.name || `iface_${(interPtr - typesBase).toString(16)}`,
          concreteType: typInsp.name || `type_${(typPtr - typesBase).toString(16)}`,
          hash: hash !== null ? `0x${hash.toString(16).padStart(8, '0')}` : '0x00000000',
          methodCount,
        });
      }
      break;
    }
  }

  // Extract non-struct named/alias/func types from typelinks if available
  const nonStructTypes: GoNonStructType[] = [];
  const tlVa = diag.typelinksVaddr;
  const tlCount = diag.typelinkEntries;
  if (tlVa > 0 && tlCount > 0 && mem.isIn(tlVa, PF_R)) {
    const limit = Math.min(tlCount, 40_000);
    const seenType = new Set<number>();
    for (let i = 0; i < limit; i++) {
      if (nonStructTypes.length >= MAX_NON_STRUCT_TYPES) break;
      const rel = mem.i32(tlVa + i * 4);
      if (rel === null) continue;
      const typeVa = typesBase + rel;
      if (typeVa < typesBase || typeVa >= etypes || seenType.has(typeVa)) continue;
      const insp = inspectType(mem, typesBase, typeVa, false);
      if (insp.failure || insp.kind === KIND_STRUCT) continue;
      if (!insp.name || insp.name.startsWith('*') || insp.name.startsWith('[')) continue;

      const kindName = KIND_NAMES[insp.kind] ?? `kind_${insp.kind}`;
      let detail = kindName;
      if (insp.kind === KIND_FUNC) {
        const inCount = mem.u16(typeVa + 48);
        const outCount = mem.u16(typeVa + 50);
        if (inCount !== null && outCount !== null && inCount <= 64 && outCount <= 64) {
          const variadic = (outCount & 0x8000) !== 0;
          const outReal = outCount & 0x7fff;
          detail = `func(in=${inCount}, out=${outReal}${variadic ? ', variadic' : ''})`;
        }
      }

      const rawName = insp.name;
      const dotIdx = rawName.lastIndexOf('.');
      const pkgPath = dotIdx > 0 ? rawName.slice(0, dotIdx) : 'builtin';
      seenType.add(typeVa);
      nonStructTypes.push({
        name: dotIdx > 0 ? rawName.slice(dotIdx + 1) : rawName,
        fullName: rawName,
        pkgPath,
        kind: kindName,
        size: insp.size,
        typeOffset: typeVa - typesBase,
        detail,
      });
    }
  }

  const itabAvailable = itabs.length > 0;
  return {
    itabs,
    nonStructTypes,
    itabAvailable,
    warning: itabAvailable
      ? undefined
      : 'itab tidak tersedia atau tidak ditemukan slice itablinks yang valid di moduledata.',
  };
}
