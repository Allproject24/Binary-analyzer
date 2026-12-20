import type { ParsedElfFile } from '../../core/elf';
import type { UnifiedSymbol } from '../../core/types/elf';
import type {
  GoFuncSignature,
  GoFuncSignatureParam,
  GoStructType,
  GopclntabMeta,
} from '../types';

/**
 * Read _func.args (argsSize in bytes) from .gopclntab for Go 1.18–1.27+ binaries.
 * Layout of runtime._func starts with:
 *   +0: entryOff (uint32)
 *   +4: nameOff  (int32)
 *   +8: args     (int32)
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
    // Validate argsSize: Go uses -0x80000000 (_ArgsSizeUnknown) when unknown,
    // and valid argument frame sizes are non-negative multiples up to 64 KiB.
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
 *  1. _func.args (argsSize) from .gopclntab (Go 1.18–1.27+)
 *  2. Method receiver types matched against recovered runtime structs
 *  3. Related package-local struct links
 *
 * When neither parameters nor return types can be recovered, emit `null` with an
 * explicit `reason` instead of empty arrays so consumers do not misread unknown
 * signatures as zero-argument void functions.
 */
export function buildGoFuncSignatures(
  symbols: UnifiedSymbol[],
  structs: GoStructType[],
  elf?: ParsedElfFile,
  gopclntab?: GopclntabMeta,
): { signatures: GoFuncSignature[]; warning?: string } {
  const { argsByAddr, warning } = extractArgsSizeFromGopclntab(elf, gopclntab);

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

  for (const sym of symbols) {
    if (sym.source !== 'gopclntab') continue;

    const params: GoFuncSignatureParam[] = [];
    const returns: Array<{ typ: string }> = [];
    const related = new Set<string>();
    const sources: string[] = [];

    const argsSize = argsByAddr.has(sym.address) ? argsByAddr.get(sym.address)! : null;
    if (argsSize !== null) sources.push('_func.args');

    // Match receiver pattern: (*TypeName).Method or TypeName.Method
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

    // Match struct names referenced in package-local symbols
    if (sym.pkgName && related.size === 0) {
      for (const st of structs) {
        if (st.pkgPath === sym.pkgName && st.name.length >= 3 && sym.funcName.includes(st.name)) {
          related.add(st.fullName);
          if (related.size >= 4) break;
        }
      }
    }

    // If _func.args confirms zero stack/arg frame bytes and no receiver, record 0-arg confidence.
    // Otherwise mark unknown params/returns as null with explicit reason.
    const hasReceiverOrParams = params.length > 0;
    const confirmedZeroArgs = argsSize === 0 && !hasReceiverOrParams;

    let finalParams: GoFuncSignatureParam[] | null;
    let finalReturns: Array<{ typ: string }> | null;
    let reason: string | undefined;

    if (hasReceiverOrParams) {
      finalParams = params;
      finalReturns = returns.length > 0 ? returns : null;
      if (!finalReturns) {
        reason = 'tipe return tidak tersedia dari metadata stripped';
      }
    } else if (confirmedZeroArgs) {
      finalParams = [];
      finalReturns = null;
      reason = 'tipe return tidak tersedia (argsSize=0 dari _func)';
    } else if (argsSize !== null && argsSize > 0) {
      // We know arg bytes exist (>0) but exact parameter names/types are stripped
      const wordCount = Math.ceil(argsSize / 8);
      finalParams = Array.from({ length: Math.min(wordCount, 8) }, (_, idx) => ({
        name: `arg${idx}`,
        typ: 'unknown(8B)',
      }));
      finalReturns = null;
      reason = `tipe parameter/return tidak lengkap (argsSize=${argsSize}B dari _func)`;
    } else {
      finalParams = null;
      finalReturns = null;
      reason = 'signature tidak tersedia';
    }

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

  return { signatures: out, warning };
}
