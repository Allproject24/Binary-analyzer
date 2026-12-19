import type { UnifiedSymbol } from '../../core/types/elf';
import type { GoFuncSignature, GoStructType } from '../types';

/**
 * Extract best-effort Go function signatures and related struct links from
 * Go symbol names (receiver types, package paths) and parsed runtime structs.
 * Safe when DWARF/exact reflect parameter type tables are stripped.
 */
export function buildGoFuncSignatures(
  symbols: UnifiedSymbol[],
  structs: GoStructType[],
): GoFuncSignature[] {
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

    const params: Array<{ name: string; typ: string }> = [];
    const returns: Array<{ typ: string }> = [];
    const related = new Set<string>();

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

    out.push({
      func: sym.fullName,
      pkg: sym.pkgName,
      addr: sym.address,
      argsSize: 0,
      params,
      returns,
      relatedTypes: Array.from(related),
    });
  }

  return out;
}
