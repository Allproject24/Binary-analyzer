import type { ParsedElfFile } from '../../core/elf';
import { SHT_DYNSYM } from '../../core/elf';
import { parseElfSymTable } from '../../core/elf/symbolBase';
import type { GoCgoJniExport, GoCgoJniInfo } from '../types';

const CGO_PREFIXES = ['_cgo_', 'crosscall', 'x_cgo_', '_cgoexp_'];

/**
 * Lightweight detector for JNI/CGO entry points in .dynsym.
 * Does not parse bytecode; reports explicit status when none are present.
 */
export function detectGoCgoJni(elf: ParsedElfFile): GoCgoJniInfo {
  const dynsyms = parseElfSymTable(elf, SHT_DYNSYM, 'dynsym', undefined, {
    includeAllTypes: false,
  });

  const jniSymbols: GoCgoJniExport[] = [];
  const cgoExports: GoCgoJniExport[] = [];
  let hasJniOnLoad = false;
  let hasJniOnUnload = false;
  let hasJavaExports = false;
  let hasCgoExports = false;

  for (const sym of dynsyms) {
    const name = sym.fullName;
    if (!name || sym.address <= 0) continue;
    const size = Math.max(0, sym.endAddress - sym.address);

    if (name === 'JNI_OnLoad') {
      hasJniOnLoad = true;
      jniSymbols.push({ name, addr: sym.address, size, kind: 'jni' });
      continue;
    }
    if (name === 'JNI_OnUnload') {
      hasJniOnUnload = true;
      jniSymbols.push({ name, addr: sym.address, size, kind: 'jni' });
      continue;
    }
    if (name.startsWith('Java_')) {
      hasJavaExports = true;
      jniSymbols.push({ name, addr: sym.address, size, kind: 'jni' });
      continue;
    }

    const isCgo = CGO_PREFIXES.some((p) => name.startsWith(p));
    if (isCgo) {
      hasCgoExports = true;
      if (cgoExports.length < 200) {
        cgoExports.push({ name, addr: sym.address, size, kind: 'cgo' });
      }
      continue;
    }

    // Also include globally exported C-ABI symbols that are not internal Go runtime symbols
    if (
      sym.elfBind === 'GLOBAL' &&
      sym.elfType === 2 &&
      !name.includes('.') &&
      !name.includes('/') &&
      !name.startsWith('_')
    ) {
      hasCgoExports = true;
      if (cgoExports.length < 200) {
        cgoExports.push({ name, addr: sym.address, size, kind: 'export' });
      }
    }
  }

  const foundAny = hasJniOnLoad || hasJniOnUnload || hasJavaExports || hasCgoExports;
  const parts: string[] = [];
  if (hasJniOnLoad) parts.push('JNI_OnLoad');
  if (hasJniOnUnload) parts.push('JNI_OnUnload');
  if (hasJavaExports) parts.push(`${jniSymbols.filter((s) => s.name.startsWith('Java_')).length} Java_*`);
  if (hasCgoExports) parts.push(`${cgoExports.length} export CGO/C-ABI`);

  return {
    hasJniOnLoad,
    hasJniOnUnload,
    hasJavaExports,
    hasCgoExports,
    jniSymbols,
    cgoExports,
    note: foundAny
      ? `Terdeteksi di dynsym: ${parts.join(', ')}`
      : 'tidak ada entry JNI/CGO terdeteksi di dynsym',
  };
}
