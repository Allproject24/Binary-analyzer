import type { ParsedElfFile } from '../../core/elf';
import {
  SHT_DYNSYM,
  SHT_SYMTAB,
  findSectionByVaddr,
  vaddrToOffset,
} from '../../core/elf';
import { parseElfSymTable } from '../../core/elf/symbolBase';
import type {
  GoDataSectionInfo,
  GoGlobalDataWindow,
  GoStaticDataSummary,
} from '../types';

const TARGET_DATA_SECTIONS = new Set([
  '.rodata',
  '.data',
  '.data.rel.ro',
  '.noptrdata',
  '.bss',
  '.noptrbss',
]);

const MAX_WINDOW_BYTES = 256;
const MAX_EXPORTED_SYMBOLS = 120;

const INTERESTING_GLOBAL_RE =
  /(key|pair|salt|nonce|dist|utls|tls|noise|dns|kcp|config|seed|magic|table|header|cert|proto|lut|sbox|poly)/i;

function bytesToHexAscii(slice: Uint8Array): { hexPreview: string; asciiPreview: string } {
  const hexParts: string[] = [];
  const asciiParts: string[] = [];
  for (let i = 0; i < slice.length; i++) {
    const b = slice[i];
    hexParts.push(b.toString(16).padStart(2, '0'));
    asciiParts.push(b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.');
  }
  return {
    hexPreview: hexParts.join(' '),
    asciiPreview: asciiParts.join(''),
  };
}

/**
 * Extract lightweight metadata for .rodata/.data sections and bounded byte windows
 * (up to 256 bytes each) around global data symbols.
 */
export function extractGoStaticData(elf: ParsedElfFile): GoStaticDataSummary {
  const sections: GoDataSectionInfo[] = elf.sections
    .filter((s) => TARGET_DATA_SECTIONS.has(s.name) && s.size > 0)
    .map((s) => ({
      name: s.name,
      vaddr: s.addr,
      size: s.size,
      offset: s.offset,
      flags: s.flags,
    }));

  if (sections.length === 0) {
    return {
      sections: [],
      symbols: [],
      warning: 'Tidak ada section .rodata/.data yang ditemukan pada ELF.',
    };
  }

  const dyns = parseElfSymTable(elf, SHT_DYNSYM, 'dynsym', undefined, {
    includeAllTypes: true,
  });
  const syms = parseElfSymTable(elf, SHT_SYMTAB, 'symtab', undefined, {
    includeAllTypes: true,
  });

  const seen = new Set<number>();
  const candidates = [...syms, ...dyns].filter((s) => {
    if (s.address <= 0 || seen.has(s.address)) return false;
    // STT_OBJECT = 1
    if (s.elfType !== 1) return false;
    const sec = findSectionByVaddr(s.address, elf.sections);
    if (!sec || !TARGET_DATA_SECTIONS.has(sec.name)) return false;
    seen.add(s.address);
    return true;
  });

  // Prioritize interesting protocol/crypto globals first
  candidates.sort((a, b) => {
    const ai = INTERESTING_GLOBAL_RE.test(a.fullName) ? 1 : 0;
    const bi = INTERESTING_GLOBAL_RE.test(b.fullName) ? 1 : 0;
    if (ai !== bi) return bi - ai;
    return a.address - b.address;
  });

  const symbols: GoGlobalDataWindow[] = [];
  for (const sym of candidates) {
    if (symbols.length >= MAX_EXPORTED_SYMBOLS) break;
    const sec = findSectionByVaddr(sym.address, elf.sections);
    if (!sec) continue;
    const rawSize = Math.max(0, sym.endAddress - sym.address);
    const windowSize = rawSize > 0 ? Math.min(rawSize, MAX_WINDOW_BYTES) : 64;
    const off = vaddrToOffset(sym.address, elf.programHeaders, elf.sections);

    if (off === null || off < 0 || off >= elf.bytes.length || sec.name === '.bss' || sec.name === '.noptrbss') {
      symbols.push({
        name: sym.fullName,
        vaddr: sym.address,
        size: rawSize,
        section: sec.name,
        windowSize: 0,
        truncated: rawSize > MAX_WINDOW_BYTES,
        hexPreview: '(nobits / tidak ada byte file)',
        asciiPreview: '',
      });
      continue;
    }

    const end = Math.min(elf.bytes.length, off + windowSize);
    const slice = elf.bytes.subarray(off, end);
    const { hexPreview, asciiPreview } = bytesToHexAscii(slice);
    symbols.push({
      name: sym.fullName,
      vaddr: sym.address,
      size: rawSize,
      section: sec.name,
      windowSize: slice.length,
      truncated: rawSize > slice.length,
      hexPreview,
      asciiPreview,
    });
  }

  return { sections, symbols };
}
