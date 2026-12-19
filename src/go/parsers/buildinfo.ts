import type { GoBuildInfo, GoModuleDep } from '../types';
import type { ParsedElfFile } from '../../core/elf';
import { safeToNumber, vaddrToOffset } from '../../core/elf';

// Magic header for .go.buildinfo: "\xff Go buildinf:"
const GO_BUILDINFO_MAGIC = new Uint8Array([
  0xff, 0x20, 0x47, 0x6f, 0x20, 0x62, 0x75, 0x69, 0x6c, 0x64, 0x69, 0x6e, 0x66,
  0x3a,
]);

// Modinfo framing sentinels
const MODINFO_START = new Uint8Array([
  0x30, 0x77, 0xaf, 0x0c, 0x92, 0x74, 0x08, 0x02, 0x41, 0xe1, 0xc1, 0x07, 0xe6,
  0xd6, 0x18, 0xe6,
]);
const MODINFO_END = new Uint8Array([
  0xf9, 0x32, 0x43, 0x31, 0x86, 0x18, 0x20, 0x72, 0x00, 0x82, 0x42, 0x10, 0x41,
  0x16, 0xd8, 0xf2,
]);

const textDecoder = new TextDecoder('utf-8', { fatal: false });

function readUvarint(
  bytes: Uint8Array,
  offset: number,
  limit: number,
): { value: number; nextOffset: number } | null {
  let x = 0;
  let s = 0;
  for (let i = 0; i < 10; i++) {
    const idx = offset + i;
    if (idx >= limit || idx >= bytes.length) return null;
    const b = bytes[idx];
    if (b < 0x80) {
      if (i === 9 && b > 1) return null;
      return { value: x | (b << s), nextOffset: idx + 1 };
    }
    x |= (b & 0x7f) << s;
    s += 7;
  }
  return null;
}

function matchBytesAt(
  bytes: Uint8Array,
  offset: number,
  pattern: Uint8Array,
): boolean {
  if (offset < 0 || offset + pattern.length > bytes.length) return false;
  for (let i = 0; i < pattern.length; i++) {
    if (bytes[offset + i] !== pattern[i]) return false;
  }
  return true;
}

function readGoStringAtVaddr(
  elf: ParsedElfFile,
  strStructVaddr: number,
  ptrSize: number,
): string | null {
  const off = vaddrToOffset(strStructVaddr, elf.programHeaders, elf.sections);
  if (off === null || off + ptrSize * 2 > elf.bytes.length) return null;

  let dataVaddr: number;
  let length: number;
  if (ptrSize === 8) {
    dataVaddr = safeToNumber(elf.view.getBigUint64(off, elf.header.littleEndian));
    length = safeToNumber(elf.view.getBigUint64(off + 8, elf.header.littleEndian));
  } else {
    dataVaddr = elf.view.getUint32(off, elf.header.littleEndian);
    length = elf.view.getUint32(off + 4, elf.header.littleEndian);
  }

  if (length <= 0 || length > 16 * 1024 * 1024) return '';
  const dataOff = vaddrToOffset(dataVaddr, elf.programHeaders, elf.sections);
  if (dataOff === null || dataOff + length > elf.bytes.length) return null;

  return textDecoder.decode(elf.bytes.subarray(dataOff, dataOff + length));
}

function stripModInfoFraming(raw: string, bytesSlice?: Uint8Array): string {
  if (bytesSlice && bytesSlice.length >= 32) {
    if (
      matchBytesAt(bytesSlice, 0, MODINFO_START) &&
      matchBytesAt(bytesSlice, bytesSlice.length - 16, MODINFO_END)
    ) {
      return textDecoder.decode(bytesSlice.subarray(16, bytesSlice.length - 16));
    }
  }
  if (raw.length >= 32) {
    const encoded = new TextEncoder().encode(raw);
    if (
      encoded.length >= 32 &&
      matchBytesAt(encoded, 0, MODINFO_START) &&
      matchBytesAt(encoded, encoded.length - 16, MODINFO_END)
    ) {
      return raw.slice(16, -16);
    }
    const startIdx = raw.indexOf('path\t');
    if (startIdx >= 0 && startIdx <= 32) {
      return raw.slice(startIdx, Math.max(startIdx, raw.length - 16));
    }
  }
  return raw;
}

function parseModInfoLines(rawMod: string): {
  mainPath: string;
  mainVersion: string;
  buildMode: string;
  tags: string;
  cgoEnabled: string;
  goos: string;
  goarch: string;
  goarm64: string;
  compiler: string;
  vcs: string;
  vcsRevision: string;
  settings: Record<string, string>;
  modules: GoModuleDep[];
} {
  let mainPath = '';
  let mainVersion = '';
  const settings: Record<string, string> = {};
  const modules: GoModuleDep[] = [];

  const lines = rawMod.split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith('path\t')) {
      mainPath = line.slice(5).trim();
      modules.push({
        kind: 'path',
        path: mainPath,
        version: '',
        sum: '',
      });
    } else if (line.startsWith('mod\t')) {
      const parts = line.slice(4).split('\t');
      const path = parts[0] ?? '';
      const version = parts[1] ?? '';
      const sum = parts[2] ?? '';
      if (!mainPath && path) mainPath = path;
      if (version && version !== '(devel)') mainVersion = version;
      else if (!mainVersion) mainVersion = version;
      modules.push({ kind: 'mod', path, version, sum });
    } else if (line.startsWith('dep\t')) {
      const parts = line.slice(4).split('\t');
      modules.push({
        kind: 'dep',
        path: parts[0] ?? '',
        version: parts[1] ?? '',
        sum: parts[2] ?? '',
      });
    } else if (line.startsWith('=>\t')) {
      const parts = line.slice(3).split('\t');
      const last = modules[modules.length - 1];
      if (last) {
        last.replacePath = parts[0] ?? '';
        last.replaceVersion = parts[1] ?? '';
        if (parts[2]) last.sum = parts[2];
      } else {
        modules.push({
          kind: 'replace',
          path: parts[0] ?? '',
          version: parts[1] ?? '',
          sum: parts[2] ?? '',
        });
      }
    } else if (line.startsWith('build\t')) {
      const rest = line.slice(6);
      const eq = rest.indexOf('=');
      if (eq > 0) {
        const key = rest.slice(0, eq).trim();
        let val = rest.slice(eq + 1).trim();
        if (
          (val.startsWith('"') && val.endsWith('"')) ||
          (val.startsWith("'") && val.endsWith("'"))
        ) {
          val = val.slice(1, -1);
        }
        settings[key] = val;
      }
    }
  }

  return {
    mainPath,
    mainVersion,
    buildMode: settings['-buildmode'] ?? '',
    tags: settings['-tags'] ?? '',
    cgoEnabled: settings['CGO_ENABLED'] ?? '',
    goos: settings['GOOS'] ?? '',
    goarch: settings['GOARCH'] ?? '',
    goarm64: settings['GOARM64'] ?? '',
    compiler: settings['-compiler'] ?? '',
    vcs: settings['vcs'] ?? '',
    vcsRevision: settings['vcs.revision'] ?? '',
    settings,
    modules,
  };
}

function emptyBuildInfo(): GoBuildInfo {
  return {
    found: false,
    sectionName: null,
    goVersion: '',
    mainPath: '',
    mainVersion: '',
    buildMode: '',
    tags: '',
    cgoEnabled: '',
    goos: '',
    goarch: '',
    goarm64: '',
    compiler: '',
    vcs: '',
    vcsRevision: '',
    settings: {},
    modules: [],
    rawModInfo: '',
  };
}

function findMagicOffset(
  bytes: Uint8Array,
  start: number,
  end: number,
): number {
  const limit = Math.min(end, bytes.length - 32);
  for (let i = start; i <= limit; i += 16) {
    if (matchBytesAt(bytes, i, GO_BUILDINFO_MAGIC)) return i;
  }
  for (let i = start; i <= limit; i++) {
    if (bytes[i] === 0xff && matchBytesAt(bytes, i, GO_BUILDINFO_MAGIC)) return i;
  }
  return -1;
}

export function parseGoBuildInfo(elf: ParsedElfFile): GoBuildInfo {
  const { bytes, view } = elf;
  const candidateSec =
    elf.sectionByName.get('.go.buildinfo') ??
    elf.sectionByName.get('.data.go.buildinfo');

  let magicOffset = -1;
  let sectionName: string | null = null;
  let scanEnd = bytes.length;

  if (candidateSec && candidateSec.size >= 32) {
    magicOffset = findMagicOffset(
      bytes,
      candidateSec.offset,
      candidateSec.offset + candidateSec.size,
    );
    sectionName = candidateSec.name;
    scanEnd = Math.min(bytes.length, candidateSec.offset + candidateSec.size);
  }

  if (magicOffset < 0) {
    // Fallback: scan PT_LOAD RW/data segments first for speed on 50MB files
    for (const ph of elf.programHeaders) {
      if (ph.type !== 1 || ph.filesz < 32) continue;
      if ((ph.flags & 0x2) !== 0) {
        const hit = findMagicOffset(bytes, ph.offset, ph.offset + ph.filesz);
        if (hit >= 0) {
          magicOffset = hit;
          sectionName = `PT_LOAD@${ph.vaddr.toString(16)}`;
          scanEnd = Math.min(bytes.length, ph.offset + ph.filesz);
          break;
        }
      }
    }
  }

  if (magicOffset < 0 || magicOffset + 32 > bytes.length) {
    return emptyBuildInfo();
  }

  const ptrSize = bytes[magicOffset + 14];
  const flags = bytes[magicOffset + 15];

  if (ptrSize !== 4 && ptrSize !== 8) {
    return emptyBuildInfo();
  }

  let goVersion = '';
  let modBytes: Uint8Array | undefined;
  let rawModInfo = '';

  const isInlineVarint = (flags & 0x02) !== 0;

  if (isInlineVarint) {
    let cursor = magicOffset + 32;
    const verLen = readUvarint(bytes, cursor, scanEnd);
    if (verLen && verLen.value >= 0 && verLen.nextOffset + verLen.value <= scanEnd) {
      goVersion = textDecoder.decode(
        bytes.subarray(verLen.nextOffset, verLen.nextOffset + verLen.value),
      );
      cursor = verLen.nextOffset + verLen.value;

      const modLen = readUvarint(bytes, cursor, scanEnd);
      if (modLen && modLen.value > 0 && modLen.nextOffset + modLen.value <= scanEnd) {
        modBytes = bytes.subarray(modLen.nextOffset, modLen.nextOffset + modLen.value);
        rawModInfo = stripModInfoFraming('', modBytes);
      }
    }
  } else {
    // Pointer-based buildinfo (older Go / relocatable)
    const verPtrVaddr =
      ptrSize === 8
        ? safeToNumber(view.getBigUint64(magicOffset + 16, elf.header.littleEndian))
        : view.getUint32(magicOffset + 16, elf.header.littleEndian);
    const modPtrVaddr =
      ptrSize === 8
        ? safeToNumber(view.getBigUint64(magicOffset + 16 + ptrSize, elf.header.littleEndian))
        : view.getUint32(magicOffset + 16 + ptrSize, elf.header.littleEndian);

    goVersion = readGoStringAtVaddr(elf, verPtrVaddr, ptrSize) ?? '';
    const modStr = readGoStringAtVaddr(elf, modPtrVaddr, ptrSize) ?? '';
    rawModInfo = stripModInfoFraming(modStr);
  }

  if (!goVersion && !rawModInfo) {
    return emptyBuildInfo();
  }

  const parsed = parseModInfoLines(rawModInfo);

  return {
    found: true,
    sectionName,
    goVersion,
    mainPath: parsed.mainPath,
    mainVersion: parsed.mainVersion,
    buildMode: parsed.buildMode,
    tags: parsed.tags,
    cgoEnabled: parsed.cgoEnabled,
    goos: parsed.goos,
    goarch: parsed.goarch,
    goarm64: parsed.goarm64,
    compiler: parsed.compiler,
    vcs: parsed.vcs,
    vcsRevision: parsed.vcsRevision,
    settings: parsed.settings,
    modules: parsed.modules,
    rawModInfo,
  };
}
