import type { ElfProgramHeader, ElfSection } from '../../core/types/elf';
import type { ParsedElfFile } from '../../core/elf';
import { findSectionByVaddr, PT_LOAD } from '../../core/elf';

export interface RawStringEntry {
  addr: number;
  offset: number;
  length: number;
  text: string;
  section: string;
  count: number;
  offsets: number[];
}

export interface HexMatch {
  offset: number;
  addr: number;
  length: number;
  hexPreview: string;
}

export interface HexDumpLine {
  offset: number;
  bytes: Array<{ byte: number; hex: string; ascii: string; highlighted: boolean }>;
}

const MIN_STRING_LEN = 4;
const MAX_UNIQUE_STRINGS = 100_000;
const MAX_DUPLICATE_OFFSETS = 32;
const MAX_STORED_TEXT_LEN = 512;
const PF_R = 0x4;

function isStringsPrintable(b: number): boolean {
  return (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d;
}

export function fileOffsetToVaddr(
  fileOffset: number,
  programHeaders: ElfProgramHeader[],
): number {
  for (const ph of programHeaders) {
    if (ph.type !== PT_LOAD) continue;
    if (fileOffset >= ph.offset && fileOffset < ph.offset + ph.filesz) {
      return ph.vaddr + (fileOffset - ph.offset);
    }
  }
  return 0;
}

/**
 * Extract printable ASCII strings following GNU binutils `strings` default spec:
 * - Bytes: 0x20..0x7E, 0x09 (\t), 0x0A (\n), 0x0D (\r)
 * - Minimum length: 4 characters (-n 4)
 * - Scans all PT_LOAD segments with PF_R; falls back to full buffer from offset 0.
 * - Deduplicates identical strings (preserving count & offset list).
 * - Caps at 100,000 unique strings (prefers longer strings when capped).
 */
export function extractRawStrings(elf: ParsedElfFile): {
  entries: RawStringEntry[];
  totalFound: number;
} {
  const { bytes, programHeaders, sections } = elf;
  const dedupe = new Map<string, RawStringEntry>();
  let totalFound = 0;

  interface ScanRegion {
    start: number;
    end: number;
    label: string;
    vaddrBase: number | null;
  }

  const regions: ScanRegion[] = [];
  for (const ph of programHeaders) {
    if (ph.type === PT_LOAD && (ph.flags & PF_R) !== 0 && ph.filesz > 0) {
      const start = Math.max(0, ph.offset);
      const end = Math.min(bytes.length, ph.offset + ph.filesz);
      if (end > start) {
        regions.push({
          start,
          end,
          label: `PT_LOAD ${ph.index}`,
          vaddrBase: ph.vaddr,
        });
      }
    }
  }

  if (regions.length === 0 && bytes.length > 0) {
    regions.push({
      start: 0,
      end: bytes.length,
      label: 'PT_LOAD 0',
      vaddrBase: null,
    });
  }

  const textDecoder = new TextDecoder('utf-8', { fatal: false });

  const recordRun = (runStart: number, runEnd: number, region: ScanRegion): void => {
    const len = runEnd - runStart;
    if (len < MIN_STRING_LEN) return;
    totalFound++;

    const sliceEnd = Math.min(runEnd, runStart + MAX_STORED_TEXT_LEN);
    const text = textDecoder.decode(bytes.subarray(runStart, sliceEnd));

    const existing = dedupe.get(text);
    if (existing) {
      existing.count++;
      if (existing.offsets.length < MAX_DUPLICATE_OFFSETS) {
        existing.offsets.push(runStart);
      }
      return;
    }

    const vaddr =
      region.vaddrBase !== null
        ? region.vaddrBase + (runStart - region.start)
        : fileOffsetToVaddr(runStart, programHeaders);
    const sec = vaddr > 0 ? findSectionByVaddr(vaddr, sections) : null;

    dedupe.set(text, {
      addr: vaddr,
      offset: runStart,
      length: len,
      text,
      section: sec?.name || region.label,
      count: 1,
      offsets: [runStart],
    });
  };

  for (const region of regions) {
    let runStart = -1;
    for (let i = region.start; i < region.end; i++) {
      if (isStringsPrintable(bytes[i])) {
        if (runStart < 0) runStart = i;
      } else if (runStart >= 0) {
        recordRun(runStart, i, region);
        runStart = -1;
      }
    }
    if (runStart >= 0) {
      recordRun(runStart, region.end, region);
    }
  }

  let entries = Array.from(dedupe.values());
  if (entries.length > MAX_UNIQUE_STRINGS) {
    entries.sort((a, b) => b.length - a.length || a.offset - b.offset);
    entries = entries.slice(0, MAX_UNIQUE_STRINGS);
  }
  entries.sort((a, b) => a.offset - b.offset);

  return { entries, totalFound };
}

/**
 * Parse a user hex pattern such as "48 4B 44 46", "0x484b4446", or "48:4b:44:46".
 */
export function parseHexPattern(
  raw: string,
): { bytes: Uint8Array; error: string | null } {
  const cleaned = raw
    .trim()
    .replace(/0x/gi, '')
    .replace(/[\s:,\-_]+/g, '');
  if (!cleaned) {
    return { bytes: new Uint8Array(0), error: null };
  }
  if (!/^[0-9a-f]+$/i.test(cleaned)) {
    return {
      bytes: new Uint8Array(0),
      error: 'Pola hex tidak valid — gunakan karakter 0–9 dan A–F.',
    };
  }
  if (cleaned.length % 2 !== 0) {
    return {
      bytes: new Uint8Array(0),
      error: 'Panjang hex harus genap (setiap byte = 2 digit hex).',
    };
  }
  const out = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return { bytes: out, error: null };
}

/**
 * Search a raw byte sequence across the entire file buffer (not limited to strings).
 */
export function searchBytesInBuffer(
  buffer: Uint8Array,
  pattern: Uint8Array,
  programHeaders: ElfProgramHeader[],
  limit = 1000,
): HexMatch[] {
  const matches: HexMatch[] = [];
  if (pattern.length === 0 || buffer.length < pattern.length) return matches;

  const first = pattern[0];
  const lastStart = buffer.length - pattern.length;

  for (let i = 0; i <= lastStart; i++) {
    if (buffer[i] !== first) continue;
    let ok = true;
    for (let j = 1; j < pattern.length; j++) {
      if (buffer[i + j] !== pattern[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      const previewStart = Math.max(0, i);
      const previewEnd = Math.min(buffer.length, i + Math.max(16, Math.min(32, pattern.length + 8)));
      const parts: string[] = [];
      for (let k = previewStart; k < previewEnd; k++) {
        parts.push(buffer[k].toString(16).padStart(2, '0').toUpperCase());
      }
      matches.push({
        offset: i,
        addr: fileOffsetToVaddr(i, programHeaders),
        length: pattern.length,
        hexPreview: parts.join(' '),
      });
      if (matches.length >= limit) break;
    }
  }

  return matches;
}

/**
 * Build a 16-byte-per-line hex dump window centered around matchOffset.
 */
export function buildHexDumpWindow(
  buffer: Uint8Array,
  matchOffset: number,
  matchLength: number,
  windowBytes = 64,
): HexDumpLine[] {
  const alignedCenter = Math.floor(Math.max(0, matchOffset) / 16) * 16;
  const start = Math.max(0, alignedCenter - 16);
  const end = Math.min(buffer.length, start + windowBytes);
  const matchEnd = matchOffset + Math.max(1, matchLength);

  const lines: HexDumpLine[] = [];
  for (let row = start; row < end; row += 16) {
    const rowEnd = Math.min(end, row + 16);
    const cells: HexDumpLine['bytes'] = [];
    for (let i = row; i < rowEnd; i++) {
      const b = buffer[i];
      cells.push({
        byte: b,
        hex: b.toString(16).padStart(2, '0').toUpperCase(),
        ascii: b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.',
        highlighted: i >= matchOffset && i < matchEnd,
      });
    }
    lines.push({ offset: row, bytes: cells });
  }
  return lines;
}

export const RAW_STRINGS_CONFIG = {
  minLength: MIN_STRING_LEN,
  maxUniqueStrings: MAX_UNIQUE_STRINGS,
  maxStoredTextLen: MAX_STORED_TEXT_LEN,
} as const;

export type AlgorithmCategory = 'Cipher' | 'KDF' | 'Hash' | 'Asym';

export interface DetectedAlgorithmEntry {
  name: string;
  category: AlgorithmCategory;
  count: number;
  sampleOffset: number;
  sampleAddr: number;
}

export interface DetectedHeaderVersion {
  addr: number;
  offset: number;
  text: string;
}

const ALGORITHM_RULES: ReadonlyArray<{
  name: string;
  category: AlgorithmCategory;
  regex: RegExp;
}> = [
  // Cipher
  { name: 'AES-256-GCM', category: 'Cipher', regex: /AES[-_]?256[-_]?GCM/i },
  { name: 'AES-128-GCM', category: 'Cipher', regex: /AES[-_]?128[-_]?GCM/i },
  { name: 'AES-256-CBC', category: 'Cipher', regex: /AES[-_]?256[-_]?CBC/i },
  { name: 'AES-128-CBC', category: 'Cipher', regex: /AES[-_]?128[-_]?CBC/i },
  { name: 'AES-CTR', category: 'Cipher', regex: /AES[-_]?(?:128|192|256)?[-_]?CTR/i },
  { name: 'AES', category: 'Cipher', regex: /\bAES\b|aes[-_]/i },
  { name: 'ChaCha20-Poly1305', category: 'Cipher', regex: /chacha20[-_]?poly1305/i },
  { name: 'ChaCha20', category: 'Cipher', regex: /chacha20?/i },
  { name: 'XChaCha20', category: 'Cipher', regex: /xchacha20/i },
  { name: 'Salsa20', category: 'Cipher', regex: /salsa20/i },
  { name: 'Blowfish', category: 'Cipher', regex: /\bblowfish\b/i },
  { name: 'Twofish', category: 'Cipher', regex: /\btwofish\b/i },
  { name: 'RC4', category: 'Cipher', regex: /\bRC4\b|arcfour/i },
  // KDF
  { name: 'HKDF', category: 'KDF', regex: /\bHKDF\b|hkdf[-_]/i },
  { name: 'PBKDF2', category: 'KDF', regex: /\bPBKDF2\b/i },
  { name: 'Argon2id', category: 'KDF', regex: /argon2id/i },
  { name: 'Argon2', category: 'KDF', regex: /argon2/i },
  { name: 'scrypt', category: 'KDF', regex: /\bscrypt\b/i },
  { name: 'bcrypt', category: 'KDF', regex: /\bbcrypt\b/i },
  // Hash / MAC
  { name: 'SHA-512', category: 'Hash', regex: /SHA[-_]?512/i },
  { name: 'SHA-384', category: 'Hash', regex: /SHA[-_]?384/i },
  { name: 'SHA-256', category: 'Hash', regex: /SHA[-_]?256/i },
  { name: 'SHA-1', category: 'Hash', regex: /SHA[-_]?1\b/i },
  { name: 'SHA-3', category: 'Hash', regex: /SHA[-_]?3\b|keccak/i },
  { name: 'BLAKE2', category: 'Hash', regex: /blake2[bs]?/i },
  { name: 'BLAKE3', category: 'Hash', regex: /blake3/i },
  { name: 'HMAC', category: 'Hash', regex: /\bHMAC\b|hmac[-_]/i },
  { name: 'Poly1305', category: 'Hash', regex: /poly1305/i },
  { name: 'MD5', category: 'Hash', regex: /\bMD5\b/i },
  // Asym
  { name: 'Ed25519', category: 'Asym', regex: /ed25519/i },
  { name: 'X25519', category: 'Asym', regex: /x25519|curve25519/i },
  { name: 'RSA', category: 'Asym', regex: /\bRSA\b|RSA_PSS|RSA_OAEP/i },
  { name: 'ECDSA', category: 'Asym', regex: /\bECDSA\b/i },
  { name: 'ECDH', category: 'Asym', regex: /\bECDH\b|secp256/i },
];

const CATEGORY_ORDER: Record<AlgorithmCategory, number> = {
  Cipher: 0,
  KDF: 1,
  Hash: 2,
  Asym: 3,
};

export function detectAlgorithmKeywords(
  rawStrings: RawStringEntry[],
): DetectedAlgorithmEntry[] {
  const hits = new Map<string, DetectedAlgorithmEntry>();

  for (const entry of rawStrings) {
    for (const rule of ALGORITHM_RULES) {
      if (rule.regex.test(entry.text)) {
        const prev = hits.get(rule.name);
        if (prev) {
          prev.count += entry.count;
        } else {
          hits.set(rule.name, {
            name: rule.name,
            category: rule.category,
            count: entry.count,
            sampleOffset: entry.offset,
            sampleAddr: entry.addr,
          });
        }
      }
    }
  }

  return Array.from(hits.values()).sort(
    (a, b) => CATEGORY_ORDER[a.category] - CATEGORY_ORDER[b.category] || a.name.localeCompare(b.name),
  );
}

const VERSION_OR_HEADER_RE =
  /\b(?:v\d+(?:\.\d+){0,3}|version[\s:=_-]*\d+(?:\.\d+)*|fmt[\s:=_-]*\d+|hdr|header)\b|^[A-Z][A-Z0-9_.-]{2,15}v\d+$/i;

export function detectHeaderVersionStrings(
  rawStrings: RawStringEntry[],
  limit = 25,
): DetectedHeaderVersion[] {
  const out: DetectedHeaderVersion[] = [];
  const seen = new Set<string>();

  for (const entry of rawStrings) {
    const t = entry.text.trim();
    if (t.length < 4 || t.length > 80) continue;
    if (!VERSION_OR_HEADER_RE.test(t)) continue;
    if (seen.has(t)) continue;
    seen.add(t);
    out.push({ addr: entry.addr, offset: entry.offset, text: t });
    if (out.length >= limit) break;
  }

  return out;
}
