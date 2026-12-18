import { disassembleFallbackArm64, type RawInstruction } from './arm64Fallback';

interface CapstoneHandle {
  disasm: (
    code: Uint8Array,
    options?: { address?: number; count?: number },
  ) => Array<{
    address: number;
    size: number;
    bytes: number[] | Uint8Array;
    mnemonic: string;
    opStr: string;
  }>;
  close?: () => void;
}

let initPromise: Promise<'capstone' | 'fallback'> | null = null;
let capstoneInstance: CapstoneHandle | null = null;
let lastInitError: string | null = null;

function formatBytes(bytes: number[] | Uint8Array): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push((bytes[i] & 0xff).toString(16).padStart(2, '0'));
  }
  return parts.join(' ');
}

function wordBytesHex(code: Uint8Array, off: number): string {
  const b0 = code[off] & 0xff;
  const b1 = code[off + 1] & 0xff;
  const b2 = code[off + 2] & 0xff;
  const b3 = code[off + 3] & 0xff;
  return [b0, b1, b2, b3].map((b) => b.toString(16).padStart(2, '0')).join(' ');
}

export async function ensureDisasmEngine(): Promise<{
  engine: 'capstone' | 'fallback';
  error: string | null;
}> {
  if (!initPromise) {
    initPromise = (async () => {
      try {
        const mod = await import('capstone-wasm');
        if (typeof mod.loadCapstone === 'function') {
          await mod.loadCapstone();
        }
        const arch = mod.Const?.CS_ARCH_ARM64;
        const mode =
          (mod.Const?.CS_MODE_ARM ?? 0) | (mod.Const?.CS_MODE_LITTLE_ENDIAN ?? 0);

        if (typeof arch !== 'number' || typeof mod.Capstone !== 'function') {
          throw new Error('Konstanta ARM64 atau konstruktor Capstone tidak tersedia.');
        }

        capstoneInstance = new mod.Capstone(arch, mode) as CapstoneHandle;
        lastInitError = null;
        return 'capstone';
      } catch (err) {
        capstoneInstance = null;
        lastInitError =
          err instanceof Error
            ? err.message
            : 'Gagal menginisialisasi capstone-wasm; menggunakan decoder fallback.';
        return 'fallback';
      }
    })();
  }

  const engine = await initPromise;
  return { engine, error: lastInitError };
}

/**
 * Disassemble the entire ARM64 buffer from baseAddress to baseAddress + code.byteLength.
 *
 * Bug 1 fix: Capstone WASM can stop early (or throw) on an ARMv8.3+/v8.5+ opcode such
 * as BTI (0xd503245f, rendered as `hint #0x22`) or PACIASP. We therefore walk the
 * buffer one 4-byte instruction at a time and never break/return on a single failed
 * decode: if Capstone returns nothing (or throws) for a word, we decode that word with
 * the fallback decoder, and if even that fails we emit `.word 0xXXXXXXXX` and continue
 * at offset + 4. Every instruction in [entry, entry+size) is returned.
 */
export async function disassembleArm64(
  code: Uint8Array,
  baseAddress: number,
  maxInstructions = 2000,
): Promise<{
  engine: 'capstone' | 'fallback';
  instructions: RawInstruction[];
  warning: string | null;
}> {
  const { engine, error } = await ensureDisasmEngine();
  const totalBytes = Math.min(code.byteLength, maxInstructions * 4);
  const alignedBytes = totalBytes - (totalBytes % 4);

  if (alignedBytes <= 0) {
    return { engine, instructions: [], warning: null };
  }

  const out: RawInstruction[] = [];
  let fallbackCount = 0;
  let wordCount = 0;

  const emitFallbackWord = (off: number): void => {
    const word = code.subarray(off, off + 4);
    let decoded: RawInstruction[] = [];
    try {
      decoded = disassembleFallbackArm64(word, baseAddress + off, 1);
    } catch {
      decoded = [];
    }
    if (decoded.length > 0) {
      out.push(decoded[0]);
      fallbackCount++;
      return;
    }
    const u =
      ((word[0] | (word[1] << 8) | (word[2] << 16) | (word[3] << 24)) >>> 0);
    out.push({
      address: baseAddress + off,
      bytesHex: wordBytesHex(code, off),
      mnemonic: '.word',
      opStr: `0x${u.toString(16).padStart(8, '0')}`,
      engine: 'fallback',
    });
    wordCount++;
  };

  if (engine === 'capstone' && capstoneInstance) {
    for (let off = 0; off + 4 <= alignedBytes && out.length < maxInstructions; off += 4) {
      let insns: Array<{
        address: number;
        size: number;
        bytes: number[] | Uint8Array;
        mnemonic: string;
        opStr: string;
      }> = [];
      try {
        insns = capstoneInstance.disasm(code.subarray(off, off + 4), {
          address: baseAddress + off,
          count: 1,
        });
      } catch {
        insns = [];
      }

      const insn = insns.length > 0 ? insns[0] : null;
      if (insn && (insn.size === 4 || insn.size === undefined)) {
        out.push({
          address: Number(insn.address),
          bytesHex: formatBytes(insn.bytes),
          mnemonic: insn.mnemonic,
          opStr: insn.opStr,
          engine: 'capstone',
        });
      } else {
        emitFallbackWord(off);
      }
    }

    const notes: string[] = [];
    if (fallbackCount > 0) {
      notes.push(
        `${fallbackCount} instruksi ARMv8.x didekode via fallback agar seluruh rentang fungsi tampil.`,
      );
    }
    if (wordCount > 0) {
      notes.push(`${wordCount} word tidak dikenali dirender sebagai .word.`);
    }

    return {
      engine: 'capstone',
      instructions: out,
      warning: notes.length > 0 ? notes.join(' ') : null,
    };
  }

  return {
    engine: 'fallback',
    instructions: disassembleFallbackArm64(
      code.subarray(0, alignedBytes),
      baseAddress,
      maxInstructions,
    ),
    warning: error
      ? `Menggunakan fallback decoder ARM64 (${error}).`
      : null,
  };
}
