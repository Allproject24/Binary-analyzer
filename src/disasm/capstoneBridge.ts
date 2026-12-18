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
 * Disassemble entire ARM64 buffer from baseAddress to baseAddress + code.byteLength.
 * Fixes Bug 2: Capstone stops immediately when it hits an ARMv8.3+/v8.5+ opcode
 * such as BTI (hint #0x22) or PACIASP. When Capstone stops early before the end
 * of the function, we decode the offending 4-byte word with the fallback decoder
 * and resume Capstone at offset + 4 so every instruction is returned.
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

  if (engine === 'capstone' && capstoneInstance) {
    try {
      const out: RawInstruction[] = [];
      let cursor = 0;
      let fallbackCount = 0;

      while (cursor + 4 <= alignedBytes && out.length < maxInstructions) {
        const remaining = code.subarray(cursor, alignedBytes);
        const remainingCount = Math.min(
          maxInstructions - out.length,
          Math.floor(remaining.byteLength / 4),
        );

        const insns = capstoneInstance.disasm(remaining, {
          address: baseAddress + cursor,
          count: remainingCount,
        });

        if (insns.length > 0) {
          for (const insn of insns) {
            out.push({
              address: Number(insn.address),
              bytesHex: formatBytes(insn.bytes),
              mnemonic: insn.mnemonic,
              opStr: insn.opStr,
              engine: 'capstone',
            });
            cursor += insn.size || 4;
            if (out.length >= maxInstructions) break;
          }
        } else {
          // Capstone stopped at an unrecognized ARMv8.x word — decode 1 word via fallback & continue
          const single = disassembleFallbackArm64(
            code.subarray(cursor, cursor + 4),
            baseAddress + cursor,
            1,
          );
          if (single.length > 0) {
            out.push(single[0]);
            fallbackCount++;
          }
          cursor += 4;
        }
      }

      const warn =
        fallbackCount > 0
          ? `${fallbackCount} instruksi ARMv8.x didekode via fallback agar seluruh rentang fungsi tampil.`
          : null;

      return { engine: 'capstone', instructions: out, warning: warn };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Error runtime capstone-wasm';
      return {
        engine: 'fallback',
        instructions: disassembleFallbackArm64(
          code.subarray(0, alignedBytes),
          baseAddress,
          maxInstructions,
        ),
        warning: `capstone-wasm gagal saat disassembly (${msg}); beralih ke fallback decoder.`,
      };
    }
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
