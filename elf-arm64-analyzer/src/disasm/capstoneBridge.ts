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

  if (engine === 'capstone' && capstoneInstance) {
    try {
      const cappedLen = Math.min(code.byteLength, maxInstructions * 4);
      const slice = code.subarray(0, cappedLen);
      const insns = capstoneInstance.disasm(slice, {
        address: baseAddress,
        count: maxInstructions,
      });
      const mapped: RawInstruction[] = insns.map((insn) => ({
        address: Number(insn.address),
        bytesHex: formatBytes(insn.bytes),
        mnemonic: insn.mnemonic,
        opStr: insn.opStr,
        engine: 'capstone',
      }));
      return { engine: 'capstone', instructions: mapped, warning: null };
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Error runtime capstone-wasm';
      return {
        engine: 'fallback',
        instructions: disassembleFallbackArm64(code, baseAddress, maxInstructions),
        warning: `capstone-wasm gagal saat disassembly (${msg}); beralih ke fallback decoder.`,
      };
    }
  }

  return {
    engine: 'fallback',
    instructions: disassembleFallbackArm64(code, baseAddress, maxInstructions),
    warning: error
      ? `Menggunakan fallback decoder ARM64 (${error}).`
      : null,
  };
}
