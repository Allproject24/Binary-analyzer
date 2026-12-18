declare module 'capstone-wasm' {
  export interface CapstoneInstruction {
    id: number;
    address: number;
    size: number;
    bytes: number[] | Uint8Array;
    mnemonic: string;
    opStr: string;
  }

  export interface CapstoneDisasmOptions {
    address?: number;
    count?: number;
  }

  export interface CapstoneConst {
    CS_ARCH_ARM64: number;
    CS_MODE_ARM: number;
    CS_MODE_LITTLE_ENDIAN: number;
    CS_MODE_BIG_ENDIAN?: number;
    CS_OPT_DETAIL?: number;
    CS_OPT_ON?: number;
    CS_OPT_OFF?: number;
    [key: string]: number | undefined;
  }

  export const Const: CapstoneConst;

  export class Capstone {
    constructor(arch: number, mode: number);
    disasm(code: Uint8Array | number[], options?: CapstoneDisasmOptions): CapstoneInstruction[];
    close?(): void;
  }

  export function loadCapstone(options?: Record<string, unknown>): Promise<void>;
}
