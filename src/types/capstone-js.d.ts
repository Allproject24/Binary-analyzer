declare module '@alexaltea/capstone-js' {
  /** Factory Emscripten (MCapstone): mengembalikan modul Capstone.js setelah WASM siap. */
  const MCapstone: (moduleArg?: Record<string, unknown>) => Promise<unknown>;
  export default MCapstone;
}

declare module '@alexaltea/capstone-js/dist/capstone.wasm?url' {
  const url: string;
  export default url;
}
