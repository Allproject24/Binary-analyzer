export async function computeSha256Hex(buffer: ArrayBuffer | Uint8Array): Promise<string> {
  try {
    const view =
      buffer instanceof Uint8Array
        ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
        : new Uint8Array(buffer);
    const digest = await crypto.subtle.digest('SHA-256', view as BufferSource);
    const out = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < out.length; i++) {
      hex += out[i].toString(16).padStart(2, '0');
    }
    return hex;
  } catch {
    return 'unavailable';
  }
}
