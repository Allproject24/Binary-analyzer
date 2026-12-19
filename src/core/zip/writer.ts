import JSZip from 'jszip';

export function csvEscape(value: string | number): string {
  const s = String(value);
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

const UTF8_ENCODER = new TextEncoder();

export class ZipWriter {
  private readonly zip = new JSZip();

  file(path: string, content: string): void {
    // Strip optional leading BOM and write explicit UTF-8 bytes so every ZIP reader gets clean UTF-8.
    const clean = content.charCodeAt(0) === 0xfeff ? content.slice(1) : content;
    this.zip.file(path, UTF8_ENCODER.encode(clean), { binary: true });
  }

  folder(name: string): JSZip | null {
    return this.zip.folder(name);
  }

  generateBlob(level = 6): Promise<Blob> {
    return this.zip.generateAsync({
      type: 'blob',
      compression: 'DEFLATE',
      compressionOptions: { level },
    });
  }
}

export function triggerDownloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
