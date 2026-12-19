import JSZip from 'jszip';

export function csvEscape(value: string | number): string {
  const s = String(value);
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export class ZipWriter {
  private readonly zip = new JSZip();

  file(path: string, content: string): void {
    this.zip.file(path, content);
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
