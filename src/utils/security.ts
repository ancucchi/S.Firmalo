export const ZIP_SECURITY_LIMITS = {
  MAX_ENTRIES: 500,
  MAX_TOTAL_UNCOMPRESSED_BYTES: 200 * 1024 * 1024, // 200 MB
  MAX_SINGLE_FILE_BYTES: 100 * 1024 * 1024, // 100 MB
  MAX_COMPRESSION_RATIO: 100,
  MAX_NESTING_DEPTH: 5,
} as const;

/**
 * Sanitizes a relative archive/folder path to prevent Zip-Slip / path traversal.
 * Returns null if the path is unsafe or invalid.
 */
export function sanitizeRelativePath(rawPath: string): string | null {
  if (!rawPath || typeof rawPath !== 'string') {
    return null;
  }

  // Reject null bytes or ASCII control characters
  for (let i = 0; i < rawPath.length; i++) {
    const code = rawPath.charCodeAt(i);
    if (code < 32 || code === 127) {
      return null;
    }
  }

  // Normalize backslashes to forward slashes
  let normalized = rawPath.replace(/\\/g, '/').trim();

  // Reject Windows drive letters (e.g. C:/...) or UNC/root paths
  if (/^[a-zA-Z]:/.test(normalized) || normalized.startsWith('/')) {
    return null;
  }

  const segments = normalized.split('/').filter((seg) => seg.length > 0 && seg !== '.');
  if (segments.length === 0) {
    return null;
  }

  for (const seg of segments) {
    if (seg === '..' || seg.includes('\0')) {
      return null;
    }
  }

  // Ignore macOS resource fork metadata
  if (segments[0] === '__MACOSX' || segments[segments.length - 1] === '.DS_Store') {
    return null;
  }

  return segments.join('/');
}

/**
 * Sanitizes a single filename for safe downloads and display.
 */
export function sanitizeFileName(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? 'documento';
  const cleaned = base.replace(/[<>:"/\\|?*\x00-\x1f]/g, '_').trim();
  return cleaned.length > 0 ? cleaned : 'documento';
}

export function isSupportedSignedFile(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return lower.endsWith('.p7m') || lower.endsWith('.tsd');
}

export type ArchiveFormat = 'zip' | '7z' | 'rar' | 'tar.gz' | 'tgz' | 'tar' | 'gz';

export function getArchiveExtension(fileName: string): ArchiveFormat | null {
  const lower = fileName.toLowerCase().trim();
  if (lower.endsWith('.tar.gz')) return 'tar.gz';
  if (lower.endsWith('.tgz')) return 'tgz';
  if (lower.endsWith('.tar')) return 'tar';
  if (lower.endsWith('.gz')) return 'gz';
  if (lower.endsWith('.zip')) return 'zip';
  if (lower.endsWith('.7z')) return '7z';
  if (lower.endsWith('.rar')) return 'rar';
  return null;
}

export function isSupportedArchive(fileName: string): boolean {
  return getArchiveExtension(fileName) !== null;
}

export function stripArchiveExtension(fileName: string): string {
  const ext = getArchiveExtension(fileName);
  if (!ext) return fileName;
  const suffix = `.${ext}`;
  const stripped = fileName.slice(0, -suffix.length);
  return stripped.length > 0 ? stripped : `${fileName}_estratto`;
}

/**
 * Builds the PDF report filename as `<p7m_or_tsd_filename>_report.pdf`
 * (matching "denominandolo come il file p7m ma con l'aggiunta del suffisso_report e l'estensione PDF").
 */
export function buildReportFileName(originalFileName: string): string {
  const safe = sanitizeFileName(originalFileName);
  return `${safe}_report.pdf`;
}

/**
 * Moves a trailing duplicate counter like `(2)` placed after a file extension
 * (e.g. `file.pdf (2)` -> `file (2).pdf`) so Windows keeps recognizing the extension.
 */
export function normalizeDuplicateCounterPosition(fileName: string): string {
  const match = fileName.match(/^(.+)\.([a-zA-Z0-9]{1,10})\s*\((\d+)\)$/);
  if (!match) {
    return fileName;
  }
  const [, base, ext, num] = match;
  return `${base.trimEnd()} (${num}).${ext}`;
}

/**
 * Inserts ` (N)` before the file extension (not after it and never inside parent folder names).
 */
export function insertCounterBeforeExtension(fileName: string, counter: number): string {
  const dotIdx = fileName.lastIndexOf('.');
  if (dotIdx > 0 && dotIdx < fileName.length - 1) {
    const base = fileName.slice(0, dotIdx);
    const ext = fileName.slice(dotIdx);
    return `${base} (${counter})${ext}`;
  }
  return `${fileName} (${counter})`;
}

/**
 * Allocates unique relative paths (case-insensitive for Windows compatibility),
 * inserting ` (2)`, ` (3)`, ... before the file extension.
 */
export function createUniquePathAllocator(initialPaths: string[] = []) {
  const usedLower = new Set<string>(initialPaths.map((p) => p.toLowerCase()));

  return (desiredPath: string): string => {
    if (!usedLower.has(desiredPath.toLowerCase())) {
      usedLower.add(desiredPath.toLowerCase());
      return desiredPath;
    }

    const slashIdx = desiredPath.lastIndexOf('/');
    const dirPrefix = slashIdx >= 0 ? desiredPath.slice(0, slashIdx + 1) : '';
    const fileName = slashIdx >= 0 ? desiredPath.slice(slashIdx + 1) : desiredPath;

    let counter = 2;
    let candidate = `${dirPrefix}${insertCounterBeforeExtension(fileName, counter)}`;
    while (usedLower.has(candidate.toLowerCase())) {
      counter++;
      candidate = `${dirPrefix}${insertCounterBeforeExtension(fileName, counter)}`;
    }
    usedLower.add(candidate.toLowerCase());
    return candidate;
  };
}

/**
 * Determines the extracted inner filename by stripping trailing .tsd / .p7m extensions
 * or using an explicit metadata hint when available.
 */
export function buildExtractedFileName(originalFileName: string, innerHint?: string): string {
  let current = sanitizeFileName(originalFileName);
  let usingHint = false;

  if (innerHint) {
    const hintBase = innerHint.split(/[\\/]/).pop()?.trim();
    if (hintBase && hintBase.length > 0 && !hintBase.includes('..')) {
      current = sanitizeFileName(hintBase);
      usingHint = true;
    }
  }

  let stripped = false;
  // Strip nested .tsd and .p7m suffixes
  for (let i = 0; i < ZIP_SECURITY_LIMITS.MAX_NESTING_DEPTH; i++) {
    const lower = current.toLowerCase();
    if (lower.endsWith('.p7m')) {
      current = current.slice(0, -4);
      stripped = true;
    } else if (lower.endsWith('.tsd')) {
      current = current.slice(0, -4);
      stripped = true;
    } else {
      break;
    }
  }

  if ((!stripped && !usingHint) || current.length === 0) {
    return `${sanitizeFileName(originalFileName)}.extracted`;
  }
  return normalizeDuplicateCounterPosition(current);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatItalianDateTime(isoString?: string): string {
  if (!isoString) return 'N/D';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return new Intl.DateTimeFormat('it-IT', {
    dateStyle: 'medium',
    timeStyle: 'medium',
  }).format(date);
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}
