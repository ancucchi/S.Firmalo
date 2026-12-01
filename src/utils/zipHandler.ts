import JSZip from 'jszip';
import { gunzipSync } from 'fflate';
import SevenZipFactory from '7z-wasm';
import { createExtractorFromData } from 'node-unrar-js/esm';
import { ProcessedFileResult, TempAllocationChoice } from '../types/signature';
import {
  ArchiveFormat,
  buildReportFileName,
  createUniquePathAllocator,
  getArchiveExtension,
  isSupportedArchive,
  isSupportedSignedFile,
  sanitizeFileName,
  sanitizeRelativePath,
  stripArchiveExtension,
  ZIP_SECURITY_LIMITS,
} from './security';

export interface ArchiveLogEvent {
  level: 'INFO' | 'WARNING' | 'ERROR';
  operation: string;
  message: string;
  fileName?: string;
}

export interface DecompressedSignedEntry {
  relativePath: string;
  fileName: string;
  bytes: Uint8Array;
}

export interface ZipDecompressionResult {
  tempLocationLabel: string;
  signedEntries: DecompressedSignedEntry[];
  skippedFiles: string[];
  warnings: string[];
  logEvents: ArchiveLogEvent[];
  cleanup: () => Promise<void>;
}

interface RawExtractedItem {
  rawPath: string;
  bytes: Uint8Array;
}

let cachedSevenZipWasm: ArrayBuffer | null = null;
let cachedUnrarWasm: ArrayBuffer | null = null;

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function loadWasmBinary(kind: '7zz' | 'unrar'): Promise<ArrayBuffer> {
  if (kind === '7zz' && cachedSevenZipWasm) return cachedSevenZipWasm;
  if (kind === 'unrar' && cachedUnrarWasm) return cachedUnrarWasm;

  const isBrowser = typeof window !== 'undefined' && typeof fetch === 'function';

  let buffer: ArrayBuffer;
  if (isBrowser) {
    const url = kind === '7zz' ? './wasm/7zz.wasm' : './wasm/unrar.wasm';
    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(
        `Impossibile caricare il modulo ${url} (HTTP ${response.status}). Verifica che la cartella wasm/ e i MIME type su IIS siano presenti.`
      );
    }
    buffer = await response.arrayBuffer();
  } else {
    // Node.js / test environment fallback
    const fsModule = await import('node:fs');
    const pathModule = await import('node:path');
    const relPath =
      kind === '7zz'
        ? pathModule.resolve('node_modules/7z-wasm/7zz.wasm')
        : pathModule.resolve('node_modules/node-unrar-js/esm/js/unrar.wasm');
    const buf = fsModule.readFileSync(relPath);
    buffer = toArrayBuffer(new Uint8Array(buf));
  }

  if (kind === '7zz') {
    cachedSevenZipWasm = buffer;
  } else {
    cachedUnrarWasm = buffer;
  }
  return buffer;
}

function readAsciiCString(bytes: Uint8Array, start: number, length: number): string {
  let end = start;
  const limit = Math.min(bytes.length, start + length);
  while (end < limit && bytes[end] !== 0) {
    end++;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(start, end));
}

function parseOctal(bytes: Uint8Array, start: number, length: number): number {
  const raw = readAsciiCString(bytes, start, length).trim().replace(/\0/g, '');
  if (!raw) return 0;
  const parsed = parseInt(raw, 8);
  return Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
}

function parsePaxRecords(data: Uint8Array): Record<string, string> {
  const text = new TextDecoder('utf-8', { fatal: false }).decode(data);
  const out: Record<string, string> = {};
  for (const line of text.split('\n')) {
    const sp = line.indexOf(' ');
    if (sp < 0) continue;
    const kv = line.slice(sp + 1);
    const eq = kv.indexOf('=');
    if (eq > 0) {
      const k = kv.slice(0, eq).trim();
      const v = kv.slice(eq + 1);
      out[k] = v;
    }
  }
  return out;
}

function isZeroBlock(block: Uint8Array): boolean {
  for (let i = 0; i < block.length; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

export function looksLikeTarArchive(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 512) return false;
  // Standard USTAR magic at offset 257 ("ustar")
  const magic = readAsciiCString(bytes, 257, 5);
  if (magic === 'ustar') return true;

  // Verify header checksum as secondary heuristic
  let sum = 0;
  for (let i = 0; i < 512; i++) {
    sum += i >= 148 && i < 156 ? 32 : bytes[i];
  }
  const recorded = parseOctal(bytes, 148, 8);
  return recorded > 0 && recorded === sum;
}

export function parseTarArchive(bytes: Uint8Array): RawExtractedItem[] {
  const items: RawExtractedItem[] = [];
  let offset = 0;
  let pendingLongName: string | null = null;
  let pendingPaxPath: string | null = null;
  let globalPaxPath: string | null = null;

  while (offset + 512 <= bytes.byteLength) {
    const header = bytes.subarray(offset, offset + 512);
    offset += 512;

    if (isZeroBlock(header)) {
      break;
    }

    const namePart = readAsciiCString(header, 0, 100);
    const prefixPart = readAsciiCString(header, 345, 155);
    const size = parseOctal(header, 124, 12);
    const typeFlagByte = header[156];
    const typeFlag = typeFlagByte === 0 ? '0' : String.fromCharCode(typeFlagByte);

    if (offset + size > bytes.byteLength) {
      throw new Error('Archivio TAR troncato o danneggiato.');
    }

    const content = bytes.slice(offset, offset + size);
    const paddedSize = Math.ceil(size / 512) * 512;
    offset += paddedSize;

    // GNU LongLink filename block
    if (typeFlag === 'L') {
      pendingLongName = new TextDecoder('utf-8', { fatal: false })
        .decode(content)
        .replace(/\0+$/, '');
      continue;
    }
    if (typeFlag === 'K') {
      continue;
    }
    // PAX extended header
    if (typeFlag === 'x') {
      const pax = parsePaxRecords(content);
      if (pax.path) pendingPaxPath = pax.path;
      continue;
    }
    if (typeFlag === 'g') {
      const pax = parsePaxRecords(content);
      if (pax.path) globalPaxPath = pax.path;
      continue;
    }

    let rawPath =
      pendingPaxPath ||
      pendingLongName ||
      globalPaxPath ||
      (prefixPart ? `${prefixPart}/${namePart}` : namePart);
    pendingLongName = null;
    pendingPaxPath = null;

    // Skip directories and PAX/GNU metadata entries (e.g. PaxHeader)
    if (typeFlag === '5' || rawPath.endsWith('/')) {
      continue;
    }
    if (typeFlag !== '0') {
      continue;
    }

    items.push({ rawPath, bytes: content });
  }

  return items;
}

async function extractZipRaw(bytes: Uint8Array): Promise<RawExtractedItem[]> {
  const zip = await JSZip.loadAsync(bytes);
  const out: RawExtractedItem[] = [];
  for (const key of Object.keys(zip.files)) {
    const entry = zip.files[key];
    if (entry.dir) continue;
    const data = await entry.async('uint8array');
    out.push({ rawPath: key, bytes: data });
  }
  return out;
}

async function extractGzipRaw(
  bytes: Uint8Array,
  archiveFileName: string,
  format: ArchiveFormat
): Promise<RawExtractedItem[]> {
  const decompressed = gunzipSync(bytes);
  if (format === 'tar.gz' || format === 'tgz' || looksLikeTarArchive(decompressed)) {
    return parseTarArchive(decompressed);
  }
  const innerName = stripArchiveExtension(archiveFileName);
  return [{ rawPath: innerName, bytes: decompressed }];
}

async function extractRarRaw(
  bytes: Uint8Array,
  warnings: string[]
): Promise<RawExtractedItem[]> {
  const wasmBinary = await loadWasmBinary('unrar');
  const extractor = await createExtractorFromData({
    data: toArrayBuffer(bytes),
    wasmBinary,
  });

  const extracted = extractor.extract();
  const out: RawExtractedItem[] = [];
  for (const file of extracted.files) {
    if (file.fileHeader.flags.directory) continue;
    if (file.fileHeader.flags.encrypted && !file.extraction) {
      warnings.push(
        `Voce RAR protetta da password ignorata: "${file.fileHeader.name}".`
      );
      continue;
    }
    if (file.extraction) {
      out.push({
        rawPath: file.fileHeader.name,
        bytes: new Uint8Array(file.extraction),
      });
    }
  }
  return out;
}

async function extractSevenZipRaw(
  bytes: Uint8Array,
  archiveFileName: string,
  warnings: string[]
): Promise<RawExtractedItem[]> {
  const wasmBinary = await loadWasmBinary('7zz');
  const errLines: string[] = [];

  const mod = await SevenZipFactory({
    wasmBinary,
    print: () => {},
    printErr: (line: string) => {
      if (line) errLines.push(line);
    },
  });

  const fs = mod.FS;
  const safeInput = `/in_${Date.now()}_${sanitizeFileName(archiveFileName)}`;
  const outDir = `/out_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;

  try {
    fs.mkdir(outDir);
    fs.writeFile(safeInput, bytes);
    try {
      mod.callMain(['x', safeInput, `-o${outDir}`, '-y', '-p']);
    } catch (callErr) {
      const detail = errLines.join(' ').trim();
      throw new Error(detail || (callErr instanceof Error ? callErr.message : String(callErr)));
    }

    const out: RawExtractedItem[] = [];
    const walkDir = (dirPath: string, relPrefix: string) => {
      const entries = fs.readdir(dirPath);
      for (const name of entries) {
        if (name === '.' || name === '..') continue;
        const full = `${dirPath}/${name}`;
        const rel = relPrefix ? `${relPrefix}/${name}` : name;
        const stat = fs.stat(full);
        if (fs.isDir(stat.mode)) {
          walkDir(full, rel);
        } else if (fs.isFile(stat.mode)) {
          const data = fs.readFile(full, { encoding: 'binary' });
          out.push({ rawPath: rel, bytes: new Uint8Array(data) });
        }
      }
    };
    walkDir(outDir, '');

    if (out.length === 0 && errLines.length > 0) {
      warnings.push(`Avviso decompressione 7z (${archiveFileName}): ${errLines.join(' ')}`);
    }
    return out;
  } finally {
    try {
      fs.unlink(safeInput);
    } catch {
      // ignore cleanup error
    }
    const removeRecursive = (dirPath: string) => {
      try {
        for (const name of fs.readdir(dirPath)) {
          if (name === '.' || name === '..') continue;
          const full = `${dirPath}/${name}`;
          const st = fs.stat(full);
          if (fs.isDir(st.mode)) {
            removeRecursive(full);
          } else {
            fs.unlink(full);
          }
        }
        fs.rmdir(dirPath);
      } catch {
        // ignore cleanup error
      }
    };
    removeRecursive(outDir);
  }
}

async function decodeArchiveEntries(
  archiveBytes: Uint8Array,
  archiveFileName: string,
  warnings: string[]
): Promise<RawExtractedItem[]> {
  const format = getArchiveExtension(archiveFileName);
  if (!format) {
    throw new Error(`Formato archivio non supportato: "${archiveFileName}".`);
  }

  switch (format) {
    case 'zip':
      return await extractZipRaw(archiveBytes);
    case 'tar':
      return parseTarArchive(archiveBytes);
    case 'gz':
    case 'tgz':
    case 'tar.gz':
      return await extractGzipRaw(archiveBytes, archiveFileName, format);
    case 'rar':
      return await extractRarRaw(archiveBytes, warnings);
    case '7z':
      return await extractSevenZipRaw(archiveBytes, archiveFileName, warnings);
  }
}

async function writeToDeviceSubpath(
  rootHandle: FileSystemDirectoryHandle,
  relativePath: string,
  bytes: Uint8Array
): Promise<void> {
  const parts = relativePath.split('/').filter(Boolean);
  const fileName = parts.pop();
  if (!fileName) return;

  let currentDir = rootHandle;
  for (const dirName of parts) {
    currentDir = await currentDir.getDirectoryHandle(dirName, { create: true });
  }
  const fileHandle = await currentDir.getFileHandle(fileName, { create: true });
  const writable = await fileHandle.createWritable();
  try {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    await writable.write(copy.buffer);
  } finally {
    await writable.close();
  }
}

interface RecursionState {
  tempDirHandle: FileSystemDirectoryHandle | null;
  signedEntries: DecompressedSignedEntry[];
  skippedFiles: string[];
  warnings: string[];
  logEvents: ArchiveLogEvent[];
  entryCount: number;
  totalUncompressedBytes: number;
}

async function processArchiveRecursively(
  archiveBytes: Uint8Array,
  archiveFileName: string,
  archiveDisplayPath: string,
  outputPrefix: string,
  depth: number,
  state: RecursionState
): Promise<void> {
  if (depth > ZIP_SECURITY_LIMITS.MAX_NESTING_DEPTH) {
    const msg = `Archivio "${archiveDisplayPath}" ignorato: superata la profondità massima di annidamento (${ZIP_SECURITY_LIMITS.MAX_NESTING_DEPTH} livelli).`;
    state.warnings.push(msg);
    state.logEvents.push({
      level: 'WARNING',
      operation: 'PROFONDITÀ ARCHIVIO',
      message: msg,
      fileName: archiveDisplayPath,
    });
    return;
  }

  state.logEvents.push({
    level: 'INFO',
    operation: depth === 1 ? 'ESTRAZIONE ARCHIVIO' : 'ARCHIVIO ANNIDATO',
    message: `Decompressione archivio (livello ${depth}): "${archiveDisplayPath}".`,
    fileName: archiveDisplayPath,
  });

  let rawEntries: RawExtractedItem[];
  try {
    rawEntries = await decodeArchiveEntries(archiveBytes, archiveFileName, state.warnings);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Errore decompressione archivio.';
    const warn = `Impossibile decomprimere "${archiveDisplayPath}": ${msg}`;
    state.warnings.push(warn);
    state.logEvents.push({
      level: 'ERROR',
      operation: 'ERRORE ARCHIVIO',
      message: warn,
      fileName: archiveDisplayPath,
    });
    return;
  }

  for (const item of rawEntries) {
    state.entryCount++;
    if (state.entryCount > ZIP_SECURITY_LIMITS.MAX_ENTRIES) {
      throw new Error(
        `Gli archivi superano il limite di sicurezza di ${ZIP_SECURITY_LIMITS.MAX_ENTRIES} elementi.`
      );
    }

    const safeRelPath = sanitizeRelativePath(item.rawPath);
    if (!safeRelPath) {
      const msg = `Voce ignorata per motivi di sicurezza (percorso non valido): ${item.rawPath}`;
      state.warnings.push(msg);
      state.logEvents.push({
        level: 'WARNING',
        operation: 'SICUREZZA ARCHIVIO',
        message: msg,
        fileName: archiveDisplayPath,
      });
      continue;
    }

    if (item.bytes.byteLength > ZIP_SECURITY_LIMITS.MAX_SINGLE_FILE_BYTES) {
      const msg = `File "${safeRelPath}" ignorato: supera la dimensione massima consentita (100 MB).`;
      state.warnings.push(msg);
      state.logEvents.push({
        level: 'WARNING',
        operation: 'LIMITE DIMENSIONE',
        message: msg,
        fileName: safeRelPath,
      });
      continue;
    }

    state.totalUncompressedBytes += item.bytes.byteLength;
    if (state.totalUncompressedBytes > ZIP_SECURITY_LIMITS.MAX_TOTAL_UNCOMPRESSED_BYTES) {
      throw new Error(
        'Dimensione totale decompressa superiore al limite di sicurezza (200 MB). Operazione interrotta.'
      );
    }

    const fullRelPath = outputPrefix ? `${outputPrefix}/${safeRelPath}` : safeRelPath;

    if (state.tempDirHandle) {
      try {
        await writeToDeviceSubpath(state.tempDirHandle, fullRelPath, item.bytes);
      } catch (diskErr) {
        const msg = diskErr instanceof Error ? diskErr.message : String(diskErr);
        state.warnings.push(`Impossibile scrivere "${fullRelPath}" su disco temporaneo: ${msg}`);
      }
    }

    const fileName = safeRelPath.split('/').pop() || safeRelPath;

    if (isSupportedSignedFile(fileName)) {
      state.logEvents.push({
        level: 'INFO',
        operation: 'ESTRATTO DA ARCHIVIO',
        message: `Individuato file firmato "${fullRelPath}" da "${archiveDisplayPath}".`,
        fileName: fullRelPath,
      });
      state.signedEntries.push({
        relativePath: fullRelPath,
        fileName,
        bytes: item.bytes,
      });
    } else if (isSupportedArchive(fileName)) {
      state.logEvents.push({
        level: 'INFO',
        operation: 'ARCHIVIO ANNIDATO',
        message: `Individuato file compresso "${fileName}" dentro "${archiveDisplayPath}": avvio estrazione ricorsiva.`,
        fileName: fullRelPath,
      });
      const parentDir = getParentFolderPath(fullRelPath);
      const nestedFolderName = stripArchiveExtension(fileName);
      const nextPrefix = parentDir ? `${parentDir}/${nestedFolderName}` : nestedFolderName;
      await processArchiveRecursively(
        item.bytes,
        fileName,
        fullRelPath,
        nextPrefix,
        depth + 1,
        state
      );
    } else {
      state.skippedFiles.push(fullRelPath);
      state.logEvents.push({
        level: 'INFO',
        operation: 'FILE NON FIRMATO',
        message: `Estratto e ignorato file non P7M/TSD né archivio: "${fullRelPath}".`,
        fileName: fullRelPath,
      });
    }
  }
}

export async function decompressArchiveWithAllocation(
  archiveBytes: Uint8Array,
  archiveFileName: string,
  allocation: TempAllocationChoice,
  initialPrefix = ''
): Promise<ZipDecompressionResult> {
  const tempFolderSafe = sanitizeFileName(allocation.folderName || `sfirmalo_tmp_${Date.now()}`);
  let tempDirHandle: FileSystemDirectoryHandle | null = null;
  let tempLocationLabel = `workspace-temporaneo://${tempFolderSafe}`;

  if (allocation.mode === 'device_directory' && allocation.directoryHandle) {
    tempDirHandle = await allocation.directoryHandle.getDirectoryHandle(tempFolderSafe, {
      create: true,
    });
    tempLocationLabel = `${allocation.directoryHandle.name}/${tempFolderSafe}`;
  }

  const state: RecursionState = {
    tempDirHandle,
    signedEntries: [],
    skippedFiles: [],
    warnings: [],
    logEvents: [],
    entryCount: 0,
    totalUncompressedBytes: 0,
  };

  await processArchiveRecursively(
    archiveBytes,
    archiveFileName,
    archiveFileName,
    initialPrefix,
    1,
    state
  );

  const cleanup = async () => {
    if (allocation.mode === 'device_directory' && allocation.directoryHandle && tempDirHandle) {
      try {
        await allocation.directoryHandle.removeEntry(tempFolderSafe, { recursive: true });
      } catch {
        // Non-fatal if user revokes permission or OS locks handle
      }
    }
  };

  return {
    tempLocationLabel,
    signedEntries: state.signedEntries,
    skippedFiles: state.skippedFiles,
    warnings: state.warnings,
    logEvents: state.logEvents,
    cleanup,
  };
}

/**
 * Backward-compatible wrapper preserving earlier signature for ZIP archives and unit tests.
 */
export async function decompressZipWithAllocation(
  zipBytes: Uint8Array,
  allocation: TempAllocationChoice,
  archiveFileName = 'archivio.zip'
): Promise<ZipDecompressionResult> {
  return decompressArchiveWithAllocation(zipBytes, archiveFileName, allocation);
}

function getParentFolderPath(relativePath: string): string {
  const normalized = relativePath.replace(/\\/g, '/');
  const idx = normalized.lastIndexOf('/');
  return idx > 0 ? normalized.slice(0, idx) : '';
}

export async function buildProcessedFolderZip(
  results: ProcessedFileResult[],
  includePdfReports: boolean,
  generatePdfBytes: (result: ProcessedFileResult) => Uint8Array
): Promise<Blob> {
  const outZip = new JSZip();
  const allocateUniquePath = createUniquePathAllocator();

  for (const item of results) {
    const parentDir = getParentFolderPath(item.relativePath);
    const prefix = parentDir ? `${parentDir}/` : '';

    if (item.extractedPayload) {
      const targetPath = allocateUniquePath(`${prefix}${item.extractedPayload.fileName}`);
      outZip.file(targetPath, item.extractedPayload.bytes);
    }

    if (includePdfReports) {
      const reportName = buildReportFileName(item.originalFileName);
      const reportPath = allocateUniquePath(`${prefix}${reportName}`);
      const pdfBytes = generatePdfBytes(item);
      outZip.file(reportPath, pdfBytes);
    }
  }

  return await outZip.generateAsync({ type: 'blob' });
}

export async function exportProcessedFolderToDevice(
  rootHandle: FileSystemDirectoryHandle,
  results: ProcessedFileResult[],
  includePdfReports: boolean,
  generatePdfBytes: (result: ProcessedFileResult) => Uint8Array
): Promise<{ writtenCount: number }> {
  const allocateUniquePath = createUniquePathAllocator();
  let writtenCount = 0;

  for (const item of results) {
    const parentDir = getParentFolderPath(item.relativePath);
    const prefix = parentDir ? `${parentDir}/` : '';

    if (item.extractedPayload) {
      const targetPath = allocateUniquePath(`${prefix}${item.extractedPayload.fileName}`);
      await writeToDeviceSubpath(rootHandle, targetPath, item.extractedPayload.bytes);
      writtenCount++;
    }

    if (includePdfReports) {
      const reportName = buildReportFileName(item.originalFileName);
      const reportPath = allocateUniquePath(`${prefix}${reportName}`);
      const pdfBytes = generatePdfBytes(item);
      await writeToDeviceSubpath(rootHandle, reportPath, pdfBytes);
      writtenCount++;
    }
  }
  return { writtenCount };
}
