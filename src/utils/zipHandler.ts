import JSZip from 'jszip';
import { ProcessedFileResult, TempAllocationChoice } from '../types/signature';
import {
  buildReportFileName,
  createUniquePathAllocator,
  isSupportedSignedFile,
  sanitizeFileName,
  sanitizeRelativePath,
  ZIP_SECURITY_LIMITS,
} from './security';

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
  cleanup: () => Promise<void>;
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

export async function decompressZipWithAllocation(
  zipBytes: Uint8Array,
  allocation: TempAllocationChoice
): Promise<ZipDecompressionResult> {
  const zip = await JSZip.loadAsync(zipBytes);
  const entryKeys = Object.keys(zip.files);

  if (entryKeys.length > ZIP_SECURITY_LIMITS.MAX_ENTRIES) {
    throw new Error(
      `L'archivio ZIP supera il limite di sicurezza di ${ZIP_SECURITY_LIMITS.MAX_ENTRIES} elementi (${entryKeys.length} trovati).`
    );
  }

  const tempFolderSafe = sanitizeFileName(allocation.folderName || `sfirmalo_tmp_${Date.now()}`);
  let tempDirHandle: FileSystemDirectoryHandle | null = null;
  let tempLocationLabel = `workspace-temporaneo://${tempFolderSafe}`;

  if (allocation.mode === 'device_directory' && allocation.directoryHandle) {
    tempDirHandle = await allocation.directoryHandle.getDirectoryHandle(tempFolderSafe, {
      create: true,
    });
    tempLocationLabel = `${allocation.directoryHandle.name}/${tempFolderSafe}`;
  }

  const signedEntries: DecompressedSignedEntry[] = [];
  const skippedFiles: string[] = [];
  const warnings: string[] = [];
  let totalUncompressedBytes = 0;

  for (const key of entryKeys) {
    const entry = zip.files[key];
    if (entry.dir) continue;

    const safeRelPath = sanitizeRelativePath(key);
    if (!safeRelPath) {
      warnings.push(`Voce ignorata per motivi di sicurezza (percorso non valido): ${key}`);
      continue;
    }

    const bytes = await entry.async('uint8array');

    if (bytes.byteLength > ZIP_SECURITY_LIMITS.MAX_SINGLE_FILE_BYTES) {
      warnings.push(
        `File "${safeRelPath}" ignorato: supera la dimensione massima consentita per singolo file.`
      );
      continue;
    }

    totalUncompressedBytes += bytes.byteLength;
    if (totalUncompressedBytes > ZIP_SECURITY_LIMITS.MAX_TOTAL_UNCOMPRESSED_BYTES) {
      throw new Error(
        'Dimensione totale decompressa superiore al limite di sicurezza (200 MB). Operazione interrotta.'
      );
    }

    // Write decompressed file to allocated temporary folder on disk if device directory chosen
    if (tempDirHandle) {
      try {
        await writeToDeviceSubpath(tempDirHandle, safeRelPath, bytes);
      } catch (diskErr) {
        const msg = diskErr instanceof Error ? diskErr.message : String(diskErr);
        warnings.push(`Impossibile scrivere "${safeRelPath}" su disco temporaneo: ${msg}`);
      }
    }

    const fileName = safeRelPath.split('/').pop() || safeRelPath;
    if (isSupportedSignedFile(fileName)) {
      signedEntries.push({
        relativePath: safeRelPath,
        fileName,
        bytes,
      });
    } else {
      skippedFiles.push(safeRelPath);
    }
  }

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
    signedEntries,
    skippedFiles,
    warnings,
    cleanup,
  };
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
