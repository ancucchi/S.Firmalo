import React, { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  Download,
  FileText,
  FolderDown,
  FolderInput,
  FolderOpen,
  Info,
  Upload,
  X,
} from 'lucide-react';
import rawDescrizioneFallback from '../descrizione.html?raw';
import { ExecutionLog } from './components/ExecutionLog';
import { FileResultsList } from './components/FileResultsList';
import { FolderPreviewModal } from './components/FolderPreviewModal';
import { SafeHtmlRenderer } from './components/SafeHtmlRenderer';
import { TempFolderModal } from './components/TempFolderModal';
import {
  ExportConfirmation,
  LogEntry,
  LogLevel,
  ProcessedFileResult,
  TempAllocationChoice,
} from './types/signature';
import { processSignedFile } from './utils/cryptoVerify';
import { generateSignatureReportPdfBytes } from './utils/pdfReport';
import {
  isTauriRuntime,
  openDestinationFolder,
  OpenedFolderPreviewItem,
  saveFileWithPreference,
  supportsDirectoryPickerApi,
  supportsSaveFilePickerApi,
} from './utils/saveExport';
import {
  buildReportFileName,
  createUniquePathAllocator,
  formatItalianDateTime,
  isSupportedArchive,
  isSupportedSignedFile,
  sanitizeFileName,
  sanitizeRelativePath,
  stripArchiveExtension,
  ZIP_SECURITY_LIMITS,
} from './utils/security';
import {
  ArchiveLogEvent,
  buildProcessedFolderZip,
  decompressArchiveWithAllocation,
  exportProcessedFolderToDevice,
} from './utils/zipHandler';
import { APP_BUILD_DATE, APP_VERSION, GITHUB_REPO_URL } from './version';

interface QueuedInputFile {
  file: File;
  relativePath: string;
}

interface PendingArchiveItem {
  file: File;
  relativePath: string;
  initialPrefix: string;
}

async function collectFilesFromEntry(
  entry: FileSystemEntry,
  prefix: string,
  out: QueuedInputFile[]
): Promise<void> {
  if (entry.isFile) {
    const fileEntry = entry as FileSystemFileEntry;
    const file = await new Promise<File>((resolve, reject) => {
      fileEntry.file(resolve, reject);
    });
    const rel = prefix ? `${prefix}/${file.name}` : file.name;
    out.push({ file, relativePath: rel });
  } else if (entry.isDirectory) {
    const dirEntry = entry as FileSystemDirectoryEntry;
    const reader = dirEntry.createReader();
    const readAllEntries = async (): Promise<FileSystemEntry[]> => {
      const all: FileSystemEntry[] = [];
      let batch: FileSystemEntry[];
      do {
        batch = await new Promise<FileSystemEntry[]>((resolve, reject) => {
          reader.readEntries(resolve, reject);
        });
        all.push(...batch);
      } while (batch.length > 0);
      return all;
    };
    const entries = await readAllEntries();
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    for (const child of entries) {
      await collectFilesFromEntry(child, nextPrefix, out);
    }
  }
}

function getParentDir(relPath: string): string {
  const norm = relPath.replace(/\\/g, '/');
  const idx = norm.lastIndexOf('/');
  return idx > 0 ? norm.slice(0, idx) : '';
}

export default function App() {
  const [descriptionHtml, setDescriptionHtml] = useState<string>(rawDescrizioneFallback);
  const [results, setResults] = useState<ProcessedFileResult[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [warningsBanner, setWarningsBanner] = useState<string[]>([]);
  const [infoNotice, setInfoNotice] = useState<string | null>(null);
  const [exportConfirmation, setExportConfirmation] = useState<ExportConfirmation | null>(null);
  const [folderPreview, setFolderPreview] = useState<{
    folderName: string;
    items: OpenedFolderPreviewItem[];
  } | null>(null);

  const [isProcessing, setIsProcessing] = useState(false);
  const [pendingArchiveQueue, setPendingArchiveQueue] = useState<PendingArchiveItem[]>([]);
  const [includeReportsInFolder, setIncludeReportsInFolder] = useState(true);
  const [askSaveLocation, setAskSaveLocation] = useState<boolean>(() => isTauriRuntime());
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const archiveInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    let active = true;
    fetch('./descrizione.html', { cache: 'no-store' })
      .then((res) => (res.ok ? res.text() : Promise.reject(new Error('not-ok'))))
      .then((html) => {
        if (active && html.trim().length > 0) {
          setDescriptionHtml(html);
        }
      })
      .catch(() => {
        // Keep bundled fallback description from root descrizione.html
      });
    return () => {
      active = false;
    };
  }, []);

  const appendLog = (
    level: LogLevel,
    operation: string,
    message: string,
    fileName?: string,
    extra?: Pick<
      LogEntry,
      'isDownload' | 'destinationLabel' | 'directoryPath' | 'directoryHandle' | 'savedFileName'
    >
  ) => {
    setLogs((prev) => [
      {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp: new Date().toISOString(),
        level,
        operation,
        message,
        fileName,
        ...extra,
      },
      ...prev,
    ]);
  };

  const appendArchiveEvents = (events: ArchiveLogEvent[]) => {
    for (const ev of events) {
      appendLog(ev.level, ev.operation, ev.message, ev.fileName);
    }
  };

  const addWarningNotice = (msg: string) => {
    setWarningsBanner((prev) => (prev.includes(msg) ? prev : [...prev, msg]));
  };

  const recordExportSuccess = (params: {
    operation: string;
    fileName: string;
    message: string;
    destinationLabel: string;
    directoryPath?: string;
    directoryHandle?: FileSystemDirectoryHandle;
    sourceFileName?: string;
  }) => {
    const timestamp = new Date().toISOString();
    appendLog('SUCCESS', params.operation, params.message, params.sourceFileName, {
      isDownload: true,
      destinationLabel: params.destinationLabel,
      directoryPath: params.directoryPath,
      directoryHandle: params.directoryHandle,
      savedFileName: params.fileName,
    });
    setExportConfirmation({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      fileName: params.fileName,
      destinationLabel: params.destinationLabel,
      directoryPath: params.directoryPath,
      directoryHandle: params.directoryHandle,
      timestamp,
    });
  };

  const handleOpenDestinationFolder = async (opts: {
    directoryPath?: string;
    directoryHandle?: FileSystemDirectoryHandle;
    destinationLabel?: string;
  }) => {
    const outcome = await openDestinationFolder(opts);
    if (outcome.status === 'opened_native') {
      appendLog(
        'INFO',
        'APERTURA CARTELLA',
        `Aperta cartella di destinazione "${outcome.path}" in Esplora File.`
      );
    } else if (outcome.status === 'preview_handle') {
      setFolderPreview({ folderName: outcome.folderName, items: outcome.items });
    } else {
      setInfoNotice(outcome.message);
    }
  };

  const processSignedBatch = async (
    items: Array<{ fileName: string; relativePath: string; bytes: Uint8Array }>,
    recursionDepth = 0,
    tempChoice?: TempAllocationChoice
  ) => {
    if (items.length === 0) return;

    const batchResults: ProcessedFileResult[] = [];
    const nestedArchivesFromPayloads: Array<{
      bytes: Uint8Array;
      fileName: string;
      relativePath: string;
      initialPrefix: string;
    }> = [];

    for (const item of items) {
      appendLog(
        'INFO',
        'ELABORAZIONE',
        'Avvio estrazione contenuto e verifica crittografica.',
        item.relativePath
      );
      const res = await processSignedFile(item.bytes, item.fileName, item.relativePath);
      batchResults.push(res);

      if (res.status === 'ERROR') {
        const msg = res.errorMessage || 'Impossibile elaborare il file.';
        appendLog('ERROR', 'VERIFICA FALLITA', msg, item.relativePath);
        addWarningNotice(`File "${item.relativePath}": ${msg}`);
      } else if (res.status === 'INVALID') {
        appendLog(
          'WARNING',
          'FIRMA NON VALIDA',
          `Contenuto estratto (${res.extractedPayload?.fileName}), ma verifica firme non superata.`,
          item.relativePath
        );
        addWarningNotice(
          `File "${item.relativePath}": estratto, ma firma digitale non valida o assente.`
        );
      } else if (res.status === 'PARTIAL') {
        appendLog(
          'WARNING',
          'VERIFICA PARZIALE',
          `Estratto "${res.extractedPayload?.fileName}": alcune firme risultano valide ed altre no.`,
          item.relativePath
        );
        addWarningNotice(
          `File "${item.relativePath}": verifica parziale (una o più firme non valide).`
        );
      } else {
        appendLog(
          'SUCCESS',
          'VERIFICA COMPLETATA',
          `Estratto "${res.extractedPayload?.fileName}" (${res.signatures.length} firme/marche verificate).`,
          item.relativePath
        );
      }

      for (const w of res.warnings) {
        appendLog('WARNING', 'AVVISO', w, item.relativePath);
      }

      if (
        res.extractedPayload &&
        isSupportedArchive(res.extractedPayload.fileName) &&
        recursionDepth < ZIP_SECURITY_LIMITS.MAX_NESTING_DEPTH
      ) {
        const parentDir = getParentDir(item.relativePath);
        const archiveFolder = stripArchiveExtension(res.extractedPayload.fileName);
        const initialPrefix = parentDir ? `${parentDir}/${archiveFolder}` : archiveFolder;
        appendLog(
          'INFO',
          'ARCHIVIO ESTRATTO DA FIRMA',
          `Il contenuto estratto "${res.extractedPayload.fileName}" è un archivio compresso: avvio estrazione ricorsiva.`,
          item.relativePath
        );
        nestedArchivesFromPayloads.push({
          bytes: res.extractedPayload.bytes,
          fileName: res.extractedPayload.fileName,
          relativePath: item.relativePath,
          initialPrefix,
        });
      }
    }

    setResults((prev) => {
      const existingPaths = prev
        .filter((r) => Boolean(r.extractedPayload))
        .map((r) => {
          const slashIdx = r.relativePath.lastIndexOf('/');
          const prefix = slashIdx > 0 ? `${r.relativePath.slice(0, slashIdx)}/` : '';
          return `${prefix}${r.extractedPayload!.fileName}`;
        });
      const allocateUnique = createUniquePathAllocator(existingPaths);

      const dedupedBatch = batchResults.map((res) => {
        if (!res.extractedPayload) return res;
        const slashIdx = res.relativePath.lastIndexOf('/');
        const prefix = slashIdx > 0 ? `${res.relativePath.slice(0, slashIdx)}/` : '';
        const allocated = allocateUnique(`${prefix}${res.extractedPayload.fileName}`);
        const uniqueFileName = allocated.slice(prefix.length);
        if (uniqueFileName === res.extractedPayload.fileName) {
          return res;
        }
        return {
          ...res,
          extractedPayload: {
            ...res.extractedPayload,
            fileName: uniqueFileName,
          },
        };
      });

      return [...dedupedBatch, ...prev];
    });

    // If any extracted payload from P7M/TSD was itself a compressed archive, decompress & process it recursively
    for (const nested of nestedArchivesFromPayloads) {
      const alloc: TempAllocationChoice = tempChoice ?? {
        mode: 'isolated_workspace',
        folderName: `sfirmalo_inner_${Date.now()}`,
      };
      try {
        const decomp = await decompressArchiveWithAllocation(
          nested.bytes,
          nested.fileName,
          alloc,
          nested.initialPrefix
        );
        appendArchiveEvents(decomp.logEvents);
        for (const w of decomp.warnings) {
          addWarningNotice(w);
        }
        if (decomp.signedEntries.length > 0) {
          await processSignedBatch(decomp.signedEntries, recursionDepth + 1, alloc);
        }
        await decomp.cleanup();
      } catch (err) {
        const msg =
          err instanceof Error
            ? err.message
            : `Errore estrazione archivio interno "${nested.fileName}".`;
        appendLog('ERROR', 'ERRORE ARCHIVIO INTERNO', msg, nested.fileName);
        addWarningNotice(msg);
      }
    }
  };

  const handleDirectFilesSelected = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setIsProcessing(true);
    try {
      const files = Array.from(fileList);
      const signedQueue: Array<{ fileName: string; relativePath: string; bytes: Uint8Array }> = [];
      const archiveQueue: PendingArchiveItem[] = [];

      for (const f of files) {
        if (isSupportedSignedFile(f.name)) {
          const buf = new Uint8Array(await f.arrayBuffer());
          signedQueue.push({
            fileName: f.name,
            relativePath: sanitizeRelativePath(f.name) || sanitizeFileName(f.name),
            bytes: buf,
          });
        } else if (isSupportedArchive(f.name)) {
          archiveQueue.push({
            file: f,
            relativePath: sanitizeRelativePath(f.name) || sanitizeFileName(f.name),
            initialPrefix: '',
          });
        } else {
          const msg = `Formato non supportato per "${f.name}" (attesi .p7m, .tsd o archivi .zip/.7z/.rar/.tar/.gz).`;
          appendLog('WARNING', 'FILE IGNORATO', msg, f.name);
          addWarningNotice(msg);
        }
      }

      if (signedQueue.length > 0) {
        await processSignedBatch(signedQueue);
      }

      if (archiveQueue.length > 0) {
        setPendingArchiveQueue(archiveQueue);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore durante la lettura dei file.';
      appendLog('ERROR', 'CARICAMENTO', msg);
      addWarningNotice(msg);
    } finally {
      setIsProcessing(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleArchiveFileInput = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    const validArchives: PendingArchiveItem[] = [];

    for (const file of files) {
      if (!isSupportedArchive(file.name)) {
        const msg = `Il file "${file.name}" non è un archivio compresso supportato (.zip, .7z, .rar, .tar, .gz).`;
        appendLog('ERROR', 'CARICAMENTO ARCHIVIO', msg, file.name);
        addWarningNotice(msg);
      } else {
        validArchives.push({
          file,
          relativePath: sanitizeRelativePath(file.name) || sanitizeFileName(file.name),
          initialPrefix: '',
        });
      }
    }

    if (validArchives.length > 0) {
      setPendingArchiveQueue(validArchives);
    }
    if (archiveInputRef.current) archiveInputRef.current.value = '';
  };

  const handleConfirmTempAllocation = async (choice: TempAllocationChoice) => {
    const queue = pendingArchiveQueue;
    setPendingArchiveQueue([]);
    if (queue.length === 0) return;

    setIsProcessing(true);
    const summaryLabel =
      queue.length === 1 ? queue[0].file.name : `${queue.length} archivi compressi`;

    appendLog(
      'INFO',
      'ALLOCAZIONE TEMP',
      `Allocazione cartella temporanea "${choice.folderName}" (${
        choice.mode === 'device_directory' ? 'su dispositivo' : 'area isolata in memoria'
      }) per ${summaryLabel}.`,
      queue[0]?.file.name
    );

    try {
      for (let i = 0; i < queue.length; i++) {
        const item = queue[i];
        const archiveBytes = new Uint8Array(await item.file.arrayBuffer());
        const itemChoice: TempAllocationChoice =
          queue.length === 1
            ? choice
            : {
                ...choice,
                folderName: `${choice.folderName}_${i + 1}`,
              };

        const decomp = await decompressArchiveWithAllocation(
          archiveBytes,
          item.file.name,
          itemChoice,
          item.initialPrefix
        );

        appendArchiveEvents(decomp.logEvents);
        appendLog(
          'INFO',
          'DECOMPRESSIONE COMPLETATA',
          `Decompressione in "${decomp.tempLocationLabel}": ${decomp.signedEntries.length} file P7M/TSD rilevati, ${decomp.skippedFiles.length} altri file ignorati.`,
          item.relativePath
        );

        for (const w of decomp.warnings) {
          addWarningNotice(w);
        }

        if (decomp.signedEntries.length === 0) {
          const msg = `Nessun file .p7m o .tsd trovato nell'archivio "${item.relativePath}".`;
          appendLog('WARNING', 'ARCHIVIO SENZA FIRME', msg, item.relativePath);
          addWarningNotice(msg);
        } else {
          await processSignedBatch(decomp.signedEntries, 1, itemChoice);
        }

        await decomp.cleanup();
        appendLog(
          'INFO',
          'PULIZIA TEMP',
          `Cartella temporanea "${decomp.tempLocationLabel}" rilasciata al termine dell'elaborazione.`,
          item.relativePath
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore durante la decompressione.';
      appendLog('ERROR', 'ERRORE ARCHIVIO', msg, summaryLabel);
      addWarningNotice(`${summaryLabel}: ${msg}`);
    } finally {
      setIsProcessing(false);
    }
  };

  const processQueuedFolderFiles = async (queued: QueuedInputFile[], sourceLabel: string) => {
    setIsProcessing(true);
    try {
      const signedItems: Array<{ fileName: string; relativePath: string; bytes: Uint8Array }> = [];
      const archivesFound: PendingArchiveItem[] = [];
      let skippedCount = 0;

      for (const item of queued) {
        const safeRel = sanitizeRelativePath(item.relativePath) || sanitizeFileName(item.file.name);
        if (isSupportedSignedFile(item.file.name)) {
          const bytes = new Uint8Array(await item.file.arrayBuffer());
          signedItems.push({
            fileName: item.file.name,
            relativePath: safeRel,
            bytes,
          });
        } else if (isSupportedArchive(item.file.name)) {
          const parentDir = getParentDir(safeRel);
          const archiveFolder = stripArchiveExtension(item.file.name);
          const initialPrefix = parentDir ? `${parentDir}/${archiveFolder}` : archiveFolder;
          archivesFound.push({
            file: item.file,
            relativePath: safeRel,
            initialPrefix,
          });
          appendLog(
            'INFO',
            'ARCHIVIO IN CARTELLA',
            `Trovato file compresso "${safeRel}" nella cartella "${sourceLabel}": verrà decompresso ricorsivamente.`,
            safeRel
          );
        } else {
          skippedCount++;
        }
      }

      appendLog(
        'INFO',
        'CARICAMENTO CARTELLA',
        `Scansione "${sourceLabel}": ${signedItems.length} file P7M/TSD, ${archivesFound.length} archivi compressi rilevati, ${skippedCount} file di altro formato ignorati.`
      );

      if (signedItems.length > 0) {
        await processSignedBatch(signedItems);
      }

      if (archivesFound.length > 0) {
        setPendingArchiveQueue(archivesFound);
      } else if (signedItems.length === 0) {
        const msg = `Nessun file .p7m, .tsd o archivio compresso trovato nella cartella "${sourceLabel}".`;
        appendLog('WARNING', 'CARTELLA VUOTA', msg);
        addWarningNotice(msg);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore durante la lettura della cartella.';
      appendLog('ERROR', 'CARICAMENTO CARTELLA', msg);
      addWarningNotice(msg);
    } finally {
      setIsProcessing(false);
    }
  };

  const handleFolderSelected = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    const queued: QueuedInputFile[] = files.map((file) => ({
      file,
      relativePath:
        (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
    }));
    const rootName = queued[0]?.relativePath.split('/')[0] || 'Cartella locale';
    await processQueuedFolderFiles(queued, rootName);
    if (folderInputRef.current) folderInputRef.current.value = '';
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);

    const dt = e.dataTransfer;
    if (!dt) return;

    const items = Array.from(dt.items || []);
    const entries = items
      .map((item) => item.webkitGetAsEntry?.())
      .filter((entry): entry is FileSystemEntry => Boolean(entry));

    if (entries.length > 0 && entries.some((en) => en.isDirectory)) {
      const collected: QueuedInputFile[] = [];
      for (const entry of entries) {
        await collectFilesFromEntry(entry, '', collected);
      }
      await processQueuedFolderFiles(collected, 'Cartella trascinata');
      return;
    }

    await handleDirectFilesSelected(dt.files);
  };

  const handleDownloadSingleExtracted = async (result: ProcessedFileResult) => {
    if (!result.extractedPayload) return;
    const copy = new Uint8Array(result.extractedPayload.bytes.byteLength);
    copy.set(result.extractedPayload.bytes);
    const blob = new Blob([copy.buffer], { type: 'application/octet-stream' });
    const name = result.extractedPayload.fileName;
    const ext = name.includes('.') ? `.${name.split('.').pop()}` : '';

    const outcome = await saveFileWithPreference({
      blob,
      suggestedName: name,
      mimeType: 'application/octet-stream',
      extension: ext,
      description: 'Documento estratto',
      askSaveLocation,
    });
    if (outcome.cancelled) return;

    recordExportSuccess({
      operation: 'DOWNLOAD FILE',
      fileName: outcome.savedFileName,
      message: `Scaricato documento estratto "${outcome.savedFileName}".`,
      destinationLabel: outcome.destinationLabel,
      directoryPath: outcome.directoryPath,
      sourceFileName: result.originalFileName,
    });
  };

  const handleGeneratePdfReport = async (result: ProcessedFileResult) => {
    try {
      const pdfBytes = generateSignatureReportPdfBytes(result);
      const reportName = buildReportFileName(result.originalFileName);
      const copy = new Uint8Array(pdfBytes.byteLength);
      copy.set(pdfBytes);
      const blob = new Blob([copy.buffer], { type: 'application/pdf' });

      const outcome = await saveFileWithPreference({
        blob,
        suggestedName: reportName,
        mimeType: 'application/pdf',
        extension: '.pdf',
        description: 'Report PDF verifica firma digitale',
        askSaveLocation,
      });
      if (outcome.cancelled) return;

      recordExportSuccess({
        operation: 'REPORT PDF',
        fileName: outcome.savedFileName,
        message: `Generato e salvato report "${outcome.savedFileName}".`,
        destinationLabel: outcome.destinationLabel,
        directoryPath: outcome.directoryPath,
        sourceFileName: result.originalFileName,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore generazione report PDF.';
      appendLog('ERROR', 'REPORT PDF', msg, result.originalFileName);
      addWarningNotice(`Errore report PDF per "${result.originalFileName}": ${msg}`);
    }
  };

  const handleDownloadAllExtracted = async () => {
    const extractable = results.filter((r) => Boolean(r.extractedPayload));
    if (extractable.length === 0) {
      addWarningNotice('Nessun documento estratto disponibile per il download.');
      return;
    }

    if (extractable.length === 1) {
      await handleDownloadSingleExtracted(extractable[0]);
      return;
    }

    try {
      const zipBlob = await buildProcessedFolderZip(
        extractable,
        false,
        generateSignatureReportPdfBytes
      );
      const outcome = await saveFileWithPreference({
        blob: zipBlob,
        suggestedName: 'S.Firmalo_file_estratti.zip',
        mimeType: 'application/zip',
        extension: '.zip',
        description: 'Archivio ZIP documenti estratti',
        askSaveLocation,
      });
      if (outcome.cancelled) return;

      recordExportSuccess({
        operation: 'DOWNLOAD MULTIPLO',
        fileName: outcome.savedFileName,
        message: `Salvati ${extractable.length} documenti estratti in "${outcome.savedFileName}".`,
        destinationLabel: outcome.destinationLabel,
        directoryPath: outcome.directoryPath,
      });
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Errore durante la creazione dell'archivio.";
      appendLog('ERROR', 'DOWNLOAD MULTIPLO', msg);
      addWarningNotice(msg);
    }
  };

  const handleDownloadProcessedFolderZip = async () => {
    if (results.length === 0) return;
    try {
      const zipBlob = await buildProcessedFolderZip(
        results,
        includeReportsInFolder,
        generateSignatureReportPdfBytes
      );
      const outcome = await saveFileWithPreference({
        blob: zipBlob,
        suggestedName: 'S.Firmalo_cartella_elaborata.zip',
        mimeType: 'application/zip',
        extension: '.zip',
        description: 'Archivio ZIP cartella elaborata',
        askSaveLocation,
      });
      if (outcome.cancelled) return;

      recordExportSuccess({
        operation: 'DOWNLOAD CARTELLA',
        fileName: outcome.savedFileName,
        message: `Salvata cartella elaborata "${outcome.savedFileName}" (${results.length} elementi${
          includeReportsInFolder ? ' + report PDF' : ''
        }) con struttura sottocartelle preservata.`,
        destinationLabel: outcome.destinationLabel,
        directoryPath: outcome.directoryPath,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore creazione cartella ZIP.';
      appendLog('ERROR', 'DOWNLOAD CARTELLA', msg);
      addWarningNotice(msg);
    }
  };

  const handleSaveProcessedFolderToDevice = async () => {
    if (results.length === 0) return;
    if (!supportsDirectoryPickerApi()) {
      addWarningNotice(
        'Il selettore cartella locale non è supportato da questo browser/contesto. Usa "Scarica Cartella Elaborata (ZIP)".'
      );
      return;
    }
    try {
      const pickerFn = (
        window as unknown as {
          showDirectoryPicker: (opts?: {
            mode?: 'read' | 'readwrite';
          }) => Promise<FileSystemDirectoryHandle>;
        }
      ).showDirectoryPicker;
      const rootHandle = await pickerFn({ mode: 'readwrite' });
      const outputDirName = `S_Firmalo_output_${new Date().toISOString().slice(0, 10)}`;
      const targetDir = await rootHandle.getDirectoryHandle(outputDirName, { create: true });
      const { writtenCount } = await exportProcessedFolderToDevice(
        targetDir,
        results,
        includeReportsInFolder,
        generateSignatureReportPdfBytes
      );

      const destLabel = `${rootHandle.name}/${outputDirName}`;
      recordExportSuccess({
        operation: 'SALVATAGGIO CARTELLA',
        fileName: outputDirName,
        message: `Salvati ${writtenCount} file (con sottocartelle) nella cartella "${destLabel}".`,
        destinationLabel: destLabel,
        directoryHandle: targetDir,
      });
    } catch (err: any) {
      if (err?.name === 'AbortError') return;
      const msg =
        'Salvataggio diretto su cartella non consentito in questo contesto. Usa "Scarica Cartella Elaborata (ZIP)".';
      appendLog('WARNING', 'SALVATAGGIO CARTELLA', msg);
      addWarningNotice(msg);
    }
  };

  const handleGenerateAllPdfReports = async () => {
    if (results.length === 0) return;
    if (results.length === 1) {
      await handleGeneratePdfReport(results[0]);
      return;
    }
    try {
      const zipBlob = await buildProcessedFolderZip(
        results.map((r) => ({ ...r, extractedPayload: undefined })),
        true,
        generateSignatureReportPdfBytes
      );
      const outcome = await saveFileWithPreference({
        blob: zipBlob,
        suggestedName: 'S.Firmalo_report_pdf.zip',
        mimeType: 'application/zip',
        extension: '.zip',
        description: 'Archivio ZIP report PDF',
        askSaveLocation,
      });
      if (outcome.cancelled) return;

      recordExportSuccess({
        operation: 'REPORT PDF MULTIPLI',
        fileName: outcome.savedFileName,
        message: `Generati e salvati ${results.length} report PDF in "${outcome.savedFileName}".`,
        destinationLabel: outcome.destinationLabel,
        directoryPath: outcome.directoryPath,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore generazione report PDF multipli.';
      appendLog('ERROR', 'REPORT PDF MULTIPLI', msg);
      addWarningNotice(msg);
    }
  };

  const handleExportLogTxt = async () => {
    const lines = logs
      .slice()
      .reverse()
      .map(
        (l) =>
          `[${formatItalianDateTime(l.timestamp)}] [${l.level}] ${l.operation}${
            l.fileName ? ` (${l.fileName})` : ''
          }: ${l.message}${l.destinationLabel ? ` | Destinazione: ${l.destinationLabel}` : ''}`
      );
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const outcome = await saveFileWithPreference({
      blob,
      suggestedName: 'S.Firmalo_log_operazioni.txt',
      mimeType: 'text/plain',
      extension: '.txt',
      description: 'Log operazioni S.Firmalo',
      askSaveLocation,
    });
    if (outcome.cancelled) return;

    recordExportSuccess({
      operation: 'ESPORTA LOG',
      fileName: outcome.savedFileName,
      message: `Log operazioni esportato in "${outcome.savedFileName}".`,
      destinationLabel: outcome.destinationLabel,
      directoryPath: outcome.directoryPath,
    });
  };

  const extractableCount = results.filter((r) => Boolean(r.extractedPayload)).length;
  const supportsDirPicker = supportsDirectoryPickerApi();
  const supportsAskSave = isTauriRuntime() || supportsSaveFilePickerApi();

  return (
    <div className="min-h-screen flex flex-col bg-white text-black font-[Arial,Helvetica,sans-serif]">
      <main className="flex-1 w-full max-w-5xl mx-auto px-6 pt-6 pb-4 space-y-5">
        {/* Top Center Title with Version & Dynamic Root Description */}
        <header className="text-center space-y-2.5">
          <h1 className="text-4xl font-bold tracking-tight text-[#14532D]">
            S.Firmalo versione {APP_VERSION}
          </h1>
          <SafeHtmlRenderer
            html={descriptionHtml}
            className="max-w-3xl mx-auto text-[15px] leading-relaxed text-black [text-wrap:balance]"
          />
        </header>

        {/* Upload & Download Buttons + Dropzone */}
        <section
          aria-label="Controlli di caricamento e scaricamento"
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          className={`border p-5 space-y-4 transition-colors ${
            isDragging ? 'border-[#14532D] bg-neutral-50' : 'border-neutral-300 bg-white'
          }`}
        >
          {/* Hidden native file inputs */}
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept=".p7m,.tsd,.P7M,.TSD"
            onChange={(e) => handleDirectFilesSelected(e.target.files)}
            className="hidden"
            data-testid="input-signed-files"
          />
          <input
            ref={archiveInputRef}
            type="file"
            multiple
            accept=".zip,.7z,.rar,.tar,.gz,.tgz,.tar.gz,.ZIP,.7Z,.RAR,.TAR,.GZ,.TGZ"
            onChange={(e) => handleArchiveFileInput(e.target.files)}
            className="hidden"
            data-testid="input-zip-file"
          />
          <input
            ref={folderInputRef}
            type="file"
            multiple
            {...({ webkitdirectory: '', directory: '' } as React.InputHTMLAttributes<HTMLInputElement>)}
            onChange={(e) => handleFolderSelected(e.target.files)}
            className="hidden"
            data-testid="input-folder-files"
          />

          <div className="flex flex-wrap items-center justify-center gap-3">
            {/* Upload buttons */}
            <button
              type="button"
              disabled={isProcessing}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-bold bg-[#14532D] text-white hover:bg-[#0f3f22] disabled:opacity-50 whitespace-nowrap"
            >
              <Upload className="w-4 h-4" aria-hidden="true" />
              <span>Carica File (.p7m / .tsd)</span>
            </button>

            <button
              type="button"
              disabled={isProcessing}
              onClick={() => archiveInputRef.current?.click()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-bold border border-[#14532D] bg-white text-[#14532D] hover:bg-neutral-50 disabled:opacity-50 whitespace-nowrap"
            >
              <Archive className="w-4 h-4" aria-hidden="true" />
              <span>Carica Archivio (.zip / .7z / .rar / .tar / .gz)</span>
            </button>

            <button
              type="button"
              disabled={isProcessing}
              onClick={() => folderInputRef.current?.click()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-bold border border-black bg-white text-black hover:bg-neutral-100 disabled:opacity-50 whitespace-nowrap"
            >
              <FolderInput className="w-4 h-4" aria-hidden="true" />
              <span>Carica Cartella (con sottocartelle)</span>
            </button>
          </div>

          <p className="text-center text-xs text-neutral-600">
            Puoi anche trascinare qui file .p7m, .tsd, archivi (.zip, .7z, .rar, .tar, .gz) o intere cartelle.
            {isProcessing && ' Elaborazione in corso...'}
          </p>

          {/* Download / Export actions bar */}
          <div className="pt-3.5 border-t border-neutral-200 flex flex-col items-center gap-2.5">
            <div className="flex flex-wrap items-center justify-center gap-2.5">
              <button
                type="button"
                disabled={extractableCount === 0 || isProcessing}
                onClick={handleDownloadAllExtracted}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-bold border border-black bg-white text-black hover:bg-neutral-100 disabled:opacity-40 whitespace-nowrap"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                <span>Scarica File Estratti</span>
              </button>

              <button
                type="button"
                disabled={results.length === 0 || isProcessing}
                onClick={handleDownloadProcessedFolderZip}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-bold border border-black bg-white text-black hover:bg-neutral-100 disabled:opacity-40 whitespace-nowrap"
              >
                <FolderDown className="w-4 h-4" aria-hidden="true" />
                <span>Scarica Cartella Elaborata (ZIP)</span>
              </button>

              {supportsDirPicker && (
                <button
                  type="button"
                  disabled={results.length === 0 || isProcessing}
                  onClick={handleSaveProcessedFolderToDevice}
                  className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium border border-neutral-400 bg-white text-black hover:bg-neutral-100 disabled:opacity-40 whitespace-nowrap"
                >
                  <FolderDown className="w-4 h-4" aria-hidden="true" />
                  <span>Salva su Cartella Locale</span>
                </button>
              )}

              <button
                type="button"
                disabled={results.length === 0 || isProcessing}
                onClick={handleGenerateAllPdfReports}
                className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-bold bg-[#14532D] text-white hover:bg-[#0f3f22] disabled:opacity-40 whitespace-nowrap"
              >
                <FileText className="w-4 h-4" aria-hidden="true" />
                <span>Genera Tutti i Report PDF</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-5 text-xs text-black">
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeReportsInFolder}
                  onChange={(e) => setIncludeReportsInFolder(e.target.checked)}
                  className="accent-[#14532D]"
                />
                <span>Includi report PDF nella cartella elaborata</span>
              </label>

              <label
                className={`inline-flex items-center gap-2 ${
                  supportsAskSave ? 'cursor-pointer' : 'cursor-not-allowed opacity-60'
                }`}
                title={
                  supportsAskSave
                    ? 'Apre la finestra "Salva con nome" per scegliere la cartella prima di scrivere il file'
                    : 'Disponibile in Tauri o nei browser desktop su connessione sicura (HTTPS/localhost)'
                }
              >
                <input
                  type="checkbox"
                  checked={askSaveLocation}
                  disabled={!supportsAskSave}
                  onChange={(e) => setAskSaveLocation(e.target.checked)}
                  className="accent-[#14532D]"
                  data-testid="checkbox-ask-save-location"
                />
                <span>Chiedi dove salvare</span>
              </label>
            </div>
          </div>
        </section>

        {/* Export / Download Confirmation Box */}
        {exportConfirmation && (
          <div
            role="status"
            className="border border-[#14532D] bg-emerald-50/40 p-3.5 flex items-start justify-between gap-4 text-black"
            data-testid="export-confirmation-banner"
          >
            <div className="flex items-start gap-3">
              <CheckCircle2 className="w-5 h-5 text-[#14532D] shrink-0 mt-0.5" aria-hidden="true" />
              <div className="text-xs space-y-1">
                <div className="font-bold text-[#14532D] text-sm">
                  Esportazione completata: {exportConfirmation.fileName}
                </div>
                <div>
                  <span className="font-bold">Destinazione: </span>
                  {exportConfirmation.destinationLabel}
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => handleOpenDestinationFolder(exportConfirmation)}
                title="Apri cartella di destinazione"
                aria-label="Apri cartella di destinazione dell'ultimo salvataggio"
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-bold border border-[#14532D] bg-white text-[#14532D] hover:bg-neutral-100"
              >
                <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Apri cartella</span>
              </button>
              <button
                type="button"
                onClick={() => setExportConfirmation(null)}
                aria-label="Chiudi conferma salvataggio"
                className="p-1 text-black hover:bg-neutral-200"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        {/* Informative Browser Folder Notice */}
        {infoNotice && (
          <div
            role="status"
            className="border border-neutral-400 bg-neutral-50 p-3.5 flex items-start justify-between gap-4 text-black"
            data-testid="info-notice-banner"
          >
            <div className="flex items-start gap-2.5 text-xs">
              <Info className="w-4 h-4 text-[#14532D] shrink-0 mt-0.5" aria-hidden="true" />
              <span>{infoNotice}</span>
            </div>
            <button
              type="button"
              onClick={() => setInfoNotice(null)}
              aria-label="Chiudi informazione cartella"
              className="p-1 text-black hover:bg-neutral-200 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Non-blocking warnings banner */}
        {warningsBanner.length > 0 && (
          <div
            role="alert"
            className="border border-amber-500 bg-amber-50/50 p-4 flex items-start justify-between gap-4 text-black"
            data-testid="warnings-banner"
          >
            <div className="flex items-start gap-3">
              <AlertTriangle className="w-5 h-5 text-amber-800 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="space-y-1 text-sm">
                <div className="font-bold">
                  Avvisi di elaborazione (le altre operazioni proseguono regolarmente)
                </div>
                <ul className="list-disc pl-5 space-y-0.5 text-xs">
                  {warningsBanner.map((w, idx) => (
                    <li key={idx}>{w}</li>
                  ))}
                </ul>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setWarningsBanner([])}
              aria-label="Chiudi avvisi di elaborazione"
              className="p-1 text-black hover:bg-amber-100 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {/* Processed Files Results */}
        <section aria-labelledby="results-section-heading" className="space-y-3">
          <div className="flex items-center justify-between gap-4">
            <h2 id="results-section-heading" className="text-lg font-bold text-black">
              Documenti Elaborati{' '}
              <span className="tabular-nums text-sm font-normal text-neutral-700">
                ({results.length})
              </span>
            </h2>
            {results.length > 0 && (
              <button
                type="button"
                onClick={() => {
                  setResults([]);
                  appendLog('INFO', 'ELENCO PULITO', 'Elenco dei documenti elaborati azzerato.');
                }}
                className="text-xs font-medium text-neutral-700 hover:text-black underline"
              >
                Svuota elenco
              </button>
            )}
          </div>

          <FileResultsList
            results={results}
            onDownloadExtracted={handleDownloadSingleExtracted}
            onGeneratePdfReport={handleGeneratePdfReport}
          />
        </section>

        {/* On-page Execution Log */}
        <ExecutionLog
          logs={logs}
          onExportLog={handleExportLogTxt}
          onClearLog={() => setLogs([])}
          onOpenDestinationFolder={(entry) =>
            handleOpenDestinationFolder({
              directoryPath: entry.directoryPath,
              directoryHandle: entry.directoryHandle,
              destinationLabel: entry.destinationLabel,
            })
          }
        />
      </main>

      {/* Footer: Left GitHub logo+text, Center version+date, Right Made by ancucchi (all italic dark green) */}
      <footer className="w-full max-w-5xl mx-auto px-6 pb-6 pt-2 flex flex-wrap items-center justify-between gap-3 text-sm italic text-[#14532D]">
        <a
          href={GITHUB_REPO_URL}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 text-[#14532D] hover:underline"
        >
          <svg
            viewBox="0 0 24 24"
            width="16"
            height="16"
            fill="currentColor"
            aria-hidden="true"
            className="shrink-0"
          >
            <path d="M12 0C5.37 0 0 5.37 0 12c0 5.31 3.435 9.795 8.205 11.385.6.105.825-.255.825-.57 0-.285-.015-1.23-.015-2.235-3.015.555-3.795-.735-4.035-1.41-.135-.345-.72-1.41-1.23-1.695-.42-.225-1.02-.78-.015-.795.945-.015 1.62.87 1.845 1.23 1.08 1.815 2.805 1.305 3.495.99.105-.78.42-1.305.765-1.605-2.67-.3-5.46-1.335-5.46-5.925 0-1.305.465-2.385 1.23-3.225-.12-.3-.54-1.53.12-3.18 0 0 1.005-.315 3.3 1.23.96-.27 1.98-.405 3-.405s2.04.135 3 .405c2.295-1.56 3.3-1.23 3.3-1.23.66 1.65.24 2.88.12 3.18.765.84 1.23 1.905 1.23 3.225 0 4.605-2.805 5.625-5.475 5.925.435.375.81 1.095.81 2.22 0 1.605-.015 2.895-.015 3.3 0 .315.225.69.825.57A12.02 12.02 0 0 0 24 12c0-6.63-5.37-12-12-12z" />
          </svg>
          <span>GitHub</span>
        </a>

        <p className="text-center">
          Versione n. {APP_VERSION} - Generata in data {APP_BUILD_DATE}
        </p>

        <p className="text-right">Made by ancucchi</p>
      </footer>

      {/* Temporary folder allocation modal for compressed archives */}
      {pendingArchiveQueue.length > 0 && (
        <TempFolderModal
          zipFile={pendingArchiveQueue[0].file}
          onConfirm={handleConfirmTempAllocation}
          onCancel={() => {
            const label =
              pendingArchiveQueue.length === 1
                ? pendingArchiveQueue[0].file.name
                : `${pendingArchiveQueue.length} archivi`;
            appendLog(
              'WARNING',
              'ALLOCAZIONE ANNULLATA',
              "Decompressione archivio annullata dall'utente.",
              label
            );
            setPendingArchiveQueue([]);
          }}
        />
      )}

      {/* Folder preview modal for saved directory handles */}
      {folderPreview && (
        <FolderPreviewModal
          folderName={folderPreview.folderName}
          items={folderPreview.items}
          onClose={() => setFolderPreview(null)}
        />
      )}
    </div>
  );
}
