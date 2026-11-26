import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  Download,
  FileText,
  FolderDown,
  FolderInput,
  Upload,
  X,
} from 'lucide-react';
import { ExecutionLog } from './components/ExecutionLog';
import { FileResultsList } from './components/FileResultsList';
import { TempFolderModal } from './components/TempFolderModal';
import {
  LogEntry,
  LogLevel,
  ProcessedFileResult,
  TempAllocationChoice,
} from './types/signature';
import { processSignedFile } from './utils/cryptoVerify';
import { generateSignatureReportPdfBytes } from './utils/pdfReport';
import {
  buildReportFileName,
  createUniquePathAllocator,
  formatItalianDateTime,
  isSupportedArchive,
  isSupportedSignedFile,
  sanitizeFileName,
  sanitizeRelativePath,
} from './utils/security';
import {
  buildProcessedFolderZip,
  decompressZipWithAllocation,
  exportProcessedFolderToDevice,
} from './utils/zipHandler';

function triggerBlobDownload(blob: Blob, fileName: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = sanitizeFileName(fileName);
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 1500);
}

interface QueuedInputFile {
  file: File;
  relativePath: string;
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

export default function App() {
  const [results, setResults] = useState<ProcessedFileResult[]>([]);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [warningsBanner, setWarningsBanner] = useState<string[]>([]);
  const [isProcessing, setIsProcessing] = useState(false);
  const [pendingZipFile, setPendingZipFile] = useState<File | null>(null);
  const [includeReportsInFolder, setIncludeReportsInFolder] = useState(true);
  const [isDragging, setIsDragging] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const zipInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  const appendLog = (
    level: LogLevel,
    operation: string,
    message: string,
    fileName?: string
  ) => {
    setLogs((prev) => [
      {
        id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        timestamp: new Date().toISOString(),
        level,
        operation,
        message,
        fileName,
      },
      ...prev,
    ]);
  };

  const addWarningNotice = (msg: string) => {
    setWarningsBanner((prev) => (prev.includes(msg) ? prev : [...prev, msg]));
  };

  const processSignedBatch = async (
    items: Array<{ fileName: string; relativePath: string; bytes: Uint8Array }>
  ) => {
    if (items.length === 0) return;

    const batchResults: ProcessedFileResult[] = [];
    for (const item of items) {
      appendLog('INFO', 'ELABORAZIONE', 'Avvio estrazione e verifica crittografica.', item.relativePath);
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
          `Documento estratto (${res.extractedPayload?.fileName}), ma verifica firme non superata.`,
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
  };

  const handleDirectFilesSelected = async (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    setIsProcessing(true);
    try {
      const files = Array.from(fileList);
      const signedQueue: Array<{ fileName: string; relativePath: string; bytes: Uint8Array }> = [];
      let foundZip: File | null = null;

      for (const f of files) {
        if (isSupportedSignedFile(f.name)) {
          const buf = new Uint8Array(await f.arrayBuffer());
          signedQueue.push({
            fileName: f.name,
            relativePath: sanitizeRelativePath(f.name) || sanitizeFileName(f.name),
            bytes: buf,
          });
        } else if (isSupportedArchive(f.name) && !foundZip) {
          foundZip = f;
        } else {
          const msg = `Formato non supportato per "${f.name}" (attesi .p7m, .tsd o .zip).`;
          appendLog('WARNING', 'FILE IGNORATO', msg, f.name);
          addWarningNotice(msg);
        }
      }

      if (signedQueue.length > 0) {
        await processSignedBatch(signedQueue);
      }

      if (foundZip) {
        setPendingZipFile(foundZip);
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

  const handleZipFileInput = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const file = fileList[0];
    if (!isSupportedArchive(file.name)) {
      const msg = `Il file "${file.name}" non è un archivio .zip valido.`;
      appendLog('ERROR', 'CARICAMENTO ZIP', msg, file.name);
      addWarningNotice(msg);
      return;
    }
    setPendingZipFile(file);
    if (zipInputRef.current) zipInputRef.current.value = '';
  };

  const handleConfirmTempAllocation = async (choice: TempAllocationChoice) => {
    const zipFile = pendingZipFile;
    setPendingZipFile(null);
    if (!zipFile) return;

    setIsProcessing(true);
    appendLog(
      'INFO',
      'ALLOCAZIONE TEMP',
      `Allocazione cartella temporanea "${choice.folderName}" (${
        choice.mode === 'device_directory' ? 'su dispositivo' : 'area isolata in memoria'
      }).`,
      zipFile.name
    );

    try {
      const zipBytes = new Uint8Array(await zipFile.arrayBuffer());
      const decomp = await decompressZipWithAllocation(zipBytes, choice);

      appendLog(
        'INFO',
        'DECOMPRESSIONE ZIP',
        `Decompressione completata in "${decomp.tempLocationLabel}": ${decomp.signedEntries.length} file P7M/TSD trovati, ${decomp.skippedFiles.length} altri file ignorati.`,
        zipFile.name
      );

      for (const w of decomp.warnings) {
        appendLog('WARNING', 'SICUREZZA ZIP', w, zipFile.name);
        addWarningNotice(w);
      }

      if (decomp.signedEntries.length === 0) {
        const msg = `Nessun file .p7m o .tsd trovato nell'archivio "${zipFile.name}".`;
        appendLog('WARNING', 'DECOMPRESSIONE ZIP', msg, zipFile.name);
        addWarningNotice(msg);
      } else {
        await processSignedBatch(decomp.signedEntries);
      }

      await decomp.cleanup();
      appendLog(
        'INFO',
        'PULIZIA TEMP',
        `Cartella temporanea "${decomp.tempLocationLabel}" rilasciata al termine dell'elaborazione.`,
        zipFile.name
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore durante la decompressione ZIP.';
      appendLog('ERROR', 'ERRORE ZIP', msg, zipFile.name);
      addWarningNotice(`Archivio "${zipFile.name}": ${msg}`);
    } finally {
      setIsProcessing(false);
    }
  };

  const processQueuedFolderFiles = async (queued: QueuedInputFile[], sourceLabel: string) => {
    setIsProcessing(true);
    try {
      const signedItems: Array<{ fileName: string; relativePath: string; bytes: Uint8Array }> = [];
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
        } else {
          skippedCount++;
        }
      }

      appendLog(
        'INFO',
        'CARICAMENTO CARTELLA',
        `Scansione "${sourceLabel}": ${signedItems.length} file P7M/TSD rilevati, ${skippedCount} file di altro formato ignorati.`
      );

      if (signedItems.length === 0) {
        const msg = `Nessun file .p7m o .tsd trovato nella cartella "${sourceLabel}".`;
        appendLog('WARNING', 'CARTELLA VUOTA', msg);
        addWarningNotice(msg);
      } else {
        await processSignedBatch(signedItems);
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

  const handleDownloadSingleExtracted = (result: ProcessedFileResult) => {
    if (!result.extractedPayload) return;
    const copy = new Uint8Array(result.extractedPayload.bytes.byteLength);
    copy.set(result.extractedPayload.bytes);
    const blob = new Blob([copy.buffer], { type: 'application/octet-stream' });
    triggerBlobDownload(blob, result.extractedPayload.fileName);
    appendLog(
      'SUCCESS',
      'DOWNLOAD FILE',
      `Scaricato documento estratto "${result.extractedPayload.fileName}".`,
      result.originalFileName
    );
  };

  const handleGeneratePdfReport = (result: ProcessedFileResult) => {
    try {
      const pdfBytes = generateSignatureReportPdfBytes(result);
      const reportName = buildReportFileName(result.originalFileName);
      const copy = new Uint8Array(pdfBytes.byteLength);
      copy.set(pdfBytes);
      const blob = new Blob([copy.buffer], { type: 'application/pdf' });
      triggerBlobDownload(blob, reportName);
      appendLog(
        'SUCCESS',
        'REPORT PDF',
        `Generato e scaricato report "${reportName}".`,
        result.originalFileName
      );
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
      handleDownloadSingleExtracted(extractable[0]);
      return;
    }

    try {
      const zipBlob = await buildProcessedFolderZip(
        extractable,
        false,
        generateSignatureReportPdfBytes
      );
      triggerBlobDownload(zipBlob, 'S.Firmalo_file_estratti.zip');
      appendLog(
        'SUCCESS',
        'DOWNLOAD MULTIPLO',
        `Scaricati ${extractable.length} documenti estratti in "S.Firmalo_file_estratti.zip".`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore durante la creazione dell\'archivio.';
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
      const archiveName = 'S.Firmalo_cartella_elaborata.zip';
      triggerBlobDownload(zipBlob, archiveName);
      appendLog(
        'SUCCESS',
        'DOWNLOAD CARTELLA',
        `Scaricata cartella elaborata (${results.length} elementi${
          includeReportsInFolder ? ' + report PDF' : ''
        }) con struttura sottocartelle preservata.`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore creazione cartella ZIP.';
      appendLog('ERROR', 'DOWNLOAD CARTELLA', msg);
      addWarningNotice(msg);
    }
  };

  const handleSaveProcessedFolderToDevice = async () => {
    if (results.length === 0) return;
    if (!('showDirectoryPicker' in window)) {
      addWarningNotice(
        'Il selettore cartella locale non è supportato da questo browser. Usa "Scarica Cartella Elaborata (ZIP)".'
      );
      return;
    }
    try {
      const pickerFn = (
        window as unknown as {
          showDirectoryPicker: (opts?: { mode?: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandle>;
        }
      ).showDirectoryPicker;
      const rootHandle = await pickerFn({ mode: 'readwrite' });
      const targetDir = await rootHandle.getDirectoryHandle(
        `S_Firmalo_output_${new Date().toISOString().slice(0, 10)}`,
        { create: true }
      );
      const { writtenCount } = await exportProcessedFolderToDevice(
        targetDir,
        results,
        includeReportsInFolder,
        generateSignatureReportPdfBytes
      );
      appendLog(
        'SUCCESS',
        'SALVATAGGIO CARTELLA',
        `Salvati ${writtenCount} file (con sottocartelle) nella cartella "${rootHandle.name}".`
      );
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
      handleGeneratePdfReport(results[0]);
      return;
    }
    try {
      const zipBlob = await buildProcessedFolderZip(
        results.map((r) => ({ ...r, extractedPayload: undefined })),
        true,
        generateSignatureReportPdfBytes
      );
      triggerBlobDownload(zipBlob, 'S.Firmalo_report_pdf.zip');
      appendLog(
        'SUCCESS',
        'REPORT PDF MULTIPLI',
        `Generati e scaricati ${results.length} report PDF in "S.Firmalo_report_pdf.zip".`
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Errore generazione report PDF multipli.';
      appendLog('ERROR', 'REPORT PDF MULTIPLI', msg);
      addWarningNotice(msg);
    }
  };

  const handleExportLogTxt = () => {
    const lines = logs
      .slice()
      .reverse()
      .map(
        (l) =>
          `[${formatItalianDateTime(l.timestamp)}] [${l.level}] ${l.operation}${
            l.fileName ? ` (${l.fileName})` : ''
          }: ${l.message}`
      );
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    triggerBlobDownload(blob, 'S.Firmalo_log_operazioni.txt');
  };

  const extractableCount = results.filter((r) => Boolean(r.extractedPayload)).length;
  const supportsDirectoryPicker =
    typeof window !== 'undefined' && 'showDirectoryPicker' in window;

  return (
    <div className="min-h-screen flex flex-col bg-white text-black font-[Arial,Helvetica,sans-serif]">
      <main className="flex-1 w-full max-w-5xl mx-auto px-6 pt-6 pb-4 space-y-5">
        {/* Top Center Title & Explanatory Paragraph (<= 100 words) */}
        <header className="text-center space-y-2.5">
          <h1 className="text-4xl font-bold tracking-tight text-[#14532D]">
            S.Firmalo
          </h1>
          <p className="max-w-3xl mx-auto text-[15px] leading-relaxed text-black [text-wrap:balance]">
            S.Firmalo estrae i documenti contenuti nei file firmati digitalmente (.p7m) e marcati
            temporalmente (.tsd), verificandone automaticamente l&apos;integrità e la validità
            delle firme crittografiche direttamente nel browser. Puoi caricare singoli file, archivi
            ZIP decompressi in una cartella temporanea dedicata o intere cartelle con sottocartelle.
            Per ogni documento elaborato puoi scaricare il file originale estratto, l&apos;intera
            cartella risultante e un report dettagliato in PDF. Tutte le operazioni e gli eventuali
            avvisi vengono registrati in sicurezza nel log di sistema.
          </p>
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
            ref={zipInputRef}
            type="file"
            accept=".zip,.ZIP"
            onChange={(e) => handleZipFileInput(e.target.files)}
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
              onClick={() => zipInputRef.current?.click()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-bold border border-[#14532D] bg-white text-[#14532D] hover:bg-neutral-50 disabled:opacity-50 whitespace-nowrap"
            >
              <Archive className="w-4 h-4" aria-hidden="true" />
              <span>Carica Archivio ZIP</span>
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
            Puoi anche trascinare qui file .p7m, .tsd, archivi .zip o intere cartelle.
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

              {supportsDirectoryPicker && (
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

            <label className="inline-flex items-center gap-2 text-xs text-black cursor-pointer">
              <input
                type="checkbox"
                checked={includeReportsInFolder}
                onChange={(e) => setIncludeReportsInFolder(e.target.checked)}
                className="accent-[#14532D]"
              />
              <span>Includi report PDF nella cartella elaborata</span>
            </label>
          </div>
        </section>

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
        />
      </main>

      {/* Bottom-right "made by Ancucchi" in italic dark green */}
      <footer className="w-full max-w-5xl mx-auto px-6 pb-6 pt-2 flex justify-end">
        <p className="text-sm italic text-[#14532D]">made by Ancucchi</p>
      </footer>

      {/* Temporary folder allocation modal for ZIP archives */}
      {pendingZipFile && (
        <TempFolderModal
          zipFile={pendingZipFile}
          onConfirm={handleConfirmTempAllocation}
          onCancel={() => {
            appendLog(
              'WARNING',
              'ALLOCAZIONE ANNULLATA',
              'Decompressione archivio ZIP annullata dall\'utente.',
              pendingZipFile.name
            );
            setPendingZipFile(null);
          }}
        />
      )}
    </div>
  );
}
