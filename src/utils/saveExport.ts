import { sanitizeFileName } from './security';

export interface SaveExportParams {
  blob: Blob;
  suggestedName: string;
  mimeType: string;
  extension: string;
  description: string;
  askSaveLocation: boolean;
}

export interface SaveExportOutcome {
  cancelled: boolean;
  savedFileName: string;
  destinationLabel: string;
  directoryPath?: string;
  usedSaveDialog?: boolean;
}

export interface OpenedFolderPreviewItem {
  name: string;
  kind: 'file' | 'directory';
}

export type OpenFolderResult =
  | { status: 'opened_native'; path: string }
  | { status: 'preview_handle'; folderName: string; items: OpenedFolderPreviewItem[] }
  | { status: 'browser_restricted'; message: string };

interface TauriInternalsLike {
  invoke?: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
}

export function isTauriRuntime(): boolean {
  if (typeof window === 'undefined') return false;
  const w = window as unknown as { __TAURI_INTERNALS__?: unknown; __TAURI__?: unknown };
  return Boolean(w.__TAURI_INTERNALS__ || w.__TAURI__);
}

export function supportsSaveFilePickerApi(): boolean {
  return typeof window !== 'undefined' && 'showSaveFilePicker' in window;
}

export function supportsDirectoryPickerApi(): boolean {
  return typeof window !== 'undefined' && 'showDirectoryPicker' in window;
}

export function triggerBlobDownload(blob: Blob, fileName: string): string {
  const safeName = sanitizeFileName(fileName);
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = safeName;
  a.style.display = 'none';
  document.body.appendChild(a);
  a.click();
  setTimeout(() => {
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }, 1500);
  return safeName;
}

function getParentDirectoryPath(fullPath: string): string {
  const idx = Math.max(fullPath.lastIndexOf('\\'), fullPath.lastIndexOf('/'));
  return idx > 0 ? fullPath.slice(0, idx) : fullPath;
}

function getBaseFileName(fullPath: string): string {
  const idx = Math.max(fullPath.lastIndexOf('\\'), fullPath.lastIndexOf('/'));
  return idx >= 0 ? fullPath.slice(idx + 1) : fullPath;
}

async function tryTauriNativeSave(
  params: SaveExportParams,
  safeName: string
): Promise<SaveExportOutcome | null> {
  const tauri = (window as unknown as { __TAURI_INTERNALS__?: TauriInternalsLike })
    .__TAURI_INTERNALS__;
  if (!tauri?.invoke) return null;

  try {
    const extClean = params.extension.replace(/^\./, '').toLowerCase();
    const chosenPath = await tauri.invoke('plugin:dialog|save', {
      options: {
        defaultPath: safeName,
        filters: extClean
          ? [{ name: params.description, extensions: [extClean] }]
          : undefined,
      },
    });

    if (!chosenPath || typeof chosenPath !== 'string') {
      return {
        cancelled: true,
        savedFileName: safeName,
        destinationLabel: '',
      };
    }

    const bytes = new Uint8Array(await params.blob.arrayBuffer());
    await tauri.invoke('plugin:fs|write_file', {
      path: chosenPath,
      contents: Array.from(bytes),
    });

    const dirPath = getParentDirectoryPath(chosenPath);
    return {
      cancelled: false,
      savedFileName: getBaseFileName(chosenPath),
      destinationLabel: dirPath,
      directoryPath: dirPath,
      usedSaveDialog: true,
    };
  } catch {
    // Fallback if @tauri-apps/plugin-dialog or plugin-fs is not bundled in the Tauri binary yet
    return null;
  }
}

export async function saveFileWithPreference(
  params: SaveExportParams
): Promise<SaveExportOutcome> {
  const safeName = sanitizeFileName(params.suggestedName);

  if (params.askSaveLocation) {
    if (isTauriRuntime()) {
      const tauriRes = await tryTauriNativeSave(params, safeName);
      if (tauriRes) return tauriRes;
    }

    if (supportsSaveFilePickerApi()) {
      try {
        const pickerFn = (
          window as unknown as {
            showSaveFilePicker: (opts?: Record<string, unknown>) => Promise<FileSystemFileHandle>;
          }
        ).showSaveFilePicker;

        const extDot = params.extension.startsWith('.')
          ? params.extension
          : params.extension
          ? `.${params.extension}`
          : '';

        const handle = await pickerFn({
          suggestedName: safeName,
          types: extDot
            ? [
                {
                  description: params.description,
                  accept: { [params.mimeType]: [extDot] },
                },
              ]
            : undefined,
        });

        const writable = await handle.createWritable();
        try {
          await writable.write(params.blob);
        } finally {
          await writable.close();
        }

        return {
          cancelled: false,
          savedFileName: handle.name || safeName,
          destinationLabel: 'Cartella scelta con "Salva con nome"',
          usedSaveDialog: true,
        };
      } catch (err: any) {
        if (err?.name === 'AbortError') {
          return {
            cancelled: true,
            savedFileName: safeName,
            destinationLabel: '',
          };
        }
        // Fallback to standard download if picker fails in iframe/HTTP context
      }
    }
  }

  triggerBlobDownload(params.blob, safeName);
  return {
    cancelled: false,
    savedFileName: safeName,
    destinationLabel: isTauriRuntime()
      ? 'Cartella Download di Windows (WebView2)'
      : 'Cartella Download predefinita del browser',
    usedSaveDialog: false,
  };
}

export async function openDestinationFolder(opts: {
  directoryPath?: string;
  directoryHandle?: FileSystemDirectoryHandle;
  destinationLabel?: string;
}): Promise<OpenFolderResult> {
  if (isTauriRuntime() && opts.directoryPath) {
    const tauri = (window as unknown as { __TAURI_INTERNALS__?: TauriInternalsLike })
      .__TAURI_INTERNALS__;
    if (tauri?.invoke) {
      try {
        await tauri.invoke('plugin:opener|open_path', { path: opts.directoryPath });
        return { status: 'opened_native', path: opts.directoryPath };
      } catch {
        try {
          await tauri.invoke('plugin:shell|open', { path: opts.directoryPath });
          return { status: 'opened_native', path: opts.directoryPath };
        } catch {
          // fall through to info message
        }
      }
    }
  }

  if (opts.directoryHandle) {
    try {
      const items: OpenedFolderPreviewItem[] = [];
      const entriesIter = (
        opts.directoryHandle as FileSystemDirectoryHandle & {
          values: () => AsyncIterableIterator<FileSystemHandle>;
        }
      ).values();
      for await (const entry of entriesIter) {
        items.push({ name: entry.name, kind: entry.kind });
      }
      items.sort((a, b) => {
        if (a.kind !== b.kind) return a.kind === 'directory' ? -1 : 1;
        return a.name.localeCompare(b.name, 'it');
      });
      return {
        status: 'preview_handle',
        folderName: opts.directoryHandle.name,
        items,
      };
    } catch {
      // Handle permission revoked or unsupported iterator
    }
  }

  const dest = opts.destinationLabel || 'Cartella Download del browser';
  return {
    status: 'browser_restricted',
    message: `Destinazione registrata: "${dest}". Per motivi di sicurezza, il browser web non consente di aprire automaticamente Esplora File di Windows (premi Ctrl+J per aprire i Download del browser). Nella build desktop Tauri con i plugin @tauri-apps/plugin-opener, @tauri-apps/plugin-dialog e @tauri-apps/plugin-fs la cartella viene aperta direttamente in Esplora File.`,
  };
}
