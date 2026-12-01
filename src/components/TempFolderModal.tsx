import React, { useState } from 'react';
import { FolderOpen, HardDrive, ShieldCheck, X } from 'lucide-react';
import { TempAllocationChoice } from '../types/signature';
import { formatBytes } from '../utils/security';

interface TempFolderModalProps {
  zipFile: File;
  onConfirm: (choice: TempAllocationChoice) => void;
  onCancel: () => void;
}

export const TempFolderModal: React.FC<TempFolderModalProps> = ({
  zipFile,
  onConfirm,
  onCancel,
}) => {
  const defaultFolderName = `sfirmalo_tmp_${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}`;
  const [folderName, setFolderName] = useState(defaultFolderName);
  const [mode, setMode] = useState<'isolated_workspace' | 'device_directory'>('isolated_workspace');
  const [pickedHandle, setPickedHandle] = useState<FileSystemDirectoryHandle | null>(null);
  const [pickerError, setPickerError] = useState<string | null>(null);

  const supportsDirectoryPicker =
    typeof window !== 'undefined' && 'showDirectoryPicker' in window;

  const handlePickDeviceFolder = async () => {
    setPickerError(null);
    if (!supportsDirectoryPicker) {
      setPickerError(
        'Il browser o il contesto corrente non supporta la selezione diretta di cartelle su disco. Utilizza la cartella temporanea isolata.'
      );
      return;
    }

    try {
      const pickerFn = (
        window as unknown as {
          showDirectoryPicker: (opts?: { mode?: 'read' | 'readwrite' }) => Promise<FileSystemDirectoryHandle>;
        }
      ).showDirectoryPicker;
      const handle = await pickerFn({ mode: 'readwrite' });
      setPickedHandle(handle);
      setMode('device_directory');
    } catch (err: any) {
      if (err?.name === 'AbortError') {
        return;
      }
      setPickerError(
        'Accesso alla cartella locale non consentito in questo contesto (es. anteprima sandbox). Verrà usata la cartella temporanea isolata.'
      );
      setMode('isolated_workspace');
      setPickedHandle(null);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = folderName.trim() || defaultFolderName;
    onConfirm({
      mode: mode === 'device_directory' && pickedHandle ? 'device_directory' : 'isolated_workspace',
      folderName: trimmed,
      directoryHandle: mode === 'device_directory' && pickedHandle ? pickedHandle : undefined,
    });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="temp-folder-modal-title"
    >
      <div className="w-full max-w-lg bg-white text-black border border-neutral-300 shadow-lg p-6">
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-neutral-200">
          <div>
            <h2 id="temp-folder-modal-title" className="text-lg font-bold text-[#14532D]">
              Allocazione Cartella Temporanea
            </h2>
            <p className="text-sm text-neutral-700 mt-1">
              Archivio selezionato: <span className="font-bold text-black">{zipFile.name}</span>{' '}
              <span className="tabular-nums text-neutral-600">({formatBytes(zipFile.size)})</span>
            </p>
          </div>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Chiudi finestra allocazione cartella temporanea"
            className="p-1.5 text-neutral-600 hover:text-black border border-transparent hover:border-neutral-300"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="mt-4 space-y-4">
          <p className="text-sm text-black leading-relaxed">
            Per decomprimere ricorsivamente in sicurezza l&apos;archivio ed elaborare i file P7M, TSD e gli eventuali archivi annidati,
            indica la cartella temporanea da allocare per l&apos;operazione.
          </p>

          <div>
            <label htmlFor="temp-folder-name" className="block text-sm font-bold text-black mb-1">
              Nome cartella temporanea
            </label>
            <input
              id="temp-folder-name"
              type="text"
              value={folderName}
              onChange={(e) => setFolderName(e.target.value)}
              required
              className="w-full px-3 py-2 text-sm text-black bg-white border border-neutral-400 focus:outline-none focus:border-[#14532D]"
            />
          </div>

          <fieldset className="space-y-2.5">
            <legend className="text-sm font-bold text-black mb-1">Modalità di allocazione</legend>

            <label className="flex items-start gap-3 p-3 border border-neutral-300 cursor-pointer hover:bg-neutral-50">
              <input
                type="radio"
                name="alloc-mode"
                value="isolated_workspace"
                checked={mode === 'isolated_workspace'}
                onChange={() => setMode('isolated_workspace')}
                className="mt-1 accent-[#14532D]"
              />
              <div className="text-sm">
                <div className="font-bold text-black flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-[#14532D]" />
                  Area temporanea isolata in memoria (Consigliata)
                </div>
                <p className="text-neutral-700 mt-0.5">
                  Decomprime i file in un&apos;area protetta con controllo anti path-traversal e limiti di sicurezza.
                </p>
              </div>
            </label>

            <div className="p-3 border border-neutral-300 space-y-2">
              <label className="flex items-start gap-3 cursor-pointer">
                <input
                  type="radio"
                  name="alloc-mode"
                  value="device_directory"
                  checked={mode === 'device_directory'}
                  onChange={() => setMode('device_directory')}
                  disabled={!supportsDirectoryPicker}
                  className="mt-1 accent-[#14532D]"
                />
                <div className="text-sm">
                  <div className="font-bold text-black flex items-center gap-1.5">
                    <HardDrive className="w-4 h-4 text-[#14532D]" />
                    Cartella locale sul dispositivo
                  </div>
                  <p className="text-neutral-700 mt-0.5">
                    Alloca una sottocartella temporanea reale in una directory selezionata sul tuo computer.
                  </p>
                </div>
              </label>

              <div className="pl-6 flex flex-wrap items-center gap-3">
                <button
                  type="button"
                  onClick={handlePickDeviceFolder}
                  disabled={!supportsDirectoryPicker}
                  className="inline-flex items-center gap-2 px-3 py-1.5 text-sm font-medium border border-neutral-400 bg-white text-black hover:bg-neutral-100 disabled:opacity-50"
                >
                  <FolderOpen className="w-4 h-4" />
                  Scegli cartella sul dispositivo
                </button>
                {pickedHandle && (
                  <span className="text-xs text-[#14532D] font-bold">
                    Selezionata: {pickedHandle.name}
                  </span>
                )}
              </div>

              {pickerError && (
                <p className="pl-6 text-xs text-amber-800">{pickerError}</p>
              )}
            </div>
          </fieldset>

          <div className="flex items-center justify-end gap-3 pt-4 border-t border-neutral-200">
            <button
              type="button"
              onClick={onCancel}
              className="px-4 py-2 text-sm font-medium border border-neutral-400 bg-white text-black hover:bg-neutral-100 whitespace-nowrap"
            >
              Annulla
            </button>
            <button
              type="submit"
              className="px-4 py-2 text-sm font-bold bg-[#14532D] text-white hover:bg-[#0f3f22] whitespace-nowrap"
            >
              Alloca ed Estrai Archivio
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
