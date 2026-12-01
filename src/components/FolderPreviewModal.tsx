import React from 'react';
import { FileText, Folder, FolderOpen, X } from 'lucide-react';
import { OpenedFolderPreviewItem } from '../utils/saveExport';

interface FolderPreviewModalProps {
  folderName: string;
  items: OpenedFolderPreviewItem[];
  onClose: () => void;
}

export const FolderPreviewModal: React.FC<FolderPreviewModalProps> = ({
  folderName,
  items,
  onClose,
}) => {
  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="folder-preview-title"
    >
      <div className="w-full max-w-md bg-white text-black border border-neutral-300 shadow-lg p-5">
        <div className="flex items-start justify-between gap-4 pb-3 border-b border-neutral-200">
          <div className="flex items-center gap-2">
            <FolderOpen className="w-5 h-5 text-[#14532D]" aria-hidden="true" />
            <div>
              <h2 id="folder-preview-title" className="text-base font-bold text-[#14532D]">
                Cartella di destinazione
              </h2>
              <p className="text-xs text-neutral-700 break-all">{folderName}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Chiudi anteprima cartella"
            className="p-1 text-neutral-600 hover:text-black border border-transparent hover:border-neutral-300"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="mt-3 max-h-64 overflow-y-auto border border-neutral-200 divide-y divide-neutral-200 text-xs">
          {items.length === 0 ? (
            <div className="p-3 text-neutral-600">La cartella selezionata è vuota.</div>
          ) : (
            items.map((item, idx) => (
              <div key={`${item.name}-${idx}`} className="px-3 py-2 flex items-center gap-2">
                {item.kind === 'directory' ? (
                  <Folder className="w-3.5 h-3.5 text-[#14532D] shrink-0" aria-hidden="true" />
                ) : (
                  <FileText className="w-3.5 h-3.5 text-neutral-700 shrink-0" aria-hidden="true" />
                )}
                <span className="break-all text-black">{item.name}</span>
              </div>
            ))
          )}
        </div>

        <div className="mt-4 flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-1.5 text-xs font-bold bg-[#14532D] text-white hover:bg-[#0f3f22]"
          >
            Chiudi
          </button>
        </div>
      </div>
    </div>
  );
};
