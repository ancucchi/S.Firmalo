import React from 'react';
import { Download, FolderOpen, Trash2 } from 'lucide-react';
import { LogEntry } from '../types/signature';
import { formatItalianDateTime } from '../utils/security';

interface ExecutionLogProps {
  logs: LogEntry[];
  onExportLog: () => void;
  onClearLog: () => void;
  onOpenDestinationFolder: (entry: LogEntry) => void;
}

function getLevelStyle(level: LogEntry['level']): string {
  switch (level) {
    case 'SUCCESS':
      return 'text-[#14532D] font-bold';
    case 'WARNING':
      return 'text-amber-800 font-bold';
    case 'ERROR':
      return 'text-red-700 font-bold';
    default:
      return 'text-black font-bold';
  }
}

export const ExecutionLog: React.FC<ExecutionLogProps> = ({
  logs,
  onExportLog,
  onClearLog,
  onOpenDestinationFolder,
}) => {
  return (
    <section aria-labelledby="execution-log-heading" className="border border-neutral-300 bg-white">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-neutral-300 bg-neutral-50">
        <div>
          <h2 id="execution-log-heading" className="text-base font-bold text-black">
            Log delle Operazioni
          </h2>
          <p className="text-xs text-neutral-700">
            Registro cronologico delle elaborazioni, decompressioni ricorsive, download con cartella di destinazione ed eventuali errori.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onExportLog}
            disabled={logs.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold border border-black bg-white text-black hover:bg-neutral-100 disabled:opacity-40 whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Esporta Log (.txt)</span>
          </button>
          <button
            type="button"
            onClick={onClearLog}
            disabled={logs.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-neutral-400 bg-white text-black hover:bg-neutral-100 disabled:opacity-40 whitespace-nowrap"
          >
            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Pulisci Log</span>
          </button>
        </div>
      </div>

      <div
        className="max-h-72 overflow-y-auto divide-y divide-neutral-200 text-xs"
        data-testid="execution-log-list"
      >
        {logs.length === 0 ? (
          <div className="p-4 text-neutral-600">Nessuna operazione registrata finora.</div>
        ) : (
          logs.map((entry) => (
            <div
              key={entry.id}
              className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
            >
              <div className="flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-3 min-w-0">
                <span className="tabular-nums text-neutral-600 shrink-0">
                  {formatItalianDateTime(entry.timestamp)}
                </span>
                <span className={`shrink-0 w-16 ${getLevelStyle(entry.level)}`}>
                  [{entry.level}]
                </span>
                <span className="font-bold text-black shrink-0">{entry.operation}</span>
                {entry.fileName && (
                  <span className="text-neutral-700 shrink-0">({entry.fileName})</span>
                )}
                <span className="text-black break-words">
                  {entry.message}
                  {entry.destinationLabel && (
                    <span className="text-[#14532D] font-medium">
                      {' '}
                      · Destinazione: {entry.destinationLabel}
                    </span>
                  )}
                </span>
              </div>

              {entry.isDownload && (
                <button
                  type="button"
                  onClick={() => onOpenDestinationFolder(entry)}
                  title="Apri cartella di destinazione"
                  aria-label={`Apri cartella di destinazione per ${entry.savedFileName || entry.operation}`}
                  data-testid={`open-folder-${entry.id}`}
                  className="inline-flex items-center justify-center p-1.5 border border-neutral-400 bg-white text-[#14532D] hover:bg-neutral-100 shrink-0 self-start sm:self-center"
                >
                  <FolderOpen className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          ))
        )}
      </div>
    </section>
  );
};
