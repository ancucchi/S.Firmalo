import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  FileText,
  XCircle,
} from 'lucide-react';
import { ProcessedFileResult } from '../types/signature';
import { formatBytes, formatItalianDateTime } from '../utils/security';

interface FileResultsListProps {
  results: ProcessedFileResult[];
  onDownloadExtracted: (result: ProcessedFileResult) => void;
  onGeneratePdfReport: (result: ProcessedFileResult) => void;
}

function StatusCell({ result }: { result: ProcessedFileResult }) {
  if (result.status === 'VALID') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-bold text-[#14532D]">
        <CheckCircle2 className="w-4 h-4 shrink-0" aria-hidden="true" />
        <span>Valida</span>
      </span>
    );
  }
  if (result.status === 'PARTIAL') {
    return (
      <span className="inline-flex items-center gap-1.5 text-sm font-bold text-amber-800">
        <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
        <span>Parzialmente valida</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-sm font-bold text-red-700">
      <XCircle className="w-4 h-4 shrink-0" aria-hidden="true" />
      <span>{result.status === 'ERROR' ? 'Errore' : 'Non valida'}</span>
    </span>
  );
}

export const FileResultsList: React.FC<FileResultsListProps> = ({
  results,
  onDownloadExtracted,
  onGeneratePdfReport,
}) => {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  if (results.length === 0) {
    return (
      <div
        className="border border-neutral-300 bg-white p-5 text-center"
        data-testid="empty-results-state"
      >
        <p className="text-base font-bold text-black">Nessun file elaborato</p>
        <p className="text-sm text-neutral-700 mt-1">
          Carica uno o più file <span className="font-bold">.p7m</span> /{' '}
          <span className="font-bold">.tsd</span>, un archivio compresso (
          <span className="font-bold">.zip</span>, <span className="font-bold">.7z</span>,{' '}
          <span className="font-bold">.rar</span>, <span className="font-bold">.tar</span>,{' '}
          <span className="font-bold">.gz</span>) oppure un&apos;intera cartella per iniziare la
          verifica automatica.
        </p>
      </div>
    );
  }

  return (
    <div className="border border-neutral-300 bg-white overflow-x-auto" data-testid="results-table-container">
      <table className="w-full text-left border-collapse">
        <thead>
          <tr className="border-b border-neutral-300 bg-neutral-50 text-xs font-bold text-black">
            <th className="py-3 px-3 w-8">
              <span className="sr-only">Dettagli</span>
            </th>
            <th className="py-3 px-3">File Originale</th>
            <th className="py-3 px-3">Formato</th>
            <th className="py-3 px-3">File Estratto</th>
            <th className="py-3 px-3">Esito Verifica</th>
            <th className="py-3 px-3 text-right">Firme</th>
            <th className="py-3 px-3 text-right">Azioni</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-neutral-200 text-sm text-black">
          {results.map((item) => {
            const isExpanded = Boolean(expandedIds[item.id]);
            const hasSubfolder = item.relativePath !== item.originalFileName;
            return (
              <React.Fragment key={item.id}>
                <tr className="hover:bg-neutral-50 align-middle">
                  <td className="py-3 px-3">
                    <button
                      type="button"
                      onClick={() => toggleExpand(item.id)}
                      aria-expanded={isExpanded}
                      aria-label={`Mostra dettagli verifica per ${item.originalFileName}`}
                      className="p-1 text-black hover:bg-neutral-200"
                    >
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4" />
                      ) : (
                        <ChevronRight className="w-4 h-4" />
                      )}
                    </button>
                  </td>
                  <td className="py-3 px-3">
                    <div className="font-bold text-black break-all">{item.originalFileName}</div>
                    {hasSubfolder && (
                      <div className="text-xs text-neutral-600 break-all">{item.relativePath}</div>
                    )}
                    <div className="text-xs text-neutral-600 tabular-nums">
                      {formatBytes(item.originalSizeBytes)}
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">{item.format}</td>
                  <td className="py-3 px-3">
                    {item.extractedPayload ? (
                      <div>
                        <div className="font-medium text-black break-all">
                          {item.extractedPayload.fileName}
                        </div>
                        <div className="text-xs text-neutral-600 tabular-nums">
                          {formatBytes(item.extractedPayload.sizeBytes)}
                        </div>
                      </div>
                    ) : (
                      <span className="text-xs text-red-700">Non estraibile</span>
                    )}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">
                    <StatusCell result={item} />
                  </td>
                  <td className="py-3 px-3 text-right tabular-nums whitespace-nowrap">
                    {item.signatures.length}
                  </td>
                  <td className="py-3 px-3 text-right">
                    <div className="inline-flex items-center justify-end gap-2">
                      {item.extractedPayload && (
                        <button
                          type="button"
                          onClick={() => onDownloadExtracted(item)}
                          aria-label={`Scarica file estratto per ${item.originalFileName}`}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold border border-black bg-white text-black hover:bg-neutral-100 whitespace-nowrap"
                        >
                          <Download className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Scarica File</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onGeneratePdfReport(item)}
                        aria-label={`Genera report PDF per ${item.originalFileName}`}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-bold bg-[#14532D] text-white hover:bg-[#0f3f22] whitespace-nowrap"
                      >
                        <FileText className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>Report PDF</span>
                      </button>
                    </div>
                  </td>
                </tr>

                {isExpanded && (
                  <tr className="bg-neutral-50">
                    <td colSpan={7} className="p-4 border-t border-neutral-200">
                      <div className="space-y-3 text-sm text-black">
                        {item.errorMessage && (
                          <div className="p-3 border border-red-300 bg-white text-red-800">
                            <span className="font-bold">Errore: </span>
                            {item.errorMessage}
                          </div>
                        )}

                        {item.warnings.length > 0 && (
                          <div className="p-3 border border-amber-300 bg-white text-amber-900">
                            <div className="font-bold">Avvisi</div>
                            <ul className="list-disc pl-5 mt-1 space-y-0.5 text-xs">
                              {item.warnings.map((w, idx) => (
                                <li key={idx}>{w}</li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {item.extractedPayload && (
                          <div className="text-xs text-neutral-800">
                            <span className="font-bold">SHA-256 estratto: </span>
                            <span className="font-mono break-all">
                              {item.extractedPayload.sha256Hex}
                            </span>
                          </div>
                        )}

                        {item.signatures.length > 0 ? (
                          <div className="space-y-2">
                            <div className="font-bold text-black">
                              Firme Digitali e Marche Temporali Rilevate
                            </div>
                            <div className="divide-y divide-neutral-300 border border-neutral-300 bg-white">
                              {item.signatures.map((sig) => (
                                <div key={`${item.id}-sig-${sig.index}`} className="p-3 space-y-1.5">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="font-bold text-black">
                                      #{sig.index} ·{' '}
                                      {sig.type === 'TIMESTAMP_TOKEN'
                                        ? 'Marca Temporale (RFC 3161)'
                                        : 'Firma Digitale (CMS/CAdES)'}{' '}
                                      · {sig.signer.commonName}
                                      {sig.signer.serialNumber
                                        ? ` (${sig.signer.serialNumber})`
                                        : ''}
                                    </div>
                                    <span
                                      className={`text-xs font-bold ${
                                        sig.overallValid ? 'text-[#14532D]' : 'text-red-700'
                                      }`}
                                    >
                                      {sig.overallValid ? 'VALIDA' : 'NON VALIDA'}
                                    </span>
                                  </div>

                                  <div className="grid grid-cols-1 md:grid-cols-2 gap-x-6 gap-y-1 text-xs text-neutral-800">
                                    <div>
                                      <span className="font-bold">Ente Certificatore: </span>
                                      {sig.issuer.commonName}
                                    </div>
                                    <div>
                                      <span className="font-bold">Algoritmo: </span>
                                      {sig.signatureAlgorithm} ({sig.digestAlgorithm})
                                    </div>
                                    <div>
                                      <span className="font-bold">Seriale Certificato: </span>
                                      <span className="font-mono">{sig.certificateSerialHex}</span>
                                    </div>
                                    <div>
                                      <span className="font-bold">Data Firma / Timestamp: </span>
                                      {formatItalianDateTime(sig.signingTime)}
                                    </div>
                                    <div>
                                      <span className="font-bold">Validità Certificato: </span>
                                      {formatItalianDateTime(sig.validFrom)} —{' '}
                                      {formatItalianDateTime(sig.validTo)}
                                    </div>
                                    <div>
                                      <span className="font-bold">Esiti Controlli: </span>
                                      Digest {sig.digestMatchesContent ? 'OK' : 'KO'} · Firma{' '}
                                      {sig.cryptographicSignatureValid ? 'OK' : 'KO'} · Validità
                                      temporale {sig.certificateValidAtReferenceTime ? 'OK' : 'KO'}
                                    </div>
                                  </div>

                                  {sig.notes.length > 0 && (
                                    <ul className="text-xs text-neutral-700 list-disc pl-5 pt-1">
                                      {sig.notes.map((n, idx) => (
                                        <li key={idx}>{n}</li>
                                      ))}
                                    </ul>
                                  )}
                                </div>
                              ))}
                            </div>
                          </div>
                        ) : (
                          !item.errorMessage && (
                            <p className="text-xs text-neutral-700">
                              Nessuna firma trovata all&apos;interno del file.
                            </p>
                          )
                        )}
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};
