import { jsPDF } from 'jspdf';
import { ProcessedFileResult } from '../types/signature';
import { formatBytes, formatItalianDateTime } from './security';

/**
 * Generates a detailed PDF verification report for a processed P7M/TSD file.
 * Filename convention: `<original_filename>_report.pdf`.
 */
export function generateSignatureReportPdfBytes(result: ProcessedFileResult): Uint8Array {
  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const marginLeft = 16;
  const pageWidth = 210;
  const contentWidth = pageWidth - marginLeft * 2;
  const pageBottom = 278;
  let y = 18;

  const ensureSpace = (neededMm: number) => {
    if (y + neededMm > pageBottom) {
      doc.addPage();
      y = 18;
    }
  };

  const addLine = (
    text: string,
    opts?: { fontSize?: number; bold?: boolean; italic?: boolean; color?: [number, number, number]; indent?: number; lineHeight?: number }
  ) => {
    const fontSize = opts?.fontSize ?? 10;
    const indent = opts?.indent ?? 0;
    const lineHeight = opts?.lineHeight ?? fontSize * 0.48;
    const style = opts?.bold ? 'bold' : opts?.italic ? 'italic' : 'normal';
    doc.setFont('helvetica', style);
    doc.setFontSize(fontSize);
    if (opts?.color) {
      doc.setTextColor(opts.color[0], opts.color[1], opts.color[2]);
    } else {
      doc.setTextColor(0, 0, 0);
    }

    const wrapped = doc.splitTextToSize(text, contentWidth - indent) as string[];
    for (const line of wrapped) {
      ensureSpace(lineHeight + 2);
      doc.text(line, marginLeft + indent, y);
      y += lineHeight;
    }
  };

  const addDivider = () => {
    ensureSpace(6);
    doc.setDrawColor(200, 200, 200);
    doc.setLineWidth(0.3);
    doc.line(marginLeft, y, pageWidth - marginLeft, y);
    y += 5;
  };

  // Header
  addLine('S.Firmalo', { fontSize: 18, bold: true, color: [20, 83, 45], lineHeight: 8 });
  addLine('Report di Verifica Firma Digitale e Marca Temporale', {
    fontSize: 12,
    bold: true,
    lineHeight: 6,
  });
  addLine(`Data generazione report: ${formatItalianDateTime(new Date().toISOString())}`, {
    fontSize: 9,
    color: [80, 80, 80],
    lineHeight: 5,
  });
  y += 2;
  addDivider();

  // Document Summary
  addLine('Riepilogo Documento', { fontSize: 12, bold: true, lineHeight: 6 });
  addLine(`File analizzato: ${result.originalFileName}`);
  if (result.relativePath !== result.originalFileName) {
    addLine(`Percorso relativo: ${result.relativePath}`);
  }
  addLine(`Formato rilevato: ${result.format} (Livelli crittografici: ${result.layersCount})`);
  addLine(`Dimensione file firmato: ${formatBytes(result.originalSizeBytes)}`);
  addLine(`Esito complessivo: ${result.statusLabel}`, {
    bold: true,
    color:
      result.status === 'VALID'
        ? [20, 83, 45]
        : result.status === 'PARTIAL'
        ? [161, 98, 7]
        : [185, 28, 28],
  });

  if (result.extractedPayload) {
    addLine(`Documento estratto: ${result.extractedPayload.fileName}`);
    addLine(`Dimensione estratto: ${formatBytes(result.extractedPayload.sizeBytes)}`);
    addLine(`Impronta SHA-256 estratto: ${result.extractedPayload.sha256Hex}`, { fontSize: 8.5 });
  } else if (result.errorMessage) {
    addLine(`Errore rilevato: ${result.errorMessage}`, { color: [185, 28, 28] });
  }

  if (result.warnings.length > 0) {
    y += 2;
    addLine('Avvisi:', { bold: true, color: [161, 98, 7] });
    for (const w of result.warnings) {
      addLine(`- ${w}`, { indent: 3, fontSize: 9.5 });
    }
  }

  y += 2;
  addDivider();

  // Signatures Detail
  addLine(
    `Dettaglio Firme e Marche Temporali (${result.signatures.length})`,
    { fontSize: 12, bold: true, lineHeight: 7 }
  );

  if (result.signatures.length === 0) {
    addLine('Nessuna firma digitale o marca temporale decodificabile nel file.', {
      italic: true,
      color: [100, 100, 100],
    });
  } else {
    for (const sig of result.signatures) {
      ensureSpace(36);
      const kindLabel =
        sig.type === 'TIMESTAMP_TOKEN' ? 'Marca Temporale (RFC 3161)' : 'Firma Digitale (CMS/CAdES)';
      const validityLabel = sig.overallValid ? 'VALIDA' : 'NON VALIDA';

      addLine(
        `#${sig.index} - ${kindLabel} [Livello ${sig.layer}] - Esito: ${validityLabel}`,
        {
          fontSize: 10.5,
          bold: true,
          color: sig.overallValid ? [20, 83, 45] : [185, 28, 28],
          lineHeight: 6,
        }
      );

      addLine(`Firmatario / TSA: ${sig.signer.commonName}`, { indent: 3 });
      if (sig.signer.serialNumber) {
        addLine(`Identificativo / Codice Fiscale: ${sig.signer.serialNumber}`, { indent: 3 });
      }
      if (sig.signer.organization) {
        addLine(`Organizzazione: ${sig.signer.organization}`, { indent: 3 });
      }
      addLine(`Subject DN: ${sig.signer.fullDn}`, { indent: 3, fontSize: 8.5 });
      addLine(`Ente Certificatore (Issuer): ${sig.issuer.commonName} (${sig.issuer.fullDn})`, {
        indent: 3,
        fontSize: 8.5,
      });
      addLine(`Numero di serie certificato: ${sig.certificateSerialHex}`, {
        indent: 3,
        fontSize: 8.5,
      });
      addLine(
        `Validità certificato: dal ${formatItalianDateTime(sig.validFrom)} al ${formatItalianDateTime(sig.validTo)}`,
        { indent: 3, fontSize: 9 }
      );
      if (sig.signingTime) {
        addLine(`Data e ora di riferimento (SigningTime / GenTime): ${formatItalianDateTime(sig.signingTime)}`, {
          indent: 3,
          fontSize: 9,
        });
      }
      addLine(`Algoritmo firma / hash: ${sig.signatureAlgorithm} / ${sig.digestAlgorithm}`, {
        indent: 3,
        fontSize: 9,
      });
      addLine(
        `Integrità documento (Digest Match): ${sig.digestMatchesContent ? 'SUPERATO' : 'FALLITO'}`,
        { indent: 3, fontSize: 9 }
      );
      addLine(
        `Firma crittografica: ${sig.cryptographicSignatureValid ? 'VALIDA' : 'NON VALIDA'}`,
        { indent: 3, fontSize: 9 }
      );
      addLine(
        `Validità temporale certificato alla data di firma: ${
          sig.certificateValidAtReferenceTime ? 'VALIDO' : 'NON VALIDO / SCADUTO'
        }`,
        { indent: 3, fontSize: 9 }
      );

      if (sig.notes.length > 0) {
        for (const note of sig.notes) {
          addLine(`Nota: ${note}`, { indent: 5, fontSize: 8.5, color: [80, 80, 80] });
        }
      }

      y += 3;
    }
  }

  // Footer on last page
  const pageCount = doc.getNumberOfPages();
  for (let p = 1; p <= pageCount; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(8.5);
    doc.setTextColor(20, 83, 45);
    doc.text('S.Firmalo - made by Ancucchi', marginLeft, 288);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(100, 100, 100);
    doc.text(`Pagina ${p} di ${pageCount}`, pageWidth - marginLeft - 22, 288);
  }

  const arrBuf = doc.output('arraybuffer');
  return new Uint8Array(arrBuf);
}
