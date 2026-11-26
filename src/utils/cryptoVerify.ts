import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import {
  CertificateSubjectInfo,
  ProcessedFileResult,
  SignatureDetail,
  VerificationOverallStatus,
} from '../types/signature';
import {
  buildExtractedFileName,
  sanitizeFileName,
  toHex,
} from './security';
import { createFallbackSubtleCrypto } from './subtleFallback';

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_DATA = '1.2.840.113549.1.7.1';
const OID_TIMESTAMPED_DATA = '1.2.840.113549.1.9.16.1.31';
const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_SIGNING_TIME = '1.2.840.113549.1.9.5';
const OID_SIG_TIMESTAMP_TOKEN = '1.2.840.113549.1.9.16.2.14';

const OID_NAMES: Record<string, string> = {
  '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.113549.1.1.5': 'SHA-1 with RSA',
  '1.2.840.113549.1.1.10': 'RSA-PSS',
  '1.2.840.113549.1.1.11': 'SHA-256 with RSA',
  '1.2.840.113549.1.1.12': 'SHA-384 with RSA',
  '1.2.840.113549.1.1.13': 'SHA-512 with RSA',
  '1.2.840.10045.2.1': 'ECDSA',
  '1.2.840.10045.4.1': 'SHA-1 with ECDSA',
  '1.2.840.10045.4.3.2': 'SHA-256 with ECDSA',
  '1.2.840.10045.4.3.3': 'SHA-384 with ECDSA',
  '1.2.840.10045.4.3.4': 'SHA-512 with ECDSA',
  '2.16.840.1.101.3.4.2.1': 'SHA-256',
  '2.16.840.1.101.3.4.2.2': 'SHA-384',
  '2.16.840.1.101.3.4.2.3': 'SHA-512',
  '1.3.14.3.2.26': 'SHA-1',
};

const RDN_LABELS: Record<string, string> = {
  '2.5.4.3': 'CN',
  '2.5.4.4': 'SN',
  '2.5.4.5': 'SERIALNUMBER',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '2.5.4.42': 'GIVENNAME',
  '1.2.840.113549.1.9.1': 'E',
};

let cachedFallbackSubtle: SubtleCrypto | null = null;

export function getSubtleCrypto(): SubtleCrypto {
  const nativeSubtle = globalThis.crypto?.subtle;
  if (nativeSubtle) {
    return nativeSubtle;
  }
  if (!cachedFallbackSubtle) {
    cachedFallbackSubtle = createFallbackSubtleCrypto();
  }
  return cachedFallbackSubtle;
}

function ensureCryptoEngine(): void {
  const existing = pkijs.getCrypto(false);
  if (existing && existing.subtle) return;

  const subtle = getSubtleCrypto();
  const nativeCrypto = globalThis.crypto;
  const cryptoAdapter = {
    subtle,
    getRandomValues<T extends ArrayBufferView<ArrayBuffer>>(array: T): T {
      if (nativeCrypto?.getRandomValues) {
        return nativeCrypto.getRandomValues(array);
      }
      const view = new Uint8Array(array.buffer, array.byteOffset, array.byteLength);
      for (let i = 0; i < view.length; i++) {
        view[i] = Math.floor(Math.random() * 256);
      }
      return array;
    },
  } as unknown as Crypto;

  const engineName = nativeCrypto?.subtle ? 'sfirmalo-webcrypto' : 'sfirmalo-http-fallback';
  pkijs.setEngine(
    engineName,
    new pkijs.CryptoEngine({
      name: engineName,
      crypto: cryptoAdapter,
    })
  );
}

function getHashWebCryptoName(oid: string): 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' | null {
  switch (oid) {
    case '1.3.14.3.2.26':
    case '1.2.840.113549.1.1.5':
    case '1.2.840.10045.4.1':
      return 'SHA-1';
    case '2.16.840.1.101.3.4.2.1':
    case '1.2.840.113549.1.1.11':
    case '1.2.840.10045.4.3.2':
      return 'SHA-256';
    case '2.16.840.1.101.3.4.2.2':
    case '1.2.840.113549.1.1.12':
    case '1.2.840.10045.4.3.3':
      return 'SHA-384';
    case '2.16.840.1.101.3.4.2.3':
    case '1.2.840.113549.1.1.13':
    case '1.2.840.10045.4.3.4':
      return 'SHA-512';
    default:
      return null;
  }
}

export async function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await getSubtleCrypto().digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

async function computeDigest(
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512',
  bytes: Uint8Array
): Promise<Uint8Array> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await getSubtleCrypto().digest(algorithm, copy.buffer);
  return new Uint8Array(digest);
}

function concatUint8Arrays(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Recursively extracts all bytes from an ASN.1 OctetString (handles primitive and
 * BER indefinite-length / constructed OCTET STRING chunks common in Italian P7M files).
 */
function extractOctetStringBytes(block: any): Uint8Array {
  if (!block || !block.valueBlock) return new Uint8Array(0);

  if (
    block.idBlock?.isConstructed === true &&
    Array.isArray(block.valueBlock.value) &&
    block.valueBlock.value.length > 0
  ) {
    const chunks = block.valueBlock.value.map((child: any) => extractOctetStringBytes(child));
    return concatUint8Arrays(chunks);
  }

  const view = block.valueBlock.valueHexView;
  if (view && view.byteLength > 0) {
    return new Uint8Array(view);
  }

  if (block.valueBlock.valueHex && block.valueBlock.valueHex.byteLength > 0) {
    return new Uint8Array(block.valueBlock.valueHex);
  }

  return new Uint8Array(0);
}

/**
 * Normalizes input bytes: supports raw DER/BER binary, PEM-armored PKCS7/CMS, or plain Base64.
 */
function normalizeAsn1Input(rawBytes: Uint8Array): Uint8Array {
  if (rawBytes.byteLength === 0) return rawBytes;

  // Check if starts with ASN.1 SEQUENCE tag (0x30)
  if (rawBytes[0] === 0x30) {
    return rawBytes;
  }

  // Try interpreting as ASCII text (PEM or Base64)
  const sampleLen = Math.min(rawBytes.byteLength, 256);
  let looksAscii = true;
  for (let i = 0; i < sampleLen; i++) {
    const b = rawBytes[i];
    if (b === 0 || (b < 9) || (b > 13 && b < 32) || b > 126) {
      looksAscii = false;
      break;
    }
  }

  if (!looksAscii) {
    return rawBytes;
  }

  const text = new TextDecoder('ascii').decode(rawBytes);
  const stripped = text
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');

  if (!/^[A-Za-z0-9+/=]+$/.test(stripped) || stripped.length < 16) {
    return rawBytes;
  }

  try {
    const binStr = atob(stripped);
    const decoded = new Uint8Array(binStr.length);
    for (let i = 0; i < binStr.length; i++) {
      decoded[i] = binStr.charCodeAt(i);
    }
    return decoded;
  } catch {
    return rawBytes;
  }
}

function parseRdnAttributes(rdn: pkijs.RelativeDistinguishedNames): CertificateSubjectInfo {
  const parts: string[] = [];
  const map: Record<string, string> = {};

  for (const attr of rdn.typesAndValues || []) {
    const oid = attr.type;
    const label = RDN_LABELS[oid] || oid;
    let val = '';
    try {
      if (attr.value && typeof attr.value.valueBlock?.value === 'string') {
        val = attr.value.valueBlock.value;
      } else if (attr.value && typeof attr.value.toString === 'function') {
        val = String(attr.value.valueBlock?.value ?? '');
      }
    } catch {
      val = '';
    }
    if (val) {
      parts.push(`${label}=${val}`);
      if (!map[label]) {
        map[label] = val;
      }
    }
  }

  return {
    commonName: map.CN || map.O || 'Sconosciuto',
    givenName: map.GIVENNAME,
    surname: map.SN,
    serialNumber: map.SERIALNUMBER,
    organization: map.O,
    organizationalUnit: map.OU,
    country: map.C,
    email: map.E,
    fullDn: parts.join(', ') || 'N/D',
  };
}

function findSignerCertificate(
  signedData: pkijs.SignedData,
  signerInfo: pkijs.SignerInfo
): pkijs.Certificate | null {
  const certs = (signedData.certificates || []).filter(
    (c): c is pkijs.Certificate => c instanceof pkijs.Certificate
  );
  if (certs.length === 0) return null;

  const sid = signerInfo.sid;
  if (sid instanceof pkijs.IssuerAndSerialNumber) {
    const targetSerial = toHex(new Uint8Array(sid.serialNumber.valueBlock.valueHexView));
    const targetIssuer = parseRdnAttributes(sid.issuer).fullDn;
    for (const cert of certs) {
      const certSerial = toHex(new Uint8Array(cert.serialNumber.valueBlock.valueHexView));
      const certIssuer = parseRdnAttributes(cert.issuer).fullDn;
      if (certSerial === targetSerial && certIssuer === targetIssuer) {
        return cert;
      }
    }
    // Fallback: serial only
    for (const cert of certs) {
      const certSerial = toHex(new Uint8Array(cert.serialNumber.valueBlock.valueHexView));
      if (certSerial === targetSerial) {
        return cert;
      }
    }
  }

  // Fallback for SubjectKeyIdentifier or first cert
  return certs[0] ?? null;
}

function extractSigningTime(signerInfo: pkijs.SignerInfo): string | undefined {
  const attrs = signerInfo.signedAttrs?.attributes || [];
  for (const attr of attrs) {
    if (attr.type === OID_SIGNING_TIME && attr.values && attr.values.length > 0) {
      const val = attr.values[0];
      if (val && typeof val.toDate === 'function') {
        return val.toDate().toISOString();
      }
    }
  }
  return undefined;
}

function extractMessageDigestAttr(signerInfo: pkijs.SignerInfo): Uint8Array | undefined {
  const attrs = signerInfo.signedAttrs?.attributes || [];
  for (const attr of attrs) {
    if (attr.type === OID_MESSAGE_DIGEST && attr.values && attr.values.length > 0) {
      return extractOctetStringBytes(attr.values[0]);
    }
  }
  return undefined;
}

function extractEmbeddedTimestampTokens(signerInfo: pkijs.SignerInfo): asn1js.Sequence[] {
  const results: asn1js.Sequence[] = [];
  const attrs = signerInfo.unsignedAttrs?.attributes || [];
  for (const attr of attrs) {
    if (attr.type === OID_SIG_TIMESTAMP_TOKEN && attr.values) {
      for (const val of attr.values) {
        if (val instanceof asn1js.Sequence) {
          results.push(val);
        }
      }
    }
  }
  return results;
}

function isSelfSignedCert(cert: pkijs.Certificate): boolean {
  const subjectDn = parseRdnAttributes(cert.subject).fullDn;
  const issuerDn = parseRdnAttributes(cert.issuer).fullDn;
  return subjectDn === issuerDn && subjectDn !== 'N/D';
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function verifySignedDataLayer(
  signedData: pkijs.SignedData,
  contentBytes: Uint8Array,
  layer: number,
  startingIndex: number
): Promise<SignatureDetail[]> {
  ensureCryptoEngine();
  const details: SignatureDetail[] = [];
  const certs = (signedData.certificates || []).filter(
    (c): c is pkijs.Certificate => c instanceof pkijs.Certificate
  );
  const contentBuffer = toArrayBuffer(contentBytes);

  for (let i = 0; i < signedData.signerInfos.length; i++) {
    const signerInfo = signedData.signerInfos[i];
    const notes: string[] = [];
    const matchedCert = findSignerCertificate(signedData, signerInfo);

    const digestOid = signerInfo.digestAlgorithm?.algorithmId || '';
    const sigOid = signerInfo.signatureAlgorithm?.algorithmId || '';
    const digestAlgorithmName = OID_NAMES[digestOid] || digestOid || 'Sconosciuto';
    const signatureAlgorithmName = OID_NAMES[sigOid] || sigOid || 'Sconosciuto';
    const signingTime = extractSigningTime(signerInfo);

    // 1. Verify content digest match
    let digestMatchesContent = false;
    const msgDigestAttr = extractMessageDigestAttr(signerInfo);
    const webHashName = getHashWebCryptoName(digestOid);

    if (msgDigestAttr && webHashName) {
      const actualDigest = await computeDigest(webHashName, contentBytes);
      digestMatchesContent =
        actualDigest.byteLength === msgDigestAttr.byteLength &&
        actualDigest.every((b, idx) => b === msgDigestAttr[idx]);
      if (!digestMatchesContent) {
        notes.push('Il digest calcolato sul documento estratto non corrisponde al messageDigest firmato.');
      }
    } else if (!msgDigestAttr) {
      // No signedAttrs -> signature is directly over content
      digestMatchesContent = true;
    } else {
      notes.push(`Algoritmo di hash non supportato per il confronto digest (${digestOid}).`);
    }

    // 2. Verify cryptographic signature via pkijs
    let cryptographicSignatureValid = false;
    let verifiedCert: pkijs.Certificate | null = matchedCert;

    try {
      const verifyResult = await signedData.verify({
        signer: i,
        data: contentBuffer,
        checkChain: false,
        extendedMode: true,
      });
      cryptographicSignatureValid = verifyResult.signatureVerified === true;
      if (verifyResult.signerCertificate) {
        verifiedCert = verifyResult.signerCertificate;
      }
      if (!cryptographicSignatureValid && verifyResult.message) {
        notes.push(`Dettaglio verifica firma: ${verifyResult.message}`);
      }
    } catch (err: any) {
      cryptographicSignatureValid = false;
      if (err && typeof err.signatureVerified === 'boolean') {
        cryptographicSignatureValid = err.signatureVerified;
      }
      if (err?.signerCertificate) {
        verifiedCert = err.signerCertificate;
      }
      const msg = err instanceof Error ? err.message : String(err);
      if (msg) {
        notes.push(`Verifica firma crittografica: ${msg}`);
      }
    }

    // 3. Certificate temporal validity & chain diagnostics
    const signerInfoParsed: CertificateSubjectInfo = verifiedCert
      ? parseRdnAttributes(verifiedCert.subject)
      : { commonName: 'Certificato firmatario non allegato', fullDn: 'N/D' };
    const issuerInfoParsed: CertificateSubjectInfo = verifiedCert
      ? parseRdnAttributes(verifiedCert.issuer)
      : { commonName: 'N/D', fullDn: 'N/D' };

    const validFrom = verifiedCert?.notBefore?.value
      ? verifiedCert.notBefore.value.toISOString()
      : '';
    const validTo = verifiedCert?.notAfter?.value
      ? verifiedCert.notAfter.value.toISOString()
      : '';
    const certSerialHex = verifiedCert
      ? toHex(new Uint8Array(verifiedCert.serialNumber.valueBlock.valueHexView))
      : 'N/D';

    let certificateValidAtReferenceTime = false;
    let certificateCurrentlyValid = false;
    let selfSigned = false;
    let chainVerifiedInBundle = false;

    const now = new Date();
    const refDate = signingTime ? new Date(signingTime) : now;

    if (verifiedCert && verifiedCert.notBefore?.value && verifiedCert.notAfter?.value) {
      const nb = verifiedCert.notBefore.value;
      const na = verifiedCert.notAfter.value;
      certificateValidAtReferenceTime = refDate >= nb && refDate <= na;
      certificateCurrentlyValid = now >= nb && now <= na;
      selfSigned = isSelfSignedCert(verifiedCert);

      if (!certificateValidAtReferenceTime) {
        notes.push('Certificato scaduto o non ancora valido alla data di riferimento della firma.');
      } else if (!certificateCurrentlyValid) {
        notes.push('Certificato valido alla data di firma, ma attualmente scaduto.');
      }

      if (selfSigned) {
        notes.push('Certificato autofirmato (self-signed): validità crittografica verificata localmente.');
      } else {
        // Attempt chain check against bundled certs
        const rootCandidates = certs.filter((c) => isSelfSignedCert(c));
        if (rootCandidates.length > 0) {
          try {
            const chainRes = await signedData.verify({
              signer: i,
              data: contentBuffer,
              checkChain: true,
              trustedCerts: rootCandidates,
              checkDate: refDate,
              extendedMode: true,
            });
            chainVerifiedInBundle = chainRes.signerCertificateVerified === true;
          } catch {
            chainVerifiedInBundle = false;
          }
        }
        if (!chainVerifiedInBundle) {
          notes.push('Verifica offline: integrità e firma verificate; fiducia CA esterna non verificabile senza TSL/CRL online.');
        }
      }
    } else {
      notes.push('Certificato del firmatario non presente nella busta CMS.');
    }

    const overallValid =
      Boolean(verifiedCert) &&
      digestMatchesContent &&
      cryptographicSignatureValid &&
      certificateValidAtReferenceTime;

    details.push({
      index: startingIndex + details.length + 1,
      layer,
      type: 'CMS_CADES',
      signer: signerInfoParsed,
      issuer: issuerInfoParsed,
      certificateSerialHex: certSerialHex,
      validFrom,
      validTo,
      signingTime,
      digestAlgorithm: digestAlgorithmName,
      signatureAlgorithm: signatureAlgorithmName,
      digestMatchesContent,
      cryptographicSignatureValid,
      certificateValidAtReferenceTime,
      certificateCurrentlyValid,
      selfSigned,
      chainVerifiedInBundle,
      overallValid,
      notes,
    });

    // 4. Inspect embedded RFC 3161 signatureTimeStampToken (CAdES-T)
    const sigTsTokens = extractEmbeddedTimestampTokens(signerInfo);
    for (const tokenSchema of sigTsTokens) {
      const tsDetail = await verifyTimeStampTokenSchema(
        tokenSchema,
        new Uint8Array(signerInfo.signature.valueBlock.valueHexView),
        layer,
        startingIndex + details.length + 1,
        'Marca temporale sulla firma (CAdES-T)'
      );
      if (tsDetail) {
        details.push(tsDetail);
      }
    }
  }

  return details;
}

async function verifyTimeStampTokenSchema(
  contentInfoSchema: any,
  imprintTargetBytes: Uint8Array,
  layer: number,
  indexNumber: number,
  contextLabel: string
): Promise<SignatureDetail | null> {
  ensureCryptoEngine();
  try {
    const ci = new pkijs.ContentInfo({ schema: contentInfoSchema });
    if (ci.contentType !== OID_SIGNED_DATA) {
      return null;
    }
    const tsSignedData = new pkijs.SignedData({ schema: ci.content });
    const tstBytes = extractOctetStringBytes(tsSignedData.encapContentInfo.eContent);
    if (tstBytes.byteLength === 0) {
      return null;
    }

    const tstAsn1 = asn1js.fromBER(toArrayBuffer(tstBytes));
    if (tstAsn1.offset === -1) {
      return null;
    }
    const tstInfo = new pkijs.TSTInfo({ schema: tstAsn1.result });
    const genTimeIso = tstInfo.genTime ? tstInfo.genTime.toISOString() : undefined;
    const hashOid = tstInfo.messageImprint?.hashAlgorithm?.algorithmId || '';
    const hashName = getHashWebCryptoName(hashOid);
    const expectedImprint = new Uint8Array(
      tstInfo.messageImprint.hashedMessage.valueBlock.valueHexView
    );

    let imprintMatches = false;
    if (hashName) {
      const actualHash = await computeDigest(hashName, imprintTargetBytes);
      imprintMatches =
        actualHash.byteLength === expectedImprint.byteLength &&
        actualHash.every((b, idx) => b === expectedImprint[idx]);
    }

    const signerInfo = tsSignedData.signerInfos[0];
    const tsaCert = signerInfo ? findSignerCertificate(tsSignedData, signerInfo) : null;
    let tsaSigValid = false;
    const notes: string[] = [contextLabel];

    if (!imprintMatches) {
      notes.push('L\'impronta hash nella marca temporale non corrisponde ai dati estratti.');
    }

    if (signerInfo) {
      try {
        const res = await tsSignedData.verify({
          signer: 0,
          data: toArrayBuffer(imprintTargetBytes),
          checkChain: false,
          extendedMode: true,
        });
        tsaSigValid = res.signatureVerified === true;
        if (!tsaSigValid && res.message) {
          notes.push(`Dettaglio verifica TSA: ${res.message}`);
        }
      } catch (err: any) {
        tsaSigValid = err?.signatureVerified === true;
        if (!tsaSigValid && err?.message) {
          notes.push(`Dettaglio verifica TSA: ${err.message}`);
        }
      }
      if (!tsaSigValid) {
        notes.push('Firma crittografica della TSA non valida o non verificabile.');
      }
    } else {
      notes.push('SignerInfo TSA mancante.');
    }

    const signerParsed: CertificateSubjectInfo = tsaCert
      ? parseRdnAttributes(tsaCert.subject)
      : { commonName: 'TSA sconosciuta', fullDn: 'N/D' };
    const issuerParsed: CertificateSubjectInfo = tsaCert
      ? parseRdnAttributes(tsaCert.issuer)
      : { commonName: 'N/D', fullDn: 'N/D' };

    const validFrom = tsaCert?.notBefore?.value ? tsaCert.notBefore.value.toISOString() : '';
    const validTo = tsaCert?.notAfter?.value ? tsaCert.notAfter.value.toISOString() : '';
    const now = new Date();
    const refDate = tstInfo.genTime || now;
    const certValidAtRef =
      Boolean(tsaCert?.notBefore?.value && tsaCert?.notAfter?.value) &&
      refDate >= tsaCert!.notBefore.value &&
      refDate <= tsaCert!.notAfter.value;
    const certNowValid =
      Boolean(tsaCert?.notBefore?.value && tsaCert?.notAfter?.value) &&
      now >= tsaCert!.notBefore.value &&
      now <= tsaCert!.notAfter.value;

    const sigOid = signerInfo?.signatureAlgorithm?.algorithmId || '';

    return {
      index: indexNumber,
      layer,
      type: 'TIMESTAMP_TOKEN',
      signer: signerParsed,
      issuer: issuerParsed,
      certificateSerialHex: tsaCert
        ? toHex(new Uint8Array(tsaCert.serialNumber.valueBlock.valueHexView))
        : 'N/D',
      validFrom,
      validTo,
      signingTime: genTimeIso,
      timestampGenTime: genTimeIso,
      tsaName: signerParsed.commonName,
      digestAlgorithm: OID_NAMES[hashOid] || hashOid || 'N/D',
      signatureAlgorithm: OID_NAMES[sigOid] || sigOid || 'N/D',
      digestMatchesContent: imprintMatches,
      cryptographicSignatureValid: tsaSigValid,
      certificateValidAtReferenceTime: certValidAtRef,
      certificateCurrentlyValid: certNowValid,
      selfSigned: tsaCert ? isSelfSignedCert(tsaCert) : false,
      chainVerifiedInBundle: false,
      overallValid: imprintMatches && tsaSigValid && certValidAtRef,
      notes,
    };
  } catch {
    return null;
  }
}

interface ParsedTsdResult {
  contentBytes: Uint8Array;
  fileNameHint?: string;
  tokenSchemas: any[];
}

function parseTimeStampedDataSequence(seq: asn1js.Sequence): ParsedTsdResult {
  const blocks = seq.valueBlock?.value || [];
  let fileNameHint: string | undefined;
  let contentBytes: Uint8Array = new Uint8Array(0);
  const tokenSchemas: any[] = [];

  for (const block of blocks) {
    // MetaData SEQUENCE (contains optional hashProtected BOOLEAN, fileName UTF8String, mediaType IA5String)
    if (block instanceof asn1js.Sequence) {
      const sub = block.valueBlock?.value || [];
      // Distinguish MetaData from direct temporalEvidence sequences
      const hasContentInfoChild = sub.some(
        (child: any) =>
          child instanceof asn1js.Sequence &&
          child.valueBlock?.value?.[0] instanceof asn1js.ObjectIdentifier
      );
      if (hasContentInfoChild) {
        collectContentInfoTokens(block, tokenSchemas);
      } else {
        for (const item of sub) {
          if (item instanceof asn1js.Utf8String || item instanceof asn1js.IA5String) {
            const val = item.valueBlock?.value;
            if (val && !val.includes('/') && !fileNameHint && !val.includes('application/')) {
              fileNameHint = val;
            }
          }
        }
      }
      continue;
    }

    if (block instanceof asn1js.OctetString) {
      contentBytes = extractOctetStringBytes(block);
      continue;
    }

    // temporalEvidence [0] TimeStampTokenEvidence (or [1]/[2] or Constructed)
    if (block.idBlock && block.idBlock.tagClass === 3) {
      collectContentInfoTokens(block, tokenSchemas);
    }
  }

  return { contentBytes, fileNameHint, tokenSchemas };
}

function collectContentInfoTokens(node: any, out: any[]): void {
  if (!node) return;
  if (node instanceof asn1js.Sequence) {
    const children = node.valueBlock?.value || [];
    if (
      children.length >= 2 &&
      children[0] instanceof asn1js.ObjectIdentifier &&
      children[0].valueBlock?.toString() === OID_SIGNED_DATA
    ) {
      out.push(node);
      return;
    }
  }
  const inner = node.valueBlock?.value;
  if (Array.isArray(inner)) {
    for (const child of inner) {
      collectContentInfoTokens(child, out);
    }
  }
}

function looksLikeCmsContainer(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 16) return false;
  const normalized = normalizeAsn1Input(bytes);
  if (normalized[0] !== 0x30) return false;
  const asn1 = asn1js.fromBER(toArrayBuffer(normalized));
  if (asn1.offset === -1) return false;
  try {
    const ci = new pkijs.ContentInfo({ schema: asn1.result });
    return ci.contentType === OID_SIGNED_DATA || ci.contentType === OID_TIMESTAMPED_DATA;
  } catch {
    return false;
  }
}

function computeOverallStatus(
  signatures: SignatureDetail[],
  hasError: boolean
): { status: VerificationOverallStatus; label: string } {
  if (hasError) {
    return { status: 'ERROR', label: 'Errore di elaborazione' };
  }
  if (signatures.length === 0) {
    return { status: 'INVALID', label: 'Nessuna firma rilevata' };
  }
  const validCount = signatures.filter((s) => s.overallValid).length;
  if (validCount === signatures.length) {
    return { status: 'VALID', label: 'Valida' };
  }
  if (validCount > 0) {
    return { status: 'PARTIAL', label: 'Parzialmente valida' };
  }
  return { status: 'INVALID', label: 'Non valida' };
}

/**
 * Extracts and verifies a single P7M or TSD file (including nested layers like .pdf.p7m.p7m or .pdf.p7m.tsd).
 */
export async function processSignedFile(
  rawBytes: Uint8Array,
  originalFileName: string,
  relativePath?: string
): Promise<ProcessedFileResult> {
  const id = `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
  const safeName = sanitizeFileName(originalFileName);
  const safeRelPath = relativePath || safeName;
  const processedAt = new Date().toISOString();

  const signatures: SignatureDetail[] = [];
  const warnings: string[] = [];
  let sawP7m = false;
  let sawTsd = false;
  let layersCount = 0;
  let currentBytes = rawBytes;
  let fileNameHint: string | undefined;

  try {
    ensureCryptoEngine();

    if (rawBytes.byteLength === 0) {
      throw new Error('Il file è vuoto (0 byte).');
    }

    const MAX_LAYERS = 5;
    for (let layer = 1; layer <= MAX_LAYERS; layer++) {
      const normalized = normalizeAsn1Input(currentBytes);
      const asn1 = asn1js.fromBER(toArrayBuffer(normalized));
      if (asn1.offset === -1) {
        if (layer === 1) {
          throw new Error('Struttura ASN.1 BER/DER non valida: il file non è un P7M o TSD riconosciuto.');
        }
        break;
      }

      let contentInfo: pkijs.ContentInfo;
      try {
        contentInfo = new pkijs.ContentInfo({ schema: asn1.result });
      } catch {
        if (layer === 1) {
          throw new Error('Intestazione CMS ContentInfo non valida.');
        }
        break;
      }

      if (contentInfo.contentType === OID_SIGNED_DATA) {
        const signedData = new pkijs.SignedData({ schema: contentInfo.content });
        const encapType = signedData.encapContentInfo?.eContentType;

        if (encapType === OID_TST_INFO) {
          // Direct TimeStampToken without payload content
          sawTsd = true;
          layersCount++;
          throw new Error(
            'Il file contiene solo un TimeStampToken RFC 3161 (senza documento allegato).'
          );
        }

        sawP7m = true;
        layersCount++;

        const eContent = signedData.encapContentInfo?.eContent;
        if (!eContent) {
          throw new Error('Firma detached: il file P7M non contiene il documento originale incapsulato.');
        }

        const extractedBytes = extractOctetStringBytes(eContent);
        if (extractedBytes.byteLength === 0) {
          throw new Error('Il contenuto incapsulato nel file P7M risulta vuoto.');
        }

        const layerSigs = await verifySignedDataLayer(
          signedData,
          extractedBytes,
          layer,
          signatures.length
        );
        signatures.push(...layerSigs);

        currentBytes = extractedBytes;

        // Check if inner payload is itself another P7M/TSD layer
        if (
          (encapType && encapType !== OID_DATA) ||
          looksLikeCmsContainer(currentBytes)
        ) {
          continue;
        }
        break;
      } else if (contentInfo.contentType === OID_TIMESTAMPED_DATA) {
        sawTsd = true;
        layersCount++;

        if (!(contentInfo.content instanceof asn1js.Sequence)) {
          throw new Error('Struttura TimeStampedData (RFC 5544) non valida.');
        }

        const parsedTsd = parseTimeStampedDataSequence(contentInfo.content);
        if (parsedTsd.fileNameHint) {
          fileNameHint = parsedTsd.fileNameHint;
        }
        if (parsedTsd.contentBytes.byteLength === 0) {
          throw new Error('Il file TSD non contiene alcun documento incapsulato.');
        }

        if (parsedTsd.tokenSchemas.length === 0) {
          warnings.push('Nessuna marca temporale trovata nella sezione temporalEvidence del file TSD.');
        }

        for (const tokenSchema of parsedTsd.tokenSchemas) {
          const tsSig = await verifyTimeStampTokenSchema(
            tokenSchema,
            parsedTsd.contentBytes,
            layer,
            signatures.length + 1,
            'Marca temporale sul documento (TSD RFC 5544)'
          );
          if (tsSig) {
            signatures.push(tsSig);
          } else {
            warnings.push('Impossibile decodificare una marca temporale presente nel file TSD.');
          }
        }

        currentBytes = parsedTsd.contentBytes;

        // If TSD wraps a P7M (very common: file.pdf.p7m.tsd), unwrap inner P7M too!
        if (looksLikeCmsContainer(currentBytes)) {
          continue;
        }
        break;
      } else {
        if (layer === 1) {
          throw new Error(
            `Tipo contenuto CMS non supportato (OID: ${contentInfo.contentType || 'sconosciuto'}).`
          );
        }
        break;
      }
    }

    const extractedFileName = buildExtractedFileName(safeName, fileNameHint);
    const hashBytes = await sha256Bytes(currentBytes);
    const sha256Hex = toHex(hashBytes);

    const format: ProcessedFileResult['format'] =
      sawP7m && sawTsd ? 'P7M+TSD' : sawTsd ? 'TSD' : 'P7M';

    const { status, label } = computeOverallStatus(signatures, false);

    return {
      id,
      originalFileName: safeName,
      relativePath: safeRelPath,
      format,
      originalSizeBytes: rawBytes.byteLength,
      status,
      statusLabel: label,
      extractedPayload: {
        fileName: extractedFileName,
        bytes: currentBytes,
        sha256Hex,
        sizeBytes: currentBytes.byteLength,
      },
      layersCount,
      signatures,
      warnings,
      processedAt,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Errore imprevisto durante la verifica.';
    const lower = safeName.toLowerCase();
    const fallbackFormat: ProcessedFileResult['format'] = lower.endsWith('.tsd') ? 'TSD' : 'P7M';
    return {
      id,
      originalFileName: safeName,
      relativePath: safeRelPath,
      format: fallbackFormat,
      originalSizeBytes: rawBytes.byteLength,
      status: 'ERROR',
      statusLabel: 'Errore di elaborazione',
      layersCount,
      signatures,
      warnings,
      errorMessage: message,
      processedAt,
    };
  }
}
