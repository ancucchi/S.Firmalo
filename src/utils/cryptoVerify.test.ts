import test from 'node:test';
import assert from 'node:assert/strict';
import * as asn1js from 'asn1js';
import * as pkijs from 'pkijs';
import JSZip from 'jszip';
import { gzipSync } from 'fflate';
import fs from 'node:fs';
import path from 'node:path';
import SevenZipFactory from '7z-wasm';
import { processSignedFile } from './cryptoVerify';
import { createFallbackSubtleCrypto } from './subtleFallback';
import {
  buildExtractedFileName,
  buildReportFileName,
  isSupportedArchive,
  sanitizeRelativePath,
  stripArchiveExtension,
} from './security';
import {
  decompressArchiveWithAllocation,
  decompressZipWithAllocation,
  buildProcessedFolderZip,
} from './zipHandler';
import { generateSignatureReportPdfBytes } from './pdfReport';

function initTestCryptoEngine() {
  if (!pkijs.getCrypto(false)) {
    pkijs.setEngine(
      'test-webcrypto',
      new pkijs.CryptoEngine({
        name: 'test-webcrypto',
        crypto: globalThis.crypto,
        subtle: globalThis.crypto.subtle,
      })
    );
  }
}

async function createSelfSignedCertAndKey(commonName: string) {
  initTestCryptoEngine();
  const keys = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );

  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ value: 123456789 });
  cert.issuer.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({
      type: '2.5.4.3',
      value: new asn1js.Utf8String({ value: commonName }),
    })
  );
  cert.subject.typesAndValues.push(
    new pkijs.AttributeTypeAndValue({
      type: '2.5.4.3',
      value: new asn1js.Utf8String({ value: commonName }),
    }),
    new pkijs.AttributeTypeAndValue({
      type: '2.5.4.5',
      value: new asn1js.PrintableString({ value: 'TINIT-RSSMRA80A01H501U' }),
    })
  );
  const now = new Date();
  cert.notBefore.value = new Date(now.getTime() - 60_000);
  cert.notAfter.value = new Date(now.getTime() + 365 * 24 * 3600 * 1000);

  await cert.subjectPublicKeyInfo.importKey(keys.publicKey);
  await cert.sign(keys.privateKey, 'SHA-256');

  return { cert, keys };
}

async function createSignedP7m(payload: Uint8Array, commonName: string): Promise<Uint8Array> {
  const { cert, keys } = await createSelfSignedCertAndKey(commonName);
  const payloadCopy = new Uint8Array(payload.byteLength);
  payloadCopy.set(payload);

  const signedData = new pkijs.SignedData({
    version: 1,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: '1.2.840.113549.1.7.1',
      eContent: new asn1js.OctetString({ valueHex: payloadCopy.buffer }),
    }),
    certificates: [cert],
    signerInfos: [
      new pkijs.SignerInfo({
        version: 1,
        sid: new pkijs.IssuerAndSerialNumber({
          issuer: cert.issuer,
          serialNumber: cert.serialNumber,
        }),
      }),
    ],
  });

  await signedData.sign(keys.privateKey, 0, 'SHA-256');

  const ci = new pkijs.ContentInfo({
    contentType: '1.2.840.113549.1.7.2',
    content: signedData.toSchema(true),
  });

  return new Uint8Array(ci.toSchema().toBER());
}

async function createTimeStampedDataTsd(payload: Uint8Array, fileNameMeta: string): Promise<Uint8Array> {
  const { cert: tsaCert, keys: tsaKeys } = await createSelfSignedCertAndKey('TSA Test Authority');
  const copy = new Uint8Array(payload.byteLength);
  copy.set(payload);
  const hashBuf = await globalThis.crypto.subtle.digest('SHA-256', copy.buffer);

  const tstInfo = new pkijs.TSTInfo({
    version: 1,
    policy: '1.2.3.4.5',
    messageImprint: new pkijs.MessageImprint({
      hashAlgorithm: new pkijs.AlgorithmIdentifier({
        algorithmId: '2.16.840.1.101.3.4.2.1',
      }),
      hashedMessage: new asn1js.OctetString({ valueHex: hashBuf }),
    }),
    serialNumber: new asn1js.Integer({ value: 98765 }),
    genTime: new Date(),
  });

  const tstBytes = tstInfo.toSchema().toBER();
  const tstSignedData = new pkijs.SignedData({
    version: 3,
    encapContentInfo: new pkijs.EncapsulatedContentInfo({
      eContentType: '1.2.840.113549.1.9.16.1.4',
      eContent: new asn1js.OctetString({ valueHex: tstBytes }),
    }),
    certificates: [tsaCert],
    signerInfos: [
      new pkijs.SignerInfo({
        version: 1,
        sid: new pkijs.IssuerAndSerialNumber({
          issuer: tsaCert.issuer,
          serialNumber: tsaCert.serialNumber,
        }),
      }),
    ],
  });
  await tstSignedData.sign(tsaKeys.privateKey, 0, 'SHA-256');

  const tstCi = new pkijs.ContentInfo({
    contentType: '1.2.840.113549.1.7.2',
    content: tstSignedData.toSchema(true),
  });

  // Build RFC 5544 TimeStampedData ASN.1 SEQUENCE
  const timeStampedDataSeq = new asn1js.Sequence({
    value: [
      new asn1js.Integer({ value: 1 }),
      new asn1js.Sequence({
        value: [
          new asn1js.Boolean({ value: true }),
          new asn1js.Utf8String({ value: fileNameMeta }),
        ],
      }),
      new asn1js.OctetString({ valueHex: copy.buffer }),
      new asn1js.Constructed({
        idBlock: { tagClass: 3, tagNumber: 0 },
        value: [
          new asn1js.Sequence({
            value: [
              new asn1js.Sequence({
                value: [tstCi.toSchema()],
              }),
            ],
          }),
        ],
      }),
    ],
  });

  const outerCi = new pkijs.ContentInfo({
    contentType: '1.2.840.113549.1.9.16.1.31',
    content: timeStampedDataSeq,
  });

  return new Uint8Array(outerCi.toSchema().toBER());
}

test('security helpers sanitize paths and build report/extracted names correctly', () => {
  assert.equal(sanitizeRelativePath('../etc/passwd'), null);
  assert.equal(sanitizeRelativePath('C:\\Windows\\system32\\cmd.exe'), null);
  assert.equal(sanitizeRelativePath('/abs/path/file.p7m'), null);
  assert.equal(sanitizeRelativePath('__MACOSX/._test.p7m'), null);
  assert.equal(sanitizeRelativePath('contratti\\2026\\atto.pdf.p7m'), 'contratti/2026/atto.pdf.p7m');

  assert.equal(buildReportFileName('contratto.pdf.p7m'), 'contratto.pdf.p7m_report.pdf');
  assert.equal(buildExtractedFileName('contratto.pdf.p7m.tsd'), 'contratto.pdf');
  assert.equal(buildExtractedFileName('documento.tsd', 'verbale.pdf'), 'verbale.pdf');
  assert.equal(
    buildExtractedFileName('182923776 beneficiario acciona.pdf (2).p7m'),
    '182923776 beneficiario acciona (2).pdf'
  );
  assert.equal(
    buildExtractedFileName('182923776.1 Benef.pdf (2).p7m'),
    '182923776.1 Benef (2).pdf'
  );
});

test('processSignedFile extracts and verifies a valid DER P7M and generates PDF report', async () => {
  const originalContent = new TextEncoder().encode('%PDF-1.4 Documento di prova firmato S.Firmalo');
  const p7mBytes = await createSignedP7m(originalContent, 'Mario Rossi');

  const result = await processSignedFile(p7mBytes, 'contratto.pdf.p7m');
  assert.equal(result.status, 'VALID');
  assert.equal(result.format, 'P7M');
  assert.equal(result.signatures.length, 1);
  assert.equal(result.signatures[0].signer.commonName, 'Mario Rossi');
  assert.equal(result.signatures[0].signer.serialNumber, 'TINIT-RSSMRA80A01H501U');
  assert.equal(result.signatures[0].digestMatchesContent, true);
  assert.equal(result.signatures[0].cryptographicSignatureValid, true);
  assert.equal(result.extractedPayload?.fileName, 'contratto.pdf');
  assert.deepEqual(result.extractedPayload?.bytes, originalContent);

  const pdfBytes = generateSignatureReportPdfBytes(result);
  const pdfHeader = new TextDecoder('ascii').decode(pdfBytes.slice(0, 5));
  assert.equal(pdfHeader, '%PDF-');
  assert.ok(pdfBytes.byteLength > 1000);
});

test('processSignedFile verifies Base64/PEM P7M and nested TSD(P7M)', async () => {
  const originalContent = new TextEncoder().encode('Contenuto autentico testuale per TSD+P7M');
  const innerP7m = await createSignedP7m(originalContent, 'Giulia Bianchi');
  const tsdBytes = await createTimeStampedDataTsd(innerP7m, 'relazione.txt.p7m');

  const result = await processSignedFile(tsdBytes, 'relazione.txt.p7m.tsd');
  assert.equal(result.format, 'P7M+TSD');
  assert.equal(result.status, 'VALID');
  assert.equal(result.layersCount, 2);
  assert.equal(result.signatures.length, 2);
  assert.equal(result.signatures[0].type, 'TIMESTAMP_TOKEN');
  assert.equal(result.signatures[1].type, 'CMS_CADES');
  assert.equal(result.signatures[1].signer.commonName, 'Giulia Bianchi');
  assert.equal(result.extractedPayload?.fileName, 'relazione.txt');
  assert.deepEqual(result.extractedPayload?.bytes, originalContent);

  // Also test PEM-encoded P7M
  const b64 = Buffer.from(innerP7m).toString('base64');
  const pem = `-----BEGIN PKCS7-----\n${b64}\n-----END PKCS7-----`;
  const pemRes = await processSignedFile(new TextEncoder().encode(pem), 'relazione.txt.p7m');
  assert.equal(pemRes.status, 'VALID');
  assert.deepEqual(pemRes.extractedPayload?.bytes, originalContent);
});

test('processSignedFile handles corrupted input gracefully without throwing', async () => {
  const corrupted = new Uint8Array([0x01, 0x02, 0x03, 0xff, 0xfe]);
  const result = await processSignedFile(corrupted, 'corrotto.p7m');
  assert.equal(result.status, 'ERROR');
  assert.ok(result.errorMessage && result.errorMessage.length > 0);
});

test('ZIP decompression isolates valid files, skips unsupported/unsafe paths, and builds output folder ZIP', async () => {
  const docBytes = new TextEncoder().encode('Testo sicuro in ZIP');
  const validP7m = await createSignedP7m(docBytes, 'Luca Verdi');

  const zip = new JSZip();
  zip.file('sottocartella/atto.txt.p7m', validP7m);
  zip.file('__MACOSX/._ghost.p7m', validP7m);
  zip.file('readme.txt', 'non firmato');
  const zipBytes = await zip.generateAsync({ type: 'uint8array' });

  const decomp = await decompressZipWithAllocation(zipBytes, {
    mode: 'isolated_workspace',
    folderName: 'tmp_test_alloc',
  });

  assert.equal(decomp.signedEntries.length, 1);
  assert.equal(decomp.signedEntries[0].relativePath, 'sottocartella/atto.txt.p7m');
  assert.equal(decomp.skippedFiles.length, 1);
  assert.equal(decomp.warnings.length, 1); // __MACOSX ignored with warning

  const processed = await processSignedFile(
    decomp.signedEntries[0].bytes,
    decomp.signedEntries[0].fileName,
    decomp.signedEntries[0].relativePath
  );
  assert.equal(processed.status, 'VALID');

  const outBlob = await buildProcessedFolderZip(
    [processed],
    true,
    generateSignatureReportPdfBytes
  );
  const outZip = await JSZip.loadAsync(await outBlob.arrayBuffer());
  assert.ok(outZip.file('sottocartella/atto.txt'));
  assert.ok(outZip.file('sottocartella/atto.txt.p7m_report.pdf'));
});

test('duplicate extracted filenames place (2) before the extension for Windows compatibility', async () => {
  const docBytes = new TextEncoder().encode('%PDF-1.4 duplicate test');
  const p7m = await createSignedP7m(docBytes, 'Anna Neri');

  const r1 = await processSignedFile(p7m, '182923776.1 Benef.pdf.p7m', 'archivio.2026/182923776.1 Benef.pdf.p7m');
  const r2 = await processSignedFile(p7m, '182923776.1 Benef.pdf.p7m', 'archivio.2026/182923776.1 Benef.pdf.p7m');

  const outBlob = await buildProcessedFolderZip([r1, r2], true, generateSignatureReportPdfBytes);
  const outZip = await JSZip.loadAsync(await outBlob.arrayBuffer());

  assert.ok(outZip.file('archivio.2026/182923776.1 Benef.pdf'));
  assert.ok(outZip.file('archivio.2026/182923776.1 Benef (2).pdf'));
  assert.ok(outZip.file('archivio.2026/182923776.1 Benef.pdf.p7m_report.pdf'));
  assert.ok(outZip.file('archivio.2026/182923776.1 Benef.pdf.p7m_report (2).pdf'));
});

test('pure-JS SubtleCrypto HTTP fallback verifies RSA PKCS1, RSA-PSS, ECDSA and rejects tampered payloads', async () => {
  const fb = createFallbackSubtleCrypto();
  const payload = new TextEncoder().encode('Verifica crittografica su connessione HTTP intranet');
  const tampered = new TextEncoder().encode('Verifica crittografica manomessa');

  // 1. Digest parity
  const nativeSha256 = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', payload));
  const fallbackSha256 = new Uint8Array(await fb.digest('SHA-256', payload));
  assert.deepEqual(fallbackSha256, nativeSha256);

  // 2. RSASSA-PKCS1-v1_5
  const rsaKeys = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );
  const rsaSig = await globalThis.crypto.subtle.sign('RSASSA-PKCS1-v1_5', rsaKeys.privateKey, payload);
  const rsaJwk = await globalThis.crypto.subtle.exportKey('jwk', rsaKeys.publicKey);
  const rsaFbKey = await fb.importKey(
    'jwk',
    rsaJwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    true,
    ['verify']
  );
  assert.equal(await fb.verify('RSASSA-PKCS1-v1_5', rsaFbKey, rsaSig, payload), true);
  assert.equal(await fb.verify('RSASSA-PKCS1-v1_5', rsaFbKey, rsaSig, tampered), false);

  // 3. RSA-PSS
  const pssKeys = await globalThis.crypto.subtle.generateKey(
    {
      name: 'RSA-PSS',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );
  const pssSig = await globalThis.crypto.subtle.sign({ name: 'RSA-PSS', saltLength: 32 }, pssKeys.privateKey, payload);
  const pssJwk = await globalThis.crypto.subtle.exportKey('jwk', pssKeys.publicKey);
  const pssFbKey = await fb.importKey(
    'jwk',
    pssJwk,
    { name: 'RSA-PSS', hash: 'SHA-256' },
    true,
    ['verify']
  );
  assert.equal(await fb.verify({ name: 'RSA-PSS', saltLength: 32 }, pssFbKey, pssSig, payload), true);
  assert.equal(await fb.verify({ name: 'RSA-PSS', saltLength: 32 }, pssFbKey, pssSig, tampered), false);

  // 4. ECDSA P-256
  const ecKeys = await globalThis.crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const ecSig = await globalThis.crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    ecKeys.privateKey,
    payload
  );
  const ecJwk = await globalThis.crypto.subtle.exportKey('jwk', ecKeys.publicKey);
  const ecFbKey = await fb.importKey(
    'jwk',
    ecJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['verify']
  );
  assert.equal(await fb.verify({ name: 'ECDSA', hash: 'SHA-256' }, ecFbKey, ecSig, payload), true);
  assert.equal(await fb.verify({ name: 'ECDSA', hash: 'SHA-256' }, ecFbKey, ecSig, tampered), false);

  // 5. End-to-end P7M + TSD verification running entirely on fallback engine
  const docBytes = new TextEncoder().encode('%PDF-1.4 Test HTTP Intranet');
  const p7mBytes = await createSignedP7m(docBytes, 'Utente HTTP');
  const tsdBytes = await createTimeStampedDataTsd(p7mBytes, 'http_doc.pdf.p7m');

  const prevEngine = pkijs.getCrypto(false);
  try {
    pkijs.setEngine(
      'test-http-fallback',
      new pkijs.CryptoEngine({
        name: 'test-http-fallback',
        crypto: {
          subtle: fb,
          getRandomValues: <T extends ArrayBufferView<ArrayBuffer>>(arr: T): T =>
            globalThis.crypto.getRandomValues(arr),
        } as unknown as Crypto,
      })
    );
    const result = await processSignedFile(tsdBytes, 'http_doc.pdf.p7m.tsd');
    assert.equal(result.status, 'VALID');
    assert.equal(result.signatures.length, 2);
    assert.equal(result.signatures[0].cryptographicSignatureValid, true);
    assert.equal(result.signatures[1].cryptographicSignatureValid, true);
    assert.deepEqual(result.extractedPayload?.bytes, docBytes);
  } finally {
    if (prevEngine) {
      pkijs.setEngine('restore-test-engine', prevEngine);
    }
  }
});

function buildSimpleTarBytes(entries: Array<{ name: string; data: Uint8Array }>): Uint8Array {
  const blocks: Uint8Array[] = [];
  const enc = new TextEncoder();

  for (const entry of entries) {
    const header = new Uint8Array(512);
    header.set(enc.encode(entry.name).subarray(0, 100), 0);
    header.set(enc.encode('0000644\0'), 100);
    header.set(enc.encode('0000000\0'), 108);
    header.set(enc.encode('0000000\0'), 116);
    header.set(enc.encode(entry.data.length.toString(8).padStart(11, '0') + '\0'), 124);
    header.set(enc.encode('00000000000\0'), 136);
    // Checksum placeholder spaces
    header.set(enc.encode('        '), 148);
    header[156] = '0'.charCodeAt(0);
    header.set(enc.encode('ustar\0'), 257);
    header.set(enc.encode('00'), 263);

    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i];
    header.set(enc.encode(sum.toString(8).padStart(6, '0') + '\0 '), 148);

    blocks.push(header);
    blocks.push(entry.data);
    const rem = entry.data.length % 512;
    if (rem > 0) {
      blocks.push(new Uint8Array(512 - rem));
    }
  }
  blocks.push(new Uint8Array(1024)); // EOF blocks

  const total = blocks.reduce((acc, b) => acc + b.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const b of blocks) {
    out.set(b, off);
    off += b.length;
  }
  return out;
}

test('decompressArchiveWithAllocation extracts nested ZIP inside TAR.GZ and standalone GZ and 7Z archives recursively', async () => {
  assert.equal(isSupportedArchive('pacchetto.7z'), true);
  assert.equal(isSupportedArchive('pacchetto.rar'), true);
  assert.equal(isSupportedArchive('pacchetto.tar'), true);
  assert.equal(isSupportedArchive('pacchetto.gz'), true);
  assert.equal(isSupportedArchive('pacchetto.tar.gz'), true);
  assert.equal(stripArchiveExtension('doc.pdf.p7m.gz'), 'doc.pdf.p7m');

  const doc1 = new TextEncoder().encode('Contenuto TAR.GZ -> ZIP -> P7M');
  const p7m1 = await createSignedP7m(doc1, 'Archivio Ricorsivo');

  // 1. Inner ZIP inside TAR.GZ
  const innerZip = new JSZip();
  innerZip.file('interno/verbale.txt.p7m', p7m1);
  const innerZipBytes = await innerZip.generateAsync({ type: 'uint8array' });

  const tarBytes = buildSimpleTarBytes([
    { name: 'busta/inner.zip', data: innerZipBytes },
    { name: 'diretto.txt.p7m', data: p7m1 },
  ]);
  const tarGzBytes = gzipSync(tarBytes);

  const tarRes = await decompressArchiveWithAllocation(tarGzBytes, 'pacchetto.tar.gz', {
    mode: 'isolated_workspace',
    folderName: 'tmp_targz_test',
  });
  assert.equal(tarRes.signedEntries.length, 2);
  assert.ok(tarRes.signedEntries.some((e) => e.relativePath === 'diretto.txt.p7m'));
  assert.ok(tarRes.signedEntries.some((e) => e.relativePath === 'busta/inner/interno/verbale.txt.p7m'));
  assert.ok(tarRes.logEvents.some((ev) => ev.operation === 'ARCHIVIO ANNIDATO'));

  // 2. Standalone .gz wrapping a .p7m
  const gzOnly = gzipSync(p7m1);
  const gzRes = await decompressArchiveWithAllocation(gzOnly, 'singolo.txt.p7m.gz', {
    mode: 'isolated_workspace',
    folderName: 'tmp_gz_test',
  });
  assert.equal(gzRes.signedEntries.length, 1);
  assert.equal(gzRes.signedEntries[0].fileName, 'singolo.txt.p7m');

  // 3. Real .7z archive created via 7z-wasm
  const wasmBuf = fs.readFileSync(path.resolve('node_modules/7z-wasm/7zz.wasm'));
  const sevenZip = await SevenZipFactory({
    wasmBinary: wasmBuf.buffer.slice(wasmBuf.byteOffset, wasmBuf.byteOffset + wasmBuf.byteLength),
    print: () => {},
    printErr: () => {},
  });
  sevenZip.FS.writeFile('/sample.txt.p7m', p7m1);
  sevenZip.callMain(['a', '/sample.7z', '/sample.txt.p7m']);
  const sevenZipBytes = new Uint8Array(sevenZip.FS.readFile('/sample.7z', { encoding: 'binary' }));

  const res7z = await decompressArchiveWithAllocation(sevenZipBytes, 'sample.7z', {
    mode: 'isolated_workspace',
    folderName: 'tmp_7z_test',
  });
  assert.equal(res7z.signedEntries.length, 1);
  assert.equal(res7z.signedEntries[0].fileName, 'sample.txt.p7m');
  const verified7z = await processSignedFile(res7z.signedEntries[0].bytes, res7z.signedEntries[0].fileName);
  assert.equal(verified7z.status, 'VALID');
  assert.deepEqual(verified7z.extractedPayload?.bytes, doc1);
});


