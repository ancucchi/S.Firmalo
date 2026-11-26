import { p256, p384, p521 } from '@noble/curves/nist.js';
import { sha1 } from '@noble/hashes/legacy.js';
import { sha256, sha384, sha512 } from '@noble/hashes/sha2.js';

type SupportedHashName = 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512';

interface FallbackCryptoKey {
  readonly __isFallbackKey: true;
  readonly type: 'public';
  readonly extractable: boolean;
  readonly algorithm: KeyAlgorithm;
  readonly usages: KeyUsage[];
  readonly jwk: JsonWebKey;
}

const HASH_FUNCTIONS: Record<SupportedHashName, (data: Uint8Array) => Uint8Array> = {
  'SHA-1': (data) => sha1(data),
  'SHA-256': (data) => sha256(data),
  'SHA-384': (data) => sha384(data),
  'SHA-512': (data) => sha512(data),
};

// DER-encoded DigestInfo prefixes (RFC 8017 Section 9.2)
const DIGEST_INFO_PREFIX_WITH_NULL: Record<SupportedHashName, Uint8Array> = {
  'SHA-1': new Uint8Array([
    0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
  ]),
  'SHA-256': new Uint8Array([
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
  ]),
  'SHA-384': new Uint8Array([
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
  ]),
  'SHA-512': new Uint8Array([
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
  ]),
};

const DIGEST_INFO_PREFIX_NO_NULL: Record<SupportedHashName, Uint8Array> = {
  'SHA-1': new Uint8Array([
    0x30, 0x1f, 0x30, 0x07, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x04, 0x14,
  ]),
  'SHA-256': new Uint8Array([
    0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04,
    0x20,
  ]),
  'SHA-384': new Uint8Array([
    0x30, 0x3f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x04,
    0x30,
  ]),
  'SHA-512': new Uint8Array([
    0x30, 0x4f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x04,
    0x40,
  ]),
};

function toUint8Array(data: BufferSource): Uint8Array {
  if (data instanceof Uint8Array) return data;
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return new Uint8Array(data);
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function normalizeAlgorithmName(alg: AlgorithmIdentifier | { name: string }): string {
  return (typeof alg === 'string' ? alg : alg.name).toUpperCase();
}

function normalizeHashName(alg: AlgorithmIdentifier): SupportedHashName {
  const name = normalizeAlgorithmName(alg);
  if (name === 'SHA-1' || name === 'SHA1') return 'SHA-1';
  if (name === 'SHA-256' || name === 'SHA256') return 'SHA-256';
  if (name === 'SHA-384' || name === 'SHA384') return 'SHA-384';
  if (name === 'SHA-512' || name === 'SHA512') return 'SHA-512';
  throw new Error(`Algoritmo di hash non supportato dal motore di fallback: ${name}`);
}

function base64UrlToBytes(input: string): Uint8Array {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

function bigIntToFixedBytes(value: bigint, length: number): Uint8Array {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  if (modulus <= 1n) return 0n;
  let result = 1n;
  let b = base % modulus;
  let e = exponent;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % modulus;
    }
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

function bitLength(value: bigint): number {
  if (value === 0n) return 0;
  return value.toString(2).length;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function mgf1(
  seed: Uint8Array,
  maskLen: number,
  hashFn: (data: Uint8Array) => Uint8Array
): Uint8Array {
  const out = new Uint8Array(maskLen);
  const input = new Uint8Array(seed.length + 4);
  input.set(seed, 0);
  let offset = 0;
  let counter = 0;

  while (offset < maskLen) {
    input[seed.length] = (counter >>> 24) & 0xff;
    input[seed.length + 1] = (counter >>> 16) & 0xff;
    input[seed.length + 2] = (counter >>> 8) & 0xff;
    input[seed.length + 3] = counter & 0xff;
    const digest = hashFn(input);
    const take = Math.min(digest.length, maskLen - offset);
    out.set(digest.subarray(0, take), offset);
    offset += take;
    counter++;
  }

  return out;
}

function verifyRsassaPkcs1v15(
  jwk: JsonWebKey,
  hashName: SupportedHashName,
  signatureBytes: Uint8Array,
  dataBytes: Uint8Array
): boolean {
  if (!jwk.n || !jwk.e) return false;
  const nBytes = base64UrlToBytes(jwk.n);
  const eBytes = base64UrlToBytes(jwk.e);
  const k = nBytes.length;
  if (k === 0 || signatureBytes.length !== k) return false;

  const n = bytesToBigInt(nBytes);
  const e = bytesToBigInt(eBytes);
  const s = bytesToBigInt(signatureBytes);
  if (n <= 1n || e <= 1n || s >= n) return false;

  const m = modPow(s, e, n);
  const em = bigIntToFixedBytes(m, k);
  const digest = HASH_FUNCTIONS[hashName](dataBytes);

  const checkWithPrefix = (prefix: Uint8Array): boolean => {
    const tLen = prefix.length + digest.length;
    if (k < tLen + 11) return false;
    const psLen = k - tLen - 3;
    if (em[0] !== 0x00 || em[1] !== 0x01) return false;
    for (let i = 2; i < 2 + psLen; i++) {
      if (em[i] !== 0xff) return false;
    }
    if (em[2 + psLen] !== 0x00) return false;
    const prefixStart = 3 + psLen;
    if (!bytesEqual(em.subarray(prefixStart, prefixStart + prefix.length), prefix)) {
      return false;
    }
    return bytesEqual(em.subarray(prefixStart + prefix.length), digest);
  };

  return (
    checkWithPrefix(DIGEST_INFO_PREFIX_WITH_NULL[hashName]) ||
    checkWithPrefix(DIGEST_INFO_PREFIX_NO_NULL[hashName])
  );
}

function verifyRsaPss(
  jwk: JsonWebKey,
  hashName: SupportedHashName,
  saltLength: number,
  signatureBytes: Uint8Array,
  dataBytes: Uint8Array
): boolean {
  if (!jwk.n || !jwk.e) return false;
  const nBytes = base64UrlToBytes(jwk.n);
  const eBytes = base64UrlToBytes(jwk.e);
  const n = bytesToBigInt(nBytes);
  const e = bytesToBigInt(eBytes);
  const s = bytesToBigInt(signatureBytes);
  if (n <= 1n || e <= 1n || s >= n) return false;

  const modBits = bitLength(n);
  const k = Math.ceil(modBits / 8);
  if (signatureBytes.length !== k) return false;

  const emBits = modBits - 1;
  const emLen = Math.ceil(emBits / 8);

  const m = modPow(s, e, n);
  const rawEm = bigIntToFixedBytes(m, k);
  if (emLen < k && rawEm[0] !== 0x00) return false;
  const em = emLen < k ? rawEm.subarray(k - emLen) : rawEm;

  const hashFn = HASH_FUNCTIONS[hashName];
  const mHash = hashFn(dataBytes);
  const hLen = mHash.length;
  const sLen = saltLength;

  if (emLen < hLen + sLen + 2) return false;
  if (em[emLen - 1] !== 0xbc) return false;

  const dbLen = emLen - hLen - 1;
  const maskedDB = em.subarray(0, dbLen);
  const H = em.subarray(dbLen, dbLen + hLen);

  const zeroBits = 8 * emLen - emBits;
  if (zeroBits > 0) {
    const topMask = 0xff << (8 - zeroBits);
    if ((maskedDB[0] & topMask) !== 0) return false;
  }

  const dbMask = mgf1(H, dbLen, hashFn);
  const db = new Uint8Array(dbLen);
  for (let i = 0; i < dbLen; i++) {
    db[i] = maskedDB[i] ^ dbMask[i];
  }
  if (zeroBits > 0) {
    db[0] &= 0xff >>> zeroBits;
  }

  const psEnd = emLen - hLen - sLen - 2;
  for (let i = 0; i < psEnd; i++) {
    if (db[i] !== 0x00) return false;
  }
  if (db[psEnd] !== 0x01) return false;

  const salt = db.subarray(dbLen - sLen);
  const mPrime = new Uint8Array(8 + hLen + sLen);
  mPrime.set(mHash, 8);
  mPrime.set(salt, 8 + hLen);
  const hPrime = hashFn(mPrime);

  return bytesEqual(H, hPrime);
}

function padLeftToSize(bytes: Uint8Array, size: number): Uint8Array | null {
  if (bytes.length === size) return bytes;
  if (bytes.length > size) {
    // Allow stripped/extra leading zero bytes if value fits
    const offset = bytes.length - size;
    for (let i = 0; i < offset; i++) {
      if (bytes[i] !== 0x00) return null;
    }
    return bytes.subarray(offset);
  }
  const out = new Uint8Array(size);
  out.set(bytes, size - bytes.length);
  return out;
}

function verifyEcdsa(
  jwk: JsonWebKey,
  hashName: SupportedHashName,
  signatureBytes: Uint8Array,
  dataBytes: Uint8Array
): boolean {
  if (!jwk.x || !jwk.y || !jwk.crv) return false;

  const curveInfo =
    jwk.crv === 'P-256'
      ? { curve: p256, coordLen: 32 }
      : jwk.crv === 'P-384'
      ? { curve: p384, coordLen: 48 }
      : jwk.crv === 'P-521'
      ? { curve: p521, coordLen: 66 }
      : null;

  if (!curveInfo) return false;

  const xBytes = padLeftToSize(base64UrlToBytes(jwk.x), curveInfo.coordLen);
  const yBytes = padLeftToSize(base64UrlToBytes(jwk.y), curveInfo.coordLen);
  if (!xBytes || !yBytes) return false;

  const publicKey = new Uint8Array(1 + curveInfo.coordLen * 2);
  publicKey[0] = 0x04;
  publicKey.set(xBytes, 1);
  publicKey.set(yBytes, 1 + curveInfo.coordLen);

  const digest = HASH_FUNCTIONS[hashName](dataBytes);

  try {
    return curveInfo.curve.verify(signatureBytes, digest, publicKey, {
      prehash: false,
      lowS: false,
      format: 'compact',
    });
  } catch {
    return false;
  }
}

export function createFallbackSubtleCrypto(): SubtleCrypto {
  const unsupported = (name: string) => () => {
    throw new Error(`Funzione WebCrypto "${name}" non supportata nel motore HTTP di fallback.`);
  };

  return {
    async digest(algorithm: AlgorithmIdentifier, data: BufferSource): Promise<ArrayBuffer> {
      const hashName = normalizeHashName(algorithm);
      const result = HASH_FUNCTIONS[hashName](toUint8Array(data));
      return toArrayBuffer(result);
    },

    async importKey(
      format: KeyFormat,
      keyData: JsonWebKey | BufferSource,
      algorithm: AlgorithmIdentifier | RsaHashedImportParams | EcKeyImportParams,
      extractable: boolean,
      keyUsages: KeyUsage[]
    ): Promise<CryptoKey> {
      if (format !== 'jwk' || keyData instanceof ArrayBuffer || ArrayBuffer.isView(keyData)) {
        throw new Error('Il motore di fallback supporta solo l\'importazione di chiavi pubbliche JWK.');
      }
      const normalizedAlg: KeyAlgorithm =
        typeof algorithm === 'string' ? { name: algorithm } : { ...algorithm };
      const key: FallbackCryptoKey = {
        __isFallbackKey: true,
        type: 'public',
        extractable,
        algorithm: normalizedAlg,
        usages: [...keyUsages],
        jwk: keyData,
      };
      return key as unknown as CryptoKey;
    },

    async verify(
      algorithm: AlgorithmIdentifier | RsaPssParams | EcdsaParams,
      key: CryptoKey,
      signature: BufferSource,
      data: BufferSource
    ): Promise<boolean> {
      const fbKey = key as unknown as FallbackCryptoKey;
      if (!fbKey || !fbKey.__isFallbackKey || !fbKey.jwk) {
        throw new Error('Chiave crittografica non valida per la verifica.');
      }

      const algName = normalizeAlgorithmName(algorithm);
      const sigBytes = toUint8Array(signature);
      const dataBytes = toUint8Array(data);

      if (algName === 'RSASSA-PKCS1-V1_5') {
        const keyParams = fbKey.algorithm as Partial<RsaHashedImportParams>;
        const hashSource =
          typeof algorithm === 'object' && 'hash' in algorithm && algorithm.hash
            ? algorithm.hash
            : keyParams.hash;
        if (!hashSource) return false;
        const hashName = normalizeHashName(hashSource);
        return verifyRsassaPkcs1v15(fbKey.jwk, hashName, sigBytes, dataBytes);
      }

      if (algName === 'RSA-PSS') {
        const keyParams = fbKey.algorithm as Partial<RsaHashedImportParams>;
        const pssParams = typeof algorithm === 'object' ? (algorithm as RsaPssParams) : undefined;
        if (!keyParams.hash) return false;
        const hashName = normalizeHashName(keyParams.hash);
        const saltLength =
          typeof pssParams?.saltLength === 'number'
            ? pssParams.saltLength
            : HASH_FUNCTIONS[hashName](new Uint8Array(0)).length;
        return verifyRsaPss(fbKey.jwk, hashName, saltLength, sigBytes, dataBytes);
      }

      if (algName === 'ECDSA') {
        const ecdsaParams = typeof algorithm === 'object' ? (algorithm as EcdsaParams) : undefined;
        if (!ecdsaParams?.hash) return false;
        const hashName = normalizeHashName(ecdsaParams.hash);
        return verifyEcdsa(fbKey.jwk, hashName, sigBytes, dataBytes);
      }

      return false;
    },

    encrypt: unsupported('encrypt') as SubtleCrypto['encrypt'],
    decrypt: unsupported('decrypt') as SubtleCrypto['decrypt'],
    sign: unsupported('sign') as SubtleCrypto['sign'],
    deriveKey: unsupported('deriveKey') as SubtleCrypto['deriveKey'],
    deriveBits: unsupported('deriveBits') as SubtleCrypto['deriveBits'],
    generateKey: unsupported('generateKey') as SubtleCrypto['generateKey'],
    wrapKey: unsupported('wrapKey') as SubtleCrypto['wrapKey'],
    unwrapKey: unsupported('unwrapKey') as SubtleCrypto['unwrapKey'],
    exportKey: unsupported('exportKey') as SubtleCrypto['exportKey'],
  };
}
