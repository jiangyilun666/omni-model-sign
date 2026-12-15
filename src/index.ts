/**
 * omni-model-sign — provenance signatures for local AI model files.
 *
 * Format: a detached JSON envelope `<file>.sig` containing ECDSA P-256 / SHA-256
 * (IEEE-P1363 r||s) over the UTF-8 string `omni-model-v1:<sha256 hex of the file>`.
 * The same format is verified by Omni's Electron main process and WebCrypto mirror.
 */
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { createReadStream, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';

export const SIGNATURE_PREFIX = 'omni-model-v1:';
export const SIGNATURE_ALGORITHM = 'ECDSA-P256-SHA256';
export const SIGNATURE_EXTENSION = '.sig';

export interface ModelSignature {
  algorithm: typeof SIGNATURE_ALGORITHM;
  payload: string;
  /** Base64 IEEE-P1363 (raw r||s) ECDSA signature. */
  signature: string;
  file: string;
  sizeBytes: number;
}

export type VerifyState = 'signature_verified' | 'signature_failed' | 'unverified';
export type VerifyReason =
  | 'missing-signature'
  | 'bad-envelope'
  | 'algorithm-mismatch'
  | 'bad-payload'
  | 'size-mismatch'
  | 'bad-signature';

export type VerifyResult =
  | {
      ok: true;
      state: VerifyState;
      path: string;
      name: string;
      sizeBytes: number;
      sha256: string;
      signatureFile: boolean;
      reason?: VerifyReason;
    }
  | { ok: false; code: 'MODEL_FILE_MISSING' | 'MODEL_FILE_UNREADABLE' | 'MODEL_PUBLIC_KEY_INVALID'; path?: string };

export interface KeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
}

/** Generate a fresh P-256 key pair in PEM (PKCS#8 private / SPKI public). */
export function generateKeyPair(): KeyPair {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

export function payloadForDigest(digestHex: string): string {
  return `${SIGNATURE_PREFIX}${digestHex}`;
}

export function sha256OfBuffer(data: Uint8Array | string): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Streamed SHA-256 of a file (never loads the whole model into memory). */
export function sha256OfFile(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('error', reject);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

export function signDigestHex(digestHex: string, privateKeyPem: string): string {
  const key = createPrivateKey(privateKeyPem);
  const payload = Buffer.from(payloadForDigest(digestHex), 'utf8');
  return sign('sha256', payload, { key, dsaEncoding: 'ieee-p1363' }).toString('base64');
}

/** Verify a base64 signature over the digest-derived payload. Never throws. */
export function verifyDigestHex(digestHex: string, signatureBase64: string, publicKeyPem: string): boolean {
  try {
    const signature = Buffer.from(String(signatureBase64 ?? ''), 'base64');
    if (signature.length === 0) return false;
    const key = createPublicKey(publicKeyPem);
    return verify('sha256', Buffer.from(payloadForDigest(digestHex), 'utf8'), { key, dsaEncoding: 'ieee-p1363' }, signature);
  } catch {
    return false;
  }
}

/** Check an already parsed envelope against a digest and public key (pure; no IO). */
export function verifyEnvelope(envelope: unknown, digestHex: string, publicKeyPem: string): { ok: boolean; reason?: VerifyReason } {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) return { ok: false, reason: 'bad-envelope' };
  const record = envelope as Record<string, unknown>;
  if (record.algorithm !== SIGNATURE_ALGORITHM) return { ok: false, reason: 'algorithm-mismatch' };
  if (typeof record.signature !== 'string' || record.signature.length === 0) return { ok: false, reason: 'bad-signature' };
  const expectedPayload = payloadForDigest(digestHex);
  if (record.payload !== expectedPayload) return { ok: false, reason: 'bad-payload' };
  return verifyDigestHex(digestHex, record.signature, publicKeyPem) ? { ok: true } : { ok: false, reason: 'bad-signature' };
}

/**
 * Sign a model file: hash it (streamed), sign the prefixed digest, and write
 * `<file>.sig` (or `options.outPath`). Returns the envelope and the written path.
 */
export async function signFile(
  filePath: string,
  privateKeyPem: string,
  options: { outPath?: string } = {},
): Promise<{ envelope: ModelSignature; outPath: string }> {
  if (!existsSync(filePath)) throw new Error('MODEL_FILE_MISSING');
  const stat = statSync(filePath);
  if (!stat.isFile()) throw new Error('MODEL_FILE_MISSING');
  const digest = await sha256OfFile(filePath);
  const envelope: ModelSignature = {
    algorithm: SIGNATURE_ALGORITHM,
    payload: payloadForDigest(digest),
    signature: signDigestHex(digest, privateKeyPem),
    file: basename(filePath),
    sizeBytes: stat.size,
  };
  const outPath = options.outPath ?? `${filePath}${SIGNATURE_EXTENSION}`;
  writeFileSync(outPath, `${JSON.stringify(envelope, null, 2)}\n`, 'utf8');
  return { envelope, outPath };
}

/**
 * Verify a model file on disk. Never throws for file/format problems:
 * - no `.sig` → `unverified`;
 * - any mismatch / parse error / bad signature → `signature_failed`;
 * - payload + signature + declared size all match → `signature_verified`.
 * The public key is validated up-front so a malformed key is not reported as a bad signature.
 */
export async function verifyFile(
  filePath: string,
  publicKeyPem: string,
  options: { sigPath?: string } = {},
): Promise<VerifyResult> {
  try {
    createPublicKey(publicKeyPem);
  } catch {
    return { ok: false, code: 'MODEL_PUBLIC_KEY_INVALID' };
  }
  if (!existsSync(filePath)) return { ok: false, code: 'MODEL_FILE_MISSING', path: filePath };
  let stat;
  try {
    stat = statSync(filePath);
  } catch {
    return { ok: false, code: 'MODEL_FILE_MISSING', path: filePath };
  }
  if (!stat.isFile()) return { ok: false, code: 'MODEL_FILE_MISSING', path: filePath };
  let digest: string;
  try {
    digest = await sha256OfFile(filePath);
  } catch {
    return { ok: false, code: 'MODEL_FILE_UNREADABLE', path: filePath };
  }
  const sigPath = options.sigPath ?? `${filePath}${SIGNATURE_EXTENSION}`;
  const base = { ok: true as const, path: filePath, name: basename(filePath), sizeBytes: stat.size, sha256: digest };
  if (!existsSync(sigPath)) {
    return { ...base, state: 'unverified', signatureFile: false, reason: 'missing-signature' };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(sigPath, 'utf8'));
  } catch {
    return { ...base, state: 'signature_failed', signatureFile: true, reason: 'bad-envelope' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ...base, state: 'signature_failed', signatureFile: true, reason: 'bad-envelope' };
  }
  const declaredSize = (parsed as Record<string, unknown>).sizeBytes;
  if (typeof declaredSize === 'number' && Number.isFinite(declaredSize) && declaredSize !== stat.size) {
    return { ...base, state: 'signature_failed', signatureFile: true, reason: 'size-mismatch' };
  }
  const checked = verifyEnvelope(parsed, digest, publicKeyPem);
  return checked.ok
    ? { ...base, state: 'signature_verified', signatureFile: true }
    : { ...base, state: 'signature_failed', signatureFile: true, ...(checked.reason ? { reason: checked.reason } : {}) };
}
