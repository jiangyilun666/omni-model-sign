import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  SIGNATURE_ALGORITHM,
  SIGNATURE_PREFIX,
  generateKeyPair,
  payloadForDigest,
  sha256OfBuffer,
  sha256OfFile,
  signDigestHex,
  signFile,
  verifyDigestHex,
  verifyEnvelope,
  verifyFile,
} from '../src/index.ts';

const tmp = () => mkdtempSync(join(tmpdir(), 'omni-model-sign-'));
const model = Buffer.from('GGUF\x00fake model bytes for omni-model-sign tests\n'.repeat(100));

test('generated P-256 key pair signs and verifies the prefixed digest', () => {
  const keys = generateKeyPair();
  assert.match(keys.privateKeyPem, /BEGIN PRIVATE KEY/);
  assert.match(keys.publicKeyPem, /BEGIN PUBLIC KEY/);
  const digest = sha256OfBuffer(model);
  assert.equal(digest.length, 64);
  assert.equal(payloadForDigest(digest), `${SIGNATURE_PREFIX}${digest}`);
  const signature = signDigestHex(digest, keys.privateKeyPem);
  assert.equal(verifyDigestHex(digest, signature, keys.publicKeyPem), true);
  assert.equal(verifyDigestHex(digest, signature, generateKeyPair().publicKeyPem), false);
  assert.equal(verifyDigestHex('0'.repeat(64), signature, keys.publicKeyPem), false);
  assert.equal(verifyDigestHex(digest, '', keys.publicKeyPem), false);
  assert.equal(verifyDigestHex(digest, 'not-base64', keys.publicKeyPem), false);
});

test('signFile writes a detached envelope and verifyFile reports each state', async () => {
  const dir = tmp();
  try {
    const keys = generateKeyPair();
    const file = join(dir, 'model.gguf');
    writeFileSync(file, model);
    const { envelope, outPath } = await signFile(file, keys.privateKeyPem);
    assert.equal(outPath, `${file}.sig`);
    assert.equal(envelope.algorithm, SIGNATURE_ALGORITHM);
    assert.equal(envelope.file, 'model.gguf');
    assert.equal(envelope.sizeBytes, model.length);
    assert.equal(envelope.payload, `${SIGNATURE_PREFIX}${await sha256OfFile(file)}`);
    assert.equal(JSON.parse(readFileSync(outPath, 'utf8')).payload, envelope.payload);

    const verified = await verifyFile(file, keys.publicKeyPem);
    assert.equal(verified.ok && verified.state, 'signature_verified');
    assert.equal(verified.ok && verified.signatureFile, true);
    assert.equal(verified.ok && verified.sizeBytes, model.length);
    assert.equal(verified.ok && verified.sha256, sha256OfBuffer(model));

    // Tampered model body (same length) → signature_failed with bad-payload (digest changed, envelope unchanged).
    const flipped = Buffer.from(model);
    flipped[0] = (flipped[0] ?? 0) ^ 0xff;
    writeFileSync(file, flipped);
    const tampered = await verifyFile(file, keys.publicKeyPem);
    assert.equal(tampered.ok && tampered.state, 'signature_failed');
    assert.equal(tampered.ok && tampered.reason, 'bad-payload');

    // Restore the file, tamper the signature only → bad-signature.
    writeFileSync(file, model);
    const sig = JSON.parse(readFileSync(outPath, 'utf8'));
    const badSig = { ...sig, signature: Buffer.alloc(64, 1).toString('base64') };
    writeFileSync(outPath, JSON.stringify(badSig));
    const bad = await verifyFile(file, keys.publicKeyPem);
    assert.equal(bad.ok && bad.state, 'signature_failed');
    assert.equal(bad.ok && bad.reason, 'bad-signature');

    // Wrong metadata → size-mismatch before cryptographic verification.
    writeFileSync(outPath, JSON.stringify({ ...sig, sizeBytes: sig.sizeBytes + 1 }));
    const wrongSize = await verifyFile(file, keys.publicKeyPem);
    assert.equal(wrongSize.ok && wrongSize.reason, 'size-mismatch');

    // Malformed envelope and wrong algorithm.
    writeFileSync(outPath, 'not json');
    assert.equal((await verifyFile(file, keys.publicKeyPem)).ok && ((await verifyFile(file, keys.publicKeyPem)) as { reason?: string }).reason, 'bad-envelope');
    writeFileSync(outPath, JSON.stringify({ ...sig, algorithm: 'RSA-SHA1' }));
    assert.equal(((await verifyFile(file, keys.publicKeyPem)) as { reason?: string }).reason, 'algorithm-mismatch');

    // Different key → bad-signature.
    writeFileSync(outPath, JSON.stringify(sig));
    assert.equal(((await verifyFile(file, generateKeyPair().publicKeyPem)) as { reason?: string }).reason, 'bad-signature');

    // No .sig → unverified (not failed).
    rmSync(outPath);
    const missing = await verifyFile(file, keys.publicKeyPem);
    assert.equal(missing.ok && missing.state, 'unverified');
    assert.equal(missing.ok && missing.reason, 'missing-signature');

    // Missing model / invalid public key are structured errors, never throws.
    assert.deepEqual(await verifyFile(join(dir, 'nope.gguf'), keys.publicKeyPem), { ok: false, code: 'MODEL_FILE_MISSING', path: join(dir, 'nope.gguf') });
    assert.deepEqual(await verifyFile(file, 'not a key'), { ok: false, code: 'MODEL_PUBLIC_KEY_INVALID' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyEnvelope is pure and rejects bad payloads / signatures / algorithms', () => {
  const keys = generateKeyPair();
  const digest = sha256OfBuffer('hello');
  const signature = signDigestHex(digest, keys.privateKeyPem);
  const envelope = { algorithm: SIGNATURE_ALGORITHM, payload: payloadForDigest(digest), signature };
  assert.deepEqual(verifyEnvelope(envelope, digest, keys.publicKeyPem), { ok: true });
  assert.equal(verifyEnvelope(envelope, '1'.repeat(64), keys.publicKeyPem).reason, 'bad-payload');
  assert.equal(verifyEnvelope({ ...envelope, signature: '' }, digest, keys.publicKeyPem).reason, 'bad-signature');
  assert.equal(verifyEnvelope({ ...envelope, algorithm: 'x' }, digest, keys.publicKeyPem).reason, 'algorithm-mismatch');
  assert.equal(verifyEnvelope(null, digest, keys.publicKeyPem).reason, 'bad-envelope');
});

test('CLI: keygen, sign, verify exit codes and JSON output', () => {
  const dir = tmp();
  const cli = resolve('src/cli.ts');
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { cwd: dir, encoding: 'utf8' });
  try {
    const keygen = run('keygen', '--private', 'priv.pem', '--public', 'pub.pem');
    assert.equal(keygen.status, 0, keygen.stderr);
    assert.match(readFileSync(join(dir, 'pub.pem'), 'utf8'), /BEGIN PUBLIC KEY/);
    // Refuses to overwrite without --force.
    assert.equal(run('keygen', '--private', 'priv.pem', '--public', 'pub.pem').status, 2);

    writeFileSync(join(dir, 'm.gguf'), model);
    const sign = run('sign', 'm.gguf', '--key', 'priv.pem');
    assert.equal(sign.status, 0, sign.stderr);
    assert.match(sign.stdout, /signed m\.gguf/);
    assert.match(sign.stdout, /sha256:[0-9a-f]{64}/);
    assert.equal(JSON.parse(readFileSync(join(dir, 'm.gguf.sig'), 'utf8')).algorithm, SIGNATURE_ALGORITHM);

    const verify = run('verify', 'm.gguf', '--key', 'pub.pem', '--json');
    assert.equal(verify.status, 0, verify.stderr);
    const parsed = JSON.parse(verify.stdout);
    assert.equal(parsed.state, 'signature_verified');
    assert.match(run('verify', 'm.gguf', '--key', 'pub.pem').stdout, /signature verified: m\.gguf/);

    writeFileSync(join(dir, 'm.gguf'), Buffer.concat([model, Buffer.from('!')]));
    const bad = run('verify', 'm.gguf', '--key', 'pub.pem', '--json');
    assert.equal(bad.status, 1);
    const badParsed = JSON.parse(bad.stdout);
    assert.equal(badParsed.state, 'signature_failed');

    // Missing key or file → usage/IO error exit 2.
    assert.equal(run('verify', 'nope.gguf', '--key', 'pub.pem').status, 2);
    assert.equal(run('sign', 'm.gguf').status, 2);
    assert.equal(run('nonsense').status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
