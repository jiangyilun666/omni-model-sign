#!/usr/bin/env node
/**
 * omni-model-sign CLI — sign and verify local AI model files.
 *
 *   node src/cli.ts keygen [--private key.pem] [--public key.pem] [--force]
 *   node src/cli.ts sign   <model-file> --key private.pem [--out model-file.sig]
 *   node src/cli.ts verify <model-file> --key public.pem  [--sig model-file.sig] [--json]
 *
 * Exit codes: 0 verified/ok · 1 verification failed · 2 usage or I/O error.
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { generateKeyPair, signFile, verifyFile } from './index.ts';

const USAGE = `omni-model-sign — ECDSA P-256 provenance signatures for local AI model files

  keygen [--private model-signing-key.pem] [--public model-public-key.pem] [--force]
  sign   <model-file> --key <private-key.pem> [--out <model-file.sig>]
  verify <model-file> --key <public-key.pem>  [--sig <model-file.sig>] [--json]

Format: ${'omni-model-v1:'}<sha256 of file> signed with ECDSA P-256 / SHA-256 (IEEE-P1363),
stored as a detached JSON envelope in <model-file>.sig.`;

function flag(args: string[], name: string): string | undefined {
  const index = args.indexOf(name);
  return index >= 0 ? args[index + 1] : undefined;
}

function fail(message: string, code = 2): never {
  console.error(`error: ${message}`);
  process.exit(code);
}

const argv = process.argv.slice(2);
const command = argv[0];
if (!command || command === '--help' || command === '-h' || command === 'help') {
  console.log(USAGE);
  process.exit(command ? 0 : 2);
}

try {
  if (command === 'keygen') {
    const privatePath = flag(argv, '--private') ?? 'model-signing-key.pem';
    const publicPath = flag(argv, '--public') ?? 'model-public-key.pem';
    const force = argv.includes('--force');
    if (!force && (existsSync(privatePath) || existsSync(publicPath))) {
      fail(`refusing to overwrite ${existsSync(privatePath) ? privatePath : publicPath} (pass --force)`);
    }
    const keys = generateKeyPair();
    writeFileSync(privatePath, keys.privateKeyPem, { encoding: 'utf8', mode: 0o600 });
    writeFileSync(publicPath, keys.publicKeyPem, 'utf8');
    console.log(`private key: ${privatePath} (keep offline)`);
    console.log(`public key:  ${publicPath} (ship with the verifier)`);
    process.exit(0);
  }

  if (command === 'sign') {
    const file = argv[1];
    const keyPath = flag(argv, '--key');
    if (!file || !keyPath) fail(`usage: sign <model-file> --key <private-key.pem> [--out <sig>]\n\n${USAGE}`);
    if (!existsSync(file)) fail(`not found: ${file}`);
    if (!existsSync(keyPath)) fail(`not found: ${keyPath}`);
    const outPath = flag(argv, '--out');
    const { envelope, outPath: written } = await signFile(file, readFileSync(keyPath, 'utf8'), outPath ? { outPath } : {});
    console.log(`signed ${envelope.file} (${envelope.sizeBytes} bytes)`);
    console.log(`sha256:${envelope.payload.slice('omni-model-v1:'.length)}`);
    console.log(`signature: ${written}`);
    process.exit(0);
  }

  if (command === 'verify') {
    const file = argv[1];
    const keyPath = flag(argv, '--key');
    if (!file || !keyPath) fail(`usage: verify <model-file> --key <public-key.pem> [--sig <sig>] [--json]\n\n${USAGE}`);
    if (!existsSync(keyPath)) fail(`not found: ${keyPath}`);
    const sigPath = flag(argv, '--sig');
    const result = await verifyFile(file, readFileSync(keyPath, 'utf8'), sigPath ? { sigPath } : {});
    if (argv.includes('--json')) console.log(JSON.stringify(result, null, 2));
    if (!result.ok) {
      if (!argv.includes('--json')) console.error(`error: ${result.code}`);
      process.exit(2);
    }
    const verdict = result.state === 'signature_verified' ? 'signature verified' : result.state === 'unverified' ? 'no signature file' : `signature INVALID (${result.reason ?? 'mismatch'})`;
    if (!argv.includes('--json')) {
      console.log(`${verdict}: ${result.name}`);
      if (result.state !== 'signature_verified') console.log(`sha256:${result.sha256}`);
    }
    process.exit(result.state === 'signature_verified' ? 0 : 1);
  }

  fail(`unknown command: ${command}\n\n${USAGE}`);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
