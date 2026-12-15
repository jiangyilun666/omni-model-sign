# omni-model-sign — format specification (v0.1)

## 1. Payload

For a file with lowercase hex SHA-256 digest `D`, the signed payload is the UTF-8 string:

```
omni-model-v1:<D>
```

The 64 hex characters are lowercase. The same payload format is verified by Omni's
Electron main-process verifier and its WebCrypto mirror, so signatures are portable
between tools.

## 2. Signature

- Algorithm: **ECDSA over P-256 (prime256v1 / secp256r1)** with **SHA-256**.
- Signature encoding: **IEEE-P1363** raw `r||s` (64 bytes), base64-encoded in the envelope.
- Private key input: PEM (PKCS#8). Public key input: PEM (SPKI). Generated key pairs use
  those encodings.

## 3. Detached envelope (`<file>.sig`)

A UTF-8 JSON object:

| Field | Type | Meaning |
| --- | --- | --- |
| `algorithm` | string | MUST equal `ECDSA-P256-SHA256` |
| `payload` | string | MUST equal `omni-model-v1:<D>` for the file's current digest |
| `signature` | string | base64 ECDSA P-256 IEEE-P1363 signature over the payload bytes |
| `file` | string | advisory basename the signer saw |
| `sizeBytes` | number | advisory file size; `verifyFile` rejects a mismatch |

## 4. Verification states and order

`verifyFile(file, publicKeyPem, { sigPath? })`:

1. Missing/unreadable model → `{ ok: false, code: 'MODEL_FILE_MISSING' | 'MODEL_FILE_UNREADABLE' }`.
2. Malformed public key → `{ ok: false, code: 'MODEL_PUBLIC_KEY_INVALID' }` (checked before
   reading the model).
3. SHA-256 of the model streamed; `<file>.sig` absent → `state: 'unverified'`,
   `reason: 'missing-signature'`, `signatureFile: false`.
4. `.sig` unparsable or not a JSON object → `signature_failed` / `bad-envelope`.
5. `algorithm` ≠ `ECDSA-P256-SHA256` → `signature_failed` / `algorithm-mismatch`.
6. `sizeBytes` is a finite number and differs from actual size → `signature_failed` /
   `size-mismatch`.
7. `payload` ≠ `omni-model-v1:<digest>` → `signature_failed` / `bad-payload`.
8. Signature missing/empty/not valid for the payload and key → `signature_failed` /
   `bad-signature`.
9. Otherwise `signature_verified`, with `sha256`, `sizeBytes`, `signatureFile: true`.

`verifyEnvelope(envelope, digestHex, publicKeyPem)` performs steps 4–8 without IO and
returns `{ ok: true }` or `{ ok: false, reason }`.

`verifyDigestHex(digestHex, signatureBase64, publicKeyPem)` and
`signDigestHex(digestHex, privateKeyPem)` are the low-level primitives; verification
returns `false` for empty/malformed input and never throws.

## 5. CLI contract

```
node src/cli.ts keygen [--private model-signing-key.pem] [--public model-public-key.pem] [--force]
node src/cli.ts sign   <model-file> --key <private-key.pem> [--out <sig>]
node src/cli.ts verify <model-file> --key <public-key.pem> [--sig <sig>] [--json]
```

- Exit codes: `0` verified / success, `1` verification failed or unverified,
  `2` usage or I/O error.
- `keygen` refuses to overwrite an existing key unless `--force`; the private key file
  is written with mode `0600` where the platform honours it.
- `sign` writes `<model-file>.sig` (or `--out`) as pretty-printed JSON plus a trailing
  newline and prints the file name, size, `sha256:` digest and signature path.
- `verify` with `--json` prints the structured `VerifyResult`; without it prints a
  one-line human verdict.

## 6. Security properties and non-goals

**Properties:** integrity of the signed digest under the signer's key; tamper detection
for file body, payload, signature and declared size; deterministic payload domain
separation via the `omni-model-v1:` prefix; streamed hashing (constant memory).

**Non-goals:** judging model safety; protecting or rotating private keys; proving who the
signer is (no PKI/identity binding); timestamps or transparency logs; protecting against
a compromised verifier or public key; authenticating `file` (advisory metadata).

## 7. Dependencies

None. Uses Node's `node:crypto` and `node:fs`. Source is TypeScript run natively by
Node ≥ 22.18 / Node 24; no build step.
