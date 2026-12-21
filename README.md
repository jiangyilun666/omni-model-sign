# omni-model-sign

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/omni-model-sign/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/omni-model-sign)


**中文说明：[README.zh-CN.md](README.zh-CN.md)**

**Provenance signatures for local AI model files.** Know that the `.gguf` (or any file) on your disk is exactly the one someone you trust signed — before you load it.

- **Format:** detached JSON `<file>.sig` containing **ECDSA P-256 / SHA-256** over the UTF-8 string `omni-model-v1:<sha256 hex of the file>` (signature in IEEE-P1363 raw `r||s` form).
- **Zero dependencies**, TypeScript source, Apache-2.0.
- **Runs natively on Node ≥ 22.18 / 24** (built-in TypeScript type stripping) — no build step, no bundler, no `node_modules`.
- Extracted from **[Omni](https://github.com/jiangyilun666/omni)**, where the Electron main process verifies the same format before a local model can be trusted/loaded.
- **Preview (`0.1.x`)** — early, unaudited; see “Honest scope” below.

## Why

Local models are files. Files get swapped, truncated, re-downloaded from mirrors, or renamed. Hashing proves integrity only if you already trust the hash; a **signature** anchors that integrity to a public key you ship with your app.

`omni-model-sign` gives you a tiny, auditable way to:

1. **sign** a model file with an offline private key → `<file>.sig`;
2. **verify** a model file against a public key → `signature_verified` / `signature_failed` / `unverified`;
3. **generate** a P-256 key pair.

It never loads the model into memory (streamed SHA-256), never sends anything over the network, and reports structured verdicts instead of throwing for file/format problems.

## Install / run

Node 24+ (or Node ≥ 22.18) can run the TypeScript source directly:

```bash
# 1. create a signing key pair (keep the private key offline; ship only the public key)
node src/cli.ts keygen --private model-signing-key.pem --public model-public-key.pem

# 2. sign a model file → model.gguf.sig
node src/cli.ts sign model.gguf --key model-signing-key.pem

# 3. verify (exit 0 = verified, 1 = failed, 2 = usage/IO error)
node src/cli.ts verify model.gguf --key model-public-key.pem
node src/cli.ts verify model.gguf --key model-public-key.pem --json
```

Or from code:

```ts
import { generateKeyPair, signFile, verifyFile, verifyEnvelope, signDigestHex, verifyDigestHex } from 'omni-model-sign';

const keys = generateKeyPair();
const { envelope, outPath } = await signFile('models/qwen.gguf', keys.privateKeyPem);
// outPath === 'models/qwen.gguf.sig'

const result = await verifyFile('models/qwen.gguf', keys.publicKeyPem);
// { ok: true, state: 'signature_verified', sha256, sizeBytes, signatureFile: true, ... }
```

`verifyFile` never throws for file or format problems:

| Situation | `state` | `reason` |
| --- | --- | --- |
| payload + signature + declared size all match | `signature_verified` | — |
| no `.sig` next to the file | `unverified` | `missing-signature` |
| file body changed (digest differs from payload) | `signature_failed` | `bad-payload` |
| signature does not verify / wrong key | `signature_failed` | `bad-signature` |
| declared `sizeBytes` differs from the file | `signature_failed` | `size-mismatch` |
| malformed `.sig` / wrong algorithm | `signature_failed` | `bad-envelope` / `algorithm-mismatch` |
| model missing / unreadable / invalid public key | `ok: false` with a `code` | — |

## Signature envelope

`model.gguf.sig`:

```json
{
  "algorithm": "ECDSA-P256-SHA256",
  "payload": "omni-model-v1:<64 lowercase hex sha256 of the file>",
  "signature": "<base64 ECDSA P-256 IEEE-P1363 r||s over the payload UTF-8 bytes>",
  "file": "model.gguf",
  "sizeBytes": 123456
}
```

The **signed** bytes are exactly `omni-model-v1:<sha256 hex>`; `file` and `sizeBytes` are advisory metadata (and a size mismatch is rejected by `verifyFile`). Exact normative rules: [`SPEC.md`](SPEC.md).

## Honest scope & limits

- **A valid signature does not mean the model is safe.** It proves a holder of the private key signed that digest. Whether to trust the key, the signer and the model's behaviour is your policy.
- **Key management is yours.** The CLI writes a private key with mode `0600` where supported, but protecting it (offline machine, HSM, secret manager) and rotation/revocation are out of scope.
- **No transparency log / timestamping.** A signature proves integrity and key possession, not *when* it was made.
- **No compression/tokenizer-specific checks** — any bytes can be signed.
- **Metadata caveat:** `sizeBytes` is checked by `verifyFile` when present; other envelope fields (`file`) are informational. Don't invent trust from them.
- **Preview, unaudited.** Treat `0.1.x` as early. Security reports: see [`SECURITY.md`](SECURITY.md). Not affiliated with The Omni Group.

## Tests

```bash
node --test
```

4 test groups: key generation + digest signing/verification; file signing and every `verifyFile` state/reason (tampered body, tampered signature, wrong key, wrong size, malformed envelope, wrong algorithm, missing signature, missing model, invalid public key); pure `verifyEnvelope`; the CLI end-to-end (keygen, overwrite refusal, sign output, verify exit codes and `--json`, failure and usage paths).

## Origin & license

Extracted from **[Omni](https://github.com/jiangyilun666/omni)** — a self-hosted desktop fleet of digital employees (Apache-2.0), where it guards the local-model trust boundary (`docs/MODEL-SIGNING.md`, `electron/model-trust.cjs`). Sibling project: **[omni-trust](https://github.com/jiangyilun666/omni-trust)** — the policy/audit/SSRF/vault kernel. Related demo: **[omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)** — an end-to-end evidence-chain demo of the sibling projects (omni-guard, omni-receipt, agent-supply); it does not sign model files or depend on this package.

Apache-2.0. Copyright 2026 Omni contributors.