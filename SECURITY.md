# Security policy

- **Reporting:** use GitHub **Security → Advisories → Report a vulnerability** on this repository (private). Do not post exploit details publicly.
- **Scope:** this tool checks that a model file matches the digest bound inside a detached ECDSA P-256 signature made by a key you trust. It does **not** judge whether a model is safe to run, and it does not protect the private key.
- **Preview (`0.1.x`):** no third-party audit. Keep production signing keys offline and outside repositories.
