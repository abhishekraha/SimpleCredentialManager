# Vendored Crypto Bundle

`scm-crypto-v2.bundle.js` is a self-contained, zero-CDN, offline IIFE bundle providing X25519, HKDF-SHA256, SHA-256, and AES-256-GCM for plain-HTTP LAN browser sessions (where `window.crypto.subtle` is disabled by browsers).

- **Source packages (pinned):**
  - `@noble/curves@1.8.1`
  - `@noble/ciphers@1.2.1`
  - `@noble/hashes@1.7.1`
- **Bundler:** `esbuild@0.25.0` (`--bundle --format=iife --minify --target=es2020`)
- **Size:** 23,499 bytes
- **SHA-256:** `fb84ff72daccfb3440733f3d4b048e5100cac9b14a5f6a59b10e8df6b1e3af10`
- **Global export:** `window.SCMTransportCryptoV2`
