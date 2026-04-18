# DCP Protocol

> 9-layer zero-knowledge AES-256-GCM encryption platform by [Humanscode](https://humanscode.com)

**Your data is nobody's business — not even ours.**

DCP encrypts data through 9 independent layers of AES-256-GCM before it touches the server. The server stores only ciphertext. The master key never leaves the client. We literally cannot read your data.

## SDKs

| Language | Package | Install |
|---|---|---|
| **JavaScript** | [@humanscode/dcp-sdk](https://www.npmjs.com/package/@humanscode/dcp-sdk) | `npm install @humanscode/dcp-sdk` |
| **Python** | [dcp-protocol-sdk](https://pypi.org/project/dcp-protocol-sdk/) | `pip install dcp-protocol-sdk` |
| **Go** | dcp-sdk-go | `go get github.com/humanscode/dcp/sdk/go` |
| **Rust** | dcp-sdk | See `sdk/rust/` |
| **CLI** | dcp | See `cli/` |

## Quick start

```javascript
import { DCP } from '@humanscode/dcp-sdk';

const dcp = new DCP({
  apiUrl: 'https://dcprotocol.link',
  apiKey: process.env.DCP_API_KEY,
  masterKey: process.env.DCP_MASTER_KEY,
});

await dcp.store({ collection: 'notes', data: { title: 'Secret' } });
const notes = await dcp.fetch('notes');
```

## How it works

1. Your app encrypts data through **9 layers of AES-256-GCM** in the browser
2. Each layer has its own key derived via **HKDF-SHA256**
3. The envelope is signed with **HMAC-SHA256** (tamper detection)
4. Ciphertext travels over **TLS 1.3** to the server
5. Server stores only the encrypted blob — **zero knowledge**

## Security

- 9 independent AES-256-GCM layers with HKDF-SHA256 key derivation
- HMAC-SHA256 envelope signature (fail-fast tamper detection)
- Web Worker isolation (master key protected from XSS)
- PBKDF2 password-derived keys (600K iterations)
- Rate limiting + audit logging
- NIST-approved primitives only — no custom crypto

## Demo

Try it live: [https://dcprotocol.link/demo/](https://dcprotocol.link/demo/)

## Documentation

- [All SDKs Reference](docs/DCP-All-SDKs-Reference.md)
- [Integration Guide (EN)](docs/DCP-Integration-Guide-EN.md)
- [Integration Guide (RU)](docs/DCP-Integration-Guide-RU.md)
- [Integration Guide (UA)](docs/DCP-Integration-Guide-UA.md)

## License

MIT — Humanscode Ecosystem
