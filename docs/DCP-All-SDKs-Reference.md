# DCP Protocol — Complete SDK & Features Reference

> All SDKs, CLI, webhooks, dashboards, GitHub Actions — full reference.

---

## Available SDKs

| Language | Package | Install | Status |
|---|---|---|---|
| JavaScript/TypeScript | @humanscode/dcp-sdk | `npm install @humanscode/dcp-sdk` | v1.1.0 published |
| Python | dcp-protocol-sdk | `pip install dcp-protocol-sdk` | v1.0.0 published |
| Go | dcp-sdk-go | `go get github.com/humanscode/dcp-sdk-go` | v1.0.0 ready |
| Rust | dcp-sdk | `cargo add dcp-sdk` | v1.0.0 ready |
| CLI | dcp | Pre-installed on DCP server | v1.0.0 ready |

All SDKs implement the same protocol and produce interoperable envelopes.
An envelope encrypted with JavaScript SDK can be decrypted with Python, Go, Rust, or CLI.

---

## JavaScript SDK (@humanscode/dcp-sdk)

### Install

\`\`\`bash
npm install @humanscode/dcp-sdk
\`\`\`

### Node.js (backend)

\`\`\`javascript
import { DCP } from '@humanscode/dcp-sdk';

const dcp = new DCP({
  apiUrl: 'https://dcprotocol.link',
  apiKey: process.env.DCP_API_KEY,
  masterKey: process.env.DCP_MASTER_KEY,
});

// Store
const record = await dcp.store({ collection: 'users', data: { name: 'Alice' } });

// Fetch
const users = await dcp.fetch('users');

// Delete
await dcp.delete('users', record.id);
\`\`\`

### Browser (Web Worker + PBKDF2)

\`\`\`javascript
import { DCPWorker, deriveKeyFromPassword, generateSalt } from '@humanscode/dcp-sdk/worker';

// Registration: generate salt and save to DB
const salt = generateSalt();

// Login: derive key from password
const masterKey = await deriveKeyFromPassword(userPassword, salt);

const dcp = new DCPWorker({
  apiUrl: 'https://dcprotocol.link',
  apiKey: 'dcp_sk_...',
  masterKey,
  workerUrl: '/dcp-worker.js',
});

await dcp.store('notes', { title: 'Secret' });
const notes = await dcp.fetchAll('notes');
await dcp.destroy(); // wipe key on logout
\`\`\`

### Key rotation

\`\`\`javascript
import { rotateKeys } from '@humanscode/dcp-sdk';

const oldDcp = new DCP({ apiUrl, apiKey: oldKey, masterKey: oldMaster });
const newDcp = new DCP({ apiUrl, apiKey: newKey, masterKey: newMaster });

const result = await rotateKeys(oldDcp, newDcp, ['users', 'notes', 'messages']);
console.log(result); // { rotated: 150, errors: 0 }
\`\`\`

---

## Python SDK (dcp-protocol-sdk)

### Install

\`\`\`bash
pip install dcp-protocol-sdk
\`\`\`

### Usage

\`\`\`python
import os
from dcp_sdk import DCP

dcp = DCP(
    api_url="https://dcprotocol.link",
    api_key=os.environ["DCP_API_KEY"],
    master_key=os.environ["DCP_MASTER_KEY"],
)

# Store
record = dcp.store("notes", {"title": "Secret", "body": "Content"})

# Fetch
notes = dcp.fetch("notes")

# Delete
dcp.delete("notes", record["id"])

# Key rotation
from dcp_sdk.client import rotate_keys
result = rotate_keys(old_dcp, new_dcp, ["users", "notes"])
\`\`\`

### Standalone encrypt/decrypt

\`\`\`python
from dcp_sdk import encrypt, decrypt, generate_master_key, derive_key_from_password

key = generate_master_key()
envelope = encrypt('{"secret": "data"}', key, {"collection": "test"})
plaintext = decrypt(envelope, key, {"collection": "test"})
\`\`\`

---

## Go SDK

### Install

\`\`\`bash
go get github.com/humanscode/dcp-sdk-go
\`\`\`

### Usage

\`\`\`go
import dcp "github.com/humanscode/dcp-sdk-go"

key := dcp.GenerateMasterKey()
aad := map[string]string{"collection": "notes"}

envelope, err := dcp.Encrypt(\`{"title":"Secret"}\`, key, aad)
plaintext, err := dcp.Decrypt(envelope, key, aad)

// PBKDF2
salt := dcp.GenerateSalt()
derived, err := dcp.DeriveKeyFromPassword("password", salt, 600000)
\`\`\`

---

## Rust SDK

### Install

\`\`\`toml
[dependencies]
dcp-sdk = "1.0"
\`\`\`

### Usage

\`\`\`rust
use dcp_sdk::{encrypt, decrypt, generate_master_key, derive_key_from_password};
use serde_json::json;

let key = generate_master_key();
let aad = json!({"collection": "notes"});

let envelope = encrypt(r#"{"title":"Secret"}"#, &key, &aad).unwrap();
let plaintext = decrypt(&envelope, &key, &aad).unwrap();

// PBKDF2
let salt = dcp_sdk::generate_salt();
let derived = derive_key_from_password("password", &salt, 600000).unwrap();
\`\`\`

---

## CLI Tool

### Commands

\`\`\`bash
# Generate keys
dcp generate-key                    # 256-bit master key
dcp generate-salt                   # 128-bit salt
dcp derive-key -p "password" -s "salt"  # PBKDF2 derived key

# Encrypt/decrypt locally
dcp encrypt "secret data" --key <master_key>
dcp decrypt '<envelope_json>' --key <master_key>
dcp decrypt @envelope.json --key <master_key>  # from file

# Server operations
dcp store notes '{"title":"Secret"}' --api-key dcp_sk_... --master-key abc...
dcp fetch notes --api-key dcp_sk_... --master-key abc...
dcp delete notes <record_id> --api-key dcp_sk_...
dcp info --api-key dcp_sk_...
\`\`\`

---

## Webhook Notifications

### Setup

In admin panel or via API:

\`\`\`bash
curl -X POST https://dcprotocol.link/admin/webhooks \\
  -H "Authorization: Bearer <JWT>" \\
  -H "Content-Type: application/json" \\
  -d '{
    "tenant_id": 2,
    "url": "https://your-app.com/dcp-webhook",
    "events": ["sdk_store", "sdk_fetch", "auth_failed", "rate_limited"]
  }'
\`\`\`

### Webhook payload

\`\`\`json
{
  "event": "sdk_store",
  "data": { "collection": "users", "record_id": "550e8400-..." },
  "timestamp": "2026-04-18T22:00:00Z"
}
\`\`\`

### Verification

Each webhook includes \`X-DCP-Signature\` header (HMAC-SHA256 of payload with webhook secret).

\`\`\`javascript
const crypto = require('crypto');
const sig = crypto.createHmac('sha256', webhookSecret)
  .update(JSON.stringify(req.body)).digest('hex');
if (sig !== req.headers['x-dcp-signature']) {
  return res.status(401).send('Invalid signature');
}
\`\`\`

---

## Multi-tenant Dashboard API

### Overview stats

\`\`\`bash
GET /admin/dashboard/stats
\`\`\`

Response:

\`\`\`json
{
  "overview": {
    "tenants": 3,
    "active_keys": 7,
    "encrypted_records": 150,
    "audit_events_total": 1200
  },
  "recent_events_24h": [
    { "action": "sdk_store", "count": 45 },
    { "action": "sdk_fetch", "count": 120 }
  ],
  "top_tenants_by_records": [
    { "name": "Acme Corp", "records": 89 },
    { "name": "Demo", "records": 42 }
  ],
  "hourly_operations_7d": [...]
}
\`\`\`

### Per-tenant stats

\`\`\`bash
GET /admin/dashboard/tenant/2
\`\`\`

### Rate limit dashboard

\`\`\`bash
GET /admin/dashboard/rate-limits
\`\`\`

Response includes: current IP usage, current key usage, failed auth last hour, rate limited IPs last 24h.

---

## GitHub Actions

### Node.js workflow

\`\`\`yaml
name: DCP Encrypt
on: [push]
jobs:
  encrypt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: '20' }
      - run: npm install @humanscode/dcp-sdk
      - run: |
          node -e "
            const { DCP } = require('@humanscode/dcp-sdk');
            const dcp = new DCP({
              apiUrl: 'https://dcprotocol.link',
              apiKey: process.env.DCP_API_KEY,
              masterKey: process.env.DCP_MASTER_KEY,
            });
            dcp.store({ collection: 'ci_audit', data: {
              commit: process.env.GITHUB_SHA,
              timestamp: new Date().toISOString(),
            }}).then(r => console.log('Stored:', r.id));
          "
        env:
          DCP_API_KEY: \${{ secrets.DCP_API_KEY }}
          DCP_MASTER_KEY: \${{ secrets.DCP_MASTER_KEY }}
\`\`\`

### Python workflow

\`\`\`yaml
name: DCP Encrypt (Python)
on: [push]
jobs:
  encrypt:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.11' }
      - run: pip install dcp-protocol-sdk
      - run: |
          python3 -c "
          import os
          from dcp_sdk import DCP
          dcp = DCP('https://dcprotocol.link', os.environ['DCP_API_KEY'], os.environ['DCP_MASTER_KEY'])
          r = dcp.store('ci_audit', {'commit': os.environ.get('GITHUB_SHA')})
          print(f'Stored: {r[\"id\"]}')
          "
        env:
          DCP_API_KEY: \${{ secrets.DCP_API_KEY }}
          DCP_MASTER_KEY: \${{ secrets.DCP_MASTER_KEY }}
\`\`\`

---

## Mobile SDK (React Native / Flutter)

### React Native

The JavaScript SDK works directly in React Native:

\`\`\`javascript
import { DCP, deriveKeyFromPassword } from '@humanscode/dcp-sdk';

const masterKey = await deriveKeyFromPassword(userPassword, userSalt);
const dcp = new DCP({
  apiUrl: 'https://dcprotocol.link',
  apiKey: 'dcp_sk_...',
  masterKey,
});

await dcp.store({ collection: 'messages', data: { text: 'Hello!' } });
\`\`\`

Note: Web Worker mode is not available in React Native. Use the standard DCP class. Store master key in secure storage (react-native-keychain).

### Flutter (Dart via HTTP API)

\`\`\`dart
import 'package:http/http.dart' as http;
import 'dart:convert';

// Flutter uses the HTTP API directly
// Implement 9-layer encryption in Dart following the protocol spec
// Or call a Node.js/Python backend that handles encryption

final response = await http.post(
  Uri.parse('https://dcprotocol.link/sdk/store'),
  headers: {
    'X-API-Key': apiKey,
    'Content-Type': 'application/json',
  },
  body: jsonEncode({
    'collection': 'messages',
    'envelope': envelope, // pre-encrypted on backend
  }),
);
\`\`\`

---

## Support

- **npm:** https://www.npmjs.com/package/@humanscode/dcp-sdk
- **PyPI:** https://pypi.org/project/dcp-protocol-sdk/
- **Demo:** https://dcprotocol.link/demo/
- **Email:** support@dcprotocol.link
- **GitHub:** https://github.com/humanscode/dcp-sdk

---

*Version 1.0 · April 2026 · DCP Protocol by Humanscode Ecosystem*
