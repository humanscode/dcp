/**
 * DCP SDK — 9-layer zero-knowledge AES-256-GCM encryption
 * 
 * Architecture:
 * - 9 independent AES-256-GCM layers
 * - HKDF-SHA256 key derivation per layer
 * - Unique salt + nonce per layer (162 bytes entropy per record)
 * - AAD binding to layer index (prevents reordering attacks)
 * - Zero-knowledge: server never sees plaintext or master key
 */

const ROUNDS = 9;
const KEY_SIZE = 32;      // AES-256
const NONCE_SIZE = 12;    // GCM standard
const SALT_SIZE = 16;
const VERSION = 'dcp-v1';

// ── Utils ─────────────────────────────────────────────────────────────────

const te = new TextEncoder();
const td = new TextDecoder();

function toB64(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let str = '';
  for (const b of bytes) str += String.fromCharCode(b);
  return btoa(str);
}

function fromB64(s: string): Uint8Array {
  const str = atob(s);
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i++) bytes[i] = str.charCodeAt(i);
  return bytes;
}

function fromHex(s: string): Uint8Array {
  const bytes = new Uint8Array(s.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(s.substr(i * 2, 2), 16);
  return bytes;
}

function randomBytes(n: number): Uint8Array {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

// ── HKDF-SHA256 key derivation ─────────────────────────────────────────────

async function hkdfDerive(master: Uint8Array, salt: Uint8Array, info: Uint8Array): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw', master, 'HKDF', false, ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// ── 9-layer encrypt ────────────────────────────────────────────────────────

export interface Envelope {
  version: string;
  alg: string;
  rounds: number;
  ciphertext: string;
  layers: Array<{ layer: number; salt: string; nonce: string }>;
  aad: string;
  created_at: string;
  hmac?: string;
}


/**
 * Derive a 256-bit master key from a user password using PBKDF2.
 *
 * This is the recommended pattern for browser/frontend applications where
 * the master key should never be hardcoded. The key is deterministic — the
 * same password + salt always produce the same master key — so a user can
 * log in from multiple devices.
 *
 * @param password  User-provided password (any length, but longer = better)
 * @param salt      Per-user salt, stored in your database (not secret)
 * @param iterations  PBKDF2 iterations (default 600000, OWASP 2023)
 * @returns 64-char hex string suitable for DCP/DCPWorker masterKey parameter
 *
 * @example
 *   // On registration: generate and store a salt
 *   const salt = DCP.generateSalt();  // save to DB alongside user
 *
 *   // On login:
 *   const masterKey = await deriveKeyFromPassword(passwordInput, userSalt);
 *   const dcp = new DCPWorker({ apiUrl, apiKey, masterKey });
 */
export async function deriveKeyFromPassword(
  password: string,
  salt: string,
  iterations: number = 600000
): Promise<string> {
  if (!password || password.length < 8) {
    throw new Error('Password must be at least 8 characters');
  }
  if (!salt || salt.length < 16) {
    throw new Error('Salt must be at least 16 characters (use DCP.generateSalt())');
  }

  const passwordBytes = new TextEncoder().encode(password);
  const saltBytes = new TextEncoder().encode(salt);

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    passwordBytes,
    'PBKDF2',
    false,
    ['deriveBits']
  );

  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' },
    keyMaterial,
    256  // 32 bytes
  );

  // Convert to hex
  const bytes = new Uint8Array(bits);
  let hex = '';
  for (const b of bytes) hex += b.toString(16).padStart(2, '0');
  return hex;
}

/**
 * Generate a cryptographically random salt for use with deriveKeyFromPassword.
 * Store this salt in your database alongside the user record — it is not secret.
 *
 * @returns 32-char hex string (128 bits of entropy)
 */
export function generateSalt(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  let hex = '';
  for (const b of bytes) hex += b.toString(16).padStart(2, '0');
  return hex;
}

export async function encrypt(plaintext: string, masterKeyHex: string, aad: object = {}): Promise<Envelope> {
  const master = fromHex(masterKeyHex);
  if (master.length !== KEY_SIZE) {
    throw new Error(`Master key must be ${KEY_SIZE} bytes (${KEY_SIZE * 2} hex chars)`);
  }

  const aadJson = JSON.stringify(aad, Object.keys(aad).sort());
  const aadBytes = te.encode(aadJson);

  let current: Uint8Array = te.encode(plaintext);
  const layers: Envelope['layers'] = [];

  for (let i = 1; i <= ROUNDS; i++) {
    const salt = randomBytes(SALT_SIZE);
    const nonce = randomBytes(NONCE_SIZE);
    const info = te.encode(`dcp-adv9-layer-${i}`);
    const layerAad = new Uint8Array(aadBytes.length + 10);
    layerAad.set(aadBytes, 0);
    layerAad.set(te.encode(`|layer=${i}`), aadBytes.length);

    const key = await hkdfDerive(master, salt, info);
    const cipherBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: layerAad.slice(0, aadBytes.length + `|layer=${i}`.length) },
      key,
      current
    );
    current = new Uint8Array(cipherBuf);

    layers.push({
      layer: i,
      salt: toB64(salt),
      nonce: toB64(nonce),
    });
  }

  const envelope = {
    version: VERSION,
    alg: 'AES-256-GCM',
    rounds: ROUNDS,
    ciphertext: toB64(current),
    layers,
    aad: toB64(aadBytes),
    created_at: new Date().toISOString(),
  };

  // Sign the envelope with HMAC-SHA256 (anti-tampering)
  // Even if attacker modifies ciphertext or reorders layers, verify will fail
  const hmacKey = await hkdfDerive(master, te.encode('dcp-hmac-salt'), te.encode('dcp-hmac-v1'));
  const rawHmacKey = await crypto.subtle.exportKey('raw', hmacKey).catch(() => null);
  // Web Crypto doesn't expose HKDF-derived keys directly — derive HMAC key separately
  const hmacKeyMaterial = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  const signKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: te.encode('dcp-hmac-salt'), info: te.encode('dcp-hmac-v1') },
    hmacKeyMaterial,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify']
  );
  const envelopeJson = JSON.stringify(envelope, Object.keys(envelope).sort());
  const sig = await crypto.subtle.sign('HMAC', signKey, te.encode(envelopeJson));
  return { ...envelope, hmac: toB64(sig) } as Envelope;
}

// ── 9-layer decrypt ────────────────────────────────────────────────────────

export async function decrypt(envelope: Envelope, masterKeyHex: string, aad: object = {}): Promise<string> {
  const master = fromHex(masterKeyHex);
  if (envelope.version !== VERSION) throw new Error(`Unsupported version: ${envelope.version}`);
  if (envelope.rounds !== ROUNDS) throw new Error(`Expected ${ROUNDS} rounds`);
  if (envelope.layers.length !== ROUNDS) throw new Error(`Expected ${ROUNDS} layers`);

  // Verify HMAC signature FIRST (fail fast if tampered)
  if (envelope.hmac) {
    const hmacKeyMaterial = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const verifyKey = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: te.encode('dcp-hmac-salt'), info: te.encode('dcp-hmac-v1') },
      hmacKeyMaterial,
      { name: 'HMAC', hash: 'SHA-256', length: 256 },
      false,
      ['sign', 'verify']
    );
    const { hmac, ...unsigned } = envelope;
    const envelopeJson = JSON.stringify(unsigned, Object.keys(unsigned).sort());
    const valid = await crypto.subtle.verify('HMAC', verifyKey, fromB64(hmac), te.encode(envelopeJson));
    if (!valid) throw new Error('HMAC verification failed — envelope tampered');
  }

  const aadJson = JSON.stringify(aad, Object.keys(aad).sort());
  const aadBytes = te.encode(aadJson);

  let current = fromB64(envelope.ciphertext);

  for (let i = envelope.layers.length - 1; i >= 0; i--) {
    const layer = envelope.layers[i];
    const salt = fromB64(layer.salt);
    const nonce = fromB64(layer.nonce);
    const info = te.encode(`dcp-adv9-layer-${layer.layer}`);
    const layerAadStr = `|layer=${layer.layer}`;
    const layerAad = new Uint8Array(aadBytes.length + layerAadStr.length);
    layerAad.set(aadBytes, 0);
    layerAad.set(te.encode(layerAadStr), aadBytes.length);

    const key = await hkdfDerive(master, salt, info);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: layerAad },
      key,
      current
    );
    current = new Uint8Array(plainBuf);
  }

  return td.decode(current);
}

// ── Client API ─────────────────────────────────────────────────────────────

export interface DCPConfig {
  apiUrl: string;           // e.g. "https://dcprotocol.link"
  apiKey: string;           // Tenant API key for server auth
  masterKey: string;        // 64-char hex master key (stays in client only)
}

export interface StoreOptions {
  collection: string;       // e.g. "messages", "users", "notes"
  id?: string;              // Optional record ID
  data: any;                // Any JSON-serializable data
  aad?: object;             // Additional authenticated data
}

export class DCP {
  private config: DCPConfig;

  constructor(config: DCPConfig) {
    if (!config.masterKey || config.masterKey.length !== 64) {
      throw new Error('masterKey must be 64 hex chars (32 bytes)');
    }
    this.config = config;
  }

  /** Generate a new tenant master key (for setup only — must be shown to admin once) */
  static generateMasterKey(): string {
    const bytes = randomBytes(KEY_SIZE);
    return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  /** Encrypt and store a record. Server never sees plaintext. */
  async store(opts: StoreOptions): Promise<{ id: string; created_at: string }> {
    const aad = { collection: opts.collection, ...(opts.aad || {}) };
    const envelope = await encrypt(JSON.stringify(opts.data), this.config.masterKey, aad);

    const resp = await fetch(`${this.config.apiUrl}/sdk/store`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': this.config.apiKey,
      },
      body: JSON.stringify({
        collection: opts.collection,
        id: opts.id,
        envelope,
      }),
    });

    if (!resp.ok) throw new Error(`Store failed: ${resp.statusText}`);
    return resp.json();
  }

  /** Fetch and decrypt records. Plaintext only exists in browser memory. */
  async fetch(collection: string, id?: string): Promise<any[]> {
    const url = new URL(`${this.config.apiUrl}/sdk/fetch`);
    url.searchParams.set('collection', collection);
    if (id) url.searchParams.set('id', id);

    const resp = await fetch(url.toString(), {
      headers: { 'X-API-Key': this.config.apiKey },
    });

    if (!resp.ok) throw new Error(`Fetch failed: ${resp.statusText}`);
    const records = await resp.json();

    const results = [];
    for (const record of records) {
      try {
        const aad = { collection, ...(record.aad || {}) };
        const plaintext = await decrypt(record.envelope, this.config.masterKey, aad);
        results.push({
          id: record.id,
          data: JSON.parse(plaintext),
          created_at: record.created_at,
        });
      } catch (e) {
        console.warn(`[DCP] Failed to decrypt record ${record.id}:`, e);
      }
    }
    return results;
  }

  /** Delete a record (no decryption needed) */
  async delete(collection: string, id: string): Promise<void> {
    const resp = await fetch(`${this.config.apiUrl}/sdk/delete`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': this.config.apiKey,
      },
      body: JSON.stringify({ collection, id }),
    });
    if (!resp.ok) throw new Error(`Delete failed: ${resp.statusText}`);
  }
}

export default DCP;

/**
 * Rotate master key: fetch all records with old key, re-encrypt with new key.
 * 
 * @param oldDcp - DCP client initialized with old master key
 * @param newDcp - DCP client initialized with new master key  
 * @param collections - Array of collection names to rotate
 * @returns { rotated: number, errors: number }
 */
export async function rotateKeys(
  oldDcp: { fetch: (col: string) => Promise<any[]>; store: (opts: any) => Promise<any> },
  newDcp: { store: (opts: any) => Promise<any> },
  collections: string[]
): Promise<{ rotated: number; errors: number }> {
  let rotated = 0;
  let errors = 0;

  for (const col of collections) {
    try {
      const records = await oldDcp.fetch(col);
      for (const r of records) {
        try {
          await newDcp.store({ collection: col, id: r.id, data: r.data });
          rotated++;
        } catch (e) {
          console.warn(`DCP rotate: failed ${r.id}:`, e);
          errors++;
        }
      }
    } catch (e) {
      console.warn(`DCP rotate: failed collection ${col}:`, e);
      errors++;
    }
  }

  return { rotated, errors };
}
