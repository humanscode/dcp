/**
 * DCP Web Worker — isolates master key from main thread.
 * Master key never leaves the Worker. Even if main thread has XSS,
 * attacker cannot exfiltrate the key.
 */

const ROUNDS = 9;
const te = new TextEncoder();
const td = new TextDecoder();

let MASTER_KEY: Uint8Array | null = null;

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

async function hkdfDerive(master: Uint8Array, salt: Uint8Array, info: Uint8Array) {
  const km = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info },
    km,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function doEncrypt(plaintext: string, aadObj: object) {
  if (!MASTER_KEY) throw new Error('Worker not initialized');
  const aadJson = JSON.stringify(aadObj, Object.keys(aadObj).sort());
  const aadBytes = te.encode(aadJson);
  
  let current: Uint8Array = te.encode(plaintext);
  const layers: any[] = [];
  
  for (let i = 1; i <= ROUNDS; i++) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const info = te.encode(`dcp-adv9-layer-${i}`);
    const layerAadStr = `|layer=${i}`;
    const layerAad = new Uint8Array(aadBytes.length + layerAadStr.length);
    layerAad.set(aadBytes, 0);
    layerAad.set(te.encode(layerAadStr), aadBytes.length);
    
    const key = await hkdfDerive(MASTER_KEY, salt, info);
    const buf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: layerAad },
      key,
      current
    );
    current = new Uint8Array(buf);
    layers.push({ layer: i, salt: toB64(salt), nonce: toB64(nonce) });
  }
  
  return {
    version: 'dcp-v1',
    alg: 'AES-256-GCM',
    rounds: ROUNDS,
    ciphertext: toB64(current),
    layers,
    aad: toB64(aadBytes),
    created_at: new Date().toISOString(),
  };
}

async function doDecrypt(envelope: any, aadObj: object) {
  if (!MASTER_KEY) throw new Error('Worker not initialized');
  if (envelope.version !== 'dcp-v1') throw new Error('bad version');
  
  const aadJson = JSON.stringify(aadObj, Object.keys(aadObj).sort());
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
    
    const key = await hkdfDerive(MASTER_KEY, salt, info);
    const buf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: layerAad },
      key,
      current
    );
    current = new Uint8Array(buf);
  }
  
  return td.decode(current);
}

(self as any).onmessage = async (e: MessageEvent) => {
  const { id, op, data } = e.data;
  try {
    let result;
    if (op === 'init') {
      MASTER_KEY = fromHex(data.masterKey);
      if (MASTER_KEY.length !== 32) throw new Error('Invalid master key length');
      result = { ok: true };
    } else if (op === 'encrypt') {
      result = await doEncrypt(data.plaintext, data.aad || {});
    } else if (op === 'decrypt') {
      result = await doDecrypt(data.envelope, data.aad || {});
    } else if (op === 'destroy') {
      if (MASTER_KEY) MASTER_KEY.fill(0);
      MASTER_KEY = null;
      result = { ok: true };
    } else {
      throw new Error(`Unknown op: ${op}`);
    }
    (self as any).postMessage({ id, result });
  } catch (err: any) {
    (self as any).postMessage({ id, error: err.message });
  }
};
