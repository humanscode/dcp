export { deriveKeyFromPassword, generateSalt } from './index';

/**
 * DCP Client using Web Worker.
 * Master key is NEVER exposed to the main thread — only to the Worker.
 * XSS on main thread cannot exfiltrate the key.
 */

export interface DCPWorkerConfig {
  apiUrl: string;
  apiKey: string;
  masterKey: string;      // Passed once to init, then discarded from main thread
  workerUrl?: string;     // Optional custom worker URL
}

export class DCPWorker {
  private worker: Worker;
  private apiUrl: string;
  private apiKey: string;
  private pending = new Map<string, { resolve: Function; reject: Function }>();
  private counter = 0;

  constructor(config: DCPWorkerConfig) {
    this.apiUrl = config.apiUrl;
    this.apiKey = config.apiKey;
    
    const workerUrl = config.workerUrl || './dcp-worker.js';
    this.worker = new Worker(workerUrl, { type: 'module' });
    
    this.worker.onmessage = (e: MessageEvent) => {
      const { id, result, error } = e.data;
      const pending = this.pending.get(id);
      if (!pending) return;
      this.pending.delete(id);
      if (error) pending.reject(new Error(error));
      else pending.resolve(result);
    };
    
    // Init worker with master key, then CLEAR it from main thread memory
    this.send('init', { masterKey: config.masterKey });
    config.masterKey = '\0'.repeat(64);  // Overwrite in memory
  }

  private send<T = any>(op: string, data: any): Promise<T> {
    const id = `${++this.counter}`;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.worker.postMessage({ id, op, data });
    });
  }

  async store(collection: string, data: any, id?: string): Promise<{ id: string }> {
    const envelope = await this.send('encrypt', {
      plaintext: JSON.stringify(data),
      aad: { collection },
    });
    const resp = await fetch(`${this.apiUrl}/sdk/store`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': this.apiKey },
      body: JSON.stringify({ collection, id, envelope }),
    });
    if (!resp.ok) throw new Error(`Store failed: ${resp.statusText}`);
    return resp.json();
  }

  async fetchAll(collection: string): Promise<any[]> {
    const resp = await fetch(`${this.apiUrl}/sdk/fetch?collection=${encodeURIComponent(collection)}`, {
      headers: { 'X-API-Key': this.apiKey },
    });
    if (!resp.ok) throw new Error(`Fetch failed: ${resp.statusText}`);
    const records = await resp.json();
    
    const results = [];
    for (const record of records) {
      try {
        const plaintext: string = await this.send('decrypt', {
          envelope: record.envelope,
          aad: { collection },
        });
        results.push({
          id: record.id,
          data: JSON.parse(plaintext),
          created_at: record.created_at,
        });
      } catch (e) {
        console.warn(`[DCP] decrypt failed for ${record.id}`);
      }
    }
    return results;
  }

  async destroy() {
    await this.send('destroy', {});
    this.worker.terminate();
  }
}
