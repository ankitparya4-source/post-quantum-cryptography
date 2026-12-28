/**
 * Singleton Web Worker pool with zero-copy ArrayBuffer transfers (UX-01).
 *
 * Reuses long-lived module workers to avoid per-operation cold starts and WASM
 * re-initialization while transferring large Uint8Array buffers zero-copy.
 */

import type { WorkerRequest, WorkerResponse } from "./cryptoWorker";

interface PendingTask {
  req: WorkerRequest;
  resolve: (res: WorkerResponse) => void;
}

interface PoolSlot {
  worker: Worker;
  busy: boolean;
  current: PendingTask | null;
}

/**
 * Collect unique, standalone ArrayBuffers safe to transfer zero-copy via postMessage.
 * Subarray views referencing a larger backing buffer are skipped to avoid detaching
 * unrelated bytes.
 */
export function collectTransferables(views: Array<Uint8Array | undefined>): Transferable[] {
  const seen = new Set<ArrayBuffer>();
  const out: Transferable[] = [];
  for (const view of views) {
    if (!view || !(view.buffer instanceof ArrayBuffer)) continue;
    if (view.byteOffset !== 0 || view.byteLength !== view.buffer.byteLength) continue;
    if (seen.has(view.buffer)) continue;
    seen.add(view.buffer);
    out.push(view.buffer);
  }
  return out;
}

export function extractRequestTransferables(req: WorkerRequest): Transferable[] {
  switch (req.type) {
    case "encrypt":
      return collectTransferables([req.plaintext]);
    case "encrypt_chunk":
      return collectTransferables([req.chunk]);
    case "decrypt":
      return collectTransferables([req.ownerSigPublicKey, req.signature, ...req.chunks]);
    case "rewrap":
      return collectTransferables([req.legacySignature]);
    case "reencrypt":
      return collectTransferables([req.legacySignature, ...req.legacyChunks]);
    default:
      return [];
  }
}

class CryptoWorkerPool {
  private readonly slots: PoolSlot[] = [];
  private readonly queue: PendingTask[] = [];
  private nextId = 1;
  private readonly maxSize: number;

  constructor(maxSize?: number) {
    const hw = typeof navigator !== "undefined" && navigator.hardwareConcurrency ? navigator.hardwareConcurrency : 2;
    this.maxSize = Math.max(1, Math.min(2, maxSize ?? hw));
  }

  private createSlot(): PoolSlot {
    const worker = new Worker(new URL("./cryptoWorker.ts", import.meta.url), {
      type: "module",
    });
    const slot: PoolSlot = { worker, busy: false, current: null };

    worker.onmessage = (ev: MessageEvent<WorkerResponse>) => {
      const task = slot.current;
      slot.current = null;
      slot.busy = false;
      task?.resolve(ev.data);
      this.drain();
    };

    worker.onerror = (err) => {
      const task = slot.current;
      slot.current = null;
      slot.busy = false;
      worker.terminate();
      const idx = this.slots.indexOf(slot);
      if (idx !== -1) this.slots.splice(idx, 1);
      task?.resolve({ id: task.req.id, ok: false, error: err.message || "Crypto worker crashed" });
      this.drain();
    };

    this.slots.push(slot);
    return slot;
  }

  private drain(): void {
    if (this.queue.length === 0) return;
    let slot = this.slots.find((s) => !s.busy);
    if (!slot && this.slots.length < this.maxSize) {
      slot = this.createSlot();
    }
    if (!slot) return;
    const task = this.queue.shift();
    if (!task) return;
    slot.busy = true;
    slot.current = task;
    const transfers = extractRequestTransferables(task.req);
    slot.worker.postMessage(task.req, transfers);
  }

  run(req: WorkerRequest): Promise<WorkerResponse> {
    const assigned: WorkerRequest = { ...req, id: req.id || this.nextId++ };
    return new Promise((resolve) => {
      this.queue.push({ req: assigned, resolve });
      this.drain();
    });
  }

  /**
   * Dispatch a streaming request pinned to worker slot 0 so init/chunk/finalize
   * share the same in-worker encryption state.
   */
  runPinned(req: WorkerRequest): Promise<WorkerResponse> {
    if (this.slots.length === 0) {
      this.createSlot();
    }
    const slot = this.slots[0]!;
    const assigned: WorkerRequest = { ...req, id: req.id || this.nextId++ };
    return new Promise((resolve) => {
      const dispatch = () => {
        if (slot.busy) {
          setTimeout(dispatch, 2);
          return;
        }
        slot.busy = true;
        slot.current = { req: assigned, resolve };
        const transfers = extractRequestTransferables(assigned);
        slot.worker.postMessage(assigned, transfers);
      };
      dispatch();
    });
  }

  dispose(): void {
    for (const slot of this.slots) {
      slot.worker.terminate();
      slot.current?.resolve({ id: slot.current.req.id, ok: false, error: "Worker pool disposed" });
    }
    this.slots.length = 0;
    while (this.queue.length > 0) {
      const task = this.queue.shift()!;
      task.resolve({ id: task.req.id, ok: false, error: "Worker pool disposed" });
    }
  }
}

let singletonPool: CryptoWorkerPool | null = null;

export function getCryptoWorkerPool(): CryptoWorkerPool {
  if (!singletonPool) {
    singletonPool = new CryptoWorkerPool();
  }
  return singletonPool;
}

export function runCryptoWorker(req: WorkerRequest): Promise<WorkerResponse> {
  if (req.type === "encrypt_init" || req.type === "encrypt_chunk" || req.type === "encrypt_finalize") {
    return getCryptoWorkerPool().runPinned(req);
  }
  return getCryptoWorkerPool().run(req);
}
