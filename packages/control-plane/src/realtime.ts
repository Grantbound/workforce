import { EventEmitter } from 'node:events';
import type { WorkforceEvent } from './types.js';

/**
 * Pluggable realtime bus.
 * - Single-node (16GB Mac mini M4): InProcessRealtimeBus (zero external dependencies)
 * - Multi-replica VPC: Postgres LISTEN/NOTIFY implementation of RealtimeBus
 */
export interface RealtimeBus {
  publish(channelId: string, type: WorkforceEvent['type'], payload: Record<string, unknown>): WorkforceEvent;
  subscribe(channelId: string, listener: (event: WorkforceEvent) => void): () => void;
  replay(channelId: string, afterSeq?: number): WorkforceEvent[];
  clearChannel?(channelId: string): void;
}

export class InProcessRealtimeBus implements RealtimeBus {
  private readonly emitter = new EventEmitter();
  private readonly history = new Map<string, WorkforceEvent[]>();
  private seq = 0;
  private readonly maxPerChannel: number;
  private readonly maxChannels = 2_000;

  constructor(maxPerChannel = 500) {
    this.maxPerChannel = maxPerChannel;
    this.emitter.setMaxListeners(0);
  }

  publish(channelId: string, type: WorkforceEvent['type'], payload: Record<string, unknown>): WorkforceEvent {
    const event: WorkforceEvent = {
      seq: ++this.seq,
      channelId,
      type,
      payload,
      at: new Date().toISOString(),
    };
    const bucket = this.history.get(channelId) ?? [];
    bucket.push(event);
    if (bucket.length > this.maxPerChannel) {
      bucket.splice(0, bucket.length - this.maxPerChannel);
    }
    this.history.set(channelId, bucket);
    while (this.history.size > this.maxChannels) {
      const oldest = this.history.keys().next().value;
      if (oldest === undefined) break;
      this.history.delete(oldest);
    }
    this.emitter.emit(`ch:${channelId}`, event);
    if (channelId !== '*') {
      this.emitter.emit('ch:*', event);
    }
    return event;
  }

  subscribe(channelId: string, listener: (event: WorkforceEvent) => void): () => void {
    const key = `ch:${channelId}`;
    this.emitter.on(key, listener);
    return () => {
      this.emitter.off(key, listener);
    };
  }

  replay(channelId: string, afterSeq = 0): WorkforceEvent[] {
    if (channelId === '*') {
      const all: WorkforceEvent[] = [];
      for (const list of this.history.values()) {
        for (const ev of list) {
          if (ev.seq > afterSeq) all.push(ev);
        }
      }
      return all.sort((a, b) => a.seq - b.seq);
    }
    return (this.history.get(channelId) ?? []).filter((e) => e.seq > afterSeq);
  }

  clearChannel(channelId: string): void {
    this.history.delete(channelId);
  }
}
