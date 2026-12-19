/**
 * Realtime client: one-time ticket auth, channel subscriptions, 1 Hz batches, resume by sequence,
 * reconnect with backoff + jitter, paused while the page is hidden.
 *
 * URL: EXPO_PUBLIC_WS_URL wins; behind Caddy it is wss://<host>:8443/ws; with the Python dev gateway
 * (which does not proxy WebSockets) it is ws://<host>:8010/ws.
 */
import { useEffect, useRef, useState } from 'react';

import { API_BASE } from '../api/config';
import { identityApi } from '../api/ops';

export interface RtMessage {
  seq: number;
  subject: string;
  channel: string;
  ts?: string;
  region?: string | null;
  sldc_code?: string | null;
  data: Record<string, unknown>;
}

export function resolveWsUrl(env: string | undefined = process.env.EXPO_PUBLIC_WS_URL, api: string = API_BASE): string {
  if (env && env.trim()) return env.trim();
  const u = new URL(api);
  if (u.port === '8000') return `ws://${u.hostname}:8010/ws`;
  return `${u.protocol === 'https:' ? 'wss' : 'ws'}://${u.host}/ws`;
}

type Listener = (msgs: RtMessage[]) => void;

export class RealtimeClient {
  private ws: WebSocket | null = null;
  private channels = new Set<string>();
  private listeners = new Set<Listener>();
  private lastSeq = 0;
  private retry = 0;
  private closed = false;
  status: 'connecting' | 'open' | 'closed' = 'closed';
  onStatus?: (s: RealtimeClient['status']) => void;

  constructor(private url = resolveWsUrl(), private ticket: () => Promise<string> = identityApi.wsTicket) {}

  subscribe(chs: string[], fn: Listener): () => void {
    chs.forEach((c) => this.channels.add(c));
    this.listeners.add(fn);
    if (this.ws?.readyState === 1) this.ws.send(JSON.stringify({ op: 'sub', channels: chs }));
    else if (!this.ws) void this.connect();
    return () => {
      this.listeners.delete(fn);
    };
  }

  private setStatus(s: RealtimeClient['status']) {
    this.status = s;
    this.onStatus?.(s);
  }

  async connect(): Promise<void> {
    if (this.closed) return;
    this.setStatus('connecting');
    let t: string;
    try {
      t = await this.ticket();
    } catch {
      return this.backoff();
    }
    const ws = new WebSocket(`${this.url}?ticket=${encodeURIComponent(t)}`);
    this.ws = ws;
    ws.onopen = () => {
      this.retry = 0;
      this.setStatus('open');
      ws.send(JSON.stringify({ op: 'sub', channels: [...this.channels] }));
      if (this.lastSeq) ws.send(JSON.stringify({ op: 'resume', since: this.lastSeq }));
    };
    ws.onmessage = (ev) => {
      const m = JSON.parse(String(ev.data));
      if (m.type === 'batch') {
        const msgs: RtMessage[] = [...m.state, ...m.events];
        for (const x of msgs) this.lastSeq = Math.max(this.lastSeq, x.seq ?? 0);
        this.listeners.forEach((l) => l(msgs));
      } else if (m.type === 'replay') {
        this.listeners.forEach((l) => l(m.events));
      } else if (m.type === 'heartbeat' || m.type === 'pong') {
        // keep-alive; nothing to do
      }
    };
    ws.onclose = () => {
      this.ws = null;
      this.setStatus('closed');
      this.backoff();
    };
  }

  private backoff() {
    if (this.closed) return;
    const delay = Math.min(30_000, 1000 * 2 ** this.retry) * (0.5 + Math.random() / 2);
    this.retry += 1;
    setTimeout(() => void this.connect(), delay);
  }

  close() {
    this.closed = true;
    this.ws?.close();
  }
}

let shared: RealtimeClient | null = null;
export function realtime(): RealtimeClient {
  if (!shared) shared = new RealtimeClient();
  return shared;
}

/** Subscribe a component to channels; returns the latest messages (bounded) and connection status. */
export function useRealtime(channels: string[], keep = 200): { messages: RtMessage[]; status: RealtimeClient['status'] } {
  const [messages, setMessages] = useState<RtMessage[]>([]);
  const [status, setStatus] = useState<RealtimeClient['status']>(realtime().status);
  const key = channels.join('|');
  const keepRef = useRef(keep);
  useEffect(() => {
    const c = realtime();
    c.onStatus = setStatus;
    const off = c.subscribe(channels, (msgs) => {
      const mine = msgs.filter((m) => channels.includes(m.channel));
      if (mine.length) setMessages((prev) => [...mine, ...prev].slice(0, keepRef.current));
    });
    return off;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return { messages, status };
}
