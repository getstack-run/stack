/** A WebSocket as the live stream uses it: the WHATWG shape, with headers given when it is made (Node's undici WebSocket). */
export interface AccountCallWebSocket {
  readonly readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: 'open' | 'message' | 'close' | 'error', listener: (event: { data?: unknown }) => void): void;
}
export type AccountCallWebSocketConstructor = new (url: string, init: { headers: Record<string, string> }) => AccountCallWebSocket;

/**
 * What a call's stream and a meeting's stream share: `events()` yields every event in order, ending when the socket closes;
 * `errors` are the messages the stream could not use. A subclass adds the messages it sends.
 */
export class LiveStream<Event> {
  private readonly queue: Event[] = [];
  private waiting: (() => void) | null = null;
  private done = false;
  private readonly opened: Promise<void>;
  readonly errors: { code: string; message: string }[] = [];

  constructor(protected readonly socket: AccountCallWebSocket) {
    this.opened = new Promise((resolve, reject) => {
      socket.addEventListener('open', () => resolve());
      socket.addEventListener('error', () => reject(new Error('The live stream could not be opened')));
    });
    // A rejection nobody awaits is not an unhandled one: `send` awaits it.
    this.opened.catch(() => undefined);
    socket.addEventListener('message', (event) => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(String(event.data));
      } catch {
        return;
      }
      const message = parsed as { type?: string; code?: string; message?: string };
      if (message.type === 'error') this.errors.push({ code: String(message.code), message: String(message.message) });
      else this.queue.push(parsed as Event);
      this.wake();
    });
    socket.addEventListener('close', () => {
      this.done = true;
      this.wake();
    });
  }

  private wake(): void {
    const waiting = this.waiting;
    this.waiting = null;
    waiting?.();
  }

  /** Every event, oldest first from the start, until the stream ends. */
  async *events(): AsyncGenerator<Event> {
    for (;;) {
      const next = this.queue.shift();
      if (next) {
        yield next;
        continue;
      }
      if (this.done) return;
      await new Promise<void>((resolve) => {
        this.waiting = resolve;
      });
    }
  }

  protected async send(message: Record<string, unknown>): Promise<void> {
    await this.opened;
    this.socket.send(JSON.stringify(message));
  }

  close(): void {
    this.socket.close(1000, 'done');
  }
}
