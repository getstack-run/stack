import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { OPENROUTER_COMPLETION_DEFAULT_TIMEOUT_MS, OpenRouterService } from './openrouter-client.js';

// A call whose caller names no deadline still has one: a provider that never answers ends the call with the
// request aborted, instead of holding the caller for ever. No timers are faked, so the file runs the same under
// vitest and bun.

let fetchSpy: ReturnType<typeof vi.fn>;
const realFetch = globalThis.fetch;

beforeEach(() => {
  fetchSpy = vi.fn((_url: string, init: RequestInit) =>
    new Promise<Response>((_, reject) => {
      init.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true });
    }));
  globalThis.fetch = fetchSpy as unknown as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = realFetch;
});

const signalOf = () => (fetchSpy.mock.calls[0]![1] as RequestInit).signal;

describe('OpenRouterService.complete deadline', () => {
  it('sends every call with a deadline signal, even when the caller names none', async () => {
    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({
      choices: [{ message: { content: 'hi' } }],
      usage: { prompt_tokens: 1, completion_tokens: 1 },
      model: 'm',
    }), { status: 200 }));
    await new OpenRouterService({ apiKey: 'k' }).complete('m', 's', 'u');
    expect(signalOf()).toBeInstanceOf(AbortSignal);
    expect(signalOf()!.aborted).toBe(false);
  });

  it('the default deadline is ten minutes', () => {
    expect(OPENROUTER_COMPLETION_DEFAULT_TIMEOUT_MS).toBe(10 * 60 * 1000);
  });

  it("a caller's own deadline aborts the request", async () => {
    const call = new OpenRouterService({ apiKey: 'k' }).complete('m', 's', 'u', { timeoutMs: 20 });
    await expect(call).rejects.toMatchObject({ name: 'TimeoutError' });
    expect(signalOf()!.aborted).toBe(true);
  });

  it("a caller's own signal still aborts the request", async () => {
    const controller = new AbortController();
    const call = new OpenRouterService({ apiKey: 'k' }).complete('m', 's', 'u', { signal: controller.signal });
    controller.abort(new Error('caller left'));
    await expect(call).rejects.toBeDefined();
    expect(signalOf()!.aborted).toBe(true);
  });

  it('answers a call that comes back in time', async () => {
    fetchSpy.mockResolvedValueOnce(new Response(JSON.stringify({
      choices: [{ message: { content: 'hi' } }],
      usage: { prompt_tokens: 1, completion_tokens: 1 },
      model: 'm',
    }), { status: 200 }));
    const result = await new OpenRouterService({ apiKey: 'k' }).complete('m', 's', 'u');
    expect(result.content).toBe('hi');
  });
});
