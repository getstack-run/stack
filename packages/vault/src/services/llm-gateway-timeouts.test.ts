import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  LLM_FORWARD_TIMEOUT_MS,
  LLM_STREAM_FIRST_BYTE_TIMEOUT_MS,
  LLM_STREAM_IDLE_TIMEOUT_MS,
  LLM_STREAM_TOTAL_TIMEOUT_MS,
  LlmGatewayService,
} from './llm-gateway-service.js';

// The model gateway's clocks: a call that is not streamed has one over its headers and body; a streamed call has a
// time to its first chunk, a time between chunks and a total time. A stalled provider ends the call with
// UPSTREAM_TIMEOUT (504) and its upstream read is cancelled.

const encoder = new TextEncoder();
const BODY = { model: 'claude-x', messages: [{ role: 'user', content: 'hi' }] };

let fetchSpy: ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.useFakeTimers();
  fetchSpy = vi.fn();
  vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

/** A fetch that never answers until its signal aborts, as a real one does. */
function stalledFetch() {
  return (_url: string, init: RequestInit) =>
    new Promise<Response>((_, reject) => {
      init.signal?.addEventListener('abort', () => reject(init.signal!.reason), { once: true });
    });
}

/** A streamed answer whose chunks the test pushes; `cancelled` says whether the reader cancelled it. */
function controlledStream() {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  const state = { cancelled: false };
  const stream = new ReadableStream<Uint8Array>({
    start(c) {
      controller = c;
    },
    cancel() {
      state.cancelled = true;
    },
  });
  return {
    response: new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } }),
    push: (text: string) => controller.enqueue(encoder.encode(text)),
    close: () => controller.close(),
    state,
  };
}

const anthropicText = (text: string) =>
  `event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"${text}"}}\n\n`;

async function expectTimeout(promise: Promise<unknown>, phase: string) {
  await expect(promise).rejects.toMatchObject({ code: 'UPSTREAM_TIMEOUT', statusCode: 504, details: { phase } });
}

describe('LlmGatewayService.forward timeout', () => {
  it('ends a call whose provider never answers', async () => {
    fetchSpy.mockImplementation(stalledFetch());
    const call = new LlmGatewayService().forward({ provider: 'anthropic', apiKey: 'k', body: BODY });
    const settled = expectTimeout(call, 'response');
    await vi.advanceTimersByTimeAsync(LLM_FORWARD_TIMEOUT_MS);
    await settled;
    const init = fetchSpy.mock.calls[0]![1] as RequestInit;
    expect(init.signal?.aborted).toBe(true);
  });

  it('ends a call whose body stalls after the headers, as a timeout and not an unreadable answer', async () => {
    const upstream = controlledStream();
    fetchSpy.mockResolvedValue(new Response(upstream.response.body, { status: 200 }));
    upstream.push('{"model":');
    const call = new LlmGatewayService().forward({ provider: 'openai', apiKey: 'k', body: BODY });
    const settled = expectTimeout(call, 'response');
    await vi.advanceTimersByTimeAsync(LLM_FORWARD_TIMEOUT_MS);
    await settled;
  });

  it('a call that answers in time clears its clock', async () => {
    fetchSpy.mockResolvedValue(new Response(JSON.stringify({ model: 'm', usage: { input_tokens: 1, output_tokens: 2 } }), { status: 200 }));
    const result = await new LlmGatewayService().forward({ provider: 'anthropic', apiKey: 'k', body: BODY });
    expect(result.status).toBe(200);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe('LlmGatewayService.forwardStreaming timeouts', () => {
  it('ends a call whose provider never sends its headers (first-byte clock)', async () => {
    fetchSpy.mockImplementation(stalledFetch());
    const call = new LlmGatewayService().forwardStreaming({ provider: 'anthropic', apiKey: 'k', body: BODY });
    const settled = expectTimeout(call, 'first_byte');
    await vi.advanceTimersByTimeAsync(LLM_STREAM_FIRST_BYTE_TIMEOUT_MS);
    await settled;
    expect(vi.getTimerCount()).toBe(0);
  });

  it('ends a call whose headers came but no chunk does, and cancels the upstream read', async () => {
    const upstream = controlledStream();
    fetchSpy.mockResolvedValue(upstream.response);
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'anthropic', apiKey: 'k', body: BODY });
    const first = streamed.events.next();
    const settled = expectTimeout(first, 'first_byte');
    await vi.advanceTimersByTimeAsync(LLM_STREAM_FIRST_BYTE_TIMEOUT_MS);
    await settled;
    expect(upstream.state.cancelled).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('ends a stream that goes silent mid-answer (idle clock), after the blocks that came, with the usage seen so far', async () => {
    const upstream = controlledStream();
    fetchSpy.mockResolvedValue(upstream.response);
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'anthropic', apiKey: 'k', body: BODY });
    upstream.push(
      'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":7,"output_tokens":0}}}\n\n',
    );
    upstream.push(anthropicText('hello'));
    const seen: string[] = [];
    const consume = (async () => {
      for await (const event of streamed.events) seen.push(event.text);
    })();
    const settled = expectTimeout(consume, 'idle');
    // Just short of the idle time nothing has ended.
    await vi.advanceTimersByTimeAsync(LLM_STREAM_IDLE_TIMEOUT_MS - 1);
    expect(upstream.state.cancelled).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    await settled;
    expect(seen).toEqual(['', 'hello']);
    expect(upstream.state.cancelled).toBe(true);
    // The caller settles on what was seen: the input tokens the provider billed.
    expect(streamed.usage()).toMatchObject({ prompt_tokens: 7 });
  });

  it('a steady trickle keeps the idle clock from running out, and the total clock still ends it', async () => {
    const upstream = controlledStream();
    fetchSpy.mockResolvedValue(upstream.response);
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'openai', apiKey: 'k', body: BODY });
    let blocks = 0;
    const consume = (async () => {
      for await (const _ of streamed.events) blocks++;
    })();
    const settled = expectTimeout(consume, 'total');
    const step = LLM_STREAM_IDLE_TIMEOUT_MS / 2;
    for (let elapsed = 0; elapsed < LLM_STREAM_TOTAL_TIMEOUT_MS; elapsed += step) {
      upstream.push('data: {"choices":[{"delta":{"content":"x"}}]}\n\n');
      await vi.advanceTimersByTimeAsync(step);
    }
    await settled;
    expect(blocks).toBeGreaterThan(10);
    expect(upstream.state.cancelled).toBe(true);
  });

  it('a stream that ends in time leaves no clock running', async () => {
    const upstream = controlledStream();
    fetchSpy.mockResolvedValue(upstream.response);
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'anthropic', apiKey: 'k', body: BODY });
    upstream.push(anthropicText('a'));
    upstream.close();
    const texts: string[] = [];
    for await (const event of streamed.events) texts.push(event.text);
    expect(texts).toEqual(['a']);
    expect(vi.getTimerCount()).toBe(0);
    expect(upstream.state.cancelled).toBe(false);
  });

  it('a caller that stops reading early cancels the upstream read and the clocks', async () => {
    const upstream = controlledStream();
    fetchSpy.mockResolvedValue(upstream.response);
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'anthropic', apiKey: 'k', body: BODY });
    upstream.push(anthropicText('a'));
    for await (const _ of streamed.events) break;
    expect(upstream.state.cancelled).toBe(true);
    expect(vi.getTimerCount()).toBe(0);
  });
});
