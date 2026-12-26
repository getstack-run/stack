import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { encodeBedrockChunk, encodeEventStreamMessage } from './aws-event-stream.js';
import { BEDROCK_CREDENTIAL_INVALID, failedBeforeSending, LlmGatewayService, llmProviderUrl } from './llm-gateway-service.js';

// The gateway's Bedrock route: InvokeModel and InvokeModelWithResponseStream on the customer's own AWS key. The key is
// never sent: the request is signed with it (SigV4, service `bedrock`), at the connection's region. A streamed answer is
// an AWS event stream whose messages are forwarded whole, as received, once both their checksums are good.

let fetchSpy: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchSpy = vi.fn();
  vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const KEY = JSON.stringify({ access_key_id: 'AKIDEXAMPLE0000000', secret_access_key: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' });
const MODEL = 'global.anthropic.claude-opus-5-6';
const BODY = { messages: [{ role: 'user', content: 'hi' }], max_tokens: 16, anthropic_version: 'bedrock-2023-05-31' };

function eventStream(frames: Uint8Array[], split = 7): Response {
  const all = Buffer.concat(frames);
  return new Response(
    new ReadableStream({
      start(controller) {
        for (let at = 0; at < all.byteLength; at += split) controller.enqueue(new Uint8Array(all.subarray(at, at + split)));
        controller.close();
      },
    }),
    { status: 200, headers: { 'content-type': 'application/vnd.amazon.eventstream' } },
  );
}

const ANSWER = [
  encodeBedrockChunk({ type: 'message_start', message: { usage: { input_tokens: 1200, cache_read_input_tokens: 300, output_tokens: 1 } } }),
  encodeBedrockChunk({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'hel' } }),
  encodeBedrockChunk({ type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: 'lo' } }),
  encodeBedrockChunk({ type: 'message_delta', delta: { stop_reason: 'end_turn' }, usage: { output_tokens: 40 } }),
];
const STOP = encodeBedrockChunk({ type: 'message_stop', 'amazon-bedrock-invocationMetrics': { inputTokenCount: 1200, outputTokenCount: 40 } });

describe('the Bedrock address', () => {
  it('is the model\'s, at the connection\'s region, with the version colon encoded', () => {
    expect(llmProviderUrl('bedrock', MODEL, true, 'eu-north-1')).toBe(`https://bedrock-runtime.eu-north-1.amazonaws.com/model/${MODEL}/invoke-with-response-stream`);
    expect(llmProviderUrl('bedrock', 'anthropic.claude-x-v1:0', false, 'eu-central-1')).toBe('https://bedrock-runtime.eu-central-1.amazonaws.com/model/anthropic.claude-x-v1%3A0/invoke');
  });

  it('refuses an unpriced region, no region and a model that is not a Claude id', () => {
    expect(() => llmProviderUrl('bedrock', MODEL, false, 'us-east-1')).toThrow(/region/);
    expect(() => llmProviderUrl('bedrock', MODEL, false)).toThrow(/region/);
    expect(() => llmProviderUrl('bedrock', 'meta.llama3', false, 'eu-north-1')).toThrow(/Claude/);
  });
});

describe('LlmGatewayService.forward to Bedrock', () => {
  it('signs the request with the key, sends no key, and reads Anthropic usage', async () => {
    fetchSpy.mockResolvedValue(
      new Response(JSON.stringify({ type: 'message', content: [{ type: 'text', text: 'hi' }], usage: { input_tokens: 12, output_tokens: 3 } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
    const result = await new LlmGatewayService().forward({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    const [url, init] = fetchSpy.mock.calls[0]!;
    expect(url).toBe(`https://bedrock-runtime.eu-north-1.amazonaws.com/model/${MODEL}/invoke`);
    const headers = (init as RequestInit).headers as Record<string, string>;
    expect(headers['authorization']).toMatch(/^AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE0000000\/\d{8}\/eu-north-1\/bedrock\/aws4_request, SignedHeaders=accept;content-type;host;x-amz-date, Signature=[0-9a-f]{64}$/);
    expect(headers['x-amz-date']).toMatch(/^\d{8}T\d{6}Z$/);
    expect(JSON.stringify(headers)).not.toContain('wJalrXUtnFEMI');
    expect((init as RequestInit).body).toBe(JSON.stringify(BODY));
    expect((init as RequestInit).redirect).toBe('error');
    expect(result.usage).toMatchObject({ prompt_tokens: 12, completion_tokens: 3 });
  });

  it('refuses a credential that is not an AWS key before anything is sent, without echoing it', async () => {
    for (const apiKey of ['sk-not-aws', JSON.stringify({ access_key_id: 'AKIDEXAMPLE0000000' })]) {
      const error = await new LlmGatewayService().forward({ provider: 'bedrock', apiKey, body: BODY, model: MODEL, region: 'eu-north-1' }).catch((e: unknown) => e);
      expect((error as { code?: string }).code).toBe(BEDROCK_CREDENTIAL_INVALID);
      expect(String((error as Error).message)).not.toContain('sk-not-aws');
      expect(failedBeforeSending(error)).toBe(true);
    }
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(failedBeforeSending(new Error('socket hang up'))).toBe(false);
  });
});

describe('LlmGatewayService.forwardStreaming from Bedrock', () => {
  it('yields each event-stream message whole, with its text, and reads usage and the end', async () => {
    fetchSpy.mockResolvedValue(eventStream([...ANSWER, STOP]));
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    const [url, init] = fetchSpy.mock.calls[0]!;
    expect(url).toBe(`https://bedrock-runtime.eu-north-1.amazonaws.com/model/${MODEL}/invoke-with-response-stream`);
    expect(((init as RequestInit).headers as Record<string, string>)['accept']).toBe('application/vnd.amazon.eventstream');
    expect(streamed.contentType).toBe('application/vnd.amazon.eventstream');
    const seen: Uint8Array[] = [];
    let text = '';
    for await (const event of streamed.events) {
      seen.push(event.bytes);
      text += event.text;
    }
    expect(seen.map((b) => Buffer.from(b).toString('hex'))).toEqual([...ANSWER, STOP].map((b) => Buffer.from(b).toString('hex')));
    expect(text).toBe('hello');
    expect(streamed.usage()).toMatchObject({ prompt_tokens: 1500, completion_tokens: 40, cached_prompt_tokens: 300 });
    expect(streamed.completed?.()).toBe(true);
  });

  it('is not complete when the stream ends without message_stop', async () => {
    fetchSpy.mockResolvedValue(eventStream(ANSWER));
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    for await (const _ of streamed.events) void _;
    expect(streamed.completed?.()).toBe(false);
    expect(streamed.usage()).toMatchObject({ completion_tokens: 40 });
  });

  it('is not complete when an exception message came, and forwards it as it came', async () => {
    const exception = encodeEventStreamMessage({ ':message-type': 'exception', ':exception-type': 'throttlingException', ':content-type': 'application/json' }, Buffer.from('{"message":"slow"}'));
    fetchSpy.mockResolvedValue(eventStream([...ANSWER, exception, STOP]));
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    const seen: Uint8Array[] = [];
    for await (const event of streamed.events) seen.push(event.bytes);
    expect(seen).toHaveLength(ANSWER.length + 2);
    expect(streamed.completed?.()).toBe(false);
  });

  it('ends with an error on a stream cut inside a message or failing a checksum', async () => {
    const cut = STOP.subarray(0, STOP.byteLength - 2);
    fetchSpy.mockResolvedValue(eventStream([...ANSWER, cut]));
    let streamed = await new LlmGatewayService().forwardStreaming({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    await expect((async () => { for await (const _ of streamed.events) void _; })()).rejects.toThrow(/inside a message/);
    expect(streamed.completed?.()).toBe(false);

    const bad = Buffer.from(STOP);
    bad[bad.byteLength - 1] = bad[bad.byteLength - 1]! ^ 0xff;
    fetchSpy.mockResolvedValue(eventStream([...ANSWER, bad]));
    streamed = await new LlmGatewayService().forwardStreaming({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    await expect((async () => { for await (const _ of streamed.events) void _; })()).rejects.toThrow();
    expect(streamed.completed?.()).toBe(false);
  });

  it('passes a refusal on as the provider\'s JSON, never as an event stream', async () => {
    fetchSpy.mockResolvedValue(new Response('{"message":"The security token included in the request is invalid."}', { status: 403, headers: { 'content-type': 'application/json', 'x-amzn-errortype': 'UnrecognizedClientException' } }));
    const streamed = await new LlmGatewayService().forwardStreaming({ provider: 'bedrock', apiKey: KEY, body: BODY, model: MODEL, region: 'eu-north-1' });
    expect(streamed.status).toBe(403);
    expect(streamed.contentType).toBe('application/json');
    let text = '';
    for await (const event of streamed.events) text += Buffer.from(event.bytes).toString('utf8');
    expect(text).toContain('security token');
    expect(streamed.completed?.()).toBe(false);
  });
});
