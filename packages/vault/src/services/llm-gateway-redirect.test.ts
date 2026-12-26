import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LlmGatewayService } from './llm-gateway-service.js';

// A model call goes to the provider's own host with the customer's key on it. A redirect would send that request, key
// and body, to an address the gateway never chose, so neither the plain nor the streamed forward follows one.

let fetchSpy: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchSpy = vi.fn();
  vi.stubGlobal('fetch', fetchSpy);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

const PROVIDERS = ['anthropic', 'openai', 'openrouter', 'google', 'bedrock'] as const;
const AWS_KEY = JSON.stringify({ access_key_id: 'AKIDEXAMPLE0000000', secret_access_key: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY' });
const body = { model: 'm', messages: [], contents: [{ role: 'user', parts: [{ text: 'hi' }] }] };

describe('the model gateway follows no redirect', () => {
  for (const provider of PROVIDERS) {
    it(`${provider}: forward and forwardStreaming ask fetch to treat a redirect as an error`, async () => {
      fetchSpy.mockResolvedValue(new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
      const service = new LlmGatewayService();
      // Bedrock's address names a Claude model and the connection's region, and its key is an AWS key it signs with.
      const call = provider === 'bedrock'
        ? { provider, apiKey: AWS_KEY, body, model: 'global.anthropic.claude-opus-5-6', region: 'eu-north-1' }
        : { provider, apiKey: 'k', body, model: 'gemini-helium' };
      await service.forward(call);
      fetchSpy.mockResolvedValue(new Response('', { status: 200, headers: { 'content-type': 'text/event-stream' } }));
      await service.forwardStreaming(call);
      expect(fetchSpy).toHaveBeenCalledTimes(2);
      for (const [, init] of fetchSpy.mock.calls) expect((init as RequestInit).redirect).toBe('error');
    });
  }

  it('a redirect answer fails the call instead of being followed', async () => {
    // What fetch does with `redirect: 'error'` on a 3xx: it rejects. The gateway passes that on and sends nothing more.
    fetchSpy.mockImplementation(async (_url: string, init: RequestInit) => {
      if (init.redirect === 'error') throw new TypeError('fetch failed: redirect mode is set to error');
      return new Response('{}', { status: 200 });
    });
    await expect(new LlmGatewayService().forward({ provider: 'google', apiKey: 'k', body, model: 'gemini-helium' })).rejects.toThrow(/redirect/);
    expect(fetchSpy).toHaveBeenCalledTimes(1);
  });
});
