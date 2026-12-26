// The Bedrock route of the model gateway: the request read from its path, the worst case reserved against the key's
// lifetime spend cap before anything is decrypted, and the reservation settled once the call is over: at the real cost
// for an answer that ran to its end with usage, at the worst case when what the provider billed cannot be read (a stream
// cut off or ended by an exception, an answer with no usage, a failure after the request may have left), and given back
// when nothing was sent or the provider refused.

import Fastify from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BEDROCK_PRICING, StackError, calculateLlmCost } from '@stack/shared';
import { encodeBedrockChunk, LlmGatewayService } from '@stack/vault';
import type { Services } from '../config/services.js';
import { listen } from '../test/http-hangup.js';
import { bedrockRequestBody } from './llm-gateway/bedrock-request.js';
import { authorizeBillingHold, worstCaseMicrocents } from './llm-gateway/billing-hold.js';
import { forwardDirectResponse } from './llm-gateway/direct-forward.js';
import { BEDROCK_CONFIG } from './llm-gateway/provider-configs.js';
import { prepareProviderBody } from './llm-gateway/request-shaping.js';
import { forwardStreamingResponse } from './llm-gateway/stream-forward.js';
import type { AdmittedCall, BillingHold, ForwardContext } from './llm-gateway/types.js';

const MODEL = 'global.anthropic.claude-opus-5-6';
const MESSAGES = [{ role: 'user', content: 'hello' }];

describe('the Bedrock request', () => {
  it('takes the model and the streaming choice from the path, over the body', () => {
    expect(bedrockRequestBody(`${MODEL}/invoke-with-response-stream`, { model: 'x', stream: false, max_tokens: 8, messages: MESSAGES })).toMatchObject({ model: MODEL, stream: true });
    expect(bedrockRequestBody('eu.anthropic.claude-haiku-5-5/invoke', { max_tokens: 8, messages: MESSAGES })).toMatchObject({ model: 'eu.anthropic.claude-haiku-5-5', stream: false });
  });

  it('refuses a path that is not a Claude model and a method, and a body that is not an object', () => {
    for (const tail of ['meta.llama3/invoke', `${MODEL}/converse`, `${MODEL}`]) {
      expect(() => bedrockRequestBody(tail, { max_tokens: 8, messages: MESSAGES })).toThrow(/Bedrock route/);
    }
    expect(() => bedrockRequestBody(`${MODEL}/invoke`, [1])).toThrow(/JSON object/);
  });

  it('refuses before anything is counted a call it cannot price or bound', () => {
    const reasonOf = (tail: string, body: Record<string, unknown>) => {
      try {
        bedrockRequestBody(tail, body);
        return null;
      } catch (error) {
        return [(error as StackError).code, (error as StackError).details?.reason];
      }
    };
    // A geography that was not priced (`us.`) and an in-region id are not the priced profiles.
    expect(reasonOf('us.anthropic.claude-opus-5-6/invoke', { max_tokens: 8, messages: MESSAGES })).toEqual(['MODEL_COST_UNBOUNDED', 'model_not_priced']);
    expect(reasonOf('anthropic.claude-opus-5-6/invoke', { max_tokens: 8, messages: MESSAGES })).toEqual(['MODEL_COST_UNBOUNDED', 'model_not_priced']);
    expect(reasonOf(`${MODEL}/invoke`, { max_tokens: 8, messages: MESSAGES, tools: [{ type: 'web_search_20250305', name: 'web_search' }] })).toEqual(['MODEL_COST_UNBOUNDED', 'variable_cost']);
    expect(reasonOf(`${MODEL}/invoke`, { max_tokens: 8, messages: MESSAGES, tools: [{ type: 'code_execution_20250825', name: 'code_execution' }] })).toEqual(['MODEL_COST_UNBOUNDED', 'variable_cost']);
    expect(reasonOf(`${MODEL}/invoke`, { max_tokens: 8, messages: MESSAGES, tools: [{ name: 'read_file', input_schema: { type: 'object' } }] })).toBeNull();
  });

  it('goes upstream without model and stream, at Bedrock\'s own version', () => {
    const shaped = prepareProviderBody('bedrock', { model: MODEL, stream: true, anthropic_version: 'other', max_tokens: 8, messages: MESSAGES }, true);
    expect(shaped).toEqual({ anthropic_version: 'bedrock-2023-05-31', max_tokens: 8, messages: MESSAGES });
  });
});

describe('the worst case of a Bedrock call', () => {
  it('is above the real cost of every token split the same request and limit allow', () => {
    const worst = worstCaseMicrocents(MODEL, 200_000, 32_000);
    const pricing = BEDROCK_PRICING[MODEL]!;
    for (const split of [{}, { cache_write_1h_tokens: 200_000 }, { cached_prompt_tokens: 100_000, cache_write_tokens: 100_000 }]) {
      expect(calculateLlmCost(pricing, 200_000, 32_000, split).provider_cost_microcents).toBeLessThanOrEqual(worst);
    }
    // 200,000 bytes at the 1-hour cache write rate (800 c/M) and 32,000 output tokens at 2000 c/M.
    expect(worst).toBe(200_000 * 800 + 32_000 * 2000);
  });

  it('is refused for a model with no price', () => {
    expect(() => worstCaseMicrocents('us.anthropic.claude-opus-5-6', 10, 10)).toThrow(/no price/);
  });
});

function stubServices(over: Record<string, unknown> = {}) {
  const llmUsage = {
    authorizeGateway: vi.fn(async () => ({ bounded: true, denyReason: null, heldCents: 0, pricing: BEDROCK_PRICING[MODEL] })),
    releaseGatewayAuthorization: vi.fn(async () => undefined),
    spendCapFor: vi.fn(() => ({ capCents: 90_000, period: 'lifetime', fromSetting: false })),
    reserveSpendCap: vi.fn(async () => 'lsh_1'),
    settleSpendCap: vi.fn(async () => undefined),
    releaseSpendCap: vi.fn(async () => undefined),
    record: vi.fn(async () => ({ llmUsageId: 'usg_1', walletDebited: false, cost: { provider_cost_microcents: 123_456 } })),
    ...(over.llmUsage as object | undefined),
  };
  return {
    llmUsage,
    authority: { markRuntimeAuthorityDispatched: vi.fn(), completeRuntimeAuthorityUse: vi.fn() },
    detector: { scanOutput: vi.fn(async () => ({ match: false, redactedBody: null })) },
    audit: { write: vi.fn(async () => undefined) },
    claimRegistry: { registerClaim: vi.fn() },
    approvalGate: { markConsumed: vi.fn() },
    fleetAdmission: { reserve: vi.fn(async () => undefined), finish: vi.fn(), abort: vi.fn() },
    ...Object.fromEntries(Object.entries(over).filter(([name]) => name !== 'llmUsage' && name !== 'llmGateway')),
    llmGateway: { extractReadText: new LlmGatewayService().extractReadText, ...(over.llmGateway as object | undefined) },
  } as unknown as Services & { llmUsage: typeof llmUsage };
}

function admitted(streaming: boolean, body: Record<string, unknown> = { model: MODEL, stream: streaming, max_tokens: 64, messages: MESSAGES }): AdmittedCall {
  return {
    body, method: 'POST', isStreaming: streaming, passportToken: 'p', claims: {} as AdmittedCall['claims'], jti: 'pas_1',
    agentId: 'agt_1', operatorId: 'op_1', mode: 'standard', missionIds: ['msn_1'], missionRef: 'msn_1',
    upstream: new URL(`https://bedrock-runtime.eu-north-1.amazonaws.com/model/${MODEL}/invoke`), region: 'eu-north-1',
    normalizedRequest: {} as AdmittedCall['normalizedRequest'], connectionId: 'scon_1', authorityConnectionId: 'scon_1',
    authorityDecision: { enforced: false } as AdmittedCall['authorityDecision'], modelAccess: { kind: 'customer' },
  };
}

describe('the spend cap reservation', () => {
  it('reserves the worst case of the bytes that will leave, before the credential is read', async () => {
    const services = stubServices();
    const call = admitted(false);
    const hold = await authorizeBillingHold(services, BEDROCK_CONFIG, call, null, call.body);
    expect(services.llmUsage.reserveSpendCap).toHaveBeenCalledTimes(1);
    const [input] = services.llmUsage.reserveSpendCap.mock.calls[0] as unknown as [{ operatorId: string; provider: string; worstMicrocents: number }];
    expect(input.operatorId).toBe('op_1');
    expect(input.provider).toBe('bedrock');
    expect(input.worstMicrocents).toBe(worstCaseMicrocents(MODEL, Buffer.byteLength(hold.requestBodyStr) + 4096, 64));
    expect(hold.spendCap).toEqual({ holdId: 'lsh_1', worstMicrocents: input.worstMicrocents });
    expect(JSON.parse(hold.requestBodyStr)).toEqual({ anthropic_version: 'bedrock-2023-05-31', max_tokens: 64, messages: MESSAGES });
  });

  it('refuses a call that names no max_tokens, and gives everything back', async () => {
    const services = stubServices();
    const call = admitted(false, { model: MODEL, stream: false, messages: MESSAGES });
    const error = await authorizeBillingHold(services, BEDROCK_CONFIG, call, null, call.body).catch((e: unknown) => e);
    expect((error as StackError).code).toBe('MODEL_COST_UNBOUNDED');
    expect(services.llmUsage.reserveSpendCap).not.toHaveBeenCalled();
    expect(services.llmUsage.releaseGatewayAuthorization).toHaveBeenCalledTimes(1);
  });

  it('answers an operator the deployment does not name as if there were no Bedrock, before anything is reserved', async () => {
    const services = stubServices({ llmUsage: { spendCapFor: vi.fn(() => null) } });
    const call = admitted(false);
    const error = await authorizeBillingHold(services, BEDROCK_CONFIG, call, null, call.body).catch((e: unknown) => e);
    expect((error as StackError).code).toBe('NOT_FOUND');
    expect((error as StackError).statusCode).toBe(404);
    expect(services.llmUsage.reserveSpendCap).not.toHaveBeenCalled();
  });

  it('passes the cap\'s refusal on and leaves nothing reserved', async () => {
    const refusal = new StackError('cap reached', 'PROVIDER_SPEND_CAP_REACHED', 402);
    const services = stubServices({ llmUsage: { reserveSpendCap: vi.fn(async () => { throw refusal; }) } });
    const call = admitted(false);
    await expect(authorizeBillingHold(services, BEDROCK_CONFIG, call, null, call.body)).rejects.toBe(refusal);
    expect(services.llmUsage.releaseGatewayAuthorization).toHaveBeenCalledTimes(1);
    expect(services.llmUsage.releaseSpendCap).not.toHaveBeenCalled();
  });
});

const HOLD = (): BillingHold => ({
  providerBody: { anthropic_version: 'bedrock-2023-05-31', max_tokens: 64, messages: MESSAGES },
  authorization: { bounded: true, denyReason: null, heldCents: 0, pricing: BEDROCK_PRICING[MODEL] } as BillingHold['authorization'],
  requestBodyStr: '{}',
  spendCap: { holdId: 'lsh_1', worstMicrocents: 9_999_999 },
});

const apps: ReturnType<typeof Fastify>[] = [];
afterEach(async () => {
  await Promise.all(apps.splice(0).map((app) => app.close()));
});

async function run(streaming: boolean, services: Services) {
  const app = Fastify();
  apps.push(app);
  app.post('/llm', async (request, reply) => {
    const ctx: ForwardContext = {
      services, request, reply, config: BEDROCK_CONFIG, start: Date.now(), call: admitted(streaming),
      gate: { allowed: true, skipped: true } as ForwardContext['gate'], approvalIdHeader: undefined, fleetAdmission: null,
      hold: HOLD(), apiKey: '{}', carriedSources: [], piiHits: 0,
    };
    if (streaming) await forwardStreamingResponse(ctx);
    else await forwardDirectResponse(ctx);
  });
  if (!streaming) {
    const answer = await app.inject({ method: 'POST', url: '/llm', payload: {} });
    return { status: answer.statusCode, contentType: String(answer.headers['content-type'] ?? ''), bytes: answer.rawPayload };
  }
  await listen(app);
  const port = (app.server.address() as { port: number }).port;
  const answer = await fetch(`http://127.0.0.1:${port}/llm`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  const bytes = Buffer.from(await answer.arrayBuffer());
  return { status: answer.status, contentType: answer.headers.get('content-type') ?? '', bytes };
}

const USAGE = { prompt_tokens: 10, completion_tokens: 5, total_tokens: 15 };

function streamed(frames: Uint8Array[], options: { completed: boolean; status?: number; failAt?: number }) {
  return vi.fn(async () => ({
    events: (async function* () {
      for (const [index, frame] of frames.entries()) {
        if (options.failAt === index) throw new Error('stream cut');
        yield { bytes: frame, text: '' };
      }
    })(),
    usage: () => USAGE,
    status: options.status ?? 200,
    generationId: () => null,
    contentType: options.status && options.status >= 300 ? 'application/json' : 'application/vnd.amazon.eventstream',
    completed: () => options.completed,
  }));
}

const FRAMES = [
  encodeBedrockChunk({ type: 'message_start', message: { usage: { input_tokens: 10 } } }),
  encodeBedrockChunk({ type: 'message_delta', usage: { output_tokens: 5 } }),
  encodeBedrockChunk({ type: 'message_stop' }),
];

describe('a direct Bedrock call settles its reservation', () => {
  it('at the real cost when the answer showed usage', async () => {
    const services = stubServices({ llmGateway: { forward: vi.fn(async () => ({ status: 200, body: { content: [] }, usage: USAGE })) } });
    expect((await run(false, services)).status).toBe(200);
    expect(services.llmUsage.settleSpendCap).toHaveBeenCalledWith('lsh_1', 123_456);
  });

  it('at the worst case when a 2xx showed no usage', async () => {
    const services = stubServices({ llmGateway: { forward: vi.fn(async () => ({ status: 200, body: { content: [] }, usage: null })) } });
    await run(false, services);
    expect(services.llmUsage.settleSpendCap).toHaveBeenCalledWith('lsh_1', 9_999_999);
  });

  it('gives it back when the provider refused', async () => {
    const services = stubServices({ llmGateway: { forward: vi.fn(async () => ({ status: 403, body: { message: 'denied' }, usage: null })) } });
    expect((await run(false, services)).status).toBe(403);
    expect(services.llmUsage.settleSpendCap).not.toHaveBeenCalled();
    expect(services.llmUsage.releaseSpendCap).toHaveBeenCalledWith('lsh_1');
  });

  it('at the worst case when the call failed after it may have left, and gives it back when it never left', async () => {
    let services = stubServices({ llmGateway: { forward: vi.fn(async () => { throw new Error('socket hang up'); }) } });
    await run(false, services);
    expect(services.llmUsage.settleSpendCap).toHaveBeenCalledWith('lsh_1', 9_999_999);
    services = stubServices({ llmGateway: { forward: vi.fn(async () => { throw new StackError('bad key', 'BEDROCK_CREDENTIAL_INVALID', 422); }) } });
    await run(false, services);
    expect(services.llmUsage.settleSpendCap).not.toHaveBeenCalled();
    expect(services.llmUsage.releaseSpendCap).toHaveBeenCalledWith('lsh_1');
  });
});

describe('a streamed Bedrock call settles its reservation', () => {
  it('at the real cost when it ran to message_stop, answered as the event stream it came as', async () => {
    const services = stubServices({ llmGateway: { forwardStreaming: streamed(FRAMES, { completed: true }) } });
    const answer = await run(true, services);
    expect(answer.status).toBe(200);
    expect(answer.contentType).toBe('application/vnd.amazon.eventstream');
    expect(answer.bytes.equals(Buffer.concat(FRAMES))).toBe(true);
    expect(services.llmUsage.settleSpendCap).toHaveBeenCalledWith('lsh_1', 123_456);
  });

  it('at the worst case when the stream ended without completing', async () => {
    const services = stubServices({ llmGateway: { forwardStreaming: streamed(FRAMES.slice(0, 2), { completed: false }) } });
    await run(true, services);
    expect(services.llmUsage.settleSpendCap).toHaveBeenCalledWith('lsh_1', 9_999_999);
  });

  it('at the worst case when the stream was cut', async () => {
    const services = stubServices({ llmGateway: { forwardStreaming: streamed(FRAMES, { completed: false, failAt: 1 }) } });
    await run(true, services);
    expect(services.llmUsage.settleSpendCap).toHaveBeenCalledWith('lsh_1', 9_999_999);
  });

  it('gives it back when the provider refused', async () => {
    const services = stubServices({ llmGateway: { forwardStreaming: streamed([Buffer.from('{"message":"denied"}')], { completed: false, status: 403 }) } });
    const answer = await run(true, services);
    expect(answer.status).toBe(403);
    expect(services.llmUsage.settleSpendCap).not.toHaveBeenCalled();
    expect(services.llmUsage.releaseSpendCap).toHaveBeenCalledWith('lsh_1');
  });
});
