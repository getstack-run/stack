// A call on an Anthropic key the deployment names is held to its monthly cap before its credential is decrypted: its
// worst case, priced from what the gateway looked up for it, is reserved; a call that cannot be priced is refused; a key
// that is not named is not held at all. A capped call carries only what its worst case can be priced from, and the key is
// read through the gateway's own capped read only for a call that holds a reservation.

import { describe, expect, it, vi } from 'vitest';
import { ANTHROPIC_PRICING, StackError, calculateLlmCost, maximumRates } from '@stack/shared';
import type { Services } from '../../config/services.js';
import { authorizeBillingHold } from './billing-hold.js';
import { retrieveProviderCredential } from './credential-retrieval.js';
import { ANTHROPIC_CONFIG } from './provider-configs.js';
import type { AdmittedCall } from './types.js';

const PRICING = ANTHROPIC_PRICING['claude-sonnet-5-6']!;

function services(capped: boolean, pricing: typeof PRICING | null = PRICING) {
  const llmUsage = {
    authorizeGateway: vi.fn(async () => ({ bounded: pricing !== null, denyReason: pricing ? null : 'Pricing is unavailable for this model.', heldCents: 0, pricing })),
    releaseGatewayAuthorization: vi.fn(async () => undefined),
    spendCapFor: vi.fn(() => (capped ? { capCents: 45_000, period: 'month', fromSetting: true } : null)),
    reserveSpendCap: vi.fn(async () => 'lsh_1'),
    releaseSpendCap: vi.fn(async () => undefined),
  };
  return { llmUsage, fleetAdmission: { reserve: vi.fn(async () => undefined) } } as unknown as Services & { llmUsage: typeof llmUsage };
}

function admitted(body: Record<string, unknown>): AdmittedCall {
  return { body, isStreaming: false, operatorId: 'op_self' } as unknown as AdmittedCall;
}

const BODY = { model: 'claude-sonnet-5-6', max_tokens: 1000, messages: [{ role: 'user', content: 'hi' }] };

describe('the monthly cap on a named Anthropic key', () => {
  it('reserves the call\'s worst case at the model\'s highest rates before anything is decrypted', async () => {
    const stub = services(true);
    const hold = await authorizeBillingHold(stub, ANTHROPIC_CONFIG, admitted(BODY), null, BODY);
    expect(stub.llmUsage.spendCapFor).toHaveBeenCalledWith('op_self', 'anthropic');
    const [input] = stub.llmUsage.reserveSpendCap.mock.calls[0] as unknown as [{ operatorId: string; provider: string; worstMicrocents: number }];
    expect(input).toMatchObject({ operatorId: 'op_self', provider: 'anthropic' });
    // Every byte that leaves as a 1-hour cache write (400 c/M), every allowed output token at 1000 c/M.
    const bytes = input.worstMicrocents - 1000 * 1000;
    expect(bytes % 400).toBe(0);
    expect(input.worstMicrocents).toBe(calculateLlmCost(maximumRates(PRICING), bytes / 400, 1000, { request_count: 1, markup_bps: 0 }).total_cost_microcents);
    expect(hold.spendCap).toEqual({ holdId: 'lsh_1', worstMicrocents: input.worstMicrocents });
  });

  it('refuses a capped call it cannot price, and holds nothing', async () => {
    const stub = services(true, null);
    const body = { ...BODY, model: 'claude-unpriced-9' };
    const error = await authorizeBillingHold(stub, ANTHROPIC_CONFIG, admitted(body), null, body).catch((e: unknown) => e);
    expect((error as StackError).code).toBe('MODEL_COST_UNBOUNDED');
    expect(stub.llmUsage.reserveSpendCap).not.toHaveBeenCalled();
    expect(stub.llmUsage.releaseGatewayAuthorization).toHaveBeenCalledTimes(1);
  });

  it('holds nothing on a key the deployment did not name', async () => {
    const stub = services(false);
    const hold = await authorizeBillingHold(stub, ANTHROPIC_CONFIG, admitted(BODY), null, BODY);
    expect(stub.llmUsage.reserveSpendCap).not.toHaveBeenCalled();
    expect(hold.spendCap).toBeUndefined();
  });

  it('refuses, before anything is reserved, a capped call that carries what its bytes cannot price', async () => {
    const image = { type: 'image', source: { type: 'base64', media_type: 'image/png', data: 'iVBORw0KGgo=' } };
    const pdf = { type: 'document', source: { type: 'base64', media_type: 'application/pdf', data: 'JVBERi0=' } };
    const byUrl = { type: 'image', source: { type: 'url', url: 'https://img.example/a.png' } };
    for (const body of [
      { ...BODY, messages: [{ role: 'user', content: [image] }] },
      { ...BODY, messages: [{ role: 'user', content: [pdf] }] },
      { ...BODY, messages: [{ role: 'user', content: [byUrl] }] },
      { ...BODY, tools: [{ type: 'web_search_20250305', name: 'web_search' }] },
      { ...BODY, tools: [{ type: 'code_execution_20250825', name: 'code_execution' }] },
      { ...BODY, mcp_servers: [{ type: 'url', url: 'https://mcp.example', name: 'm' }] },
      { ...BODY, container: 'container_1' },
      { ...BODY, inference_geo: 'us' },
    ]) {
      const stub = services(true);
      const error = await authorizeBillingHold(stub, ANTHROPIC_CONFIG, admitted(body), null, body).catch((e: unknown) => e);
      expect((error as StackError).code, JSON.stringify(body).slice(0, 120)).toBe('MODEL_COST_UNBOUNDED');
      expect((error as StackError).details).toMatchObject({ reason: 'not_priced_from_request' });
      expect(stub.llmUsage.reserveSpendCap).not.toHaveBeenCalled();
      expect(stub.llmUsage.releaseGatewayAuthorization).toHaveBeenCalledTimes(1);
    }
  });

  it('leaves an uncapped key\'s calls as they were: no allow list', async () => {
    const stub = services(false);
    const body = { ...BODY, mcp_servers: [{ type: 'url', url: 'https://mcp.example', name: 'm' }] };
    const hold = await authorizeBillingHold(stub, ANTHROPIC_CONFIG, admitted(body), null, body);
    expect(hold.spendCap).toBeUndefined();
  });

  it('reads a capped key only through the gateway\'s capped read, and only for a call that holds a reservation', async () => {
    const serviceConnection = {
      retrieveSpendCappedCredential: vi.fn(async () => ({ credential: 'sk-test-not-a-key' })),
      retrieveCredentialByConnectionId: vi.fn(async () => ({ credential: 'sk-test-plain' })),
    };
    const stub = { serviceConnection, llmUsage: { releaseGatewayAuthorization: vi.fn(async () => undefined), releaseSpendCap: vi.fn(async () => undefined) } } as unknown as Services;
    const call = { operatorId: 'op_self', connectionId: 'scon_a' } as unknown as AdmittedCall;
    const request = { allowedConnections: undefined } as never;
    const held = { authorization: {}, spendCap: { holdId: 'lsh_1', worstMicrocents: 10 } } as never;
    await expect(retrieveProviderCredential(stub, request, ANTHROPIC_CONFIG, call, held)).resolves.toBe('sk-test-not-a-key');
    expect(serviceConnection.retrieveSpendCappedCredential).toHaveBeenCalledWith('op_self', 'scon_a', undefined);
    await expect(retrieveProviderCredential(stub, request, ANTHROPIC_CONFIG, call, null)).resolves.toBe('sk-test-plain');
    expect(serviceConnection.retrieveSpendCappedCredential).toHaveBeenCalledTimes(1);
  });
});
