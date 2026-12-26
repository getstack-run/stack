// The bypass of the monthly stop: a session POSTs /v1/proxy with service "anthropic" and url https://api.anthropic.com/v1/messages, and the
// proxy would inject the capped key and never ask the cap. The target is refused before any reservation, approval or decryption, by the
// connection the pick named (its operator, provider and hosts) and by where the call goes, whatever service name the caller wrote. A key
// that is not capped goes on as before.

import { describe, expect, it, vi } from 'vitest';
import type { Services } from '../../config/services.js';
import { resolveProxyTarget } from './target-resolution.js';
import type { ParsedProxyRequest, ProxyHttpRequest, VerifiedProxyPassport } from './types.js';

const CAPPED = 'op_team';
const capped = (operatorId: string, provider: string) => provider === 'bedrock' || (provider === 'anthropic' && operatorId === CAPPED);

function services(conn: { provider: string; allowed_hosts: string[] | null }) {
  const serviceConnection = {
    resolveProxyConnection: vi.fn(async () => ({ ...conn, service_id: 'svc_1', connection_id: 'scon_1', name: conn.provider, credential_version: 1, proxy_enabled: true, member_id: null })),
    isSpendCapped: vi.fn(capped),
    spendCappedProviderOf: vi.fn((row: { operator_id: string; provider: string; allowed_hosts?: readonly string[] | null }) => {
      if (capped(row.operator_id, row.provider)) return row.provider;
      return (row.allowed_hosts ?? []).some((host) => host.toLowerCase() === 'api.anthropic.com') && capped(row.operator_id, 'anthropic') ? 'anthropic' : null;
    }),
    retrieveCredentialPinnedByConnectionId: vi.fn(),
  };
  const passport = { assertServiceIdentityRequirements: vi.fn(async () => undefined) };
  return { stub: { serviceConnection, passport } as unknown as Services, serviceConnection };
}

function call(service: string, url: string, operatorId = CAPPED) {
  const parsed = { input: { service, url, method: 'POST', body: { model: 'claude-sonnet-5-6', max_tokens: 1, messages: [] } }, isMutation: true, operationKey: null } as unknown as ParsedProxyRequest;
  const verified = { operatorId, claims: { stk: { services: [{ service_name: service }] } } } as unknown as VerifiedProxyPassport;
  return { parsed, verified, request: { memberId: undefined, allowedConnections: undefined } as unknown as ProxyHttpRequest };
}

describe('the proxy and a key held to a spend cap', () => {
  it('refuses POST /v1/proxy with service "anthropic" to Anthropic\'s messages endpoint, before any key is read', async () => {
    const { stub, serviceConnection } = services({ provider: 'anthropic', allowed_hosts: null });
    const { parsed, verified, request } = call('anthropic', 'https://api.anthropic.com/v1/messages');
    await expect(resolveProxyTarget(stub, request, parsed, verified)).rejects.toMatchObject({ name: 'SpendCappedCredentialError', statusCode: 403 });
    expect(serviceConnection.retrieveCredentialPinnedByConnectionId).not.toHaveBeenCalled();
  });

  it('refuses every other endpoint of the key too: batches, count_tokens, files, skills, models', async () => {
    for (const path of ['/v1/messages/batches', '/v1/messages/count_tokens', '/v1/files', '/v1/skills', '/v1/models']) {
      const { stub } = services({ provider: 'anthropic', allowed_hosts: null });
      const { parsed, verified, request } = call('anthropic', `https://api.anthropic.com${path}`);
      await expect(resolveProxyTarget(stub, request, parsed, verified), path).rejects.toMatchObject({ name: 'SpendCappedCredentialError' });
    }
  });

  it('refuses the same key under a custom service name whose hosts include Anthropic\'s, and any connection sent to Anthropic\'s host', async () => {
    const custom = services({ provider: 'custom_my_claude', allowed_hosts: ['api.anthropic.com'] });
    const byName = call('custom_my_claude', 'https://api.anthropic.com/v1/messages');
    await expect(resolveProxyTarget(custom.stub, byName.request, byName.parsed, byName.verified)).rejects.toMatchObject({ name: 'SpendCappedCredentialError' });
    const elsewhere = services({ provider: 'custom_other', allowed_hosts: ['api.other.example'] });
    const toAnthropic = call('custom_other', 'https://API.ANTHROPIC.COM/v1/messages');
    await expect(resolveProxyTarget(elsewhere.stub, toAnthropic.request, toAnthropic.parsed, toAnthropic.verified)).rejects.toMatchObject({ name: 'SpendCappedCredentialError' });
  });

  it('refuses Anthropic\'s host written with the root dot, which resolves to the same address', async () => {
    const { stub } = services({ provider: 'custom_other', allowed_hosts: ['.anthropic.com'] });
    for (const url of ['https://api.anthropic.com./v1/messages', 'https://API.Anthropic.com.:443/v1/messages']) {
      const { parsed, verified, request } = call('custom_other', url);
      await expect(resolveProxyTarget(stub, request, parsed, verified), url).rejects.toMatchObject({ name: 'SpendCappedCredentialError' });
    }
  });

  it('refuses Bedrock\'s key through the proxy for every operator: only the gateway signs and counts it', async () => {
    const { stub } = services({ provider: 'bedrock', allowed_hosts: ['bedrock-runtime.eu-north-1.amazonaws.com'] });
    const { parsed, verified, request } = call('bedrock', 'https://bedrock-runtime.eu-north-1.amazonaws.com/model/x/invoke', 'op_customer');
    await expect(resolveProxyTarget(stub, request, parsed, verified)).rejects.toMatchObject({ name: 'SpendCappedCredentialError' });
  });

  it('lets another operator\'s Anthropic key through the proxy as before', async () => {
    const { stub } = services({ provider: 'anthropic', allowed_hosts: null });
    const { parsed, verified, request } = call('anthropic', 'https://api.anthropic.com/v1/messages', 'op_customer');
    await expect(resolveProxyTarget(stub, request, parsed, verified)).resolves.toMatchObject({ conn: { provider: 'anthropic' } });
  });
});
