import { describe, expect, it } from 'vitest';
import { MCP_SURFACE_DIRECTORY, MCP_SURFACE_HEADER } from '@stack/shared';
import { createApiClient } from './api-client.js';
import { DIRECTORY_MONEY_TOOLS, directoryClientKindOf, directoryHiddenToolsFor } from './directory-policy.js';

describe('directoryClientKindOf', () => {
  it('reads a client metadata document of ChatGPT as chatgpt', () => {
    for (const id of ['https://chatgpt.com/oauth/client.json', 'https://www.chatgpt.com/x', 'https://openai.com/c', 'https://auth.openai.com/c', 'HTTPS://ChatGPT.com/c']) {
      expect(directoryClientKindOf(id), id).toBe('chatgpt');
    }
  });

  it('reads any other https client metadata document as other', () => {
    for (const id of ['https://claude.ai/oauth/mcp-oauth-client-metadata', 'https://example.com/client.json']) {
      expect(directoryClientKindOf(id), id).toBe('other');
    }
  });

  it('does not take a host that only ends in the same letters, or contains it, for ChatGPT, nor for a known other client', () => {
    expect(directoryClientKindOf('https://notchatgpt.com/c')).toBe('other');
    expect(directoryClientKindOf('https://chatgpt.com.evil.example/c')).toBe('other');
  });

  it('cannot identify no client id, an id from dynamic registration or a URL that is not https, and fails closed on them', () => {
    for (const id of [undefined, '', 'oc_abc123', 'http://claude.ai/c', 'not a url', 'cursor://anysphere.cursor-mcp/oauth/callback']) {
      expect(directoryClientKindOf(id), String(id)).toBe('unknown');
    }
    expect(directoryHiddenToolsFor('unknown').size).toBe(DIRECTORY_MONEY_TOOLS.length);
    expect(directoryHiddenToolsFor(undefined).size).toBe(DIRECTORY_MONEY_TOOLS.length);
    expect(directoryHiddenToolsFor('chatgpt').size).toBe(DIRECTORY_MONEY_TOOLS.length);
    expect(directoryHiddenToolsFor('other').size).toBe(0);
  });
});

describe('the surface header of a directory session', () => {
  async function headersOfCall(surface: string | undefined, extra?: Record<string, string>) {
    let seen: Headers | undefined;
    const original = globalThis.fetch;
    globalThis.fetch = (async (_url: unknown, init?: RequestInit) => {
      seen = new Headers(init?.headers);
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    }) as typeof fetch;
    try {
      const { api } = createApiClient('http://api.test', 'bearer-1', surface ? { surface } : {});
      await api('POST', '/v1/accounts/acct_1/wallet/payments', {}, extra);
    } finally {
      globalThis.fetch = original;
    }
    return seen!;
  }

  it('is sent on every API call of a directory session, beside a call made with the agent\'s Passport as the bearer', async () => {
    const plain = await headersOfCall(MCP_SURFACE_DIRECTORY);
    expect(plain.get(MCP_SURFACE_HEADER)).toBe(MCP_SURFACE_DIRECTORY);
    const asAgent = await headersOfCall(MCP_SURFACE_DIRECTORY, { Authorization: 'Bearer passport-jwt' });
    expect(asAgent.get('authorization')).toBe('Bearer passport-jwt');
    expect(asAgent.get(MCP_SURFACE_HEADER)).toBe(MCP_SURFACE_DIRECTORY);
  });

  it('is never sent on a standard session', async () => {
    expect((await headersOfCall(undefined)).get(MCP_SURFACE_HEADER)).toBeNull();
  });
});
