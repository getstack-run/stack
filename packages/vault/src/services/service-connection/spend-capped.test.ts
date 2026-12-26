import { describe, expect, it, vi } from 'vitest';
import { SpendCappedCredentialError, type ServiceConnectionContext } from './context.js';
import {
  retrieveCredential,
  retrieveCredentialByConnectionId,
  retrieveCredentialPinnedByConnectionId,
  retrieveSpendCappedCredential,
} from './retrieve.js';

// A key held to a spend cap is handed to nothing but the model gateway: every other retrieve refuses it before the KMS is asked,
// decided by the connection row's own operator, provider and hosts, never by the name a caller used. Other keys go as before.
const CAPPED_OPERATOR = 'op_team';

function row(over: Partial<Record<string, unknown>> = {}) {
  return {
    id: 'scon_a', operator_id: CAPPED_OPERATOR, provider: 'anthropic', service_id: 'svc_a', name: 'anthropic', status: 'active',
    credential_version: 1, credential_encrypted: 'sealed', proxy_enabled: true, allowed_hosts: null, member_id: null,
    oauth_managed: false, scopes: [], mcp_url: null, ...over,
  };
}

function context(conn: ReturnType<typeof row>) {
  const decryptCredential = vi.fn(async () => 'sk-test-not-a-key');
  const ctx = {
    serviceRepo: {
      findConnectionById: vi.fn(async () => conn),
      findEligibleProxyConnections: vi.fn(async () => [conn]),
    },
    agentRepo: {},
    kms: {},
    redis: undefined,
    hooks: {
      // The API's rule: Bedrock for every operator, Anthropic for the named one.
      spendCapped: (operatorId: string, provider: string) => provider === 'bedrock' || (provider === 'anthropic' && operatorId === CAPPED_OPERATOR),
    },
    decryptCredential,
  } as unknown as ServiceConnectionContext;
  return { ctx, decryptCredential };
}

describe('a key held to a spend cap', () => {
  it('is refused by every ordinary retrieve before it is decrypted', async () => {
    for (const conn of [row(), row({ provider: 'bedrock', operator_id: 'op_customer' })]) {
      const { ctx, decryptCredential } = context(conn);
      await expect(retrieveCredential(ctx, conn.operator_id, conn.provider)).rejects.toBeInstanceOf(SpendCappedCredentialError);
      await expect(retrieveCredentialByConnectionId(ctx, conn.operator_id, conn.id)).rejects.toBeInstanceOf(SpendCappedCredentialError);
      await expect(retrieveCredentialPinnedByConnectionId(ctx, conn.operator_id, conn.id, 1)).rejects.toBeInstanceOf(SpendCappedCredentialError);
      expect(decryptCredential).not.toHaveBeenCalled();
    }
  });

  it('is refused under another name too: a custom service that may send its key to Anthropic\'s host', async () => {
    const conn = row({ provider: 'custom_my_claude', allowed_hosts: ['API.anthropic.com'] });
    const { ctx, decryptCredential } = context(conn);
    await expect(retrieveCredentialPinnedByConnectionId(ctx, CAPPED_OPERATOR, conn.id, 1)).rejects.toThrow(/model gateway/);
    await expect(retrieveCredentialByConnectionId(ctx, CAPPED_OPERATOR, conn.id)).rejects.toBeInstanceOf(SpendCappedCredentialError);
    expect(decryptCredential).not.toHaveBeenCalled();
  });

  it('is refused for a custom service whose domain suffix admits Anthropic\'s host, and only for the capped operator', async () => {
    const conn = row({ provider: 'custom_my_claude', allowed_hosts: ['.anthropic.com'] });
    const { ctx, decryptCredential } = context(conn);
    await expect(retrieveCredentialPinnedByConnectionId(ctx, CAPPED_OPERATOR, conn.id, 1)).rejects.toBeInstanceOf(SpendCappedCredentialError);
    await expect(retrieveCredentialByConnectionId(ctx, CAPPED_OPERATOR, conn.id)).rejects.toBeInstanceOf(SpendCappedCredentialError);
    expect(decryptCredential).not.toHaveBeenCalled();
    const other = context(row({ provider: 'custom_my_claude', operator_id: 'op_customer', allowed_hosts: ['.anthropic.com'] }));
    await expect(retrieveCredentialByConnectionId(other.ctx, 'op_customer', 'scon_a')).resolves.toMatchObject({ credential: 'sk-test-not-a-key' });
  });

  it('is released by the gateway\'s own read', async () => {
    const { ctx, decryptCredential } = context(row());
    await expect(retrieveSpendCappedCredential(ctx, CAPPED_OPERATOR, 'scon_a')).resolves.toMatchObject({ credential: 'sk-test-not-a-key' });
    expect(decryptCredential).toHaveBeenCalledTimes(1);
  });

  it('the gateway\'s read is never a way around anything: refused for a key that is not capped, another operator\'s, or outside a grant', async () => {
    const plain = row({ operator_id: 'op_customer' });
    const { ctx, decryptCredential } = context(plain);
    await expect(retrieveSpendCappedCredential(ctx, 'op_customer', 'scon_a')).rejects.toThrow(/not held to a spend cap/);
    await expect(retrieveSpendCappedCredential(ctx, 'op_other', 'scon_a')).rejects.toThrow();
    const capped = context(row());
    await expect(retrieveSpendCappedCredential(capped.ctx, CAPPED_OPERATOR, 'scon_a', ['scon_other'])).rejects.toThrow(/access/);
    expect(decryptCredential).not.toHaveBeenCalled();
    expect(capped.decryptCredential).not.toHaveBeenCalled();
  });

  it('leaves every other key as it was: another operator\'s Anthropic key, any other provider', async () => {
    for (const conn of [row({ operator_id: 'op_customer' }), row({ provider: 'openai' }), row({ provider: 'custom_x', allowed_hosts: ['api.example.com'] })]) {
      const { ctx } = context(conn);
      await expect(retrieveCredentialByConnectionId(ctx, conn.operator_id, conn.id)).resolves.toMatchObject({ credential: 'sk-test-not-a-key' });
      await expect(retrieveCredentialPinnedByConnectionId(ctx, conn.operator_id, conn.id, 1)).resolves.toMatchObject({ credential: 'sk-test-not-a-key' });
    }
  });
});
