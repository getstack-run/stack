import { describe, expect, it, vi } from 'vitest';
import { ServiceConnectionService, standaloneServiceConnectionHooks } from './service-connection-service.js';

function harness(overrides: Record<string, unknown> = {}) {
  const tx = { tx: true };
  let row: Record<string, unknown> = {
    id: 'scon_a', operator_id: 'op_a', provider: 'openrouter', service_id: 'svc_a', name: 'site', scopes: ['*'],
    credential_version: 3, credential_encrypted: 'old-envelope', credential_ref: 'old-ref', status: 'active',
    oauth_managed: false, allowed_hosts: ['openrouter.ai'], ...overrides,
  };
  const repo = {
    findConnectionById: vi.fn(async () => ({ ...row })),
    withCredentialLock: vi.fn(async (_id: string, _op: string, work: (c: unknown, t: unknown) => Promise<unknown>) => work({ ...row }, tx)),
    replaceCredential: vi.fn(async (_id: string, _op: string, version: number, data: Record<string, unknown>) => {
      if (row['credential_version'] !== version) return undefined;
      row = { ...row, ...data, credential_version: version + 1 };
      return { ...row };
    }),
    updateConnection: vi.fn(async (_id: string, data: Record<string, unknown>) => { row = { ...row, ...data }; return { ...row }; }),
    findGrantsByConnection: vi.fn(async () => [
      { agent_id: 'agt_1' }, { agent_id: 'agt_1' }, { agent_id: 'agt_2' },
    ]),
    revokeConnectionEndingGrants: vi.fn(async (_id: string, work?: (t: unknown, agents: string[]) => Promise<void>) => {
      row = { ...row, status: 'revoked' };
      await work?.(tx, ['agt_1', 'agt_2']);
      return { connection: { ...row }, agentIds: ['agt_1', 'agt_2'] };
    }),
  };
  const agentRepo = { findById: vi.fn(async (id: string) => (id === 'agt_1' ? { name: 'Site agent' } : undefined)) };
  const kms = { encrypt: vi.fn(async (value: string) => ({ ciphertext: `enc(${value})`, keyRef: 'new-ref' })), decrypt: vi.fn(async () => (overrides['stored'] as string | undefined) ?? '{"api_key":"old"}') };
  const service = new ServiceConnectionService(repo as never, agentRepo as never, kms as never, undefined, standaloneServiceConnectionHooks);
  return { service, repo, kms, tx, row: () => row };
}

describe('replacing the credential of a connection', () => {
  it('keeps the id, name and grants, bumps the version and records the check, in one transaction with the audit row', async () => {
    const h = harness();
    const audit = vi.fn(async () => undefined);
    const check = vi.fn(async () => ({ status: 'healthy' as const }));
    const updated = await h.service.replaceCredential('op_a', 'scon_a', { api_key: 'sk-new' }, { check, inTransaction: audit });
    expect(check).toHaveBeenCalledWith(expect.objectContaining({ id: 'scon_a', provider: 'openrouter' }), JSON.stringify({ api_key: 'sk-new' }));
    expect(h.kms.encrypt).toHaveBeenCalledWith(JSON.stringify({ api_key: 'sk-new' }), { operator_id: 'op_a', provider: 'openrouter' });
    expect(h.repo.replaceCredential).toHaveBeenCalledWith('scon_a', 'op_a', 3, { credential_encrypted: `enc(${JSON.stringify({ api_key: 'sk-new' })})`, credential_ref: 'new-ref' }, h.tx);
    expect(audit).toHaveBeenCalledWith(h.tx);
    expect(updated).toMatchObject({ id: 'scon_a', name: 'site', credential_version: 4, verification_status: 'healthy' });
    expect(h.repo.revokeConnectionEndingGrants).not.toHaveBeenCalled();
  });

  it('keeps a bare token a bare token', async () => {
    const h = harness({ stored: 'sk-old-bare' });
    const check = vi.fn(async () => ({ status: 'healthy' as const }));
    await h.service.replaceCredential('op_a', 'scon_a', { api_key: 'sk-new' }, { check });
    expect(check).toHaveBeenCalledWith(expect.anything(), 'sk-new');
    expect(h.kms.encrypt).toHaveBeenCalledWith('sk-new', expect.anything());
  });

  it('keeps a custom service\'s header format, mapping one value onto the field it names', async () => {
    const stored = JSON.stringify({ api_key: 'old', __stack_auth_header_name: 'Authorization', __stack_auth_header_value: 'Key {{api_key}}' });
    const h = harness({ stored, provider: 'custom_fal' });
    const check = vi.fn(async () => ({ status: 'unknown' as const }));
    await h.service.replaceCredential('op_a', 'scon_a', { value: 'new' }, { check });
    expect(JSON.parse((h.kms.encrypt.mock.calls[0] as unknown as [string])[0])).toEqual({
      api_key: 'new', __stack_auth_header_name: 'Authorization', __stack_auth_header_value: 'Key {{api_key}}',
    });
  });

  it('refuses a new key that lacks a field the header format names, and a reserved field name', async () => {
    const stored = JSON.stringify({ id: 'a', secret: 'b', __stack_auth_header_name: 'X-Key', __stack_auth_header_value: '{{id}}:{{secret}}' });
    const check = vi.fn(async () => ({ status: 'unknown' as const }));
    await expect(harness({ stored }).service.replaceCredential('op_a', 'scon_a', { id: 'c', other: 'd' }, { check })).rejects.toThrow(/X-Key/);
    await expect(harness().service.replaceCredential('op_a', 'scon_a', { __stack_auth_header_name: 'Host' }, { check })).rejects.toThrow(/reserved/);
    expect(check).not.toHaveBeenCalled();
  });

  it('refuses a key that fails the provider check and leaves the old one in place', async () => {
    const h = harness();
    const check = vi.fn(async () => ({ status: 'unhealthy' as const, message: 'Authentication failed (401)' }));
    await expect(h.service.replaceCredential('op_a', 'scon_a', { api_key: 'bad' }, { check })).rejects.toThrow(/did not pass.*401.*old key is unchanged/);
    expect(h.kms.encrypt).not.toHaveBeenCalled();
    expect(h.repo.replaceCredential).not.toHaveBeenCalled();
    expect(h.row()['credential_encrypted']).toBe('old-envelope');
  });

  it('accepts a provider with no check, as connecting does, and records unknown', async () => {
    const h = harness();
    const updated = await h.service.replaceCredential('op_a', 'scon_a', { api_key: 'k' }, { check: async () => ({ status: 'unknown' }) });
    expect(updated).toMatchObject({ credential_version: 4, verification_status: 'unknown' });
  });

  it('refuses an OAuth-managed connection, another account\'s connection and one outside the member ceiling', async () => {
    const oauth = harness({ oauth_managed: true });
    await expect(oauth.service.replaceCredential('op_a', 'scon_a', { api_key: 'k' }, { check: vi.fn() })).rejects.toThrow(/reconnect it/);
    const other = harness();
    await expect(other.service.replaceCredential('op_b', 'scon_a', { api_key: 'k' }, { check: vi.fn() })).rejects.toThrow(/not found/i);
    const ceiling = harness();
    await expect(ceiling.service.replaceCredential('op_a', 'scon_a', { api_key: 'k' }, { check: vi.fn(), allowedConnections: ['scon_z'] })).rejects.toThrow(/outside this member/);
    expect(oauth.repo.replaceCredential).not.toHaveBeenCalled();
  });

  it('refuses when the connection changed while the key was being checked, rather than overwriting', async () => {
    const h = harness();
    const check = vi.fn(async () => {
      h.repo.withCredentialLock.mockImplementationOnce(async (_i: string, _o: string, work: (c: unknown, t: unknown) => Promise<unknown>) => work({ ...h.row(), credential_version: 4 }, h.tx));
      return { status: 'healthy' as const };
    });
    await expect(h.service.replaceCredential('op_a', 'scon_a', { api_key: 'k' }, { check })).rejects.toThrow(/changed while/);
    expect(h.repo.replaceCredential).not.toHaveBeenCalled();
  });
});

describe('disconnecting a connection that agents hold grants on', () => {
  it('ends the grants in the disconnect transaction and names the agents that lose access', async () => {
    const h = harness();
    const audit = vi.fn(async () => undefined);
    const result = await h.service.disconnect('scon_a', 'op_a', undefined, audit);
    expect(h.repo.revokeConnectionEndingGrants).toHaveBeenCalledOnce();
    expect(audit).toHaveBeenCalledWith(h.tx, expect.any(Array));
    expect(result.agents_losing_access).toEqual([
      { agent_id: 'agt_1', agent_name: 'Site agent' },
      { agent_id: 'agt_2', agent_name: null },
    ]);
    expect(result).toMatchObject({ id: 'scon_a', status: 'revoked' });
  });

  it('answers an empty list when no agent held a grant', async () => {
    const h = harness();
    h.repo.findGrantsByConnection.mockResolvedValueOnce([]);
    h.repo.revokeConnectionEndingGrants.mockImplementationOnce(async () => ({ connection: { ...h.row(), status: 'revoked' }, agentIds: [] }));
    expect((await h.service.disconnect('scon_a', 'op_a')).agents_losing_access).toEqual([]);
  });
});
