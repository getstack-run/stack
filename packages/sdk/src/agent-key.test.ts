import { createPublicKey, verify } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { createAgentKey } from './agent-auth.js';
import { AccountsService } from './services/accounts.js';

describe('the key of a bot a host runs itself', () => {
  it('signs a challenge as the API checks it, and gives out only the public half', async () => {
    const key = await createAgentKey();
    expect(Object.keys(key.publicKey).sort()).toEqual(['crv', 'kty', 'x']);
    const signature = key.sign('STACK challenge');
    const publicKey = createPublicKey({ key: key.publicKey, format: 'jwk' });
    expect(verify(null, Buffer.from('STACK challenge', 'utf8'), publicKey, Buffer.from(signature, 'base64url'))).toBe(true);
    expect(verify(null, Buffer.from('another', 'utf8'), publicKey, Buffer.from(signature, 'base64url'))).toBe(false);
    expect(JSON.stringify(key)).not.toContain('"d"');
    await expect(key.save('../elsewhere')).rejects.toThrow(/agent id/);
  });

  it('asks for the challenge at its own address', async () => {
    const post = vi.fn(async () => ({ challenge_id: 'c', challenge: 'x', expires_in: 300 }));
    await new AccountsService({ post } as never).agentKeyChallenge();
    expect(post).toHaveBeenCalledWith('/v1/accounts/agent-key-challenge', {});
  });
});
