import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const output = vi.hoisted(() => ({ stdout: [] as string[], stderr: [] as string[] }));
vi.mock('node:process', async (importOriginal) => {
  const actual = await importOriginal<typeof import('node:process')>();
  return {
    ...actual,
    exit: (code?: number) => { throw new Error(`unexpected exit ${code}`); },
    stdout: { write: (chunk: string) => { output.stdout.push(chunk); return true; } },
    stderr: { isTTY: false, write: (chunk: string) => { output.stderr.push(chunk); return true; } },
  };
});

import { cmdAgent } from './agent.js';

// An id no machine has a keypair for, so the local "already has a keypair" guard stays out of the way.
const agent = { id: 'agt_enroll_fixture_no_local_key', name: 'managed-worker' };

function response(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

function enrolWith(enrollResponse: Response) {
  const fetch = vi.fn<typeof globalThis.fetch>()
    .mockResolvedValueOnce(response(agent))
    .mockResolvedValueOnce(response({ challenge_id: 'c1', challenge: 'nonce' }))
    .mockResolvedValueOnce(enrollResponse);
  vi.stubGlobal('fetch', fetch);
  return fetch;
}

describe('agent enroll refusals', () => {
  beforeEach(() => {
    output.stdout.length = 0;
    output.stderr.length = 0;
    vi.stubEnv('STACK_API_KEY', 'synthetic-enroll-token');
    vi.stubEnv('STACK_AGENT_ID', '');
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
  });

  it('shows the server reason when the agent needs no enrolment, not the rotate hint', async () => {
    const message = "agent 'managed-worker' is key_mode='stack_managed', so it does not need enrollment";
    enrolWith(response({ error: { code: 'ENROLL_NOT_APPLICABLE', message } }, 409));

    await expect(cmdAgent(['enroll', agent.id])).rejects.toThrow('unexpected exit 1');

    const err = output.stderr.join('');
    expect(err).toContain(message);
    expect(err).toContain('ENROLL_NOT_APPLICABLE');
    expect(err).not.toContain('agent rotate');
  });

  it('keeps the rotate hint when the agent really is already enrolled', async () => {
    enrolWith(response({ error: { code: 'CONFLICT', message: 'agent already enrolled. POST with ?force=true to rotate.' } }, 409));

    await expect(cmdAgent(['enroll', agent.id])).rejects.toThrow('unexpected exit 1');

    const err = output.stderr.join('');
    expect(err).toContain('already enrolled');
    expect(err).toContain('agent rotate');
  });

  it('prints the code and message for any other refusal', async () => {
    enrolWith(response({ error: { code: 'FORBIDDEN', message: 'operator-admin required' } }, 403));

    await expect(cmdAgent(['enroll', agent.id])).rejects.toThrow('unexpected exit 1');

    const err = output.stderr.join('');
    expect(err).toContain('403');
    expect(err).toContain('operator-admin required');
  });
});
