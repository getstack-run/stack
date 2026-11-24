import { describe, expect, it, vi } from 'vitest';
import { AgentNotActiveError, NotFoundError, AgentName } from '@stack/shared';
import { AgentService } from './agent-service.js';
import { issuePassportInternal } from './passport/issue.js';
import { delegatePassport } from './passport/delegate.js';

vi.mock('./passport/verify.js', () => ({
  verifyPassportCore: async () => ({ claims: { stk: { operator_id: 'op_1', agent_id: 'agt_parent', delegation_depth: 0, services: [], mission_ids: ['ms_1'] }, jti: 'ppt_parent' } }),
}));
vi.mock('./passport/mission.js', () => ({ requireLiveMission: async () => ({}), clampToMission: () => undefined }));

const retired = { id: 'agt_old', operator_id: 'op_1', name: 'old', status: 'revoked', allowed_skills: [] };
const suspended = { ...retired, id: 'agt_paused', status: 'suspended' };
const live = { ...retired, id: 'agt_live', status: 'active' };

function service(rows: Array<typeof retired>) {
  const repo = {
    findById: vi.fn(async (id: string) => rows.find((row) => row.id === id) ?? null),
    findByOperatorAndName: vi.fn(async () => null),
    update: vi.fn(async (_id: string, updates: Record<string, unknown>) => ({ ...live, ...updates })),
  };
  return { svc: new AgentService(repo as never), repo };
}

describe('a retired agent is a closed record', () => {
  it('refuses an edit in words that say it is retired, and writes nothing', async () => {
    const { svc, repo } = service([retired]);
    const failure = await svc.update('agt_old', 'op_1', { description: 'back again' }).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(AgentNotActiveError);
    expect((failure as Error).message).toMatch(/Agent agt_old is retired/);
    expect(repo.update).not.toHaveBeenCalled();
  });

  it('does not switch a retired agent back on either', async () => {
    const { svc, repo } = service([retired]);
    await expect(svc.update('agt_old', 'op_1', { status: 'active' })).rejects.toBeInstanceOf(AgentNotActiveError);
    expect(repo.update).not.toHaveBeenCalled();
  });

  it('refuses to allow a skill on a retired agent', async () => {
    const { svc } = service([retired]);
    await expect(svc.allowSkill('agt_old', 'op_1', 'skl_1')).rejects.toBeInstanceOf(AgentNotActiveError);
  });

  it('still edits a live agent and a suspended one (switching it back on)', async () => {
    const { svc, repo } = service([live, suspended]);
    await svc.update('agt_live', 'op_1', { description: 'x' });
    await svc.update('agt_paused', 'op_1', { status: 'active' });
    expect(repo.update).toHaveBeenCalledTimes(2);
  });
});

describe('a Passport for an agent that cannot have one says why', () => {
  const ctxWith = (agent: typeof retired | null) => ({ agentRepo: { findById: async () => agent }, fleetLookup: () => ({}) }) as never;

  it('says a retired agent is retired, not that a Passport was revoked', async () => {
    const failure = await issuePassportInternal(ctxWith(retired), 'op_1', { agent_id: 'agt_old' } as never).catch((error: unknown) => error);
    expect((failure as Error).message).toBe('Agent agt_old is retired, so it can no longer be given a Passport or changed. Register a new agent instead.');
    expect((failure as { code: string }).code).toBe('AGENT_NOT_ACTIVE');
  });

  it('says a suspended agent is suspended', async () => {
    const failure = await issuePassportInternal(ctxWith(suspended), 'op_1', { agent_id: 'agt_paused' } as never).catch((error: unknown) => error);
    expect((failure as Error).message).toMatch(/Agent agt_paused is suspended/);
  });

  it('names an unknown agent as not found, not as forbidden', async () => {
    const failure = await issuePassportInternal(ctxWith(null), 'op_1', { agent_id: 'agt_nobody' } as never).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(NotFoundError);
    expect((failure as Error).message).toContain('agt_nobody');
  });

  it('says the same of a retired child on delegation', async () => {
    const ctx = { agentRepo: { findById: async () => retired } };
    const failure = await delegatePassport(ctx as never, 'op_1', { parent_passport_token: 't', child_agent_id: 'agt_old' } as never).catch((error: unknown) => error);
    expect(failure).toBeInstanceOf(AgentNotActiveError);
  });
});

describe('the agent name rule says what it checks', () => {
  const message = (name: string) => {
    const result = AgentName.safeParse(name);
    return result.success ? null : result.error.issues.map((issue) => issue.message);
  };
  const RULE = /2 to 64 characters.*lowercase letters, digits, hyphens or underscores.*does not start or end with a hyphen/;

  it('refuses one character, a hyphen at either end and capitals, each with the whole rule once', () => {
    for (const name of ['x', '-ab', 'ab-', 'Ab', '']) {
      const messages = message(name);
      expect(messages, name).toHaveLength(1);
      expect(messages![0]).toMatch(RULE);
    }
  });

  it('refuses 65 characters with the rule, and accepts the documented examples', () => {
    expect(message('a'.repeat(65))?.[0]).toMatch(RULE);
    for (const name of ['my-agent', 'my_agent', 'research-pipeline', 'ab', '_a']) expect(message(name), name).toBeNull();
  });
});
