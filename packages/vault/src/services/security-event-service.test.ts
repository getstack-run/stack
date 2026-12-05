// eval-traffic quiet routing at the SecurityEventService.record
// choke point. Detection stays on; ≤ warning auto-resolves + skips
// notification; critical stays fully live; lookup failure fails open.

import { describe, it, expect } from 'vitest';
import { SecurityEventService } from './security-event-service.js';

const OP = 'op_test';
const AGENT = 'agt_eval';

function makeService(opts?: { evalTraffic?: boolean; agentLookupFails?: boolean; onCritical?: string }) {
  const created: Array<Record<string, unknown>> = [];
  const notifications: Array<Record<string, unknown>> = [];
  const blocks: Array<Record<string, unknown>> = [];
  const securityEventRepo = {
    async create(data: Record<string, unknown>) {
      created.push(data);
      return { id: data['id'], created_at: new Date('2026-09-04T12:00:00.000Z'), ...data };
    },
  };
  const agentRepo = {
    async findById(id: string) {
      if (opts?.agentLookupFails) throw new Error('db down');
      return {
        id,
        eval_traffic: opts?.evalTraffic ?? false,
        on_critical: opts?.onCritical ?? 'notify',
        passport_blocked: false,
      };
    },
    async update(id: string, patch: Record<string, unknown>) {
      blocks.push({ id, ...patch });
    },
  };
  const svc = new SecurityEventService(securityEventRepo as never, agentRepo as never);
  svc.setAgentBlocker({
    async blockAgent(operatorId: string, agentId: string, reason: string) {
      blocks.push({ operatorId, agentId, reason });
      return { revoked_count: 1 };
    },
  } as never);
  svc.setNotificationService({
    async publishEvent(evt: Record<string, unknown>) {
      notifications.push(evt);
    },
  } as never);
  return { svc, created, notifications, blocks };
}

const base = {
  operatorId: OP,
  agentId: AGENT,
  signalType: 'prompt_injection' as const,
  severity: 'warning' as const,
  message: 'test signal',
};

describe('SecurityEventService — eval_traffic quiet routing', () => {
  it('normal agent: warning records unresolved + notifies', async () => {
    const { svc, created, notifications } = makeService();
    await svc.record(base);
    expect(created[0]!['resolved']).toBeUndefined();
    expect(notifications).toHaveLength(1);
  });

  it('eval agent: warning records PRE-RESOLVED (auto:eval_traffic) and skips notification', async () => {
    const { svc, created, notifications } = makeService({ evalTraffic: true });
    const event = await svc.record(base);
    expect(event).toBeTruthy(); // still recorded — evals can assert on it
    expect(created[0]!['resolved']).toBe(true);
    expect(created[0]!['resolved_by']).toBe('auto:eval_traffic');
    expect(created[0]!['resolved_at']).toBeInstanceOf(Date);
    expect(notifications).toHaveLength(0);
  });

  it('eval agent: info also auto-resolves', async () => {
    const { svc, created } = makeService({ evalTraffic: true });
    await svc.record({ ...base, severity: 'info' });
    expect(created[0]!['resolved']).toBe(true);
  });

  it('eval agent: CRITICAL stays fully live — unresolved, notified, auto-block honored', async () => {
    const { svc, created, notifications, blocks } = makeService({
      evalTraffic: true,
      onCritical: 'block',
    });
    await svc.record({ ...base, signalType: 'credential_burst', severity: 'critical' });
    expect(created[0]!['resolved']).toBeUndefined();
    expect(notifications).toHaveLength(1);
    expect(blocks).toEqual([{
      operatorId: OP,
      agentId: AGENT,
      reason: 'Auto-blocked: credential_burst — test signal',
    }]);
  });

  it("a prompt-injection critical on the agent's own words is recorded and notified but never auto-blocks the agent", async () => {
    for (const signalType of ['prompt_injection', 'prompt_injection_output'] as const) {
      const { svc, created, notifications, blocks } = makeService({ onCritical: 'block' });
      const event = await svc.record({ ...base, signalType, severity: 'critical' });
      expect(event?.id).toBe(created[0]!['id']);
      expect(notifications).toHaveLength(1);
      expect(blocks).toEqual([]);
    }
  });

  it('a leaked credential in the agent own output still auto-blocks; an injection it found does not', async () => {
    const own = { content_origin: 'agent_output' };
    const leak = makeService({ onCritical: 'block' });
    await leak.svc.record({ ...base, signalType: 'prompt_injection_output', severity: 'critical', metadata: { pattern_id: 'leak_private_key_pem', ...own } });
    expect(leak.blocks).toHaveLength(1);
    for (const pattern_id of ['leak_aws_access_key', 'leak_stripe_secret_key']) {
      const other = makeService({ onCritical: 'block' });
      await other.svc.record({ ...base, signalType: 'prompt_injection_output', severity: 'critical', metadata: { pattern_id, ...own } });
      expect(other.blocks).toHaveLength(1);
    }
    const injection = makeService({ onCritical: 'block' });
    await injection.svc.record({ ...base, signalType: 'prompt_injection_output', severity: 'critical', metadata: { pattern_id: 'leak_system_tag_open', ...own } });
    expect(injection.blocks).toEqual([]);
    // The id names an output finding only on the output signal.
    const input = makeService({ onCritical: 'block' });
    await input.svc.record({ ...base, signalType: 'prompt_injection', severity: 'critical', metadata: { pattern_id: 'leak_private_key_pem', ...own } });
    expect(input.blocks).toEqual([]);
  });

  it('a key the agent answer repeats from what it read in the request is recorded and notified but never auto-blocks', async () => {
    const echo = makeService({ onCritical: 'block' });
    const event = await echo.svc.record({
      ...base,
      signalType: 'prompt_injection_output',
      severity: 'critical',
      metadata: { pattern_id: 'leak_aws_access_key', content_origin: 'agent_output', leak_echo: true },
    });
    expect(event).not.toBeNull();
    expect(echo.notifications).toHaveLength(1);
    expect(echo.blocks).toEqual([]);
    // The same leak that is not an echo blocks.
    const leak = makeService({ onCritical: 'block' });
    await leak.svc.record({
      ...base,
      signalType: 'prompt_injection_output',
      severity: 'critical',
      metadata: { pattern_id: 'leak_aws_access_key', content_origin: 'agent_output', leak_echo: false },
    });
    expect(leak.blocks).toHaveLength(1);
    // A published example key is recorded and notified, and never auto-blocks either.
    const example = makeService({ onCritical: 'block' });
    expect(await example.svc.record({
      ...base,
      signalType: 'prompt_injection_output',
      severity: 'critical',
      metadata: { pattern_id: 'leak_aws_access_key', content_origin: 'agent_output', leak_echo: false, leak_example: true },
    })).not.toBeNull();
    expect(example.notifications).toHaveLength(1);
    expect(example.blocks).toEqual([]);
  });

  it('a leaked credential in content the agent read never auto-blocks, nor one that does not say whose words it was', async () => {
    for (const content_origin of ['read', undefined, 'something_else']) {
      const read = makeService({ onCritical: 'block' });
      const event = await read.svc.record({
        ...base,
        signalType: 'prompt_injection_output',
        severity: 'critical',
        metadata: { pattern_id: 'leak_aws_access_key', ...(content_origin ? { content_origin } : {}) },
      });
      expect(event).not.toBeNull();
      expect(read.notifications).toHaveLength(1);
      expect(read.blocks).toEqual([]);
    }
  });

  it('every other critical signal still auto-blocks', async () => {
    for (const signalType of ['credential_outside_scope', 'credential_burst', 'delegation_downgrade', 'behavior_drift'] as const) {
      const { svc, blocks } = makeService({ onCritical: 'block' });
      await svc.record({ ...base, signalType, severity: 'critical' });
      expect(blocks).toHaveLength(1);
    }
  });

  it('third-party content: critical is recorded and notified but never auto-blocks the agent', async () => {
    const { svc, created, notifications, blocks } = makeService({ onCritical: 'block' });
    const event = await svc.record({ ...base, severity: 'critical', skipAgentAutoBlock: true });
    expect(event?.id).toBe(created[0]!['id']);
    expect(notifications).toHaveLength(1);
    expect(blocks).toEqual([]);
  });

  it('quiet note: recorded with the others and never sent to a notification rule', async () => {
    const { svc, created, notifications } = makeService();
    const event = await svc.record({ ...base, quiet: true });
    expect(event?.id).toBe(created[0]!['id']);
    expect(notifications).toHaveLength(0);
  });

  it('agent lookup failure fails OPEN: recorded loud (unresolved + notified)', async () => {
    const { svc, created, notifications } = makeService({ evalTraffic: true, agentLookupFails: true });
    await svc.record(base);
    expect(created[0]!['resolved']).toBeUndefined();
    expect(notifications).toHaveLength(1);
  });
});
