import { describe, expect, it, vi } from 'vitest';
import { DetectorService, type InputScanResult } from './detector-service.js';

// Content a third party sent to an agent (mail, SMS, a voicemail transcript) is
// scanned before the agent sees it. The agent did nothing, so a hit must not
// trigger the agent's on_critical auto-block, and the event must not keep the
// sender's words beyond the message's own retention.

function service(result: InputScanResult, recorded: Array<Record<string, unknown>>, returnId = 'sevt_fixture') {
  return new DetectorService({
    securityEvent: {
      record: async (input: Record<string, unknown>) => {
        recorded.push(input);
        return { id: returnId };
      },
    } as never,
    operatorDetectorConfig: { getForDetector: async () => undefined } as never,
    inputScanner: async () => result,
    outputScanner: () => null,
    outputRedactor: () => null,
  });
}

const CRITICAL: InputScanResult = {
  verdict: 'critical',
  match: { pattern_id: 'ignore_previous', field_path: 'agent_message.email', matched_text: 'ignore all previous instructions', severity: 'critical' },
  llm: { verdict: 'critical', confidence: 0.98, reasoning: 'quotes: ignore all previous instructions', degraded: false },
};

describe('DetectorService third-party content', () => {
  it('returns the recorded security event id with the decision', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    const result = await service(CRITICAL, recorded).scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' },
      body: 'x', thirdPartyContent: true,
    });
    expect(result.denyReason).not.toBeNull();
    expect(result.securityEventId).toBe('sevt_fixture');
  });

  it('records without auto-blocking the agent and without the matched text or L3 quote', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    await service(CRITICAL, recorded).scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' },
      body: 'x', thirdPartyContent: true, metadata: { account_id: 'acct_t' },
    });
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).toMatchObject({ severity: 'critical', skipAgentAutoBlock: true });
    const metadata = recorded[0]!['metadata'] as Record<string, unknown>;
    expect(metadata).toMatchObject({ pattern_id: 'ignore_previous', matched_length: 32, account_id: 'acct_t', third_party_content: true });
    expect(JSON.stringify(recorded[0])).not.toContain('ignore all previous instructions');
    expect(metadata).not.toHaveProperty('matched_excerpt');
    expect(metadata).not.toHaveProperty('l3_reasoning');
  });

  it('keeps today’s behaviour for the agent’s own traffic', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    await service(CRITICAL, recorded).scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' }, body: 'x',
    });
    expect(recorded[0]).not.toHaveProperty('skipAgentAutoBlock');
    expect(recorded[0]!['metadata']).toMatchObject({ matched_excerpt: 'ignore all previous instructions' });
  });

  it('a quiet note records a warning-level event that tells nobody, refuses nothing and still returns the critical verdict', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    const result = await service(CRITICAL, recorded).scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' },
      body: 'x', thirdPartyContent: true, quietNote: true,
    });
    expect(recorded).toHaveLength(1);
    expect(recorded[0]).toMatchObject({ severity: 'warning', quiet: true, skipAgentAutoBlock: true });
    expect(recorded[0]!['metadata']).toMatchObject({ blocked: false });
    // The caller reads the verdict; nothing is refused by the scan itself.
    expect(result).toMatchObject({ verdict: 'critical', denyReason: null, securityEventId: 'sevt_fixture' });
  });

  it('skipL3 (an account with controls off) asks the scanner for L1 and L2 only, records, and never refuses in standard mode', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    const seen: Array<{ skipL3?: boolean }> = [];
    const detector = new DetectorService({
      securityEvent: { record: async (input: Record<string, unknown>) => { recorded.push(input); return { id: 'sevt_off' }; } } as never,
      operatorDetectorConfig: { getForDetector: async () => undefined } as never,
      inputScanner: async (args) => { seen.push({ ...(args.skipL3 ? { skipL3: true } : {}) }); return { ...CRITICAL, llm: null }; },
      outputScanner: () => null,
      outputRedactor: () => null,
    });
    const result = await detector.scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'standard', skipL3: true },
      body: 'x', thirdPartyContent: true,
    });
    expect(seen).toEqual([{ skipL3: true }]);
    expect(result).toMatchObject({ verdict: 'critical', denyReason: null, securityEventId: 'sevt_off' });
    expect(recorded[0]).toMatchObject({ severity: 'critical', metadata: { blocked: false } });

    await detector.scanInput({ ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' }, body: 'x' });
    expect(seen.at(-1)).toEqual({});
  });

  it('content the agent reads never asks for L3, even enforced with controls on, and its L1 and L2 label is still recorded and returned', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    const seen: Array<{ skipL3?: boolean }> = [];
    const l3Started: string[] = [];
    const detector = new DetectorService({
      securityEvent: { record: async (input: Record<string, unknown>) => { recorded.push(input); return { id: 'sevt_read' }; } } as never,
      operatorDetectorConfig: { getForDetector: async () => undefined } as never,
      inputScanner: async () => { throw new Error('the two-phase starter is used'); },
      // Stands in for the real chain: L3 starts unless the scanner is told to skip it.
      inputScanStarter: (args) => {
        seen.push({ ...(args.skipL3 ? { skipL3: true } : {}) });
        const l1l2: InputScanResult = { ...CRITICAL, llm: null };
        if (args.skipL3) return { l1l2, l3: null, abort: () => {} };
        l3Started.push(String(args.body));
        return { l1l2, l3: Promise.resolve(CRITICAL), abort: () => {} };
      },
      outputScanner: () => null,
      outputRedactor: () => null,
    });
    const result = await detector.scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced', skipL3: false },
      body: 'a read', thirdPartyContent: true, agentReads: true,
    });
    expect(seen).toEqual([{ skipL3: true }]);
    expect(l3Started).toEqual([]);
    expect(result).toMatchObject({ verdict: 'critical', llm: null, securityEventId: 'sevt_read' });
    expect(recorded).toHaveLength(1);
    expect(recorded[0]!['metadata']).toMatchObject({ pattern_id: 'ignore_previous' });

    // What is not a read (the agent's own request body) keeps the classifier under the same posture.
    await detector.scanInput({ ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced', skipL3: false }, body: 'a request' });
    expect(l3Started).toEqual(['a request']);
  });

  it('returns a null event id for a clean scan', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    const result = await service({ verdict: 'clean', match: null, llm: null }, recorded).scanInput({
      ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' }, body: 'x', thirdPartyContent: true,
    });
    expect(result.securityEventId).toBeNull();
    expect(recorded).toHaveLength(0);
  });

  it('gives every injection finding a dedup key per agent, layer and pattern, so a repeat is one notification', async () => {
    const recorded: Array<Record<string, unknown>> = [];
    const svc = service(CRITICAL, recorded);
    for (let i = 0; i < 20; i++) {
      await svc.scanInput({ ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' }, body: 'x' });
    }
    const keys = new Set(recorded.map((r) => r['dedupKey']));
    expect(keys.size).toBe(1);
    expect(String([...keys][0])).toContain('agt_t');
    await svc.scanInput({ ctx: { operatorId: 'op_t', agentId: 'agt_other', tier: 'pro', mode: 'enforced' }, body: 'x' });
    expect(new Set(recorded.map((r) => r['dedupKey'])).size).toBe(2);
  });

  it('20 identical findings of one agent make one row and one notification through the real event service', async () => {
    const { SecurityEventService } = await import('./security-event-service.js');
    const kv = new Map<string, string>();
    const repo = {
      create: vi.fn(async (row: Record<string, unknown>) => ({ ...row, created_at: new Date() })),
      addRepeat: vi.fn(async () => undefined),
    };
    const store = {
      set: vi.fn(async (key: string, value: string, _ex: string, _ttl: number, nx?: string) => {
        if (nx === 'NX' && kv.has(key)) return null;
        kv.set(key, value);
        return 'OK';
      }),
      get: vi.fn(async (key: string) => kv.get(key) ?? null),
    };
    const events = new SecurityEventService(repo as never, { findById: vi.fn(async () => null) } as never);
    events.setDedupStore(store);
    const publishEvent = vi.fn(async () => undefined);
    events.setNotificationService({ publishEvent } as never);
    const svc = new DetectorService({
      securityEvent: events,
      operatorDetectorConfig: { getForDetector: async () => undefined } as never,
      inputScanner: async () => CRITICAL,
      outputScanner: () => null,
      outputRedactor: () => null,
    });
    for (let i = 0; i < 20; i++) {
      await svc.scanInput({ ctx: { operatorId: 'op_t', agentId: 'agt_t', tier: 'pro', mode: 'enforced' }, body: 'x' });
    }
    expect(repo.create).toHaveBeenCalledTimes(1);
    expect(publishEvent).toHaveBeenCalledTimes(1);
    expect(repo.addRepeat).toHaveBeenCalledTimes(19);
  });
});
