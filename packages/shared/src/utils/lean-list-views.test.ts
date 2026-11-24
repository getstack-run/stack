import { describe, expect, it } from 'vitest';
import {
  asksForPassportPage,
  asksForServicePage,
  messageSummaryOf,
  pageIntentList,
  pagePassportList,
  pageServiceList,
  securityEventSummaryOf,
  summarizeMessagesAnswer,
  summarizeSecurityEventsAnswer,
} from './lean-list-views.js';
import { ListCursorError, pageSorted } from './list-page.js';

const service = (index: number) => ({
  id: `svc_${String(index).padStart(3, '0')}`,
  operator_id: null,
  provider: `provider-${String(index).padStart(3, '0')}`,
  name: `Service ${index}`,
  description: index === 3 ? 'x'.repeat(300) : `does thing ${index}`,
  oauth_auth_url: 'https://example.test/auth',
  oauth_token_url: 'https://example.test/token',
  scopes_available: ['a', 'b', 'c'],
  available: true,
  stack_app_scopes: null,
});

describe('pageSorted', () => {
  const items = [3, 1, 2, 5, 4].map((n) => ({ id: `i${n}`, key: `k${n}` }));
  const spec = { defaultLimit: 2, maxLimit: 3, key: (i: { key: string }) => i.key, id: (i: { id: string }) => i.id };

  it('pages in key order and ends with no cursor', () => {
    const first = pageSorted(items, spec);
    expect(first.items.map((i) => i.id)).toEqual(['i1', 'i2']);
    const second = pageSorted(items, { ...spec, after: first.next_cursor! });
    expect(second.items.map((i) => i.id)).toEqual(['i3', 'i4']);
    const third = pageSorted(items, { ...spec, after: second.next_cursor! });
    expect(third.items.map((i) => i.id)).toEqual(['i5']);
    expect(third.next_cursor).toBeNull();
  });

  it('pages descending and clamps the limit', () => {
    expect(pageSorted(items, { ...spec, order: 'desc', limit: 50 }).items.map((i) => i.id)).toEqual(['i5', 'i4', 'i3']);
    const first = pageSorted(items, { ...spec, order: 'desc' });
    expect(pageSorted(items, { ...spec, order: 'desc', after: first.next_cursor! }).items.map((i) => i.id)).toEqual(['i3', 'i2']);
  });

  it('refuses a cursor it did not make', () => {
    expect(() => pageSorted(items, { ...spec, after: 'nonsense' })).toThrow(ListCursorError);
  });
});

describe('the service catalogue view', () => {
  const rows = Array.from({ length: 120 }, (_, index) => service(index));

  it('asks for a page only when a query says so', () => {
    expect(asksForServicePage({})).toBe(false);
    expect(asksForServicePage({ q: 'slack' })).toBe(true);
    expect(asksForServicePage({ view: 'full' })).toBe(true);
  });

  it('answers 50 summaries with the total and a cursor, without scopes or OAuth addresses', () => {
    const page = pageServiceList(rows, {});
    expect(page.services).toHaveLength(50);
    expect(page.total).toBe(120);
    expect(Object.keys(page.services[0]!).sort()).toEqual(['description', 'id', 'name', 'provider']);
    expect((page.services[3]!['description'] as string).length).toBe(100);
    expect(pageServiceList(rows, { after: page.next_cursor! }).services[0]!['provider']).toBe('provider-050');
  });

  it('filters by text before it pages, and gives full rows on request', () => {
    const found = pageServiceList(rows, { q: 'PROVIDER-007', view: 'full' });
    expect(found.total).toBe(1);
    expect(found.services[0]).toEqual(rows[7]);
    expect(found.next_cursor).toBeNull();
  });
});

describe('the active Passport view', () => {
  const passports = Array.from({ length: 70 }, (_, index) => ({
    jti: `psp_${String(index).padStart(3, '0')}`,
    agent_id: 'agt_1',
    session_id: 'ses_1',
    delegation_depth: 0,
    parent_passport_id: null,
    issued_at: new Date(Date.UTC(2026, 10, 22, 10, index)).toISOString(),
    expires_at: '2026-11-22T12:00:00.000Z',
    intent_summary: 'y'.repeat(300),
    authority_refs: [],
  }));

  it('lists the newest first as summaries and pages on', () => {
    expect(asksForPassportPage({})).toBe(false);
    const first = pagePassportList(passports, {});
    expect(first.passports).toHaveLength(50);
    expect(first.total).toBe(70);
    expect(first.passports[0]!['jti']).toBe('psp_069');
    expect(Object.keys(first.passports[0]!).sort()).toEqual(['agent_id', 'delegation_depth', 'expires_at', 'intent_summary', 'jti', 'session_id']);
    expect((first.passports[0]!['intent_summary'] as string).length).toBe(100);
    const second = pagePassportList(passports, { after: first.next_cursor! });
    expect(second.passports).toHaveLength(20);
    expect(second.next_cursor).toBeNull();
  });
});

describe('the security event view', () => {
  const event = { id: 'sev_1', agent_id: 'agt_1', passport_jti: 'psp_1', mission_id: 'mis_1', signal_type: 'x', severity: 'warning', message: 'm'.repeat(400), metadata: { a: 1 }, created_at: 't', resolved: false };

  it('keeps what picks an event and cuts the rest, and leaves the counts of the answer', () => {
    expect(Object.keys(securityEventSummaryOf(event)).sort()).toEqual(['agent_id', 'created_at', 'id', 'message', 'severity', 'signal_type']);
    const answer = summarizeSecurityEventsAnswer({ events: [event], unresolved_count: 9, page: 2, limit: 50 }) as Record<string, unknown>;
    expect(answer['unresolved_count']).toBe(9);
    expect(answer['page']).toBe(2);
    expect((answer['events'] as Array<Record<string, unknown>>)[0]).not.toHaveProperty('metadata');
    expect(summarizeSecurityEventsAnswer([1])).toEqual([1]);
  });
});

describe('the message view', () => {
  const delivered = {
    id: 'msg_1', account_id: 'acct_1', channel: 'email', direction: 'inbound', status: 'delivered', received_at: 't', read_at: null,
    sender_tags: ['new_sender'], sender_resembles: null,
    content: { from: 'a@b.test', to: ['x@y.test'], cc: [], thread_id: 'thr_1', subject: 'Hello', body_text: '\n  First line here\nSecond line', attachments: [{ filename: 'a.pdf' }], truncated: false, details: {} },
    withheld: null,
    flag: { severity: 'warning', security_event_id: 'sev_1', reason: 'r' },
  };
  const withheld = { ...delivered, id: 'msg_2', status: 'withheld', content: null, withheld: { verdict: 'blocked', security_event_id: 'sev_2', reason: 'held' }, flag: null };

  it('keeps who, when, subject, first line, the flag and the sender tags, and not the body', () => {
    const summary = messageSummaryOf(delivered);
    expect(summary).toMatchObject({ id: 'msg_1', from: 'a@b.test', subject: 'Hello', preview: 'First line here', thread_id: 'thr_1', attachment_count: 1, sender_tags: ['new_sender'], flag: delivered.flag });
    expect(JSON.stringify(summary)).not.toContain('Second line');
    expect(summary).not.toHaveProperty('content');
  });

  it('carries a withheld message as the notice only: no sender, no subject, no preview', () => {
    const summary = messageSummaryOf(withheld);
    expect(summary['withheld']).toEqual(withheld.withheld);
    expect(summary['status']).toBe('withheld');
    for (const field of ['from', 'subject', 'preview']) expect(summary).not.toHaveProperty(field);
  });

  it('cuts a long first line, keeps next_cursor and does not summarise a summary twice', () => {
    const long = messageSummaryOf({ ...delivered, content: { ...delivered.content, body_text: 'z'.repeat(500) } });
    expect((long['preview'] as string).length).toBe(100);
    const answer = summarizeMessagesAnswer({ messages: [delivered, withheld], next_cursor: 'c' }) as { messages: Array<Record<string, unknown>>; next_cursor: string };
    expect(answer.next_cursor).toBe('c');
    expect(summarizeMessagesAnswer(answer)).toEqual(answer);
  });
});

describe('the named intent view', () => {
  const intents = [
    ...Array.from({ length: 80 }, (_, index) => ({ name: `slack.action_${String(index).padStart(2, '0')}`, description: `Slack thing ${index}. Binds POST /api/${'p'.repeat(150)}` })),
    { name: 'github.create_issue', description: 'Open an issue.' },
    { name: 'stripe.refund', description: 'Refund a charge for a customer.' },
  ];

  it('answers 50 with the total, a cursor and the provider list on the unfiltered first page', () => {
    const page = pageIntentList(intents, {});
    expect(page.intents).toHaveLength(50);
    expect(page.total).toBe(82);
    expect(page.providers).toEqual([{ provider: 'github', count: 1 }, { provider: 'slack', count: 80 }, { provider: 'stripe', count: 1 }]);
    expect(page.intents.every((intent) => intent.description.length <= 110)).toBe(true);
    const next = pageIntentList(intents, { cursor: page.next_cursor! });
    expect(next.providers).toBeUndefined();
    expect(next.intents[0]!.name).toBe('slack.action_49');
  });

  it('filters by provider and by text, and gives whole descriptions on request', () => {
    const slack = pageIntentList(intents, { provider: 'Slack', limit: 5, full: true });
    expect(slack.total).toBe(80);
    expect(slack.providers).toBeUndefined();
    expect(slack.intents[0]!.description.length).toBeGreaterThan(110);
    expect(pageIntentList(intents, { q: 'refund' }).intents.map((intent) => intent.name)).toEqual(['stripe.refund']);
  });

  it('refuses a cursor it did not make', () => {
    expect(() => pageIntentList(intents, { cursor: 'nonsense' })).toThrow(ListCursorError);
  });
});
