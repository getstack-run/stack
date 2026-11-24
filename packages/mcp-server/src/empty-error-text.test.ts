import { describe, expect, it, vi } from 'vitest';
import { apiErrorMessage, type ApiResponse } from './api-client.js';
import { createToolCallRunner } from './tool-call.js';

// A tool error must always say something: an empty message reads to the model as a failure with no cause, and
// a client that retries it a hundred times learns nothing.

const response = (status: number, body: unknown): ApiResponse => ({
  status, ok: false, format: 'json', body, contentType: 'application/json', retryAfter: null,
});

const runner = () => createToolCallRunner({ pendingConfirmations: () => 0, confirmationTimeoutMs: 1000, api: vi.fn() as never });
const extra = { requestId: 1 };

describe('apiErrorMessage', () => {
  it('falls back when the envelope carries an empty or blank message', () => {
    expect(apiErrorMessage(response(500, { error: { code: 'INTERNAL', message: '' } }))).toBe('API error: 500 INTERNAL');
    expect(apiErrorMessage(response(400, { error: { code: 'BAD', message: '   ' } }))).toBe('API error: 400 BAD');
    expect(apiErrorMessage(response(502, { error: {} }))).toBe('API error: 502');
  });

  it('names the id a not-found answer was about when its own message leaves it out, and only then', () => {
    const missing = response(404, { error: { code: 'NOT_FOUND', message: 'Approval not found' } });
    expect(apiErrorMessage(missing, 'GET /v1/approvals/apr_0123456789ab')).toBe('Approval not found (id sent: apr_0123456789ab).');
    expect(apiErrorMessage(missing, 'GET /v1/accounts/acct_aaaaaaaaaaaa/messages/amsg_bbbbbbbbbbbb?x=1')).toContain('acct_aaaaaaaaaaaa, amsg_bbbbbbbbbbbb');
    const named = response(404, { error: { code: 'NOT_FOUND', message: 'No such approval: apr_0123456789ab' } });
    expect(apiErrorMessage(named, 'GET /v1/approvals/apr_0123456789ab')).toBe('No such approval: apr_0123456789ab');
    expect(apiErrorMessage(missing, 'GET /v1/approvals')).toBe('Approval not found');
  });

  it('keeps a real message', () => {
    expect(apiErrorMessage(response(404, { error: { code: 'NOT_FOUND', message: 'No such agent' } }))).toBe('No such agent');
  });
});

describe('the tool call runner', () => {
  it('answers a handler that throws an error with no message in words', async () => {
    const result = await runner()('stack_list_agents', {}, extra, () => { throw new Error(''); });
    expect(result.isError).toBe(true);
    expect(result.content[0]!.text).toMatch(/^stack_list_agents failed and STACK has no further detail/);
  });

  it('names the kind of failure when the error has a name', async () => {
    const error = new Error('');
    error.name = 'TypeError';
    const result = await runner()('stack_usage', {}, extra, () => { throw error; });
    expect(result.content[0]!.text).toContain('stack_usage failed (TypeError)');
  });

  it('answers an error result whose text is empty in words', async () => {
    const result = await runner()('stack_usage', {}, extra, () => ({ isError: true, content: [{ type: 'text', text: '' }] }));
    expect(result.content[0]!.text).toContain('stack_usage failed');
  });

  it('rethrows an error that has words, unchanged', async () => {
    await expect(runner()('stack_usage', {}, extra, () => { throw new Error('No such agent'); })).rejects.toThrow('No such agent');
  });

  it('leaves a successful result alone', async () => {
    const ok = { content: [{ type: 'text', text: 'done' }] };
    expect(await runner()('stack_usage', {}, extra, () => ok)).toEqual(ok);
  });
});
