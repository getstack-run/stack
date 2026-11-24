import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { issueProblems, problemsMessage } from './validation-words.js';

const words = (schema: z.ZodTypeAny, value: unknown): string => {
  const result = schema.safeParse(value);
  if (result.success) throw new Error('expected a refusal');
  return problemsMessage(issueProblems(result.error.issues));
};

describe('validation words', () => {
  it('tells an empty name once, with what to send', () => {
    const name = z.string().min(1).max(64).regex(/^[a-z]+$/, 'Agent name must be lowercase.');
    expect(words(z.object({ name }), { name: '' })).toBe('name must not be empty: send at least one character.');
  });
  it('words a bare pattern refusal as what to send', () => {
    expect(words(z.object({ approval_id: z.string().regex(/^apr_/) }), { approval_id: 'x' })).toContain('approval_id is not in the expected form: send the exact value');
  });
  it('words size limits instead of gluing Zod default text to the field', () => {
    expect(words(z.object({ limit: z.number().max(100) }), { limit: 500 })).toBe('limit must be at most 100.');
    expect(words(z.object({ ids: z.array(z.string()).min(1) }), { ids: [] })).toBe('ids must hold at least one item.');
  });
  it('keeps the words a schema gave its own size limit, which say what to do instead', () => {
    const limit = z.coerce.number().int().min(1, 'at least 1 file a page').max(100, 'at most 100 files a page: use next_cursor for the rest');
    expect(words(z.object({ limit }), { limit: 200 })).toBe('limit must be at most 100 files a page: use next_cursor for the rest.');
    expect(words(z.object({ limit }), { limit: 0 })).toBe('limit must be at least 1 file a page.');
    expect(words(z.object({ note: z.string().max(5, 'Notes are kept short: send five characters at most') }), { note: 'too long' })).toBe('note: Notes are kept short: send five characters at most.');
  });
  it('never prefixes a whole-body sentence with "The request"', () => {
    const schema = z.object({ a: z.string().optional() }).refine(() => false, 'Give either a or b, not both');
    expect(words(schema, {})).toBe('Give either a or b, not both.');
    expect(words(z.object({ a: z.string() }), undefined)).toBe('Send an object as the request body.');
  });
  it('does not repeat the field when the message already starts with it', () => {
    const schema = z.object({ subject: z.string().optional() }).superRefine((_value, ctx) => ctx.addIssue({ code: 'custom', path: ['subject'], message: 'subject is required unless thread_id is set' }));
    expect(words(schema, {})).toBe('subject is required unless thread_id is set.');
  });
  it('says a number that is not one is not one', () => {
    expect(words(z.object({ limit: z.coerce.number() }), { limit: 'abc' })).toContain('limit must be a number, but what was sent is not one');
  });
});
