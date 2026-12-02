import { describe, expect, it } from 'vitest';
import { REDACTED, redact } from './redact.js';

// Every value below is invented; none is a real credential. Each is assembled at
// run time from parts, so no secret-shaped literal exists in the source.
const j = (...parts: string[]): string => parts.join('');
const cases: Array<[string, string, string]> = [
  ['openai style key', j('key is s', 'k-abcdefghij', 'klmnopqrstuv1234 ok'), j('s', 'k-abcdefghij', 'klmnopqrstuv1234')],
  ['anthropic style key', j('sk', '-ant-', 'api03-abcdefghijklmnopqrstuvwxyz'), 'abcdefghijklmnopqrstuvwxyz'],
  ['stripe live key', j('sk_', 'live_', 'abcdefgh12345678'), 'abcdefgh12345678'],
  ['github token', j('gh', 'p_', 'abcdefghijklmnopqrstuvwxyz0123456789'), 'abcdefghijklmnopqrstuvwxyz'],
  ['github oauth token', j('gh', 'o_', 'abcdefghijklmnopqrstuvwxyz0123456789'), 'abcdefghijklmnopqrstuvwxyz'],
  ['github fine grained', j('github_', 'pat_', '11ABCDEFG0abcdefghijkl_mnopqrstuvwxyz'), 'mnopqrstuvwxyz'],
  ['slack token', j('xo', 'xb-', '1234567890-abcdefghijkl'), '1234567890-abcdefghijkl'],
  ['aws key id', j('id AK', 'IA', 'ABCDEFGHIJKLMNOP end'), j('AK', 'IA', 'ABCDEFGHIJKLMNOP')],
  ['google key', j('AI', 'za', 'SyA1234567890abcdefghijklmnopqrstuv'), 'SyA1234567890abcdefghijklmnopqrstuv'],
  ['private key block', j('-----BEGIN RSA ', 'PRIVATE KEY-----\nMIIBOgIBAAJBAKj34\nabc\n-----END RSA ', 'PRIVATE KEY-----'), 'MIIBOgIBAAJBAKj34'],
  ['truncated private key block', j('x -----BEGIN ', 'PRIVATE KEY-----\nMIIEvQIBADANBg'), 'MIIEvQIBADANBg'],
  ['jwt', j('ey', 'JhbGciOiJIUzI1NiJ9.', 'eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcDEF123_-xyz'), 'eyJzdWIiOiIxMjM0NTY3ODkwIn0'],
  ['bearer', 'Authorization: Bearer abcDEF123456789xyzXYZ00', 'abcDEF123456789xyzXYZ00'],
  ['password assignment', 'password = hunter2hunter2', 'hunter2hunter2'],
  ['env style assignment', j('STRIPE_SECRET', '_KEY=whatever-value-1'), 'whatever-value-1'],
  ['json assignment', j('{"api', '_key": "abc123', 'def456"}'), j('abc123', 'def456')],
  ['token colon', j('to', 'ken: zzzz9999'), 'zzzz9999'],
  ['connection string', j('postgres://admin:s3cr', 'etpw@db.example.com:5432/app'), 's3cretpw'],
  ['query token', j('https://x.example/cb?to', 'ken=abcd1234efgh5678'), 'abcd1234efgh5678'],
  ['long hex', `k ${'a1'.repeat(30)}`, 'a1a1a1a1a1'],
];

describe('redact', () => {
  for (const [name, input, secret] of cases) {
    it(`removes a ${name}`, () => {
      const out = redact(input);
      expect(out).not.toContain(secret);
      expect(out).toContain(REDACTED);
    });
  }

  it('keeps the host of a connection string and the name of an assignment', () => {
    expect(redact(j('postgres://admin:s3cr', 'etpw@db.example.com/app'))).toBe(`postgres://${REDACTED}@db.example.com/app`);
    expect(redact('password=hunter2hunter2')).toBe(`password=${REDACTED}`);
  });

  it('leaves ordinary text alone', () => {
    const keep = [
      'The quick brown fox decided to fix the login flow before lunch.',
      'commit 3f786850e387550fdab836ed7e6dc881de23001b fixed it',
      'id 123e4567-e89b-12d3-a456-426614174000 was reused',
      'see packages/cli/src/work/redact.ts and C:\\Projects\\stack\\apps\\api\\src\\index.ts',
      '/c/Projects/stack/packages/cli/src/work/records/claude-code/reader/implementation/details/module',
      'Bearer authentication is described in the guide',
      'the token is refreshed every hour; set password: required',
      'the sk-short key name',
    ];
    for (const text of keep) expect(redact(text)).toBe(text);
  });

  it('does not run twice over its own marker', () => {
    const once = redact('password=hunter2hunter2');
    expect(redact(once)).toBe(once);
  });
});
