import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { LinearRegex, NativeRe2, Re2jsRegex, linearRegexEngine, selectLinearRegexEngine } from './linear-regex.js';

// `linear-regex.native-parity.json` was made once with the native RE2 binding
// STACK ran on before this module: every pattern its tests, the built-in
// detector rules and a set of edge cases use, the inputs they were run on, and
// a digest of what `test`, `exec` and `String.prototype.match` answered (or
// null where the binding refused the pattern). The digest below must come out
// the same from every engine.
// An input shaped like a credential is stored in pieces so the file holds no such literal.
const raw = JSON.parse(readFileSync(new URL('./linear-regex.native-parity.json', import.meta.url), 'utf8')) as {
  inputs: Array<string | string[]>;
  patterns: Array<{ p: string; f: string; digest: string | null }>;
};
const fixture = {
  inputs: raw.inputs.map((input) => (typeof input === 'string' ? input : input.join(''))),
  patterns: raw.patterns,
};

const norm = (v: unknown) => JSON.stringify(v, (_k, x) => (x === undefined ? '__undef__' : x));

function digestOf(Engine: new (p: string, f?: string) => LinearRegex, p: string, f: string): string {
  const h = createHash('sha256');
  const forTest = new Engine(p, f);
  const forExec = new Engine(p, f);
  const forMatch = new Engine(p, f) as unknown as RegExp & { lastIndex: number };
  for (const s of fixture.inputs) {
    forTest.lastIndex = forExec.lastIndex = forMatch.lastIndex = 0;
    h.update(norm(forTest.test(s)));
    const m = forExec.exec(s);
    h.update(norm(m ? { a: [...m].map((x) => x ?? undefined), i: m.index } : null));
    const mm = s.match(forMatch);
    h.update(norm(mm ? [...mm] : null));
  }
  return h.digest('hex').slice(0, 16);
}

const refused = (Engine: new (p: string, f?: string) => LinearRegex, p: string, f: string): boolean => {
  try {
    new Engine(p, f);
    return false;
  } catch (err) {
    expect(err).toBeInstanceOf(SyntaxError);
    return true;
  }
};

// Both engines against what the native binding recorded.
describe.each([
  ['re2js', Re2jsRegex],
  ['the active engine', LinearRegex],
] as const)('%s answers as the recorded native binding did', (_name, Engine) => {
  it('holds every recorded pattern', () => {
    expect(fixture.patterns.length).toBeGreaterThan(300);
  });

  it('accepts and refuses the same patterns, and matches the same way on every input', () => {
    const disagreements: string[] = [];
    for (const { p, f, digest } of fixture.patterns) {
      if (digest === null) {
        if (!refused(Engine, p, f)) disagreements.push(`accepted but the binding refused: ${JSON.stringify([p, f])}`);
        continue;
      }
      let got: string;
      try {
        got = digestOf(Engine, p, f);
      } catch (err) {
        disagreements.push(`refused but the binding accepted: ${JSON.stringify([p, f])} (${String(err)})`);
        continue;
      }
      if (got !== digest) disagreements.push(`different answers: ${JSON.stringify([p, f])}`);
    }
    expect(disagreements).toEqual([]);
  });
});

// The native binding answers for the other side of the comparison. Under Node it is loaded here. Bun refuses an addon built for
// Node's binary interface, so there a `node` child process loads the binding and answers every pattern on every input, and this
// file replays those answers through the same digest: the side-by-side tests run under both runners, never skipped.
type RecordedAnswers = Record<string, Array<[boolean, { a: unknown[]; i: number } | null, string[] | null]> | null>;

function nativeAnswersFromNode(): RecordedAnswers {
  const script = `
    const RE2 = require('re2');
    const { patterns, inputs } = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
    const out = {};
    for (const [p, f] of patterns) {
      let make;
      try { new RE2(p, f); make = () => new RE2(p, f); } catch { out[JSON.stringify([p, f])] = null; continue; }
      const forTest = make(), forExec = make(), forMatch = make();
      out[JSON.stringify([p, f])] = inputs.map((s) => {
        forTest.lastIndex = forExec.lastIndex = forMatch.lastIndex = 0;
        const t = forTest.test(s);
        const m = forExec.exec(s);
        const mm = s.match(forMatch);
        const mark = (list) => [...list].map((x) => (x === undefined || x === null ? '__undef__' : x));
        return [t, m ? { a: mark(m), i: m.index } : null, mm ? mark(mm) : null];
      });
    }
    process.stdout.write(JSON.stringify(out));
  `;
  const run = spawnSync('node', ['-e', script], {
    cwd: fileURLToPath(new URL('.', import.meta.url)),
    input: JSON.stringify({ patterns: fixture.patterns.map(({ p, f }) => [p, f]), inputs: fixture.inputs }),
    encoding: 'utf8',
    maxBuffer: 1 << 28,
  });
  if (run.status !== 0) throw new Error(`node could not load the native re2 binding: ${run.stderr}`);
  return JSON.parse(run.stdout) as RecordedAnswers;
}

function nativeEngine(): new (p: string, f?: string) => LinearRegex {
  if (NativeRe2 !== null) return NativeRe2;
  const answers = nativeAnswersFromNode();
  return class RecordedNative {
    readonly source: string;
    readonly flags: string;
    lastIndex = 0;
    readonly #rows: NonNullable<RecordedAnswers[string]>;
    constructor(p: string, f = '') {
      const rows = answers[JSON.stringify([p, f])];
      if (!rows) throw new SyntaxError('refused by the native binding');
      this.source = p;
      this.flags = f;
      this.#rows = rows;
    }
    #row(s: string) {
      return this.#rows[fixture.inputs.indexOf(s)]!;
    }
    test(s: string): boolean {
      return this.#row(s)[0];
    }
    exec(s: string): RegExpExecArray | null {
      const found = this.#row(s)[1];
      return found ? (Object.assign([...found.a], { index: found.i, input: s, groups: undefined }) as unknown as RegExpExecArray) : null;
    }
    [Symbol.match](s: string): RegExpMatchArray | null {
      const found = this.#row(s)[2];
      return found ? (found as RegExpMatchArray) : null;
    }
  };
}

// The two engines are also run side by side on every pattern and input, so a divergence fails here and not only against the
// recorded answers.
describe('native re2 and re2js side by side', () => {
  const Native = nativeEngine();

  it('accept and refuse the same patterns', () => {
    const disagreements = fixture.patterns
      .filter(({ p, f }) => refused(Native, p, f) !== refused(Re2jsRegex, p, f))
      .map(({ p, f }) => JSON.stringify([p, f]));
    expect(disagreements).toEqual([]);
  });

  it('answer test, exec and match identically on every input', () => {
    const disagreements: string[] = [];
    for (const { p, f, digest } of fixture.patterns) {
      if (digest === null) continue;
      if (digestOf(Native, p, f) !== digestOf(Re2jsRegex, p, f)) disagreements.push(JSON.stringify([p, f]));
    }
    expect(disagreements).toEqual([]);
  });
});

describe('the engine is chosen once, and production never runs the slow one', () => {
  it('uses the native binding when it loaded', () => {
    expect(linearRegexEngine).toBe(NativeRe2 === null ? 're2js' : 'native');
    expect(LinearRegex).toBe(NativeRe2 ?? Re2jsRegex);
  });

  it('falls back to re2js outside production when the binding cannot load', () => {
    expect(selectLinearRegexEngine(null, 'test')).toEqual({ engine: 're2js', ctor: Re2jsRegex });
    expect(selectLinearRegexEngine(null, undefined)).toEqual({ engine: 're2js', ctor: Re2jsRegex });
  });

  it('throws in production when the binding cannot load', () => {
    expect(() => selectLinearRegexEngine(null, 'production')).toThrow(/did not load/);
  });

  it('keeps the binding in production when it loaded', () => {
    expect(selectLinearRegexEngine(Re2jsRegex, 'production').engine).toBe('native');
  });
});

describe('LinearRegex', () => {
  it('matches in time linear in the input however the pattern is built', () => {
    const hostile = ['(a+)+$', '(a|aa)+$', '(x+x+)+y', '(a*)*b'];
    const input = 'a'.repeat(100_000) + '!';
    const start = performance.now();
    for (const pattern of hostile) expect(new LinearRegex(pattern).test(input)).toBe(false);
    expect(performance.now() - start).toBeLessThan(5_000);
  });

  it('refuses what a linear-time engine cannot run, with a SyntaxError', () => {
    for (const pattern of ['foo(?=bar)', 'foo(?!bar)', '(?<=a)b', '(?<!a)b', '(a)\\1', '(', '\\', 'a{1001}']) {
      expect(() => new LinearRegex(pattern), pattern).toThrow(SyntaxError);
    }
  });

  it('reads the ECMAScript escapes the binding accepted', () => {
    expect(new LinearRegex('\\u00e9').test('caf\u00e9')).toBe(true);
    expect(new LinearRegex('\\u{1F600}').test('x\u{1F600}')).toBe(true);
    expect(new LinearRegex('\\cA').test('\u0001')).toBe(true);
    expect(new LinearRegex('\\\\u00e9').test('\\u00e9')).toBe(true);
  });

  it('applies the i, m and s flags', () => {
    expect(new LinearRegex('abc', 'i').test('xABCx')).toBe(true);
    expect(new LinearRegex('^b$', 'm').test('a\nb\nc')).toBe(true);
    expect(new LinearRegex('^b$').test('a\nb\nc')).toBe(false);
    expect(new LinearRegex('a.b', 's').test('a\nb')).toBe(true);
    expect(new LinearRegex('a.b').test('a\nb')).toBe(false);
  });

  it('reports captures, unmatched groups and the index like a RegExp', () => {
    const m = new LinearRegex('(a)|(b)').exec('xxb')!;
    expect([...m].map((x) => x ?? null)).toEqual(['b', null, 'b']);
    expect(m.index).toBe(2);
  });

  it('with g keeps lastIndex like a RegExp and returns every match through String.match', () => {
    const re = new LinearRegex('\\d+', 'g');
    expect(re.exec('a1b22c333')![0]).toBe('1');
    expect(re.lastIndex).toBe(2);
    expect(re.exec('a1b22c333')![0]).toBe('22');
    expect(re.exec('a1b22c333')![0]).toBe('333');
    expect(re.exec('a1b22c333')).toBeNull();
    expect(re.lastIndex).toBe(0);
    expect('a1b22c333'.match(new LinearRegex('\\d+', 'g') as unknown as RegExp)).toEqual(['1', '22', '333']);
    expect('abc'.match(new LinearRegex('\\d+', 'g') as unknown as RegExp)).toBeNull();
  });
});

describe('Re2jsRegex', () => {
  it('refuses flags it does not carry', () => {
    expect(() => new Re2jsRegex('a', 'y')).toThrow(SyntaxError);
    expect(() => new Re2jsRegex('a', 'd')).toThrow(SyntaxError);
    expect(() => new Re2jsRegex('a', 'ii')).toThrow(SyntaxError);
  });

  it('reads the ECMAScript escapes re2js itself does not', () => {
    expect(new Re2jsRegex('\\u00e9').test('caf\u00e9')).toBe(true);
    expect(new Re2jsRegex('\\u{1F600}').test('x\u{1F600}')).toBe(true);
    expect(new Re2jsRegex('\\cA').test('\u0001')).toBe(true);
    expect(new Re2jsRegex('\\\\u00e9').test('\\u00e9')).toBe(true);
  });
});
