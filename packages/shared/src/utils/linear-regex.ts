// Linear-time regular expressions: the one place STACK compiles a pattern that
// someone else wrote (a passport's `matches` constraint, a rule set the network
// signs, an operator's pattern). The engine is RE2, so matching time is
// proportional to the input whatever the pattern; it refuses what RE2 refuses
// (look-ahead, look-behind, back references) with a `SyntaxError`.
//
// Two engines stand behind one class, chosen once when this module loads:
//   - the native `re2` binding, whenever it loads (every Node deployment);
//   - `re2js`, RE2 ported to JavaScript, only where the native binding cannot
//     load (Bun refuses an addon built for Node's binary interface). It is
//     several times slower on large text, so production never runs it: with
//     NODE_ENV=production and no native binding the module throws at load.
// `src/utils/linear-regex.test.ts` holds the two to the same answers.

import { createRequire } from 'node:module';
import { RE2JS } from 're2js';

const SUPPORTED_FLAGS = 'gimsu';

/**
 * The ECMAScript escapes `\uXXXX`, `\u{X}` and `\cX` mean the written character
 * (the native RE2 binding accepted them); re2js reads only `\x{X}`.
 */
function toRe2Syntax(pattern: string): string {
  let out = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const next = pattern[i + 1];
    if (next === undefined) return pattern;
    if (next === 'c') {
      const letter = /^[A-Za-z]/.exec(pattern.slice(i + 2));
      if (letter) {
        out += `\\x{${(letter[0].charCodeAt(0) % 32).toString(16)}}`;
        i += 2;
        continue;
      }
    }
    if (next === 'u') {
      const brace = /^\{([0-9a-fA-F]{1,6})\}/.exec(pattern.slice(i + 2));
      if (brace) {
        out += `\\x{${brace[1]}}`;
        i += 2 + brace[0].length - 1;
        continue;
      }
      const hex4 = /^[0-9a-fA-F]{4}/.exec(pattern.slice(i + 2));
      if (hex4) {
        out += `\\x{${hex4[0]}}`;
        i += 5;
        continue;
      }
    }
    out += ch + next;
    i += 1;
  }
  return out;
}

/** The re2js engine. Exported for the parity test; callers use `LinearRegex`. */
export class Re2jsRegex {
  readonly source: string;
  readonly flags: string;
  lastIndex = 0;
  readonly #compiled: RE2JS;
  readonly #global: boolean;

  constructor(pattern: string, flags = '') {
    if (new Set(flags).size !== flags.length || [...flags].some((f) => !SUPPORTED_FLAGS.includes(f))) {
      throw new SyntaxError(`Invalid flags supplied to a linear-time pattern: "${flags}"`);
    }
    let bits = 0;
    if (flags.includes('i')) bits |= RE2JS.CASE_INSENSITIVE;
    if (flags.includes('m')) bits |= RE2JS.MULTILINE;
    if (flags.includes('s')) bits |= RE2JS.DOTALL;
    try {
      this.#compiled = RE2JS.compile(toRe2Syntax(pattern), bits);
    } catch (err) {
      throw new SyntaxError(`Invalid regular expression: ${err instanceof Error ? err.message : String(err)}`, { cause: err });
    }
    this.source = pattern;
    this.flags = [...flags].sort().join('');
    this.#global = flags.includes('g');
  }

  test(input: string): boolean {
    if (!this.#global) return this.#compiled.test(String(input));
    return this.exec(input) !== null;
  }

  exec(input: string): RegExpExecArray | null {
    const text = String(input);
    // Most scanned text matches nothing, and `test` runs on the automaton that
    // reads it several times faster than a search that reports captures.
    if (!this.#compiled.test(text)) {
      this.lastIndex = 0;
      return null;
    }
    if (!this.#global) return this.#compiled.exec(text) as RegExpExecArray | null;
    const start = this.lastIndex;
    if (start > text.length) {
      this.lastIndex = 0;
      return null;
    }
    const matcher = this.#compiled.matcher(text);
    if (!matcher.find(start)) {
      this.lastIndex = 0;
      return null;
    }
    const found = [] as unknown as RegExpExecArray;
    for (let g = 0; g <= matcher.groupCount(); g++) found.push(matcher.group(g) ?? (undefined as unknown as string));
    found.index = matcher.start();
    found.input = text;
    this.lastIndex = matcher.end();
    return found;
  }

  [Symbol.match](input: string): RegExpMatchArray | null {
    if (!this.#global) return this.exec(input);
    const text = String(input);
    this.lastIndex = 0;
    if (!this.#compiled.test(text)) return null;
    const all: string[] = [];
    for (const m of this.#compiled.matchAll(text)) all.push(m[0]);
    return all.length > 0 ? (all as RegExpMatchArray) : null;
  }
}

/** What every caller gets: the part of a RegExp the call sites use. */
export interface LinearRegex {
  readonly source: string;
  readonly flags: string;
  lastIndex: number;
  test(input: string): boolean;
  exec(input: string): RegExpExecArray | null;
  [Symbol.match](input: string): RegExpMatchArray | null;
}

type LinearRegexConstructor = new (pattern: string, flags?: string) => LinearRegex;

function loadNative(): LinearRegexConstructor | null {
  try {
    return createRequire(import.meta.url)('re2') as LinearRegexConstructor;
  } catch {
    return null;
  }
}

/**
 * The engine rule: native when it loaded; otherwise re2js, except in production,
 * where a missing native binding is a broken deployment and must not run the
 * slower engine unnoticed.
 */
export function selectLinearRegexEngine(
  native: LinearRegexConstructor | null,
  nodeEnv: string | undefined,
): { engine: 'native' | 're2js'; ctor: LinearRegexConstructor } {
  if (native !== null) return { engine: 'native', ctor: native };
  if (nodeEnv === 'production') {
    throw new Error(
      'The native re2 module did not load. Refusing to run the slower JavaScript regular-expression engine in production; ' +
        'install the dependencies for this platform and Node version (pnpm install).',
    );
  }
  return { engine: 're2js', ctor: Re2jsRegex };
}

/** The native binding, or null where it cannot load. Exported for the parity test. */
export const NativeRe2: LinearRegexConstructor | null = loadNative();

const selected = selectLinearRegexEngine(NativeRe2, process.env.NODE_ENV);

/** Which engine this process runs patterns on. For tests, not for customers. */
export const linearRegexEngine: 'native' | 're2js' = selected.engine;

export const LinearRegex: LinearRegexConstructor = selected.ctor;
