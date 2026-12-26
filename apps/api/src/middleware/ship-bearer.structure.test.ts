import { readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

// A ship Passport (the release promoter's) verifies only where the caller passes `ship_bearer: true`, and only the API's bearer
// authentication does, which then holds it to /v1/ship/*. Every other verify (the proxy through agent-runtime, /v1/passports/verify,
// the proxy operations, the MCP server) passes none, so a ship Passport is no Passport there. This fails on any other file that
// passes the flag, so a new verify cannot open the promoter's Passport to another surface by copying the option.

const REPO = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
const ALLOWED = new Set([
  ['apps', 'api', 'src', 'middleware', 'auth.ts'].join(sep),
  ['packages', 'vault', 'src', 'services', 'passport', 'verify.ts'].join(sep),
]);

function sourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const path = join(dir, entry);
    if (statSync(path).isDirectory()) {
      if (entry !== 'node_modules' && entry !== 'dist') out.push(...sourceFiles(path));
    } else if (/\.[cm]?[jt]s$/.test(entry) && !/\.test\.ts$|\.test-support\.ts$|\.d\.ts$/.test(entry)) {
      out.push(path);
    }
  }
  return out;
}

const stripComments = (text: string): string => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');

describe('the ship Passport verifies only for the API\'s bearer authentication', () => {
  it('no file but the auth middleware and the verifier names ship_bearer', () => {
    const roots = ['apps', 'packages'].flatMap((top) => readdirSync(join(REPO, top)).map((name) => join(REPO, top, name, 'src')))
      .filter((root) => { try { return statSync(root).isDirectory(); } catch { return false; } });
    expect(roots.length).toBeGreaterThan(3);
    const offenders = roots.flatMap(sourceFiles)
      .filter((file) => /\bship_bearer\b/.test(stripComments(readFileSync(file, 'utf8'))))
      .map((file) => relative(REPO, file))
      .filter((file) => !ALLOWED.has(file));
    expect(offenders).toEqual([]);
  });

  it('the auth middleware passes it in exactly one place', () => {
    const auth = stripComments(readFileSync(join(REPO, 'apps', 'api', 'src', 'middleware', 'auth.ts'), 'utf8'));
    expect(auth.match(/\bship_bearer\s*:\s*true\b/g)).toHaveLength(1);
  });
});
