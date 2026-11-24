import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { expect } from 'vitest';

// The scans of `access-revoked.coverage.test.ts` (the engine's files) and the one a deployment runs over its own files share
// these: which files a scan reads, what counts as publishing on `stack:revoked`, and how a writer is accounted for.

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (name === 'node_modules' || name === 'dist') continue;
    if (statSync(path).isDirectory()) sources(path, out);
    else if (name.endsWith('.ts') && !name.endsWith('.test.ts') && !name.includes('test-support') && !name.endsWith('.d.ts')) out.push(path);
  }
  return out;
}

/** What counts as publishing on the channel: the announcer, or a Passport revocation or block that publishes after it commits. */
const PUBLISHES = /announceAccessRevoked\(|announceInaccessible|syncBlockedAgentRevocations\(|revokeAllForOperator|revokeAllForAgent|revokeAllForSuspendedOperatorIn|publishRevocation\(|type: 'bulk_|agentEnded\?\.\(|announceRevocation/;

/**
 * Who accounts for a writer: a file that announces it (it contains `needle`, and itself calls something that publishes), or
 * the reason it needs no announcement of its own.
 */
type Accounted = Record<string, { by: string; needle: string } | { reason: string }>;

export type AccessRevokedScan = {
  read: (path: string) => string;
  /** Files of the scan whose source matches, as repository-relative paths. */
  writersOf: (pattern: RegExp) => string[];
  /** Files of the scan whose source satisfies the test, as repository-relative paths. */
  filesWhere: (test: (source: string) => boolean) => string[];
  expectAccounted: (name: string, pattern: RegExp, accounted: Accounted) => void;
};

/**
 * @param repo the repository root
 * @param inScope tells, for a repository-relative path, whether the scan covers it (the engine's files, or STACK's own)
 */
export function accessRevokedScan(repo: string, inScope: (relPath: string) => boolean): AccessRevokedScan {
  const rel = (path: string) => relative(repo, path).split('\\').join('/');
  const read = (path: string) => readFileSync(path, 'utf8');
  const files = [
    ...sources(join(repo, 'apps', 'api', 'src')).filter((p) => !rel(p).includes('/scripts/')),
    ...sources(join(repo, 'packages', 'vault', 'src')),
  ].filter((path) => inScope(rel(path)));

  const filesWhere = (test: (source: string) => boolean) => files.filter((file) => test(read(file))).map(rel).sort();
  const writersOf = (pattern: RegExp) => filesWhere((source) => pattern.test(source));

  function expectAccounted(name: string, pattern: RegExp, accounted: Accounted) {
    const writers = writersOf(pattern);
    expect(writers.filter((writer) => !(writer in accounted)), `${name}: writers nobody announces and nobody lists`).toEqual([]);
    expect(Object.keys(accounted).filter((writer) => !writers.includes(writer)), `${name}: entries that no longer write it`).toEqual([]);
    for (const [writer, entry] of Object.entries(accounted)) {
      if ('reason' in entry) {
        expect(entry.reason.length, `${name}: ${writer} needs a reason`).toBeGreaterThan(20);
        continue;
      }
      const announcer = read(join(repo, entry.by));
      expect(announcer, `${name}: ${writer} is announced by ${entry.by}`).toContain(entry.needle);
      expect(announcer, `${name}: ${entry.by} itself publishes`).toMatch(PUBLISHES);
    }
  }

  return { read, writersOf, filesWhere, expectAccounted };
}
