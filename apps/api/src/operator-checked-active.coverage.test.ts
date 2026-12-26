import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

// A Passport call skips the second read of its operator row (`operator_checked_active`) when the request's own authentication
// already found that operator active. That is only true if EVERY way a request gets an `operatorId` (an API key, a session or
// OAuth token, a fleet session, an enrollment ticket, an agent JWT, a Passport used as the bearer, a network install acting for
// its owner) asserts the operator active before it sets it, and if the one place that skips the read passes nothing but that
// `operatorId`. This test finds every assignment, so a new way of authenticating cannot be added without the assertion.

const here = fileURLToPath(new URL('.', import.meta.url));
const repo = join(here, '..', '..', '..');
const rel = (path: string) => relative(repo, path).split('\\').join('/');

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (name === 'node_modules' || name === 'dist') continue;
    if (statSync(path).isDirectory()) sources(path, out);
    else if (name.endsWith('.ts') && !name.endsWith('.test.ts') && !name.includes('test-support') && !name.endsWith('.d.ts')) out.push(path);
  }
  return out;
}

// Six assignments are in middleware/auth.ts. STACK's own tree has three more in files the public export does not carry: the network
// install's, the run key's and the promoter's. The floor is 9 where those files are present and 6 where they are not, so neither tree can
// lose an assignment unseen.
const NETWORK_AUTH = ['network', 'auth.ts'].join('/');
export function expectedAssignments(files: string[]): number {
  return files.some((file) => file.replaceAll('\\', '/').endsWith(`/${NETWORK_AUTH}`)) ? 9 : 6;
}

// The run key of STACK's agent team: its service reads the operator's status in the same query as the key, so
// the call that authenticates it is the assertion, and the last test holds that query to it.
const RUN_KEY_AUTH = ['middleware', 'run-key-auth.ts'].join('/');
const isRunKeyAuth = (file: string) => file.replaceAll('\\', '/').endsWith(`/${RUN_KEY_AUTH}`);

const apiSources = sources(join(repo, 'apps', 'api', 'src'));

describe('the skipped operator read is safe on every authentication path', () => {
  it('expects nine assignments where the network install file is present and six where it is not', () => {
    expect(expectedAssignments(['/r/apps/api/src/middleware/auth.ts', '/r/apps/api/src/' + NETWORK_AUTH])).toBe(9);
    expect(expectedAssignments(['/r/apps/api/src/middleware/auth.ts'])).toBe(6);
  });

  it('asserts the operator active (or authenticates by a key, which does) within the lines before every assignment of the request operator', () => {
    const unasserted: string[] = [];
    let assignments = 0;
    for (const file of apiSources) {
      const lines = readFileSync(file, 'utf8').split('\n');
      lines.forEach((line, index) => {
        if (!/\brequest\.operatorId\s*=[^=]/.test(line)) return;
        assignments += 1;
        const before = lines.slice(Math.max(0, index - 30), index).join('\n');
        const asserted = isRunKeyAuth(file) ? /await runs\.authenticate\(/ : /assertOperatorActive\(|authenticateByApiKey\(/;
        if (!asserted.test(before)) unasserted.push(`${rel(file)}:${index + 1}`);
      });
    }
    expect(assignments).toBeGreaterThanOrEqual(expectedAssignments(apiSources));
    expect(unasserted).toEqual([]);
  });

  it.runIf(apiSources.some(isRunKeyAuth))('refuses a run key whose operator is not active, in the query that reads the key', () => {
    const service = (name: string) => readFileSync(join(repo, 'packages', 'vault', 'src', 'hosted', 'services', 'team-runs', name), 'utf8');
    expect(service('common.ts')).toMatch(/export const agentStands = [^;]*AND o\.status = 'active'\)`;/);
    const runs = service('run-service.ts');
    expect(runs).toContain('${agentStands(operatorId)} AS agent_stands');
    expect(runs).toMatch(/row\.agent_stands !== true\) throw new RunKeyRefusedError\('key'/);
  });

  it('skips the read in one place, for the operator the request authenticated and for nothing a client sent', () => {
    const users = apiSources.filter((file) => readFileSync(file, 'utf8').includes('operator_checked_active')).map(rel);
    expect(users).toEqual(['apps/api/src/routes/proxy-call/passport-verification.ts']);
    expect(readFileSync(join(repo, users[0]!), 'utf8')).toContain('operator_checked_active: request.operatorId');
  });
});
