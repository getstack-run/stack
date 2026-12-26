// A key held to a spend cap (Bedrock's, an Anthropic key the deployment names) is handed to nothing but the model gateway, after the call's
// worst case is reserved under the cap: every other retrieve refuses it (ServiceConnectionHooks.spendCapped), and its one read,
// retrieveSpendCappedCredential, has one caller. This fails on any other caller, and on an API whose vault is built without the rule.

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { describe, expect, it } from 'vitest';

const repo = resolve(__dirname, '../../..');
const roots = ['apps/api/src', 'apps/worker/src', 'apps/mcp-server/src', 'packages/vault/src', 'packages/mcp-server/src', 'packages/shared/src'].map((path) => join(repo, path));

function files(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules' || name === 'dist') continue;
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...files(path));
    else if (/\.(ts|mts|mjs)$/.test(name) && !/\.test\.(ts|mjs)$/.test(name)) out.push(path);
  }
  return out;
}
const rel = (path: string) => relative(repo, path).split(sep).join('/');

describe('a key held to a spend cap', () => {
  it('is read through retrieveSpendCappedCredential by the model gateway only', () => {
    const callers = roots
      .flatMap(files)
      .filter((path) => /retrieveSpendCappedCredential\s*\(/.test(readFileSync(path, 'utf8')))
      .map(rel)
      .sort();
    expect(callers).toEqual([
      'apps/api/src/routes/llm-gateway/credential-retrieval.ts',
      'packages/vault/src/services/service-connection-service.ts',
      'packages/vault/src/services/service-connection/retrieve.ts',
    ]);
  }, 60_000);

  it('the API builds its vault with the rule the gateway counts by, and the proxy refuses such a key by its connection and host', () => {
    const services = readFileSync(join(repo, 'apps/api/src/config/services.ts'), 'utf8');
    expect(services).toContain("spendCapped: (operatorId, provider) => provider === 'bedrock' || spendCapRuleFor(monthlyCaps, operatorId, provider) !== null");
    expect(readFileSync(join(repo, 'apps/api/src/config/wiring/credentials-and-proxy.ts'), 'utf8')).toContain('spendCapped: deps.spendCapped');
    const target = readFileSync(join(repo, 'apps/api/src/routes/proxy-call/target-resolution.ts'), 'utf8');
    expect(target).toContain('spendCappedProviderOf(');
    expect(target).toContain('SPEND_CAPPED_HOSTS[hostOfUrl(input.url) ?? \'\']');
  });
});
