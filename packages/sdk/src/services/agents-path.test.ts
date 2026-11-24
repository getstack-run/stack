import { afterEach, describe, expect, it, vi } from 'vitest';
import { Stack } from '../index.js';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('an agent id in a URL', () => {
  it('is encoded by every call that puts it in the path, so it cannot reach another route', async () => {
    const paths: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        paths.push(new URL(url).pathname);
        return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
      }),
    );
    const stack = new Stack({ apiKey: 'sk_live_agents_test', baseUrl: 'http://api.fixture' });
    const id = 'agt_x/../../operators';
    await stack.agents.get(id);
    await stack.agents.update(id, { description: 'x' });
    await stack.agents.delete(id);
    await stack.agents.unblock(id);
    await stack.agents.getPermissions(id);
    for (const path of paths) {
      expect(path).toContain('agt_x%2F..%2F..%2Foperators');
      expect(path).not.toContain('/../');
    }
    expect(paths).toHaveLength(5);
  });
});
