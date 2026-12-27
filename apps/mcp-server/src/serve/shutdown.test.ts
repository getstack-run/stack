import assert from 'node:assert/strict';
import { afterEach, describe, it } from 'node:test';
import { authContextResponse, closeServers, initialize, initializeSession, startServer } from '../serve.test-support.js';

afterEach(async () => { await closeServers(); });

/** A server whose API answers about a new bearer only after `answerMs`, and a session opened before that. */
async function slowServer(answerMs: number) {
  let reached = (): void => {};
  const arrived = new Promise<void>((resolve) => { reached = resolve; });
  const { server, baseUrl } = await startServer({
    fetchImpl: async (_input, init) => {
      if (new Headers(init?.headers).get('authorization') === 'Bearer slow') {
        reached();
        await new Promise((resolve) => { setTimeout(resolve, answerMs).unref(); });
      }
      return authContextResponse();
    },
  });
  return { server, baseUrl, arrived };
}

describe('an MCP server that is told to stop', () => {
  it('answers the request in progress before it closes', async () => {
    const { server, baseUrl, arrived } = await slowServer(600);
    const answer = initialize(baseUrl, 'slow').then(async (response) => { await response.text(); return response.status; });
    await arrived;
    await server.close({ drainMs: 30_000 });
    assert.equal(await answer, 200);
  });

  it('does not wait for a client that only listens for events', async () => {
    const { server, baseUrl } = await slowServer(0);
    const sessionId = await initializeSession(baseUrl, 'quick');
    const listening = await fetch(`${baseUrl}/mcp`, {
      headers: { Authorization: 'Bearer quick', 'Mcp-Session-Id': sessionId, Accept: 'text/event-stream' },
    });
    assert.equal(listening.status, 200);
    const started = Date.now();
    await server.close({ drainMs: 60_000 });
    assert.ok(Date.now() - started < 20_000);
    await listening.text().catch(() => undefined);
  });

  it('cuts a request that is still running at the deadline', async () => {
    const { server, baseUrl, arrived } = await slowServer(60_000);
    const answer = initialize(baseUrl, 'slow').then(() => 'answered', () => 'cut');
    await arrived;
    await server.close({ drainMs: 200 });
    assert.equal(await answer, 'cut');
  });
});
