import { Agent, createServer, get, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { closeAfterRequests } from './http-drain.js';

const agents: Agent[] = [];
afterEach(() => { for (const agent of agents.splice(0)) agent.destroy(); });

/** A server that answers after `answerMs`, and a request on a kept-open connection that has reached it. */
async function inProgress(answerMs: number) {
  let reached = (): void => {};
  const arrived = new Promise<void>((resolve) => { reached = resolve; });
  const server: Server = createServer((_req, res) => { reached(); setTimeout(() => res.end('done'), answerMs).unref(); });
  server.keepAliveTimeout = 60_000;
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const agent = new Agent({ keepAlive: true });
  agents.push(agent);
  const answer = new Promise<string>((resolve) => {
    get({ port: (server.address() as AddressInfo).port, host: '127.0.0.1', agent }, (res) => {
      let body = '';
      res.on('data', (chunk: Buffer) => { body += chunk.toString(); });
      res.on('end', () => resolve(body));
      res.on('error', () => resolve('cut'));
    }).on('error', () => resolve('cut'));
  });
  await arrived;
  const close = () => new Promise<void>((resolve) => { server.close(() => resolve()); });
  return { server, answer, close };
}

describe('a server that is told to stop', () => {
  it('answers the request in progress, and does not wait for the idle connection it leaves', async () => {
    const { server, answer, close } = await inProgress(600);
    const started = Date.now();
    expect(await closeAfterRequests(server, close, 30_000)).toBe(true);
    expect(await answer).toBe('done');
    expect(Date.now() - started).toBeLessThan(15_000);
  });

  it('cuts a request that is still running at the deadline', async () => {
    const { server, answer, close } = await inProgress(60_000);
    expect(await closeAfterRequests(server, close, 300)).toBe(false);
    expect(await answer).toBe('cut');
  });
});
