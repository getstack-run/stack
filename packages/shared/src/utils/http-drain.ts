import type { Server } from 'node:http';

/**
 * How long a server that is told to stop waits for the requests it is still answering. A command in an agent's computer may
 * take two minutes, after up to a minute for the computer to come up. Whatever runs the server must give it longer than this
 * between the stop signal and the kill, or every request in progress fails: STACK's own Machines set `kill_timeout` for it.
 */
export const HTTP_DRAIN_MS = 180_000;
/** A connection that has just been answered is closed this soon; its keep-alive time would otherwise hold the stop up. */
const IDLE_SWEEP_MS = 250;

/**
 * Closes a server and lets the requests in progress finish, for at most `deadlineMs`; what is left then is cut. `close` stops the
 * server taking connections and resolves once the last one has ended. Answers whether every request finished.
 */
export async function closeAfterRequests(
  server: Pick<Server, 'closeIdleConnections' | 'closeAllConnections'>,
  close: () => PromiseLike<unknown>,
  deadlineMs: number = HTTP_DRAIN_MS,
): Promise<boolean> {
  let finished = true;
  const sweep = setInterval(() => server.closeIdleConnections(), IDLE_SWEEP_MS);
  const deadline = setTimeout(() => {
    finished = false;
    server.closeAllConnections();
  }, deadlineMs);
  try {
    await close();
  } finally {
    clearInterval(sweep);
    clearTimeout(deadline);
  }
  return finished;
}
