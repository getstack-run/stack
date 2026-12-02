import { api } from '../api.js';
import { redact } from './redact.js';
import { readSessionIds, rememberSessionId, type WorkPaths } from './local.js';
import type { RepoContext } from './git.js';
import type { WorkClient } from './types.js';

/** Which session a command runs in, and the server's id for it. */

export interface SessionRef {
  client: WorkClient;
  id: string;
}

export const sessionKey = (session: SessionRef): string => `${session.client}:${session.id}`;

const CLIENTS: readonly WorkClient[] = ['claude_code', 'codex', 'other'];
const SESSION_ID = /^[A-Za-z0-9._:-]{1,120}$/;

/** `claude_code:<id>`, `codex:<id>`. */
export function parseSessionFlag(value: string): SessionRef {
  const at = value.indexOf(':');
  const client = value.slice(0, at) as WorkClient;
  const id = value.slice(at + 1);
  if (at < 1 || !CLIENTS.includes(client) || !SESSION_ID.test(id)) {
    throw new Error('Invalid input: --session takes <client>:<id>, where client is claude_code, codex or other');
  }
  return { client, id };
}

/**
 * The session a command is run from: `--session`, or what the client exports to the programs it runs. Claude Code exports
 * `CLAUDE_CODE_SESSION_ID`. Codex's own variable could not be confirmed from its program, so `CODEX_THREAD_ID` and
 * `CODEX_SESSION_ID` are both read; if neither is set the flag is required.
 */
export function currentSession(flagValue: string | undefined, env: Record<string, string | undefined> = process.env): SessionRef | null {
  if (flagValue) return parseSessionFlag(flagValue);
  const claude = env['CLAUDE_CODE_SESSION_ID'];
  if (claude && SESSION_ID.test(claude)) return { client: 'claude_code', id: claude };
  const codex = env['CODEX_THREAD_ID'] ?? env['CODEX_SESSION_ID'];
  if (codex && SESSION_ID.test(codex)) return { client: 'codex', id: codex };
  return null;
}

export function requireSession(flagValue: string | undefined, env?: Record<string, string | undefined>): SessionRef {
  const session = currentSession(flagValue, env);
  if (!session) throw new Error('Invalid input: this command needs the session it runs in. Pass --session <client>:<id> (the client is claude_code or codex).');
  return session;
}

/**
 * The server's `wsn_` id of a session. The watcher remembers the id of every session it writes; for one it has not seen, a
 * state with nothing in it creates the session (it replaces nothing the watcher knows of).
 */
export async function serverSessionId(paths: WorkPaths, session: SessionRef, context: RepoContext, machineLabel?: string): Promise<string> {
  const known = readSessionIds(paths)[sessionKey(session)];
  if (known) return known;
  const result = await api<{ session_id: string }>('PUT', `/v1/work/sessions/${session.client}/${encodeURIComponent(session.id)}/state`, {
    body: {
      state: { client: session.client, at: new Date().toISOString(), asked: [], reported: [], tasks: [], in_flight: null, turn_finished: true, title: null },
      repository_key: context.key.key,
      repository_label: redact(context.key.label).slice(0, 200) || 'folder',
      branch: context.branch,
      on_default_branch: context.onDefaultBranch,
      linked_worktree: context.linkedWorktree,
      ...(machineLabel ? { machine_label: machineLabel } : {}),
    },
  });
  rememberSessionId(paths, sessionKey(session), result.session_id);
  return result.session_id;
}
