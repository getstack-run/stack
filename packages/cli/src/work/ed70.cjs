const fs = require('fs');
const edit = (file, fn) => {
  let s = fs.readFileSync(file, 'utf8');
  const rep = (a, b) => { if (!s.includes(a)) throw new Error(file + ' missing ' + a.slice(0, 70)); s = s.replace(a, () => b); };
  fn(rep);
  fs.writeFileSync(file, s);
};

edit('pickup-wire.ts', (rep) => {
  rep("/** The state write's optional field", "/**\n * The query that makes a pick-up read record nothing. The server remembers a pick-up of every read made as the person, so that the next new\n * session in the folder joins the work shown; the watcher's own background reads must not plant one. `resume`, run by a client, sends nothing.\n */\nexport const NO_RECORD_QUERY: Record<string, string> = { record: 'false' };\n\n/** The state write's optional field");
});

edit('local.ts', (rep) => {
  rep("export interface WatcherState {\n  version: 1;\n  sessions: Record<string, SessionMemory>;\n  last_error: { code: string; at: string } | null;", "/** The last error: its code, when, and for an API refusal the server's own code and message (a field name, never content). */\nexport interface LastError {\n  code: string;\n  at: string;\n  detail?: string;\n}\n\nexport interface WatcherState {\n  version: 1;\n  sessions: Record<string, SessionMemory>;\n  last_error: LastError | null;");
  rep("  last_error: { code: string; at: string } | null;\n  /** The last note", "  last_error: LastError | null;\n  /** The last note");
});

edit('watch.ts', (rep) => {
  rep("`Last error: ${lastError.code} at ${when(lastError.at)}${", "`Last error: ${lastError.code}${lastError.detail ? ` (${lastError.detail})` : ''} at ${when(lastError.at)}${");
});

edit('watcher.ts', (rep) => {
  rep("import { PICKUP_JOIN_WINDOW_MS, joinedWorkId, pickedUpField, pickedUpNote } from './pickup-wire.js';", "import { NO_RECORD_QUERY, PICKUP_JOIN_WINDOW_MS, joinedWorkId, pickedUpField, pickedUpNote } from './pickup-wire.js';\nimport { clampStateWrite } from './limits.js';");
  rep("export const PICKUP_REFRESH_MS = 60_000;", "export const PICKUP_REFRESH_MS = 60_000;\n/**\n * A folder's copy is read once more this long after its last state write: the server's live window for a session just seen (60 s) and a\n * margin. A session killed there has a work of its own that the pick-up skips for that minute; the read after it shows the killed one.\n */\nexport const PICKUP_SETTLE_MS = 75_000;");
  // fail()
  rep("    this.deps.state.last_error = { code, at: new Date(now).toISOString() };", "    // For an API refusal the server's own code and message are kept: a validation message names a field, never content.\n    const detail = error instanceof WorkApiError ? redact(`${error.code ?? ''} ${error.message}`.trim()).slice(0, 300) : undefined;\n    this.deps.state.last_error = { code, at: new Date(now).toISOString(), ...(detail ? { detail } : {}) };");
  rep("    if (t && error instanceof WorkApiError && (error.status === 429 || error.status >= 500)) t.holdUntil = now + BACKOFF_MS;", "    // A refusal of the write itself (400) is not retried on every pass: it would be refused again, ten times a minute.\n    if (t && error instanceof WorkApiError && (error.status === 400 || error.status === 429 || error.status >= 500)) t.holdUntil = now + BACKOFF_MS;");
  // clamp
  rep("      const body = redactDeep({", "      const body = clampStateWrite(redactDeep({");
  rep("        ...pickedUpField(pickedUp),\n      });", "        ...pickedUpField(pickedUp),\n      }));");
  // settle map
  rep("  private readonly pickupAt = new Map<string, number>();", "  private readonly pickupAt = new Map<string, number>();\n  /** The last state write of each folder, until a read of its copy has been made PICKUP_SETTLE_MS after it. */\n  private readonly pickupSettle = new Map<string, { at: number; repositoryKey: string; branch: string | null }>();");
  rep("      if (changed || force) this.pickupDue.set(", "      this.pickupSettle.set(folder, { at: now, repositoryKey: ctx.key.key, branch: ctx.branch });\n      if (changed || force) this.pickupDue.set(");
  const a = "  private async refreshPickups(): Promise<void> {";
  rep(a, "  /** One read of the pick-up for a folder, written to its copy; a failure is the watcher's error, not the caller's. */\n  private async readPickup(folder: string, due: { repositoryKey: string; branch: string | null }, now: number): Promise<void> {\n    this.pickupAt.set(folder, now);\n    try {\n      const result = await this.deps.api.call<ResumeResult>('GET', '/v1/work/resume', { query: { repository_key: due.repositoryKey, branch: due.branch ?? undefined, ...NO_RECORD_QUERY } });\n      if (result && (Array.isArray(result.todos) || Array.isArray(result.owed))) this.keepPickup(folder, due, result, now);\n    } catch (error) {\n      this.fail(error);\n    }\n  }\n\n" + a);
  rep("      this.pickupDue.delete(folder);\n      this.pickupAt.set(folder, now);\n      try {\n        const result = await this.deps.api.call<ResumeResult>('GET', '/v1/work/resume', { query: { repository_key: due.repositoryKey, branch: due.branch ?? undefined } });\n        if (result && (Array.isArray(result.todos) || Array.isArray(result.owed))) this.keepPickup(folder, due, result, now);\n      } catch (error) {\n        this.fail(error);\n      }\n    }\n  }",
    "      this.pickupDue.delete(folder);\n      await this.readPickup(folder, due, now);\n    }\n    // A folder whose sessions stopped writing is read once more after the settle time, unless a read has been made since: the one made at the\n    // last write may have shown an older work while the server still counted the session as live.\n    for (const [folder, last] of [...this.pickupSettle]) {\n      if (this.fatal) return;\n      const now = this.now();\n      if (now - last.at < PICKUP_SETTLE_MS) continue;\n      this.pickupSettle.delete(folder);\n      this.pickupDue.delete(folder);\n      if ((this.pickupAt.get(folder) ?? Number.NEGATIVE_INFINITY) >= last.at + PICKUP_SETTLE_MS) continue;\n      await this.readPickup(folder, last, now);\n    }\n  }");
});
