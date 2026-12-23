import { createHash } from 'node:crypto';

/** The two Redis commands the memory uses, so a deployment can hand it its connection without more than that. */
export interface GroupsBackend {
  get(key: string): Promise<string | null>;
  set(key: string, value: string, mode: 'EX', seconds: number): Promise<unknown>;
}

/**
 * The tool groups a principal has switched on, kept for days after it last used them so a reconnect finds them again.
 *
 * A client that drops its connection opens a new session, and the groups it had loaded lived only in the old one. This keeps
 * the names of the groups (never a bearer, an argument or a result), under a hash of the principal's id, for the time it is
 * given (a week in the server): each time groups are loaded, or a session starts with them, the time starts again. A new session for the same principal starts with them on; a session
 * of another principal never sees them. They only decide what is listed: the API authorises every call, and the controller
 * still applies the audience and the account's pieces to whatever is remembered.
 *
 * It lives in this process. A deployment with several machines gives it a shared store (`useBackend`, Redis in the hosted
 * app) so a reconnect that lands on another machine finds them too; while the store fails, the process's own copy answers.
 */
export class LoadedGroupsMemory {
  private readonly local = new Map<string, { groups: Set<string>; expiresAt: number }>();
  private backend: GroupsBackend | null = null;

  constructor(private readonly now: () => number, private readonly ttlMs: number) {}

  /** Keep the groups in a store shared by every machine too; null goes back to this process alone. */
  useBackend(backend: GroupsBackend | null): void {
    this.backend = backend;
  }

  private keyOf(principal: string): string {
    return `stack:mcp:tool-groups:${createHash('sha256').update(principal).digest('hex')}`;
  }

  private fromLocal(principal: string): Set<string> {
    const held = this.local.get(principal);
    if (!held) return new Set();
    if (held.expiresAt <= this.now()) {
      this.local.delete(principal);
      return new Set();
    }
    return held.groups;
  }

  private async fromBackend(principal: string): Promise<string[]> {
    if (!this.backend) return [];
    try {
      const raw = await this.backend.get(this.keyOf(principal));
      const parsed: unknown = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed.filter((group): group is string => typeof group === 'string') : [];
    } catch {
      return [];
    }
  }

  /** The groups the principal had on and has not let lapse. Never throws: a store that fails remembers nothing. */
  async recall(principal: string): Promise<string[]> {
    const groups = new Set(this.fromLocal(principal));
    for (const group of await this.fromBackend(principal)) groups.add(group);
    return [...groups];
  }

  /** Add the groups to what the principal has on, and start the idle time again. Never throws. */
  async remember(principal: string, groups: readonly string[]): Promise<void> {
    if (groups.length === 0) return;
    const merged = new Set([...this.fromLocal(principal), ...groups]);
    this.local.set(principal, { groups: merged, expiresAt: this.now() + this.ttlMs });
    this.sweep();
    if (!this.backend) return;
    try {
      for (const group of await this.fromBackend(principal)) merged.add(group);
      await this.backend.set(this.keyOf(principal), JSON.stringify([...merged].sort()), 'EX', Math.max(1, Math.ceil(this.ttlMs / 1000)));
    } catch {
      // The process's own copy stands.
    }
  }

  /** Principals whose idle time ran out are forgotten, so the map holds only what a returning session could still use. */
  private sweep(): void {
    const now = this.now();
    for (const [principal, held] of this.local) if (held.expiresAt <= now) this.local.delete(principal);
  }
}
