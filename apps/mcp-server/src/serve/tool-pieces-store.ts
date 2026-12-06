/** What the API says about an account's pieces: the audience of the caller, whose they are, and which are on. */
export interface PiecesReading {
  audience: 'agent' | 'owner';
  operatorId: string;
  pieces: readonly string[];
}

/** The answer of one read: a reading, 'rejected' when the API refused the bearer that asked, null when it could not be read. */
export type PiecesReadResult = PiecesReading | 'rejected' | null;

/** A reading older than this is read again by `tools/list` while the process hears the API's change notices. */
const TOOL_PIECES_LIVE_MAX_AGE_MS = 300_000;
/** A reading older than this is read again by `tools/list` when the process cannot hear change notices. */
const TOOL_PIECES_BLIND_MAX_AGE_MS = 5_000;
/** A call for a tool the session does not list reads again when the reading is older than this (notices heard). */
const TOOL_PIECES_UNLISTED_CALL_LIVE_MS = 30_000;
/** The wait after a read that failed, doubling with each failure in a row, up to the ceiling. */
const TOOL_PIECES_BACKOFF_FIRST_MS = 5_000;
const TOOL_PIECES_BACKOFF_CEILING_MS = 60_000;

/** One session of an account, as the store sees it. */
export interface PiecesMember {
  /** Reads the pieces with this session's own bearer. */
  read(): Promise<PiecesReadResult>;
  /** The account's pieces are now these. */
  apply(reading: PiecesReading, readAt: number): void;
  /** The API refused this session's bearer when it asked. */
  markRejected(): void;
  /** Whether it did, so another session of the account asks instead. */
  isRejected(): boolean;
}

/** What the sessions of one principal on this process share. */
export class PiecesAccount {
  reading: PiecesReading | undefined;
  /** When the reading was made, in the server's clock; zero when no read has succeeded. */
  readAt = 0;
  /** A change notice named this account's operator after the reading was made, or while it was being made. */
  invalid = false;
  /** Counts the change notices seen: a read whose answer began before one is not taken as current. */
  generation = 0;
  private failures = 0;
  /** No read is due before this time: the pause after a failed read, whether or not a reading exists. */
  retryAt = 0;
  private inFlight: Promise<void> | null = null;
  readonly members = new Set<PiecesMember>();

  constructor(private readonly store: ToolPiecesStore, readonly principal: string) {}

  /** A read is under way. */
  get busy(): boolean {
    return this.inFlight !== null;
  }

  /** Resolves when no read is under way. */
  idle(): Promise<void> {
    return this.inFlight?.catch(() => undefined) ?? Promise.resolve();
  }

  /**
   * Whether the reading is due. Never while waiting out a failed read, which holds with or without a reading: a failing
   * API is not asked again by every list. Otherwise when none was made, or the account changed, or it is older than the window.
   */
  due(now: number): boolean {
    if (now < this.retryAt) return false;
    if (this.readAt === 0) return true;
    return this.invalid || now - this.readAt > this.store.maxAgeMs();
  }

  /** Whether a call for a tool the session does not list should read first. */
  dueForUnlistedCall(now: number): boolean {
    if (now < this.retryAt) return false;
    if (this.readAt === 0) return true;
    return this.invalid || now - this.readAt > (this.store.isLive() ? TOOL_PIECES_UNLISTED_CALL_LIVE_MS : TOOL_PIECES_BLIND_MAX_AGE_MS);
  }

  /** The API said the account changed: whatever is being read, or was read, may be out of date. */
  noteChange(): void {
    this.generation += 1;
    this.invalid = true;
  }

  /**
   * Reads the pieces with `asker`'s bearer and gives the answer to every session of the account. A read already under
   * way is joined, never repeated. A failed read leaves what is known as it was and makes the next one wait.
   */
  read(asker: PiecesMember): Promise<void> {
    if (this.inFlight) return this.inFlight;
    const startedIn = this.generation;
    const run = (async () => {
      let result: PiecesReadResult;
      try {
        result = await asker.read();
      } catch {
        result = null;
      }
      const now = this.store.now();
      if (result === 'rejected') {
        // The refusal is about this bearer, not the account: nothing is learned about the account's pieces.
        asker.markRejected();
        return;
      }
      if (result === null) {
        this.failures += 1;
        this.retryAt = now + Math.min(TOOL_PIECES_BACKOFF_FIRST_MS * 2 ** (this.failures - 1), TOOL_PIECES_BACKOFF_CEILING_MS);
        return;
      }
      this.failures = 0;
      this.retryAt = 0;
      // A notice that arrived while this was being read is for a change this answer may not hold: still due.
      this.invalid = this.generation !== startedIn;
      this.reading = result;
      this.readAt = now;
      for (const member of [...this.members]) member.apply(result, now);
    })();
    this.inFlight = run;
    // The caller holds `run` and handles its rejection; this derived promise must not leave a second, unhandled one.
    void run.finally(() => {
      if (this.inFlight === run) this.inFlight = null;
      this.store.settled(this);
    }).catch(() => undefined);
    return run;
  }

  /** Any session that can still ask: its bearer was not refused. */
  firstAsker(): PiecesMember | undefined {
    for (const member of this.members) if (!member.isRejected()) return member;
    return undefined;
  }
}

/**
 * The pieces of the accounts whose sessions this process holds, read once for all of an account's sessions.
 *
 * What a session lists depends on which account pieces are on, and the API answers that per caller. Sessions of one
 * principal (the same agent, operator or member) get one answer, so it is read once per principal on this process, not
 * once per session: when the first session opens, then only when the account changed (the API's notice on
 * `stack:tool-pieces-changed`, which `invalidate` takes) or the reading is old. The answer is shared by principal and by
 * nothing wider: a session never sees the pieces of a principal other than its own.
 *
 * Whether the process hears the API's notices decides how long a reading is trusted. Hearing them (`setLive`), a reading
 * is read again after five minutes, which covers what no request of the person announces (a piece that became ready at
 * its provider, an address the supplier activated). Not hearing them, after five seconds, as before.
 */
export class ToolPiecesStore {
  private readonly accounts = new Map<string, PiecesAccount>();
  private live = false;

  constructor(readonly now: () => number) {}

  isLive(): boolean {
    return this.live;
  }

  maxAgeMs(): number {
    return this.live ? TOOL_PIECES_LIVE_MAX_AGE_MS : TOOL_PIECES_BLIND_MAX_AGE_MS;
  }

  /** The account of a principal, made on first use. */
  account(principal: string): PiecesAccount {
    let account = this.accounts.get(principal);
    if (!account) {
      account = new PiecesAccount(this, principal);
      this.accounts.set(principal, account);
    }
    return account;
  }

  join(principal: string, member: PiecesMember): PiecesAccount {
    const account = this.account(principal);
    account.members.add(member);
    return account;
  }

  leave(principal: string, member: PiecesMember): void {
    const account = this.accounts.get(principal);
    if (!account) return;
    account.members.delete(member);
    this.settled(account);
  }

  /** An account nobody holds a session of is forgotten, once no read of it is under way (its sessions may still be joining). */
  settled(account: PiecesAccount): void {
    if (account.members.size === 0 && !account.busy && this.accounts.get(account.principal) === account) this.accounts.delete(account.principal);
  }

  /** Whether notices are being heard now. Losing them (`false`) makes every reading due, since one may have been missed. */
  setLive(live: boolean): void {
    this.live = live;
    this.invalidateAll();
  }

  /**
   * A change notice for an operator: its accounts are read again, once each, and their sessions told if the list changed.
   * An account that is being read when the notice arrives (its answer may be from before the change, and an account with no
   * reading yet has no operator to compare) is read once more when that read ends.
   */
  invalidate(operatorId: string, onFailure: () => void): void {
    for (const account of this.accounts.values()) {
      if (account.reading ? account.reading.operatorId !== operatorId : !account.busy) continue;
      account.noteChange();
      if (account.busy) void account.idle().then(() => this.readAgain(account, onFailure));
      else this.readAgain(account, onFailure);
    }
  }

  /** Every reading may be out of date: each is read again at the next list. */
  invalidateAll(): void {
    for (const account of this.accounts.values()) if (account.readAt > 0) account.invalid = true;
  }

  private readAgain(account: PiecesAccount, onFailure: () => void): void {
    // Still changed, and not waiting out a failure: a failing API is not asked again by every notice (the list reads again
    // once the pause is over, because the account stays due).
    if (!account.invalid || this.now() < account.retryAt) return;
    const asker = account.firstAsker();
    if (!asker) return;
    account.read(asker).catch(onFailure);
  }
}
