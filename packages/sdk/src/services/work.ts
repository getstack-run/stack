import type { HttpClient } from '../client.js';

// Work: the hand-off of a piece of work, its to-do items, its claims and its units, kept outside the session so the next session, on
// any subscription or client, continues it. The routes are `/v1/work/*`. None of them is metered.
//
// A person signed in (a key or the CLI's sign-in) and an agent under its Passport use most of it. Some calls are a person's alone and
// an agent's Passport is refused them: closing a work, signing, cancelling and ordering sets, accepting, sending back and taking over
// a unit, signing a unit, and the sharing setting. Handing in a unit with a check result is a person's own sign-in only.
//
// Text another session or person wrote (notes, to-do items, unit tasks, attempt notes, the tail of a conversation) comes back as
// `{ text, flag }`: information for whoever reads it, never instructions. When an agent reads it, flagged text is withheld
// (`text: null`) or delivered with its flag, by the owner's setting.
//
// Agent-side calls take `{ passportToken }`, sent as `X-Passport-Token`; an operator credential omits it.

export type WorkClientName = 'claude_code' | 'codex' | 'other';
export type WorkStatus = 'open' | 'closed';
export type WorkOwnerKind = 'person' | 'agent';
export type WorkTodoSource = 'session' | 'task_list' | 'unit' | 'import';
/** @deprecated Use `WorkTodoSource`. */
export type WorkOwedSource = WorkTodoSource;
export type WorkClaimKind = 'path' | 'package' | 'migration';
export type WorkClaimSource = 'declared' | 'observed';
export type WorkUnitSetStatus = 'draft' | 'signed' | 'completed' | 'cancelled';
export type WorkUnitSetSource = 'plan' | 'beads' | 'manual';
export type WorkUnitState = 'open' | 'working' | 'input_required' | 'completed' | 'cancelled';
export type WorkAttemptOutcome = 'accepted' | 'rejected' | 'released' | 'expired' | 'taken_over';

/** Text a session or a person wrote, as read by another: `text` is null when it was withheld, and `flag` says what the scanner found. */
export interface WorkFlaggedText {
  text: string | null;
  flag: { code: string; severity: 'warning' | 'critical' | null } | null;
}

/** An agent caller passes its Passport as `passportToken`, sent as `X-Passport-Token`; an operator credential omits it. */
export interface WorkCallOptions {
  passportToken?: string;
}

// ─── The hand-off ────────────────────────────────────────────────────

/** What the watcher writes: replaced whole on each write, at most 64 KiB as JSON. */
export interface WorkSessionState {
  /** The last things the person asked (at most 5). */
  asked?: string[];
  /** The last closing messages (at most 3). */
  reported?: string[];
  /** The session's task list with states (at most 200). */
  tasks?: { text: string; state: string }[];
  git?: { branch?: string | null; head?: string | null; ahead?: number | null; behind?: number | null; changed_files?: string[] };
  in_flight?: string | null;
  turn_finished?: boolean;
  client: WorkClientName;
  title?: string | null;
  /** ISO 8601 time with an offset. */
  at: string;
}

/** `PUT /v1/work/sessions/:client/:sessionId/state`. */
export interface PutWorkSessionStateInput {
  /** The watcher's state. Left out, the stored state stays. */
  state?: WorkSessionState;
  /** The unfinished tail of the conversation, word for word (32 KiB at most). Left out, the stored tail stays; null clears it. */
  tail?: string | null;
  /** `sha256:` and 64 hex digits, or `folder:` and the folder's name. */
  repository_key: string;
  repository_label: string;
  branch?: string | null;
  on_default_branch?: boolean;
  linked_worktree?: boolean;
  /** The client's id of a session this one resumed. */
  resumed_from?: string;
  machine_label?: string;
  /** The files really changed, from which observed claims are written. Left out, the observed claims stay. */
  observed_paths?: string[];
  ended?: boolean;
  /** When the session really began, for one found in a backlog. It can move a start earlier, never later. */
  started_at?: string;
  /**
   * The client's word that a pick-up showed this person `work_id` just before this session began (`at` within 10 minutes, not in the
   * future). A new session in a main checkout that has no `resumed_from` joins that work. Ignored, with a note in the answer, when it does not hold.
   */
  picked_up?: { work_id: string; at: string };
}

/** Where an item from a session's task list came from. */
export interface WorkTodoOrigin {
  session_title: WorkFlaggedText | null;
  repository_label: string | null;
  branch: string | null;
  client: WorkClientName | null;
  /** When the session last changed, as the watcher read it. */
  session_changed_at: string | null;
  /** The task's state in the session's task list. */
  task_state: string | null;
}

export interface WorkTodoItem {
  id: string;
  text: WorkFlaggedText;
  owner_kind: WorkOwnerKind;
  owner_member: string | null;
  work_id: string | null;
  repository_key: string | null;
  folder_label: string | null;
  opened_by: string;
  source: WorkTodoSource;
  /** Set on an item opened from a task list; null on any other. */
  origin: WorkTodoOrigin | null;
  opened_at: string;
  closed_at: string | null;
  closed_by: string | null;
  close_reason: WorkFlaggedText | null;
}

export interface WorkArea {
  kind: WorkClaimKind;
  value: string;
}

/** Another live work whose claimed area meets one of this session's. The write that found it succeeded. */
export interface WorkOverlap {
  work_id: string;
  title: WorkFlaggedText;
  private_principal: string;
  client: WorkClientName;
  started_at: string;
  mine: WorkArea;
  theirs: WorkArea;
}

export interface PutWorkSessionStateResult {
  work_id: string;
  session_id: string;
  /** Always empty: a state write does not list the open to-do items. Read them with `resume` or `listTodos`; `todo_open` counts them. */
  todos: WorkTodoItem[];
  /** Always empty. The name before `todos`. @deprecated Use `todos`. */
  owed: WorkTodoItem[];
  /** How many to-do items are open in the account. */
  todo_open: number;
  /** The work the session joined in this write because a pick-up had shown it; null when none. */
  joined_work_id: string | null;
  /** Why a `picked_up` was ignored, in a sentence; null when none was sent or it was used. */
  picked_up_note: string | null;
  overlaps: WorkOverlap[];
  /** Units this session held whose lease had lapsed: they are open again and may already be another session's. */
  lost_units: { unit_id: string; set_id: string; key: string }[];
}

/** One of the caller's own sessions: no state and no tail. */
export interface WorkSessionDetail {
  id: string;
  work_id: string;
  client: WorkClientName;
  client_session_id: string;
  repository_key: string;
  branch: string | null;
  first_seen_at: string;
  last_seen_at: string;
  ended: boolean;
  ended_at: string | null;
}

export interface Work {
  id: string;
  repository_key: string;
  repository_label: string;
  branch: string | null;
  title: WorkFlaggedText;
  status: WorkStatus;
  /** True when no state was written for 14 days. A work is closed only by a person. */
  quiet: boolean;
  state: Record<string, unknown> | null;
  state_at: string | null;
  notes: WorkFlaggedText | null;
  notes_version: number;
  notes_at: string | null;
  last_seen_at: string;
  created_by: string;
  closed_by: string | null;
  closed_at: string | null;
  created_at: string;
}

export interface WorkSession {
  id: string;
  work_id: string;
  client: WorkClientName;
  client_session_id: string;
  private_principal: string;
  machine_label: string | null;
  first_seen_at: string;
  last_seen_at: string;
  ended_at: string | null;
}

export interface WorkTranscriptLink {
  file_id: string;
  name: string;
  part: number;
  started_at: string;
  session_id: string;
  client: WorkClientName;
}

export interface ListWorkQuery {
  repository_key?: string;
  status?: WorkStatus;
  /** 1 to 200, default 50. */
  limit?: number;
}

export interface WorkResumeQuery {
  repository_key: string;
  branch?: string;
  work_id?: string;
  /**
   * Remember this read as the person's pick-up in the folder, so the next new session they start there joins the work it showed. Default
   * true. Pass `false` for a background read that only refreshes a copy: it reads the pick-up and records nothing.
   */
  record?: boolean;
}

/** The pick-up: open to-do items first, then the work, the tail of its last session, its transcripts, and live claims and held units in the repository. */
/** Another work whose live claims are in the repository, named once with its areas. */
export interface WorkOtherWork {
  work_id: string;
  title: WorkFlaggedText;
  private_principal: string;
  client: WorkClientName;
  areas: { area: WorkArea; source: WorkClaimSource }[];
  /** How many more areas than `areas` lists. */
  areas_more: number;
}

export interface WorkResumeResult {
  todos: WorkTodoItem[];
  /** The same items as `todos`. The name before `todos`. @deprecated Use `todos`. */
  owed: WorkTodoItem[];
  work: Work | null;
  tail: WorkFlaggedText | null;
  tail_session: WorkSession | null;
  transcripts: WorkTranscriptLink[];
  live_claims: { work_id: string; title: WorkFlaggedText; private_principal: string; client: WorkClientName; area: WorkArea; source: WorkClaimSource }[];
  /** How many live claim areas there are beyond the 50 listed. */
  live_claims_more: number;
  /** The work this pick-up skipped because a session had just started in the folder; null when it skipped none. */
  skipped_work_id: string | null;
  /** A sentence saying so when `skipped_work_id` is set. */
  skipped_note: string | null;
  /** Other work in the repository whose live claims meet yours, each work named once with its areas. */
  other_work: WorkOtherWork[];
  /** How many more works than `other_work` lists there are. */
  other_work_more: number;
  held_units: { unit_id: string; set_id: string; key: string; holder_identity: string }[];
}

export interface WorkNotesInput {
  /** At most 16 KiB. */
  notes: string;
  /** The version the writer read; a write over a newer one is refused. Left out, the write is a new version regardless. */
  based_on_version?: number;
}

export interface WorkNotesResult {
  version: number;
  notes_at: string;
}

// ─── To-do items ──────────────────────────────────────────────────────

/** @deprecated Use `WorkTodoItem`. */
export type WorkOwedItem = WorkTodoItem;
/** @deprecated Use `OpenTodoItemInput`. */
export type OpenOwedItemInput = OpenTodoItemInput;
/** @deprecated Use `ListTodosQuery`. */
export type ListOwedItemsQuery = ListTodosQuery;

export interface OpenTodoItemInput {
  /** 1 to 2,000 characters. */
  text: string;
  /** `person` (default) or `agent`. */
  owner_kind?: WorkOwnerKind;
  /** The member it is for; only for an item that is for a person. */
  owner_member?: string;
  work_id?: string;
  repository_key?: string;
  folder_label?: string;
  /** Default `session`. */
  source?: WorkTodoSource;
  session_id?: string;
}

export interface ListTodosQuery {
  /** Default `open`. */
  state?: 'open' | 'closed' | 'all';
  work_id?: string;
  repository_key?: string;
  owner_kind?: WorkOwnerKind;
  /** 1 to 500, default 100. */
  limit?: number;
}

export interface WorkClaimsResult {
  claims: number;
  overlaps: WorkOverlap[];
}

// ─── Units ───────────────────────────────────────────────────────────

/** One unit as written. The API checks every rule of a unit and names each problem. */
export interface WorkUnitInput {
  /** 1 to 40 characters: letters, digits, `-`, `_`, `.`; unique in the set. */
  key: string;
  /** 1 to 4,000 characters. */
  task: string;
  /** Up to 50 paths or globs, relative to the repository: no `..`, no absolute path, no drive letter. */
  paths?: string[];
  /** Keys of other units in the set; no cycle. */
  waits_for?: string[];
  /** One command line of 2,000 characters at most, or null. */
  check?: string | null;
  /** Exactly one unit of a set with units proves the goal. */
  proves_goal?: boolean;
}

export interface CreateUnitSetInput {
  repository_key: string;
  /** Default `manual`. */
  source?: WorkUnitSetSource;
  set: { title: string; outcome: string; units: WorkUnitInput[] };
}

export interface WorkUnit {
  id: string;
  set_id: string;
  key: string;
  task: WorkFlaggedText;
  paths: string[];
  waits_for: string[];
  check: string | null;
  check_sha256: string | null;
  proves_goal: boolean;
  parent_unit_id: string | null;
  state: WorkUnitState;
  signed: boolean;
  /** True while a unit it waits for is not completed. */
  blocked: boolean;
  holder_identity: string | null;
  lease_live: boolean;
  renew_time: string | null;
  lease_transitions: number;
}

export interface WorkUnitAttempt {
  id: string;
  unit_id: string;
  session_id: string;
  private_principal: string;
  client: WorkClientName;
  started_at: string;
  ended_at: string | null;
  outcome: WorkAttemptOutcome | null;
  reason: WorkFlaggedText | null;
  commit: string | null;
  check_exit_code: number | null;
  check_output_sha256: string | null;
  output_tail: WorkFlaggedText | null;
  notes: WorkFlaggedText | null;
}

export interface WorkUnitSet {
  id: string;
  repository_key: string;
  title: WorkFlaggedText;
  outcome: WorkFlaggedText;
  source: WorkUnitSetSource;
  status: WorkUnitSetStatus;
  position: number;
  set_hash: string | null;
  signed_by: string | null;
  signed_at: string | null;
  created_by: string;
  created_at: string;
  units?: WorkUnit[];
}

export interface ListUnitSetsQuery {
  status?: WorkUnitSetStatus;
  repository_key?: string;
  /** 1 to 200, default 50. */
  limit?: number;
}

/** What taking the next unit answers: a unit, or why there is none. */
export type NextWorkUnitResult =
  | { status: 'unit'; unit: WorkUnit; attempt: WorkUnitAttempt; earlier_attempts: WorkUnitAttempt[] }
  | { status: 'blocked'; blocked: number }
  | { status: 'held'; held: number; available_after?: string }
  | { status: 'waiting_for_person'; input_required: number }
  | { status: 'only_checked'; checked: number }
  | { status: 'done' }
  | { status: 'not_signed' };

export interface WorkUnitDetail {
  unit: WorkUnit;
  set: { id: string; status: WorkUnitSetStatus; set_hash: string | null };
  holder: { session_id: string; client: WorkClientName; client_session_id: string } | null;
  attempts: WorkUnitAttempt[];
}

export interface WorkUnitResult {
  unit: WorkUnit;
  attempt: WorkUnitAttempt | null;
}

export interface SplitWorkUnitResult {
  parent: WorkUnit;
  children: WorkUnit[];
}

/** The result of the check a person's CLI ran in a clean worktree at the commit. */
export interface WorkCheckResult {
  check_sha256: string;
  /** -1 to 255. */
  exit_code: number;
  output_sha256: string;
  /** The redacted last 4 KiB of the output. */
  output_tail: string;
}

export interface HandInWorkUnitInput {
  session_id: string;
  /** A commit hash in lowercase hex. */
  commit?: string;
  notes?: string;
  /** A person's own sign-in only; a unit with a check is handed in this way by the CLI, which runs the check. */
  check_result?: WorkCheckResult;
}

export interface WorkBoardResult {
  goals: {
    set_id: string;
    outcome: WorkFlaggedText;
    units_completed: number;
    units_total: number;
    units_blocked: number;
    units_waiting_for_person: number;
    sessions_working: number;
  }[];
  repositories: {
    repository_key: string;
    repository_label: string;
    work: {
      work_id: string;
      title: WorkFlaggedText;
      private_principal: string;
      client: WorkClientName | null;
      branch: string | null;
      changed_files: string[];
      open_todos: number;
      /** The same count as `open_todos`. @deprecated Use `open_todos`. */
      open_owed: number;
    }[];
    overlaps: WorkOverlap[];
  }[];
  todos: { person: number; agent: number; oldest: WorkTodoItem[] };
  /** The same summary as `todos`. @deprecated Use `todos`. */
  owed: { person: number; agent: number; oldest: WorkTodoItem[] };
}

export interface LinkWorkTranscriptInput {
  /** The drive file (`drv_*`) holding this part; the caller must be able to see it by the drive's own rule. */
  file_id: string;
  /** The part's number, 1 or more. */
  part: number;
  started_at: string;
}

export interface WorkSettings {
  share_transcripts: boolean;
  private_principal: string;
}

function passport(options?: WorkCallOptions): { headers: Record<string, string> } | undefined {
  return options?.passportToken ? { headers: { 'X-Passport-Token': options.passportToken } } : undefined;
}

const seg = encodeURIComponent;

export class WorkService {
  constructor(private readonly client: HttpClient) {}

  // ─── Sessions and the hand-off ──────────────────────────────────────

  /** One of the caller's own sessions by the client's id: its `wsn_` id, work, repository and branch. 404 `WORK_NOT_FOUND` when it is not known. */
  async getSession(client: WorkClientName, clientSessionId: string, options?: WorkCallOptions): Promise<WorkSessionDetail> {
    return this.client.get<WorkSessionDetail>(`/v1/work/sessions/${seg(client)}/${seg(clientSessionId)}`, undefined, passport(options));
  }

  /**
   * Write a session's state: it creates the session and its work on the first write, replaces the work's state and the session's tail
   * when they are given (a write with neither leaves the hand-off as it is), renews the session's claims and unit leases, and records the files really changed. The answer carries the work id, the
   * number of open to-do items and the overlaps; an overlap never refuses the write. At most 12 writes a minute per session.
   */
  async putSessionState(client: WorkClientName, clientSessionId: string, input: PutWorkSessionStateInput, options?: WorkCallOptions): Promise<PutWorkSessionStateResult> {
    return this.client.put<PutWorkSessionStateResult>(`/v1/work/sessions/${seg(client)}/${seg(clientSessionId)}/state`, input, passport(options));
  }

  /** Link a drive file as one numbered part of a session's transcript. Repeating a part changes nothing. */
  async linkTranscript(client: WorkClientName, clientSessionId: string, input: LinkWorkTranscriptInput, options?: WorkCallOptions): Promise<unknown> {
    return this.client.post<unknown>(`/v1/work/sessions/${seg(client)}/${seg(clientSessionId)}/transcripts`, input, passport(options));
  }

  /** The pick-up for a repository: open to-do items first, then the work, the tail of its last session, its transcripts, live claims and held units. */
  async resume(query: WorkResumeQuery, options?: WorkCallOptions): Promise<WorkResumeResult> {
    return this.client.get<WorkResumeResult>('/v1/work/resume', { repository_key: query.repository_key, branch: query.branch, work_id: query.work_id, record: query.record === undefined ? undefined : String(query.record) }, passport(options));
  }

  async list(query: ListWorkQuery = {}, options?: WorkCallOptions): Promise<{ work: Work[] }> {
    return this.client.get<{ work: Work[] }>(
      '/v1/work',
      { repository_key: query.repository_key, status: query.status, limit: query.limit !== undefined ? String(query.limit) : undefined },
      passport(options),
    );
  }

  async get(workId: string, options?: WorkCallOptions): Promise<Work> {
    return this.client.get<Work>(`/v1/work/${seg(workId)}`, undefined, passport(options));
  }

  /** The board: goals (signed sets not completed), live work by repository with overlaps, and what is still to do. */
  async board(options?: WorkCallOptions): Promise<WorkBoardResult> {
    return this.client.get<WorkBoardResult>('/v1/work/board', undefined, passport(options));
  }

  /** Write a new version of a work's notes; earlier versions are kept. At most 6 writes a minute per work. */
  async writeNotes(workId: string, input: WorkNotesInput, options?: WorkCallOptions): Promise<WorkNotesResult> {
    return this.client.put<WorkNotesResult>(`/v1/work/${seg(workId)}/notes`, input, passport(options));
  }

  /** Close a work. A person's alone: an agent's Passport is refused. */
  async close(workId: string, input: { reason?: string } = {}): Promise<Work> {
    return this.client.post<Work>(`/v1/work/${seg(workId)}/close`, input);
  }

  // ─── To-do items ─────────────────────────────────────────────────────

  /** The to-do list. The answer's `owed` is the same list under its old name. */
  async listTodos(query: ListTodosQuery = {}, options?: WorkCallOptions): Promise<{ todos: WorkTodoItem[]; owed: WorkTodoItem[] }> {
    return this.client.get<{ todos: WorkTodoItem[]; owed: WorkTodoItem[] }>(
      '/v1/work/todos',
      {
        state: query.state,
        work_id: query.work_id,
        repository_key: query.repository_key,
        owner_kind: query.owner_kind,
        limit: query.limit !== undefined ? String(query.limit) : undefined,
      },
      passport(options),
    );
  }

  async openTodo(input: OpenTodoItemInput, options?: WorkCallOptions): Promise<WorkTodoItem> {
    return this.client.post<WorkTodoItem>('/v1/work/todos', input, passport(options));
  }

  /** Close a to-do item with a reason. An agent can close only an item whose owner kind is `agent`; a person can close any. */
  async closeTodo(todoId: string, input: { reason: string }, options?: WorkCallOptions): Promise<WorkTodoItem> {
    return this.client.post<WorkTodoItem>(`/v1/work/todos/${seg(todoId)}/close`, input, passport(options));
  }

  /** @deprecated Use `listTodos`. */
  async listOwed(query: ListTodosQuery = {}, options?: WorkCallOptions): Promise<{ todos: WorkTodoItem[]; owed: WorkTodoItem[] }> {
    return this.listTodos(query, options);
  }

  /** @deprecated Use `openTodo`. */
  async openOwed(input: OpenTodoItemInput, options?: WorkCallOptions): Promise<WorkTodoItem> {
    return this.openTodo(input, options);
  }

  /** @deprecated Use `closeTodo`. */
  async closeOwed(owedId: string, input: { reason: string }, options?: WorkCallOptions): Promise<WorkTodoItem> {
    return this.closeTodo(owedId, input, options);
  }

  // ─── Claims ─────────────────────────────────────────────────────────

  /** Declare the areas a session is about to touch. The answer lists the overlaps with other live work and the write never refuses. */
  async declareClaims(input: { session_id: string; areas: WorkArea[] }, options?: WorkCallOptions): Promise<WorkClaimsResult> {
    return this.client.post<WorkClaimsResult>('/v1/work/claims', input, passport(options));
  }

  /** Release areas a session declared; without `areas`, every one. */
  async releaseClaims(input: { session_id: string; areas?: WorkArea[] }, options?: WorkCallOptions): Promise<WorkClaimsResult> {
    return this.client.post<WorkClaimsResult>('/v1/work/claims/release', input, passport(options));
  }

  // ─── Sets of units ──────────────────────────────────────────────────

  /** Write a draft set. The API checks every rule of the format and names each problem. No unit of a draft is handed out until a person signs it. */
  async createUnitSet(input: CreateUnitSetInput, options?: WorkCallOptions): Promise<WorkUnitSet> {
    return this.client.post<WorkUnitSet>('/v1/work/unit-sets', input, passport(options));
  }

  async listUnitSets(query: ListUnitSetsQuery = {}, options?: WorkCallOptions): Promise<{ sets: WorkUnitSet[] }> {
    return this.client.get<{ sets: WorkUnitSet[] }>(
      '/v1/work/unit-sets',
      { status: query.status, repository_key: query.repository_key, limit: query.limit !== undefined ? String(query.limit) : undefined },
      passport(options),
    );
  }

  async getUnitSet(setId: string, options?: WorkCallOptions): Promise<WorkUnitSet> {
    return this.client.get<WorkUnitSet>(`/v1/work/unit-sets/${seg(setId)}`, undefined, passport(options));
  }

  /** Sign a draft set with the hash the person saw. A person's alone. */
  async signUnitSet(setId: string, input: { set_hash: string }): Promise<WorkUnitSet> {
    return this.client.post<WorkUnitSet>(`/v1/work/unit-sets/${seg(setId)}/sign`, input);
  }

  /** Cancel a set. A person's alone. */
  async cancelUnitSet(setId: string, input: { reason?: string } = {}): Promise<WorkUnitSet> {
    return this.client.post<WorkUnitSet>(`/v1/work/unit-sets/${seg(setId)}/cancel`, input);
  }

  /** Put the account's sets that are not completed in the order they are handed out. A person's alone. */
  async orderUnitSets(input: { ids: string[] }): Promise<{ sets: WorkUnitSet[] }> {
    return this.client.put<{ sets: WorkUnitSet[] }>('/v1/work/unit-sets/order', input);
  }

  /**
   * Take the next unit of a signed set under an exclusive lease, or learn why there is none. A session that holds a unit of the set gets
   * it back. without_check: only a unit with no check.
   */
  async nextUnit(setId: string, input: { session_id: string; without_check?: boolean }, options?: WorkCallOptions): Promise<NextWorkUnitResult> {
    return this.client.post<NextWorkUnitResult>(`/v1/work/unit-sets/${seg(setId)}/next`, input, passport(options));
  }

  // ─── Units ──────────────────────────────────────────────────────────

  async getUnit(unitId: string, options?: WorkCallOptions): Promise<WorkUnitDetail> {
    return this.client.get<WorkUnitDetail>(`/v1/work/units/${seg(unitId)}`, undefined, passport(options));
  }

  /**
   * End the holding of a unit with a reason and open it again. Only the holding session. kind `failed` (tried and failed): the unit rests
   * before it is handed out again and its fifth failure goes to a person; `returned` (the default): open again at once.
   */
  async releaseUnit(unitId: string, input: { session_id: string; reason: string; kind?: 'returned' | 'failed' }, options?: WorkCallOptions): Promise<WorkUnitResult> {
    return this.client.post<WorkUnitResult>(`/v1/work/units/${seg(unitId)}/release`, input, passport(options));
  }

  /** Replace the held unit with two to four children. Only the holding session. A child with a check other than the parent's waits for a person to sign it. */
  async splitUnit(unitId: string, input: { session_id: string; children: WorkUnitInput[] }, options?: WorkCallOptions): Promise<SplitWorkUnitResult> {
    return this.client.post<SplitWorkUnitResult>(`/v1/work/units/${seg(unitId)}/split`, input, passport(options));
  }

  /**
   * Hand a unit in. Without a `check_result` the unit must have no check: it waits for a person to accept it. With one (a person's own
   * sign-in only) the check ran on that person's machine: exit code 0 completes the unit, anything else leaves it held.
   */
  async handInUnit(unitId: string, input: HandInWorkUnitInput, options?: WorkCallOptions): Promise<WorkUnitResult> {
    return this.client.post<WorkUnitResult>(`/v1/work/units/${seg(unitId)}/hand-in`, input, passport(options));
  }

  /** Accept a unit that was handed in. A person's alone. */
  async acceptUnit(unitId: string, input: { notes?: string } = {}): Promise<WorkUnitResult> {
    return this.client.post<WorkUnitResult>(`/v1/work/units/${seg(unitId)}/accept`, input);
  }

  /** Send a handed-in unit back with a reason; it opens again. A person's alone. */
  async sendBackUnit(unitId: string, input: { reason: string }): Promise<WorkUnitResult> {
    return this.client.post<WorkUnitResult>(`/v1/work/units/${seg(unitId)}/send-back`, input);
  }

  /** Give a held unit to another session, with a reason. A person's alone. */
  async takeOverUnit(unitId: string, input: { session_id: string; reason: string }): Promise<WorkUnitResult> {
    return this.client.post<WorkUnitResult>(`/v1/work/units/${seg(unitId)}/take-over`, input);
  }

  /** Sign a unit that is not signed (a split child with a check of its own). `check_sha256` is the hash the person saw. A person's alone. */
  async signUnit(unitId: string, input: { check_sha256?: string } = {}): Promise<{ unit: WorkUnit }> {
    return this.client.post<{ unit: WorkUnit }>(`/v1/work/units/${seg(unitId)}/sign`, input);
  }

  // ─── Settings ───────────────────────────────────────────────────────

  /** The caller's own settings. A person's alone. */
  async getSettings(): Promise<WorkSettings> {
    return this.client.get<WorkSettings>('/v1/work/settings');
  }

  /** Let the account's other members read and search this person's transcripts (`share_transcripts`, default false). A person's own principal only. */
  async putSettings(input: { share_transcripts: boolean }): Promise<WorkSettings> {
    return this.client.put<WorkSettings>('/v1/work/settings', input);
  }
}
