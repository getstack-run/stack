/**
 * The limits the API puts on a state write, in one place. The CLI does not import `@stack/shared` at run time, so the numbers are copied
 * here and `limits.hosted.test.ts` fails when they differ from the shared schema's. A field over its limit refuses the whole write, so
 * everything the watcher sends is cut to these first: the cut falls on a character boundary and ends in "…".
 */

export const STATE_LIMITS = {
  /** Characters of each entry of asked and reported, of each task's text, and of the step in flight. */
  textChars: 4_000,
  asked: 5,
  reported: 3,
  tasks: 200,
  taskStateChars: 40,
  changedFiles: 200,
  pathChars: 500,
  titleChars: 200,
  branchChars: 250,
  headChars: 64,
  repositoryLabelChars: 250,
  machineLabelChars: 80,
  clientSessionIdChars: 200,
  tailBytes: 32 * 1024,
  stateBytes: 64 * 1024,
} as const;

const ELLIPSIS = '…';

/** The text cut to at most `max` characters (code points, so no pair of surrogates is split), the cut marked with "…". */
export function clampText(text: string, max: number): string {
  if (text.length <= max) return text;
  const points = Array.from(text);
  if (points.length <= max) return text;
  return `${points.slice(0, Math.max(0, max - 1)).join('').trimEnd()}${ELLIPSIS}`;
}

/** The text cut to at most `max` UTF-8 bytes, on a character boundary, the cut marked with "…". */
export function clampBytes(text: string, max: number): string {
  if (Buffer.byteLength(text, 'utf8') <= max) return text;
  const room = max - Buffer.byteLength(ELLIPSIS, 'utf8');
  let out = '';
  let size = 0;
  for (const point of text) {
    const next = Buffer.byteLength(point, 'utf8');
    if (size + next > room) break;
    out += point;
    size += next;
  }
  return `${out}${ELLIPSIS}`;
}

const asRecord = (value: unknown): Record<string, unknown> => (value && typeof value === 'object' ? (value as Record<string, unknown>) : {});
const strings = (value: unknown, count: number, chars: number): string[] => (Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string').slice(0, count).map((item) => clampText(item, chars)) : []);
const orNull = (value: unknown, chars: number): string | null => (typeof value === 'string' ? clampText(value, chars) : null);

/** The `state` object of a state write, with every field within the API's limits. */
export function clampState(state: Record<string, unknown>): Record<string, unknown> {
  const git = asRecord(state['git']);
  const tasks = Array.isArray(state['tasks']) ? (state['tasks'] as unknown[]) : [];
  const L = STATE_LIMITS;
  const clamped: Record<string, unknown> = {
    ...state,
    asked: strings(Array.isArray(state['asked']) ? (state['asked'] as unknown[]).slice(-L.asked) : [], L.asked, L.textChars),
    // The newest entries are the ones that matter when there are too many.
    reported: strings(Array.isArray(state['reported']) ? (state['reported'] as unknown[]).slice(-L.reported) : [], L.reported, L.textChars),
    tasks: tasks.slice(0, L.tasks).map((task) => {
      const item = asRecord(task);
      return { text: clampText(String(item['text'] ?? ''), L.textChars), state: clampText(String(item['state'] ?? 'pending'), L.taskStateChars) };
    }),
    git: {
      ...git,
      branch: orNull(git['branch'], L.branchChars),
      head: orNull(git['head'], L.headChars),
      changed_files: strings(git['changed_files'], L.changedFiles, L.pathChars),
    },
    in_flight: orNull(state['in_flight'], L.textChars),
    title: orNull(state['title'], L.titleChars),
  };
  // Over 64 KiB as a whole: the longest texts are cut again until it fits.
  for (const chars of [2_000, 1_000, 500, 200]) {
    if (Buffer.byteLength(JSON.stringify(clamped), 'utf8') <= L.stateBytes) break;
    clamped['asked'] = strings(clamped['asked'], L.asked, chars);
    clamped['reported'] = strings(clamped['reported'], L.reported, chars);
    clamped['tasks'] = (clamped['tasks'] as Array<{ text: string; state: string }>).map((task) => ({ ...task, text: clampText(task.text, chars) }));
  }
  // Still over: the paths and the tail of the task list go first, then the oldest of what was asked and reported, so the write is never refused for its size.
  const size = (): number => Buffer.byteLength(JSON.stringify(clamped), 'utf8');
  const gitOut = clamped['git'] as { changed_files: string[] };
  gitOut.changed_files = gitOut.changed_files.map((path) => clampText(path, 260));
  while (size() > L.stateBytes && gitOut.changed_files.length > 0) gitOut.changed_files.pop();
  while (size() > L.stateBytes && (clamped['tasks'] as unknown[]).length > 0) (clamped['tasks'] as unknown[]).pop();
  while (size() > L.stateBytes && ((clamped['asked'] as unknown[]).length > 1 || (clamped['reported'] as unknown[]).length > 1)) {
    if ((clamped['asked'] as unknown[]).length >= (clamped['reported'] as unknown[]).length) (clamped['asked'] as unknown[]).shift();
    else (clamped['reported'] as unknown[]).shift();
  }
  if (size() > L.stateBytes) clamped['in_flight'] = null;
  return clamped;
}

/** A whole state write (`PUT /sessions/:client/:id/state`) with every field within the API's limits. */
export function clampStateWrite<T extends Record<string, unknown>>(body: T): T {
  const L = STATE_LIMITS;
  const out: Record<string, unknown> = { ...body };
  if (body['state'] && typeof body['state'] === 'object') out['state'] = clampState(body['state'] as Record<string, unknown>);
  if (typeof body['tail'] === 'string') out['tail'] = clampBytes(body['tail'], L.tailBytes);
  if (typeof body['repository_label'] === 'string') out['repository_label'] = clampText(body['repository_label'], L.repositoryLabelChars) || 'folder';
  if (typeof body['branch'] === 'string') out['branch'] = clampText(body['branch'], L.branchChars);
  if (typeof body['machine_label'] === 'string') out['machine_label'] = clampText(body['machine_label'], L.machineLabelChars);
  if (typeof body['resumed_from'] === 'string') out['resumed_from'] = body['resumed_from'].slice(0, L.clientSessionIdChars);
  if (Array.isArray(body['observed_paths'])) out['observed_paths'] = strings(body['observed_paths'], L.changedFiles, L.pathChars);
  return out as T;
}
