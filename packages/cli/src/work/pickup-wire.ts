/**
 * The names the pick-up shares with the API, in one place. The server remembers a pick-up itself when `resume` reaches it; when `resume`
 * ran from the local copy, the watcher tells the server on the next state write of the session that started in that folder.
 */

/** A session that started within this long of a pick-up (before or after it) is the one that picked it up. */
export const PICKUP_JOIN_WINDOW_MS = 10 * 60_000;

/**
 * The query that makes a pick-up read record nothing. The server remembers a pick-up of every read made as the person, so that the next new
 * session in the folder joins the work shown; the watcher's own background reads must not plant one. `resume`, run by a client, sends nothing.
 */
export const NO_RECORD_QUERY: Record<string, string> = { record: 'false' };

/** The state write's optional field naming the work a pick-up showed: `{ work_id, at }`. */
export const PICKED_UP_FIELD = 'picked_up';

/** The body field to add to a state write, or nothing. */
export const pickedUpField = (pickup: { work_id: string; at: string } | null): Record<string, { work_id: string; at: string }> =>
  pickup ? { [PICKED_UP_FIELD]: { work_id: pickup.work_id, at: pickup.at } } : {};

/** What the state write answers when it joined the session to the work the pick-up showed. */
export const JOINED_FIELD = 'joined_work_id';
export const joinedWorkId = (answer: unknown): string | null => {
  const value = (answer as Record<string, unknown> | null | undefined)?.[JOINED_FIELD];
  return typeof value === 'string' && value ? value : null;
};

/** Why a `picked_up` the state write carried was ignored, in a sentence; the write never fails for it. Null when it was used or none was sent. */
export const PICKED_UP_NOTE_FIELD = 'picked_up_note';
export const pickedUpNote = (answer: unknown): string | null => {
  const value = (answer as Record<string, unknown> | null | undefined)?.[PICKED_UP_NOTE_FIELD];
  return typeof value === 'string' && value.trim() ? value.trim() : null;
};

/** What the pick-up answers when it left out a work that was born a moment ago under the asker. */
export const SKIPPED_FIELD = 'skipped_work_id';
export const skippedWorkId = (answer: unknown): string | null => {
  const value = (answer as Record<string, unknown> | null | undefined)?.[SKIPPED_FIELD];
  return typeof value === 'string' && value ? value : null;
};

/** The server's sentence for it, when it sends one. */
export const SKIPPED_NOTE_FIELD = 'skipped_note';
export const skippedNote = (answer: unknown): string | null => {
  const value = (answer as Record<string, unknown> | null | undefined)?.[SKIPPED_NOTE_FIELD];
  return typeof value === 'string' && value.trim() ? value.trim() : null;
};
