// One page of a list, for the lean list views (agents, the service catalogue, active Passports): sorted by a key then an id,
// so the order is stable whatever the store returns, from after an opaque cursor, as many as the limit. A cursor is the
// key and id of the last item of the page before, so a list that changes between two pages never repeats or skips an item
// that was already past.

/** A cursor that is not one `pageSorted` made. */
export class ListCursorError extends Error {
  constructor() {
    super('after is not a cursor from a previous page of this list');
    this.name = 'ListCursorError';
  }
}

export interface ListPageSpec<T> {
  limit?: number | undefined;
  /** The `next_cursor` of the page before. */
  after?: string | undefined;
  defaultLimit: number;
  maxLimit: number;
  /** `asc` (default) or `desc` on the key; the id breaks a tie the same way. */
  order?: 'asc' | 'desc';
  key: (item: T) => string;
  id: (item: T) => string;
}

export interface SortedPage<T> {
  items: T[];
  /** Pass as `after` for the next page; null on the last. */
  next_cursor: string | null;
}

/** The cursor of a list position: the key and id of the last item of a page. A store that pages in SQL makes the same one. */
export const encodeListCursor = (key: string, id: string): string => Buffer.from(JSON.stringify([key, id]), 'utf8').toString('base64url');

/** The key and id a cursor names; `ListCursorError` for anything `encodeListCursor` did not make. */
export function decodeListCursor(cursor: string): [string, string] {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
    if (Array.isArray(parsed) && parsed.length === 2 && typeof parsed[0] === 'string' && typeof parsed[1] === 'string') return [parsed[0], parsed[1]];
  } catch {
    // Falls through to the refusal below.
  }
  throw new ListCursorError();
}

const compare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

export function pageSorted<T>(items: readonly T[], spec: ListPageSpec<T>): SortedPage<T> {
  const limit = Math.min(Math.max(Math.trunc(spec.limit ?? spec.defaultLimit), 1), spec.maxLimit);
  const direction = spec.order === 'desc' ? -1 : 1;
  const order = (a: T, b: T): number => direction * (compare(spec.key(a), spec.key(b)) || compare(spec.id(a), spec.id(b)));
  const sorted = [...items].sort(order);
  let from = 0;
  if (spec.after !== undefined) {
    const [key, id] = decodeListCursor(spec.after);
    from = sorted.findIndex((item) => direction * (compare(spec.key(item), key) || compare(spec.id(item), id)) > 0);
    if (from === -1) from = sorted.length;
  }
  const page = sorted.slice(from, from + limit);
  const last = page[page.length - 1];
  return {
    items: page,
    next_cursor: from + limit < sorted.length && last ? encodeListCursor(spec.key(last), spec.id(last)) : null,
  };
}

/** `text` cut to `max` characters with an ellipsis, so one long value cannot dominate a page. */
export function truncateText(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}
