import { closeSync, openSync, readSync, readdirSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';

/** Reading an export file without loading it whole. */

export class ExportReadError extends Error {}

/**
 * Yields the top-level elements (objects or arrays) of a JSON array file one at a time. Only one chunk and one element
 * are in memory at once, so a 50 MB export needs a few megabytes beyond the element being parsed. The scan works on
 * bytes: the bytes of a multi-byte UTF-8 character are never a quote, a backslash or a bracket.
 */
export function* iterateJsonArray(path: string, chunkBytes = 1 << 20): Generator<unknown> {
  const fd = openSync(path, 'r');
  try {
    const buffer = Buffer.alloc(chunkBytes);
    let depth = 0;
    let inString = false;
    let escaped = false;
    let opened = false;
    let pieces: Buffer[] = [];
    let from = -1;
    for (;;) {
      const read = readSync(fd, buffer, 0, chunkBytes, null);
      if (read === 0) break;
      for (let i = 0; i < read; i++) {
        const byte = buffer[i] as number;
        if (inString) {
          if (escaped) escaped = false;
          else if (byte === 0x5c) escaped = true;
          else if (byte === 0x22) inString = false;
          continue;
        }
        if (byte === 0x22) {
          inString = true;
        } else if (byte === 0x5b || byte === 0x7b) {
          if (!opened) {
            if (byte !== 0x5b) throw new ExportReadError('The file is not a JSON array.');
            opened = true;
            depth = 1;
          } else {
            depth += 1;
            if (depth === 2) from = i;
          }
        } else if (byte === 0x5d || byte === 0x7d) {
          depth -= 1;
          if (depth === 1 && from !== -1) {
            pieces.push(Buffer.from(buffer.subarray(from, i + 1)));
            const text = Buffer.concat(pieces).toString('utf8');
            pieces = [];
            from = -1;
            try {
              yield JSON.parse(text);
            } catch (error) {
              if (error instanceof SyntaxError) throw new ExportReadError('The file holds an element that is not valid JSON.');
              throw error;
            }
          } else if (depth === 0) {
            return;
          }
        }
      }
      if (from !== -1) {
        pieces.push(Buffer.from(buffer.subarray(from, read)));
        from = 0;
      }
    }
    if (!opened) throw new ExportReadError('The file is empty or is not a JSON array.');
    throw new ExportReadError('The file ends before the array is closed.');
  } finally {
    closeSync(fd);
  }
}

/**
 * The conversation files of an export given as a path. A folder holds `conversations.json`, or the numbered
 * `conversations-000.json` files of a split export. A zip is not read: it has to be extracted first.
 */
export function resolveExportFiles(path: string): string[] {
  let stat;
  try {
    stat = statSync(path);
  } catch {
    throw new ExportReadError(`${path} does not exist.`);
  }
  if (stat.isDirectory()) {
    const names = readdirSync(path)
      .filter((name) => /^conversations(?:-\d+)?\.json$/.test(name))
      .sort();
    if (names.length === 0) throw new ExportReadError(`There is no conversations.json in ${path}.`);
    return names.map((name) => join(path, name));
  }
  if (/\.zip$/i.test(basename(path))) {
    throw new ExportReadError('A zip file is not read directly. Extract it and give the folder, or its conversations.json.');
  }
  return [path];
}

/** Every conversation object of an export path, one at a time. */
export function* iterateConversations(path: string): Generator<Record<string, unknown>> {
  for (const file of resolveExportFiles(path)) {
    for (const element of iterateJsonArray(file)) {
      if (element && typeof element === 'object' && !Array.isArray(element)) yield element as Record<string, unknown>;
    }
  }
}

export const isoFromSeconds = (value: unknown): string | null => {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  return new Date(value * 1000).toISOString();
};
