import { closeSync, createReadStream, createWriteStream, openSync, readSync, fstatSync, writeFileSync } from 'node:fs';
import { pipeline } from 'node:stream/promises';
import { createInflateRaw } from 'node:zlib';

/**
 * A small zip reader with Node's own modules: the central directory, stored and deflate entries, and an entry streamed to
 * a file so one of hundreds of megabytes never sits in memory. A zip that needs zip64, an encrypted entry or another
 * method is refused with a plain message ("extract it first").
 */

export class ZipError extends Error {}

export interface ZipEntry {
  name: string;
  method: number;
  compressedSize: number;
  size: number;
  localOffset: number;
}

const EOCD = 0x06054b50;
const ZIP64_LOCATOR = 0x07064b50;
const CENTRAL = 0x02014b50;
const LOCAL = 0x04034b50;
const MAX32 = 0xffffffff;
const EXTRACT_FIRST = 'Extract it first and give the folder.';

function readAt(fd: number, position: number, length: number): Buffer {
  const buffer = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const read = readSync(fd, buffer, done, length - done, position + done);
    if (read === 0) throw new ZipError('The zip file ends early.');
    done += read;
  }
  return buffer;
}

export function listZip(path: string): ZipEntry[] {
  const fd = openSync(path, 'r');
  try {
    const total = fstatSync(fd).size;
    const tailLength = Math.min(total, 22 + 0xffff + 20);
    const tail = readAt(fd, total - tailLength, tailLength);
    let at = -1;
    for (let i = tail.length - 22; i >= 0; i -= 1) {
      if (tail.readUInt32LE(i) === EOCD) {
        at = i;
        break;
      }
    }
    if (at === -1) throw new ZipError('This is not a zip file (no end-of-directory record).');
    if (at >= 20 && tail.readUInt32LE(at - 20) === ZIP64_LOCATOR) throw new ZipError(`This zip uses zip64, which is not read here. ${EXTRACT_FIRST}`);
    const entries = tail.readUInt16LE(at + 10);
    const directorySize = tail.readUInt32LE(at + 12);
    const directoryOffset = tail.readUInt32LE(at + 16);
    if (entries === 0xffff || directorySize === MAX32 || directoryOffset === MAX32) throw new ZipError(`This zip uses zip64, which is not read here. ${EXTRACT_FIRST}`);
    const directory = readAt(fd, directoryOffset, directorySize);
    const out: ZipEntry[] = [];
    let position = 0;
    while (position + 46 <= directory.length && directory.readUInt32LE(position) === CENTRAL) {
      const flags = directory.readUInt16LE(position + 8);
      const method = directory.readUInt16LE(position + 10);
      const compressedSize = directory.readUInt32LE(position + 20);
      const size = directory.readUInt32LE(position + 24);
      const nameLength = directory.readUInt16LE(position + 28);
      const extraLength = directory.readUInt16LE(position + 30);
      const commentLength = directory.readUInt16LE(position + 32);
      const localOffset = directory.readUInt32LE(position + 42);
      const name = directory.toString('utf8', position + 46, position + 46 + nameLength);
      if (compressedSize === MAX32 || size === MAX32 || localOffset === MAX32) throw new ZipError(`This zip uses zip64, which is not read here. ${EXTRACT_FIRST}`);
      if (flags & 1) throw new ZipError(`${name} is encrypted. ${EXTRACT_FIRST}`);
      out.push({ name, method, compressedSize, size, localOffset });
      position += 46 + nameLength + extraLength + commentLength;
    }
    return out;
  } finally {
    closeSync(fd);
  }
}

/** Writes one entry to `destination`, inflating as it streams. */
export async function extractZipEntry(path: string, entry: ZipEntry, destination: string): Promise<void> {
  if (entry.method !== 0 && entry.method !== 8) throw new ZipError(`${entry.name} uses a compression method this reader does not know. ${EXTRACT_FIRST}`);
  const fd = openSync(path, 'r');
  let start: number;
  try {
    const header = readAt(fd, entry.localOffset, 30);
    if (header.readUInt32LE(0) !== LOCAL) throw new ZipError(`${entry.name}: the zip file is damaged.`);
    start = entry.localOffset + 30 + header.readUInt16LE(26) + header.readUInt16LE(28);
  } finally {
    closeSync(fd);
  }
  if (entry.compressedSize === 0) {
    writeFileSync(destination, '');
    return;
  }
  const source = createReadStream(path, { start, end: start + entry.compressedSize - 1 });
  const sink = createWriteStream(destination, { mode: 0o600 });
  if (entry.method === 8) await pipeline(source, createInflateRaw(), sink);
  else await pipeline(source, sink);
}
