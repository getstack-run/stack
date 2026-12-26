// The AWS event stream framing (application/vnd.amazon.eventstream), as Bedrock's InvokeModelWithResponseStream answers.
//
// Each message is: total length (4 bytes, big-endian), headers length (4), a CRC-32 of those eight bytes (4), the headers,
// the payload, and a CRC-32 of everything before it (4). A header is its name's length (1 byte), the name, a type (1
// byte; 7 is a string), the value's length (2) and the value. Source:
// docs.aws.amazon.com/AmazonS3/latest/API/RESPONSES-eventstream.html (the same framing for every AWS event stream) and
// docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_InvokeModelWithResponseStream.html (the `chunk` event, whose
// payload is `{"bytes":"<base64 of one Anthropic stream event>"}`, and the exception events).
//
// The gateway decodes each message whole, checking both CRCs, so it can read the model's text before the message's bytes
// leave, and forwards the bytes it received unchanged. Its own notices are messages it encodes here.

import { crc32 } from 'node:zlib';

const PRELUDE_BYTES = 12;
const CRC_BYTES = 4;
/** No Bedrock message comes near this; a length above it is a corrupt or hostile stream, not one to buffer. */
export const EVENT_STREAM_MESSAGE_MAX_BYTES = 16 * 1024 * 1024;

export interface EventStreamMessage {
  /** The message as received, prelude to CRC: what is forwarded. */
  raw: Uint8Array;
  /** String headers by name; a header of any other type is left out. */
  headers: Record<string, string>;
  payload: Uint8Array;
}

/** A stream that is not a well-formed event stream: a bad CRC, a length out of bounds, or bytes left at its end. */
export class EventStreamFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EventStreamFormatError';
  }
}

function readHeaders(bytes: Uint8Array): Record<string, string> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const headers: Record<string, string> = {};
  let at = 0;
  const need = (n: number) => {
    if (at + n > bytes.byteLength) throw new EventStreamFormatError('An event stream header runs past its section');
  };
  while (at < bytes.byteLength) {
    need(1);
    const nameLength = view.getUint8(at);
    at += 1;
    need(nameLength + 1);
    const name = Buffer.from(bytes.subarray(at, at + nameLength)).toString('utf8');
    at += nameLength;
    const type = view.getUint8(at);
    at += 1;
    // The value sizes of the header types (docs: "Header value types"): bool true, bool false, byte, short, int, long,
    // byte array, string, timestamp, uuid.
    const fixed: Record<number, number> = { 0: 0, 1: 0, 2: 1, 3: 2, 4: 4, 5: 8, 8: 8, 9: 16 };
    if (type === 6 || type === 7) {
      need(2);
      const length = view.getUint16(at);
      at += 2;
      need(length);
      if (type === 7) headers[name] = Buffer.from(bytes.subarray(at, at + length)).toString('utf8');
      at += length;
    } else if (fixed[type] !== undefined) {
      need(fixed[type]!);
      at += fixed[type]!;
    } else {
      throw new EventStreamFormatError('An event stream header has an unknown type');
    }
  }
  return headers;
}

/**
 * An incremental decoder: `push` the bytes as they arrive and take the whole messages they complete; `end` says whether
 * anything was left over (a stream cut inside a message).
 */
export class EventStreamDecoder {
  private buffer: Buffer = Buffer.alloc(0);

  push(chunk: Uint8Array): EventStreamMessage[] {
    this.buffer = this.buffer.byteLength === 0 ? Buffer.from(chunk) : Buffer.concat([this.buffer, chunk]);
    const out: EventStreamMessage[] = [];
    while (this.buffer.byteLength >= PRELUDE_BYTES) {
      const total = this.buffer.readUInt32BE(0);
      const headersLength = this.buffer.readUInt32BE(4);
      if (crc32(this.buffer.subarray(0, 8)) !== this.buffer.readUInt32BE(8)) {
        throw new EventStreamFormatError('An event stream message prelude fails its CRC');
      }
      if (total < PRELUDE_BYTES + CRC_BYTES || total > EVENT_STREAM_MESSAGE_MAX_BYTES || headersLength > total - PRELUDE_BYTES - CRC_BYTES) {
        throw new EventStreamFormatError('An event stream message has a length out of bounds');
      }
      if (this.buffer.byteLength < total) break;
      const raw = this.buffer.subarray(0, total);
      if (crc32(raw.subarray(0, total - CRC_BYTES)) !== raw.readUInt32BE(total - CRC_BYTES)) {
        throw new EventStreamFormatError('An event stream message fails its CRC');
      }
      const headers = readHeaders(raw.subarray(PRELUDE_BYTES, PRELUDE_BYTES + headersLength));
      const payload = raw.subarray(PRELUDE_BYTES + headersLength, total - CRC_BYTES);
      out.push({ raw: Uint8Array.from(raw), headers, payload: Uint8Array.from(payload) });
      this.buffer = this.buffer.subarray(total);
    }
    return out;
  }

  /** The bytes left after the last whole message; empty when the stream ended on a message boundary. */
  rest(): Uint8Array {
    return Uint8Array.from(this.buffer);
  }
}

/** One message with string headers. */
export function encodeEventStreamMessage(headers: Record<string, string>, payload: Uint8Array): Uint8Array {
  const parts: Buffer[] = [];
  for (const [name, value] of Object.entries(headers)) {
    const n = Buffer.from(name, 'utf8');
    const v = Buffer.from(value, 'utf8');
    if (n.byteLength > 255 || v.byteLength > 65_535) throw new Error('An event stream header is too long');
    const head = Buffer.alloc(1 + n.byteLength + 1 + 2);
    head.writeUInt8(n.byteLength, 0);
    n.copy(head, 1);
    head.writeUInt8(7, 1 + n.byteLength);
    head.writeUInt16BE(v.byteLength, 2 + n.byteLength);
    parts.push(head, v);
  }
  const headerBytes = Buffer.concat(parts);
  const total = PRELUDE_BYTES + headerBytes.byteLength + payload.byteLength + CRC_BYTES;
  const message = Buffer.alloc(total);
  message.writeUInt32BE(total, 0);
  message.writeUInt32BE(headerBytes.byteLength, 4);
  message.writeUInt32BE(crc32(message.subarray(0, 8)), 8);
  headerBytes.copy(message, PRELUDE_BYTES);
  Buffer.from(payload).copy(message, PRELUDE_BYTES + headerBytes.byteLength);
  message.writeUInt32BE(crc32(message.subarray(0, total - CRC_BYTES)), total - CRC_BYTES);
  return Uint8Array.from(message);
}

/**
 * A Bedrock `chunk` event carrying one JSON object as its model event, the way Bedrock carries Anthropic's: what the
 * gateway sends its own notices as, so a Bedrock client reads them where it reads the model's events.
 */
export function encodeBedrockChunk(event: unknown): Uint8Array {
  const bytes = Buffer.from(JSON.stringify(event), 'utf8').toString('base64');
  return encodeEventStreamMessage(
    { ':event-type': 'chunk', ':content-type': 'application/json', ':message-type': 'event' },
    Buffer.from(JSON.stringify({ bytes }), 'utf8'),
  );
}

/** The model event a Bedrock `chunk` message carries, or null when the message is not one or cannot be read. */
export function bedrockChunkEvent(message: EventStreamMessage): Record<string, unknown> | null {
  if (message.headers[':message-type'] !== 'event' || message.headers[':event-type'] !== 'chunk') return null;
  try {
    const outer = JSON.parse(Buffer.from(message.payload).toString('utf8')) as { bytes?: unknown };
    if (typeof outer.bytes !== 'string') return null;
    const inner = JSON.parse(Buffer.from(outer.bytes, 'base64').toString('utf8')) as unknown;
    return inner && typeof inner === 'object' && !Array.isArray(inner) ? (inner as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}
