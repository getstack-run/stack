import { describe, expect, it } from 'vitest';
import { crc32 } from 'node:zlib';
import {
  EventStreamDecoder,
  EventStreamFormatError,
  bedrockChunkEvent,
  encodeBedrockChunk,
  encodeEventStreamMessage,
} from './aws-event-stream.js';

describe('the AWS event stream framing', () => {
  it('encodes the published empty message byte for byte', () => {
    // aws-c-event-stream's test vector "empty_message": no headers, no payload.
    expect(Buffer.from(encodeEventStreamMessage({}, new Uint8Array())).toString('hex')).toBe('000000100000000005c248eb7d98c8ff');
  });

  it('decodes what it encodes, a byte at a time, and forwards each message as it came', () => {
    const one = encodeBedrockChunk({ type: 'message_start', message: { usage: { input_tokens: 5 } } });
    const two = encodeEventStreamMessage({ ':message-type': 'exception', ':exception-type': 'throttlingException' }, Buffer.from('{"message":"slow down"}'));
    const all = Buffer.concat([one, two]);
    const decoder = new EventStreamDecoder();
    const out = [];
    for (const byte of all) out.push(...decoder.push(Uint8Array.of(byte)));
    expect(out).toHaveLength(2);
    expect(Buffer.from(out[0]!.raw).equals(Buffer.from(one))).toBe(true);
    expect(bedrockChunkEvent(out[0]!)).toEqual({ type: 'message_start', message: { usage: { input_tokens: 5 } } });
    expect(out[1]!.headers).toEqual({ ':message-type': 'exception', ':exception-type': 'throttlingException' });
    expect(bedrockChunkEvent(out[1]!)).toBeNull();
    expect(decoder.rest().byteLength).toBe(0);
  });

  it('keeps what a cut stream left inside a message', () => {
    const decoder = new EventStreamDecoder();
    const one = encodeBedrockChunk({ type: 'ping' });
    expect(decoder.push(one.subarray(0, one.byteLength - 3))).toEqual([]);
    expect(decoder.rest().byteLength).toBe(one.byteLength - 3);
  });

  it('refuses a message whose prelude or whole fails its CRC', () => {
    const good = Buffer.from(encodeBedrockChunk({ type: 'ping' }));
    const prelude = Buffer.from(good);
    prelude[3] = prelude[3]! ^ 1;
    expect(() => new EventStreamDecoder().push(prelude)).toThrow(EventStreamFormatError);
    const body = Buffer.from(good);
    body[body.byteLength - 6] = body[body.byteLength - 6]! ^ 1;
    expect(() => new EventStreamDecoder().push(body)).toThrow(EventStreamFormatError);
  });

  it('refuses a length no Bedrock message has before buffering it', () => {
    const huge = Buffer.from('7fffffff00000000', 'hex');
    const prelude = Buffer.concat([huge, Buffer.alloc(4)]);
    prelude.writeUInt32BE(crc32(huge), 8);
    expect(() => new EventStreamDecoder().push(prelude)).toThrow(/out of bounds/);
  });

  it('reads no model event from a chunk that is not one', () => {
    const notJson = encodeEventStreamMessage({ ':message-type': 'event', ':event-type': 'chunk' }, Buffer.from('nope'));
    expect(bedrockChunkEvent(new EventStreamDecoder().push(notJson)[0]!)).toBeNull();
    const list = encodeEventStreamMessage({ ':message-type': 'event', ':event-type': 'chunk' }, Buffer.from(JSON.stringify({ bytes: Buffer.from('[1]').toString('base64') })));
    expect(bedrockChunkEvent(new EventStreamDecoder().push(list)[0]!)).toBeNull();
  });
});
