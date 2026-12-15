import { describe, expect, it } from 'vitest';
import { consumeSse, createSseParser, type SseEvent } from '@/api/sse';

describe('SSE parser (08 §4.3)', () => {
  it('keeps event names, JSON and IDs together across split CRLF terminators', () => {
    const events: SseEvent[] = [];
    const parser = createSseParser((e) => events.push(e));
    for (const ch of 'id: 12\r\nevent: traffic\r\ndata: {"a":\r\ndata: 42}\r\n\r\n') parser.push(ch);
    expect(events).toEqual([{ event: 'traffic', data: '{"a":\n42}', id: '12', retry: null }]);
  });

  it('rejects proxy HTML returned with HTTP 200 instead of accepting a live stream', async () => {
    await expect(consumeSse(new Response('<html>'), () => undefined)).rejects.toThrow('invalid SSE response');
  });

  it('parses events split across arbitrary chunks, CRLF, comments, multi-line data, id and retry', () => {
    const events: SseEvent[] = [];
    const parser = createSseParser((e) => events.push(e));
    const stream = [
      ': heartbeat\r\n\r\n',
      'retry: 3000\r\n',
      'id: 41\n',
      'event: traffic\n',
      'data: {"current":\n',
      'data: {"upload_bps":1}}\n',
      '\n',
      'data: plain\n\n',
      'event: reset\ndata: {}\n',
    ].join('');
    // Feed byte-by-byte to guarantee chunk boundaries never corrupt a message.
    for (const ch of stream) parser.push(ch);
    parser.flush();
    expect(events).toHaveLength(3);
    expect(events[0]).toEqual({
      event: 'traffic',
      data: '{"current":\n{"upload_bps":1}}',
      id: '41',
      retry: 3000,
    });
    expect(events[1]).toMatchObject({ event: 'message', data: 'plain', id: '41' });
    expect(events[2]).toMatchObject({ event: 'reset', data: '{}' });
  });

  it('ignores events with no data and tolerates a trailing event without blank line', () => {
    const events: SseEvent[] = [];
    const parser = createSseParser((e) => events.push(e));
    parser.push('event: empty\n\n');
    parser.push('event: traffic\ndata: {"a":1}');
    expect(events).toHaveLength(0);
    parser.flush();
    expect(events).toEqual([{ event: 'traffic', data: '{"a":1}', id: null, retry: null }]);
  });

  it('reads a fetch ReadableStream with multibyte UTF-8 split across chunks', async () => {
    const received: SseEvent[] = [];
    const encoder = new TextEncoder();
    const payload = encoder.encode('event: traffic\ndata: {"note":"自有组网"}\n\n');
    // Split inside the 3-byte UTF-8 sequence of "自".
    const splitAt = 27;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(payload.slice(0, splitAt));
        controller.enqueue(payload.slice(splitAt));
        controller.close();
      },
    });
    await consumeSse(new Response(stream, { headers: { 'content-type': 'text/event-stream' } }), (e) => received.push(e));
    expect(received).toHaveLength(1);
    expect(received[0].event).toBe('traffic');
    expect(JSON.parse(received[0].data).note).toBe('自有组网');
  });

  it('rejects a response without a body', async () => {
    await expect(consumeSse(new Response(null), () => undefined)).rejects.toThrow('stream has no body');
  });
});
