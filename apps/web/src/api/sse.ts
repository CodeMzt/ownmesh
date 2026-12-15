// Minimal fetch-based Server-Sent Events parser (08 §4.3: no native EventSource; custom
// reconnects send Last-Event-ID and control backoff). Parses retry:, id:, event:, data:.

export interface SseEvent {
  event: string;
  data: string;
  id: string | null;
  retry: number | null;
}

export interface SseParser {
  push(chunk: string): void;
  flush(): void;
}

export function createSseParser(onEvent: (event: SseEvent) => void): SseParser {
  let buffer = '';
  let eventName = '';
  let dataLines: string[] = [];
  let lastId: string | null = null;
  let retry: number | null = null;
  let skipLF = false;

  const dispatch = () => {
    if (dataLines.length === 0) {
      eventName = '';
      return;
    }
    onEvent({ event: eventName || 'message', data: dataLines.join('\n'), id: lastId, retry });
    eventName = '';
    dataLines = [];
  };

  const processLine = (line: string) => {
    if (line === '') {
      dispatch();
      return;
    }
    if (line.startsWith(':')) return; // comment / heartbeat
    const colon = line.indexOf(':');
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? '' : line.slice(colon + 1);
    if (value.startsWith(' ')) value = value.slice(1);
    switch (field) {
      case 'event':
        eventName = value;
        break;
      case 'data':
        dataLines.push(value);
        break;
      case 'id':
        if (!value.includes('\0')) lastId = value;
        break;
      case 'retry': {
        if (/^\d+$/.test(value)) retry = Number(value);
        break;
      }
      default:
        break;
    }
  };

  return {
    push(chunk: string) {
      if (!chunk) return;
      // A CRLF split across reads is a single line ending, never an event boundary.
      if (skipLF && chunk.startsWith('\n')) chunk = chunk.slice(1);
      skipLF = chunk.endsWith('\r');
      const normalized = buffer + chunk.replace(/\r\n?/g, '\n');
      const lines = normalized.split('\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) processLine(line);
    },
    flush() {
      if (buffer.length > 0) {
        processLine(buffer);
        buffer = '';
      }
      dispatch();
    },
  };
}

/** Reads a `text/event-stream` response body until the stream closes or `signal` aborts. */
export async function consumeSse(
  response: Response,
  onEvent: (event: SseEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  if (!response.body) throw new Error('stream has no body');
  if (response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'text/event-stream') {
    void response.body.cancel().catch(() => undefined);
    throw new Error('invalid SSE response');
  }
  const parser = createSseParser(onEvent);
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  const onAbort = () => {
    void reader.cancel().catch(() => undefined);
  };
  // Heartbeats arrive every 15 s, even before the collector has a sample.
  // Cancel a half-open reader so the store can resume polling and reconnect.
  let idleTimer: ReturnType<typeof setTimeout> | undefined;
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    while (!signal?.aborted) {
      idleTimer = setTimeout(onAbort, 35000);
      const { done, value } = await reader.read();
      clearTimeout(idleTimer);
      if (done) break;
      parser.push(decoder.decode(value, { stream: true }));
      if (signal?.aborted) break;
    }
    if (!signal?.aborted) {
      parser.push(decoder.decode());
      parser.flush();
    }
  } finally {
    clearTimeout(idleTimer);
    signal?.removeEventListener('abort', onAbort);
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
  }
}
