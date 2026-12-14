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
  let hasFields = false;

  const dispatch = () => {
    if (dataLines.length === 0) {
      eventName = '';
      hasFields = false;
      return;
    }
    onEvent({ event: eventName || 'message', data: dataLines.join('\n'), id: lastId, retry });
    eventName = '';
    dataLines = [];
    hasFields = false;
  };

  const processLine = (rawLine: string) => {
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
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
        hasFields = true;
        break;
      case 'data':
        dataLines.push(value);
        hasFields = true;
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
      buffer += chunk;
      const normalized = buffer.replace(/\r\n/g, '\n').replace(/\r(?!\n)/g, '\n');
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
      void hasFields;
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
  const parser = createSseParser(onEvent);
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  const onAbort = () => {
    void reader.cancel().catch(() => undefined);
  };
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      parser.push(decoder.decode(value, { stream: true }));
      if (signal?.aborted) break;
    }
    parser.push(decoder.decode());
    parser.flush();
  } finally {
    signal?.removeEventListener('abort', onAbort);
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
  }
}
