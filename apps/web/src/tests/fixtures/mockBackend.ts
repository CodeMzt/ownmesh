// Synthetic in-memory control-plane backend for Vitest integration tests. Implements the
// subset of docs/design/02 §4.2, §7.2, §7.3 used by the console, with real-ish semantics:
// Fresh enforcement, step-up outcomes, device state machine, 404 neutrality, and CSRF.
// Fixtures are synthetic only (example.test, 100.64.0.x, demo device names).

export interface MockCall {
  method: string;
  path: string;
  query: URLSearchParams;
  headers: Record<string, string>;
  body: any;
}

export interface MockOptions {
  authenticated?: boolean;
  fresh?: boolean;
  totpRequired?: boolean;
  password?: string;
  totpCode?: string;
  activity?: unknown[];
  trafficHasGap?: boolean;
  rejectTrafficFilters?: boolean;
  removeTargetsRow?: boolean;
}

const PASSWORD = 'correct-password';
const TOTP = '654321';
const CSRF = 'csrf-test-token';
const NOW_ISO = '2026-02-01T10:00:00Z';

function makeDevice(id: string, name: string, kind: string, status: string, extra: Record<string, unknown> = {}) {
  return {
    id,
    name,
    kind,
    platform: kind === 'proxy_only' ? 'other' : 'linux',
    status,
    presentation: { title: extra.title ?? name, model: 'Fixture', order: 1 },
    online: false,
    addresses: [],
    last_seen: '2026-02-01T09:59:00Z',
    egress: null,
    egress_usage: null,
    manageable: true,
    source_eligible: false,
    target_eligible: false,
    can_change_egress: false,
    created_at: '2026-01-20T08:00:00Z',
    ...extra,
  };
}

function makeDefaultDevices(): Array<Record<string, any>> {
  return [
    makeDevice('dev-laptop', 'studio-laptop', 'client', 'active', {
      title: 'Studio laptop',
      online: true,
      addresses: { ipv4: '100.64.0.11' },
      source_eligible: true,
      target_eligible: false,
      egress_pref: 'hy2',
      can_change_egress: true,
      access: { remote: 'view', files: 'read', clipboard: false },
    }),
    makeDevice('dev-server', 'media-server', 'target', 'active', {
      title: 'Media server',
      online: true,
      platform: 'windows',
      addresses: ['100.64.0.12'],
      source_eligible: true,
      target_eligible: true,
      can_change_egress: true,
      ssh_fingerprint: 'SHA256:cb1c0a5d5f1e3a7b9d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b',
      target_identity: {
        transport: 'linux-ssh',
        ssh_host_fingerprint: 'SHA256:cb1c0a5d5f1e3a7b9d2c4e6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b',
        addresses: ['100.64.0.12'],
        certificate: { revision: 3, certificate_id: 'c0ffee'.repeat(5) + 'c0ffee' },
      },
    }),
    makeDevice('dev-proxy', 'travel-router', 'proxy_only', 'active', {
      title: 'Travel proxy',
      online: true,
      source_eligible: false,
      target_eligible: false,
    }),
    makeDevice('dev-tablet', 'old-tablet', 'client', 'pending', {
      title: 'Old tablet',
      platform: 'android',
      source_eligible: false,
      target_eligible: false,
    }),
    makeDevice('dev-disabled', 'disabled-pc', 'client', 'disabled', {
      title: 'Disabled PC',
      platform: 'windows',
    }),
    makeDevice('dev-revoked', 'retired-nas', 'target', 'revoked', {
      title: 'Retired NAS',
    }),
  ];
}

export function createMockBackend(options: MockOptions = {}) {
  const password = options.password ?? PASSWORD;
  const totpCode = options.totpCode ?? TOTP;
  const state = {
    authenticated: options.authenticated ?? false,
    fresh: options.fresh ?? false,
    totpRequired: options.totpRequired ?? false,
    https: true,
    csrf: CSRF,
    sessionId: 'sess-current',
    devices: makeDefaultDevices(),
    rules: [
      { source: 'studio-laptop', target: 'media-server', source_id: 'dev-laptop', target_id: 'dev-server', remote: 'view', files: 'read', clipboard: false },
    ] as Array<Record<string, any>>,
    policyRevision: 7,
    resetNeededDeviceIds: ['dev-disabled'] as string[],
    sessions: [
      { id: 'sess-current', address: '100.64.0.11', device: 'studio-laptop', device_id: 'dev-laptop', kind: 'client', created_at: '2026-02-01T08:00:00Z', last_used_at: '2026-02-01T09:59:00Z', fresh: options.fresh ?? false, fresh_until: null as string | null, current: true },
      { id: 'sess-other', address: '100.64.0.12', device: 'media-server', device_id: 'dev-server', kind: 'target', created_at: '2026-01-31T08:00:00Z', last_used_at: '2026-02-01T09:30:00Z', fresh: false, fresh_until: null, current: false },
    ],
    trusted: [
      { id: 'key-1', device: 'studio-laptop', device_id: 'dev-laptop', kind: 'client', label: 'Work laptop', created_at: '2026-01-10T08:00:00Z', last_used_at: '2026-01-30T08:00:00Z' },
    ],
    activity: (options.activity ?? [
      { id: 'ev-1', at: '2026-02-01T09:40:00Z', action: 'rename', device_name: 'studio-laptop', actor: 'owner' },
      { id: 'ev-2', at: '2026-02-01T09:20:00Z', action: 'enroll', device_name: 'media-server', actor: 'owner' },
    ]) as unknown[],
    failNextStepUp: null as null | 'step_up_failed' | 'rate_limited',
    rejectTrafficFilters: options.rejectTrafficFilters ?? false,
    quarantined: false,
    portalBundleId: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
    tamperPortalBundle: false,
    calls: [] as MockCall[],
    enrolledSequence: 0,
  };

  const jsonHeaders = { 'content-type': 'application/json' };
  const json = (status: number, body: unknown, extra: Record<string, string> = {}) =>
    new Response(body === null ? null : JSON.stringify(body), { status, headers: { ...jsonHeaders, ...extra } });
  const problem = (status: number, code: string, extra: Record<string, unknown> = {}, headers: Record<string, string> = {}) =>
    new Response(
      JSON.stringify({
        type: `urn:ownmesh:problem:${code}`,
        title: code,
        status,
        detail: `SECRET SERVER DETAIL for ${code} that must never reach users`,
        instance: '/api/v1/test',
        code,
        request_id: 'req_test_1',
        retryable: status >= 500 || status === 429 || code === 'fresh_login_required',
        ...extra,
      }),
      { status, headers: { 'content-type': 'application/problem+json', ...headers } },
    );

  const sessionPayload = () =>
    state.authenticated
      ? {
          authenticated: true,
          csrf: state.csrf,
          device: { id: 'dev-laptop', name: 'studio-laptop', kind: 'client' },
          totp_required: state.totpRequired,
          https: state.https,
          fresh: state.fresh,
          fresh_until: state.fresh ? '2026-02-01T10:05:00Z' : null,
          session: { id: state.sessionId, expires_at: '2026-02-01T18:00:00Z' },
        }
      : { authenticated: false, totp_required: state.totpRequired, https: state.https, fresh: false, fresh_until: null, session: null };

  const requireFresh = (): Response | null => {
    if (!state.authenticated) return problem(401, 'session_invalid');
    if (!state.fresh) return problem(403, 'fresh_login_required');
    return null;
  };

  const overviewPayload = () => ({
    collected_at: NOW_ISO,
    services: [
      { id: 'headscale', status: 'ok' },
      { id: 'egress', status: 'active' },
      { id: 'traffic_collector', status: 'ok' },
      { id: 'database', status: 'ok' },
    ],
    egress: { phase: 'active', registered_at: '2026-01-15T10:00:00Z', metrics_url: 'https://100.64.0.3:9100/metrics', selected_pin: 'pin-test' },
    traffic: { available: true, source: 'hy2', range: 'live', upload_bytes: 2048, download_bytes: 8192, stale: false, at: NOW_ISO },
    inventory: { revision: 4, stale: false, counts: { pending: 1, active: 3, disabled: 1, revoked: 1 } },
    activity: state.activity,
  });

  const trafficHistoryPayload = (range: string, source: string | null, device: string | null) => {
    const points: Array<Record<string, unknown> | null> = [];
    const base = Date.parse('2026-02-01T09:55:00Z');
    for (let i = 0; i < 10; i++) {
      if (i === 4 && (options.trafficHasGap ?? true)) {
        points.push(null);
        continue;
      }
      points.push({
        at: new Date(base + i * 30000).toISOString(),
        upload_bps: i === 9 ? null : 1200 + i * 150,
        download_bps: i === 9 ? null : 8400 + i * 700,
      });
    }
    // Last point has both nulls → gap as well.
    return {
      range,
      source: source ?? 'all',
      device: device ?? null,
      generated_at: NOW_ISO,
      stale: false,
      interval: '30s',
      total: { upload_bytes: 2048, download_bytes: 8192 },
      devices: [
        { device: 'studio-laptop', upload_bytes: 1024, download_bytes: 4096 },
        { device: 'media-server', upload_bytes: 1024, download_bytes: 4096 },
      ],
      points,
    };
  };

  const bundleFor = (device: Record<string, any>, purpose: 'enroll' | 'reauth') => {
    state.enrolledSequence += 1;
    const bootstrapId = (state.enrolledSequence.toString(16).padStart(2, '0') + 'ab').repeat(16).slice(0, 32);
    const token = 'T'.repeat(40) + String(state.enrolledSequence);
    const bundle: Record<string, unknown> = {
      v: 1,
      purpose,
      bootstrap_id: bootstrapId,
      instance_id: 'inst_example',
      origin: 'https://admin.example.test',
      portal_origin: 'https://mesh.example.test',
      internal_origin: 'https://internal.example.test',
      subscription_url: `https://mesh.example.test/sub/${token}`,
      token,
      device: { id: device.id, name: device.name, kind: device.kind },
      authority_keys: [
        { kid: 'ta_k0', purpose: 'target-authority', public_key: 'XJxt8mHJy4QEdXdqrvzZRLQFMo-rKPmzqV70BJDT3oQ', not_before: '2025-01-01T00:00:00Z', not_after: '2027-01-01T00:00:00Z', status: 'active' },
      ],
      host_policy_keys: [],
      password_ticket_keys: [],
      issued_at: NOW_ISO,
      expires: '2026-02-01T10:15:00Z',
      signature: 'c2lnbmF0dXJl',
    };
    if (device.kind !== 'proxy_only') bundle.headscale_url = 'https://hs.example.test';
    if (purpose === 'enroll' && device.kind !== 'proxy_only') bundle.membership_key = 'hskey-auth-example-test-only-0001';
    return { bundle, locator: `ownmesh://join/v1?s=${encodeURIComponent('https://mesh.example.test').replace(/%2F/g, '%2F')}&b=${bootstrapId}&f=${'0'.repeat(64)}` };
  };

  async function fetchImpl(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(rawUrl, 'http://localhost');
    const method = (init?.method ?? 'GET').toUpperCase();
    const headers: Record<string, string> = {};
    if (init?.headers) {
      const h = init.headers as Record<string, string>;
      for (const [k, v] of Object.entries(h)) headers[k.toLowerCase()] = String(v);
    }
    let body: any;
    if (typeof init?.body === 'string') {
      try {
        body = JSON.parse(init.body);
      } catch {
        body = init.body;
      }
    }
    state.calls.push({ method, path: url.pathname, query: url.searchParams, headers, body });
    const p = url.pathname;

    // ---- session ----
    if (p === '/api/v1/session' && method === 'GET') return json(200, sessionPayload());
    if (p === '/api/v1/session' && method === 'POST') {
      const codeOk = !state.totpRequired || body?.code === totpCode;
      if (body?.password !== password) return problem(401, 'invalid_credentials');
      if (!codeOk) return problem(401, 'invalid_code');
      state.authenticated = true;
      state.fresh = true;
      const s = sessionPayload();
      return json(200, { ...s, expires_at: '2026-02-01T18:00:00Z' });
    }
    if (p === '/api/v1/session' && method === 'DELETE') {
      state.authenticated = false;
      state.fresh = false;
      return json(204, null);
    }
    if (p === '/api/v1/session/step-up' && method === 'POST') {
      if (!state.authenticated) return problem(401, 'session_invalid');
      if (state.failNextStepUp === 'rate_limited') {
        state.failNextStepUp = null;
        return problem(429, 'rate_limited', { retry_after_s: 2 }, { 'retry-after': '2' });
      }
      if (state.failNextStepUp === 'step_up_failed') {
        state.failNextStepUp = null;
        return problem(403, 'step_up_failed');
      }
      const codeOk = !state.totpRequired || body?.code === totpCode;
      if (body?.password !== password || !codeOk) return problem(403, 'step_up_failed');
      state.fresh = true;
      return json(200, { fresh: true, fresh_until: '2026-02-01T10:05:00Z' });
    }
    // ---- public ----
    if (p === '/api/v1/restore/status') return json(200, { quarantined: state.quarantined });
    if (p === '/api/v1/well-known/mesh') {
      return json(200, {
        instance_id: 'inst_example',
        api_base: '/api/v1',
        contract_version: '1.0.0',
        min_client_version: '1.0.0',
        origin: 'https://admin.example.test',
        portal_origin: 'https://mesh.example.test',
        internal_origin: 'https://internal.example.test',
        headscale_url: 'https://hs.example.test',
        updated_at: NOW_ISO,
        authority_keys: [
          { kid: 'ta_k0', purpose: 'target-authority', status: 'active', not_before: '2025-01-01T00:00:00Z', not_after: '2027-01-01T00:00:00Z' },
        ],
      });
    }
    if (p.startsWith('/api/v1/bootstrap/') && method === 'GET') {
      const id = p.split('/').pop();
      if (id !== state.portalBundleId) return problem(404, 'not_found');
      const payload = bundleFor(state.devices[0], 'enroll');
      // Deterministic portal bundle bytes so repeated lookups return the identical fingerprint.
      const token = 'P'.repeat(43);
      const bundle = {
        ...payload.bundle,
        bootstrap_id: id,
        token,
        subscription_url: `https://mesh.example.test/sub/${token}`,
      } as Record<string, unknown>;
      if (state.tamperPortalBundle) bundle.signature = 'dGFtcGVyZWQ';
      return json(200, bundle);
    }

    // Everything below needs a valid session.
    if (!state.authenticated) return problem(401, 'session_invalid');

    if (p === '/api/v1/overview' && method === 'GET') return json(200, overviewPayload());
    if (p === '/api/v1/devices' && method === 'GET') {
      return json(200, {
        devices: state.devices,
        activity: state.activity,
        inventory: { revision: 4, stale: false },
      });
    }
    if (p === '/api/v1/devices' && method === 'POST') {
      const fresh = requireFresh();
      if (fresh) return fresh;
      if (state.devices.some((d) => d.name === body?.name)) return problem(409, 'name_taken');
      const id = `dev-new-${state.enrolledSequence + 1}`;
      const device = makeDevice(id, body.name, body.kind, 'pending', {
        platform: body.platform,
        title: body.display?.title ?? body.name,
        created_at: NOW_ISO,
      });
      state.devices.push(device);
      return json(201, device);
    }
    const deviceActionMatch = /^\/api\/v1\/devices\/([^/]+)\/actions$/.exec(p);
    if (deviceActionMatch && method === 'POST') {
      const target = decodeURIComponent(deviceActionMatch[1]);
      const device = state.devices.find((d) => d.id === target || d.name === target);
      if (!device) return problem(404, 'not_found');
      const action = body?.action as string;
      const freshNeeded = !['rename', 'set-egress', 'recheck'].includes(action);
      if (freshNeeded) {
        const fresh = requireFresh();
        if (fresh) return fresh;
      }
      const respond = (extra: Record<string, unknown> = {}) => json(200, { ok: true, device, ...extra });
      switch (action) {
        case 'enroll': {
          if (device.status !== 'pending') return problem(409, 'device_state_invalid');
          return respond(bundleFor(device, 'enroll'));
        }
        case 'disable':
          if (device.status !== 'active') return problem(409, 'device_state_invalid');
          device.status = 'disabled';
          device.online = false;
          device.source_eligible = false;
          device.target_eligible = false;
          return respond();
        case 'enable':
          if (device.status !== 'disabled') return problem(409, 'device_state_invalid');
          if (state.resetNeededDeviceIds.includes(device.id)) {
            return problem(409, 'device_state_invalid', { recovery: 'reset-enrollment' });
          }
          device.status = 'active';
          device.online = true;
          device.source_eligible = device.kind === 'client' || device.kind === 'target';
          device.target_eligible = device.kind === 'target' && Boolean(device.target_identity);
          return respond();
        case 'reset-enrollment':
          if (device.status !== 'disabled' || device.kind === 'proxy_only') return problem(409, 'device_state_invalid');
          device.status = 'pending';
          device.online = false;
          device.addresses = [];
          device.source_eligible = false;
          device.target_eligible = false;
          state.rules = state.rules.filter((r) => r.source !== device.name && r.target !== device.name);
          return respond();
        case 'rotate-token':
          if (device.status !== 'active' && device.status !== 'disabled') return problem(409, 'device_state_invalid');
          return respond(bundleFor(device, 'reauth'));
        case 'rotate-credential':
          if (device.status !== 'active') return problem(409, 'device_state_invalid');
          return respond({ credential_epoch: 2, subscription_rev: 9 });
        case 'revoke':
          if (device.status === 'revoked') return problem(409, 'device_state_invalid');
          if (body?.confirmation !== device.name) return problem(422, 'validation_failed', { errors: [{ pointer: '/confirmation', code: 'mismatch', detail: 'bad' }] });
          device.status = 'revoked';
          device.online = false;
          device.source_eligible = false;
          device.target_eligible = false;
          return respond({ cleanup_pending: true });
        case 'rename':
          if (device.status === 'revoked') return problem(409, 'device_state_invalid');
          device.presentation = { ...device.presentation, title: body?.display_title };
          return respond();
        case 'set-egress':
          if (device.status !== 'active') return problem(409, 'device_state_invalid');
          device.egress_pref = body?.egress_pref;
          return respond();
        case 'enroll-target':
        case 'rotate-host-key': {
          if (device.status !== 'active') return problem(409, 'device_state_invalid');
          const fp = String(body?.ssh_host_fingerprint ?? '');
          if (!/^SHA256:[A-Za-z0-9+/]{43}=?$/.test(fp)) return problem(422, 'validation_failed');
          const prevRev = Number(device.target_identity?.certificate?.revision ?? 0);
          device.ssh_fingerprint = fp;
          device.target_identity = {
            transport: body?.transport ?? 'exchange',
            ssh_host_fingerprint: fp,
            addresses: device.addresses ?? ['100.64.0.99'],
            certificate: { revision: prevRev + 1, certificate_id: 'ab'.repeat(16) },
          };
          device.target_eligible = true;
          return respond();
        }
        default:
          return problem(403, 'action_not_allowed');
      }
    }
    if (p === '/api/v1/access' && method === 'GET') {
      return json(200, {
        sources: state.devices.filter((d) => d.source_eligible).map((d) => ({ id: d.id, name: d.name, title: d.presentation?.title, kind: d.kind })),
        targets: state.devices.filter((d) => d.target_eligible).map((d) => ({ id: d.id, name: d.name, title: d.presentation?.title, kind: d.kind })),
        rules: state.rules,
        policy_revision: state.policyRevision,
      });
    }
    const accessMatch = /^\/api\/v1\/access\/rules\/([^/]+)\/([^/]+)$/.exec(p);
    if (accessMatch && (method === 'PUT' || method === 'DELETE')) {
      const fresh = requireFresh();
      if (fresh) return fresh;
      const source = decodeURIComponent(accessMatch[1]);
      const target = decodeURIComponent(accessMatch[2]);
      if (method === 'DELETE') {
        state.rules = state.rules.filter((r) => !(r.source === source && r.target === target));
        state.policyRevision += 1;
        return json(204, null);
      }
      const remote = body?.remote;
      const files = body?.files;
      if (!['deny', 'view', 'control'].includes(remote) || !['deny', 'read', 'write'].includes(files)) return problem(422, 'validation_failed');
      if (remote !== 'control' && body?.clipboard === true) return problem(422, 'validation_failed');
      const src = state.devices.find((d) => d.name === source);
      const tgt = state.devices.find((d) => d.name === target);
      const rule = {
        source,
        target,
        source_id: src?.id,
        target_id: tgt?.id,
        remote,
        files,
        clipboard: remote === 'control' ? body?.clipboard === true : false,
      };
      state.rules = [...state.rules.filter((r) => !(r.source === source && r.target === target)), rule];
      state.policyRevision += 1;
      return json(200, { rule, policy_revision: state.policyRevision, inventory_revision: 5 });
    }
    if (p === '/api/v1/traffic' && method === 'GET') {
      const range = url.searchParams.get('range') ?? '5m';
      const source = url.searchParams.get('source');
      const device = url.searchParams.get('device');
      if (range === 'live') {
        return json(200, {
          range: 'live',
          generated_at: NOW_ISO,
          stale: false,
          current: { upload_bps: 2400, download_bps: 16800, at: NOW_ISO },
        });
      }
      if (state.rejectTrafficFilters && (source || device)) return problem(400, 'invalid_request');
      return json(200, trafficHistoryPayload(range, source, device));
    }
    if (p === '/api/v1/traffic/stream') {
      // Minimal SSE stream: one live snapshot, then stays open until aborted.
      const encoder = new TextEncoder();
      const stream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            encoder.encode(
              `event: traffic\nid: 1\ndata: ${JSON.stringify({ current: { upload_bps: 2400, download_bps: 16800, at: NOW_ISO }, stale: false })}\n\n`,
            ),
          );
        },
      });
      return new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } });
    }
    if (p === '/api/v1/sessions' && method === 'GET') {
      return json(200, { sessions: state.sessions, totp_enabled: state.totpRequired, https: state.https });
    }
    const sessMatch = /^\/api\/v1\/sessions\/([^/]+)$/.exec(p);
    if (sessMatch && method === 'DELETE') {
      const id = decodeURIComponent(sessMatch[1]);
      state.sessions = state.sessions.filter((s) => s.id !== id);
      return json(204, null);
    }
    if (p === '/api/v1/trusted-devices' && method === 'GET') {
      return json(200, { keys: state.trusted, limit: 8 });
    }
    const trustedMatch = /^\/api\/v1\/trusted-devices\/([^/]+)$/.exec(p);
    if (trustedMatch && method === 'DELETE') {
      const fresh = requireFresh();
      if (fresh) return fresh;
      const id = decodeURIComponent(trustedMatch[1]);
      state.trusted = state.trusted.filter((k) => k.id !== id);
      return json(204, null);
    }
    if (p === '/api/v1/pairing/challenge' && method === 'POST') {
      if (body?.purpose === 'register') {
        const fresh = requireFresh();
        if (fresh) return fresh;
      }
      return json(200, { nonce: 'n'.repeat(32), message: `OwnMesh v1\nhttps://admin.example.test\n${body?.purpose}\ndev-laptop\n${'n'.repeat(32)}`, expires_at: '2026-02-01T10:01:30Z' });
    }
    return problem(404, 'not_found');
  }

  return { state, fetchImpl, CSRF, PASSWORD, TOTP };
}

export type MockBackend = ReturnType<typeof createMockBackend>;
