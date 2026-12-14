import { describe, expect, it } from 'vitest';
import {
  extractAddresses,
  normalizeAccess,
  normalizeActivity,
  normalizeBundleEnvelope,
  normalizeDevice,
  normalizeDeviceAction,
  normalizeInstanceInfo,
  normalizeOverview,
  normalizeRestoreStatus,
  normalizeSession,
  normalizeSessions,
  normalizeTrafficHistory,
  normalizeTrafficLive,
  normalizeTrustedDevices,
} from '@/api/normalize';
import { parseLocator } from '@/lib/locator';

describe('session + overview normalizers', () => {
  it('drops csrf and freshness for unauthenticated sessions', () => {
    const s = normalizeSession({ authenticated: false, csrf: 'should-not-leak', totp_required: true, https: true, fresh: true, fresh_until: '2026-02-01T10:05:00Z' });
    expect(s.authenticated).toBe(false);
    expect(s.csrf).toBeNull();
    expect(s.fresh).toBe(false);
    expect(s.freshUntil).toBeNull();
    expect(s.totpRequired).toBe(true);
  });

  it('normalizes authenticated sessions including csrf and freshness', () => {
    const s = normalizeSession({
      authenticated: true,
      csrf: 'csrf-1',
      device: { id: 'd1', name: 'laptop' },
      totp_required: false,
      https: true,
      fresh: true,
      fresh_until: '2026-02-01T10:05:00Z',
      session: { id: 'sess-1', expires_at: '2026-02-01T18:00:00Z' },
    });
    expect(s).toMatchObject({ authenticated: true, csrf: 'csrf-1', fresh: true, totpRequired: false, https: true });
    expect(s.session).toEqual({ id: 'sess-1', expiresAt: '2026-02-01T18:00:00Z' });
    expect(s.freshUntil).toBe('2026-02-01T10:05:00Z');
  });

  it('treats egress pending as a normal, unavailable phase and derives counts', () => {
    const o = normalizeOverview({
      collected_at: '2026-02-01T10:00:00Z',
      services: [{ id: 'headscale', status: 'ok' }, { id: 'egress', status: 'pending' }, { id: 'database', status: 'ok' }],
      egress: { phase: 'pending' },
      traffic: { available: false, stale: true },
      inventory: { revision: 3, stale: true, counts: { pending: 1, active: 2, disabled: 0, revoked: 1 } },
      activity: [null, { action: 'rename', device: { id: 'd1', name: 'laptop' }, at: '2026-02-01T09:00:00Z' }],
    });
    expect(o.egress).toMatchObject({ phase: 'pending', available: false });
    expect(o.inventory).toEqual({ revision: 3, stale: true, counts: { pending: 1, active: 2, disabled: 0, revoked: 1 } });
    expect(o.traffic).toMatchObject({ available: false, stale: true });
    expect(o.activity).toHaveLength(1);
    expect(o.activity[0]).toMatchObject({ action: 'rename', device: 'laptop', deviceId: 'd1' });
  });

  it('degrades malformed overview payloads to safe defaults', () => {
    const o = normalizeOverview(null);
    expect(o.services).toEqual([]);
    expect(o.egress.phase).toBe('unknown');
    expect(o.traffic).toBeNull();
    expect(o.inventory.counts).toEqual({ pending: 0, active: 0, disabled: 0, revoked: 0 });
  });
});

describe('device + bundle normalizers', () => {
  it('accepts addresses as object, array, or nested objects', () => {
    expect(extractAddresses({ ipv4: '100.64.0.1', ipv6: ['fd00::1'] })).toEqual(['100.64.0.1', 'fd00::1']);
    expect(extractAddresses(['100.64.0.2', { address: '100.64.0.3' }])).toEqual(['100.64.0.2', '100.64.0.3']);
    expect(extractAddresses(null)).toEqual([]);
  });

  it('extracts target certificate revision and certificate_id from target_identity', () => {
    const d = normalizeDevice({
      id: 'dev-2',
      name: 'media-server',
      kind: 'target',
      status: 'active',
      online: true,
      addresses: ['100.64.0.12'],
      presentation: { title: 'Media server', model: 'ThinkCentre', order: 2 },
      source_eligible: true,
      target_eligible: true,
      target_identity: {
        transport: 'linux-ssh',
        ssh_host_fingerprint: 'SHA256:abc',
        certificate: { revision: 4, certificate_id: 'abcdef0123456789abcdef0123456789' },
      },
    });
    expect(d).toMatchObject({ id: 'dev-2', title: 'Media server', kind: 'target', status: 'active', online: true, sourceEligible: true, targetEligible: true });
    expect(d.addresses).toEqual(['100.64.0.12']);
    expect(d.target).toMatchObject({ transport: 'linux-ssh', sshFingerprint: 'SHA256:abc', certificateRevision: 4, certificateId: 'abcdef0123456789abcdef0123456789' });
    expect(d.sshFingerprint).toBe('SHA256:abc');
  });

  it('derives flags safely for minimal legacy payloads (enabled, no flags)', () => {
    const d = normalizeDevice({ id: 'dev-1', name: 'laptop', kind: 'client', enabled: true, addresses: [] });
    expect(d.status).toBe('active');
    expect(d.sourceEligible).toBe(true);
    expect(d.targetEligible).toBe(false);
    expect(d.online).toBe(false);
    expect(d.manageable).toBe(false);
    const disabled = normalizeDevice({ id: 'dev-0', name: 'old', kind: 'client', enabled: false });
    expect(disabled.status).toBe('disabled');
    expect(disabled.sourceEligible).toBe(false);
  });

  it('builds a locator from bundle fields and the computed bootstrap fingerprint; rejects malformed ids', () => {
    const bootstrapId = '3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e';
    const bundle = {
      v: 1,
      purpose: 'enroll',
      bootstrap_id: bootstrapId,
      portal_origin: 'https://mesh.example.test',
      origin: 'https://admin.example.test',
      device: { id: 'dev-3', name: 'new-pc', kind: 'client' },
      expires: '2026-02-01T10:15:00Z',
      signature: 'sig',
    };
    const env = normalizeBundleEnvelope({ ok: true, bundle });
    expect(env).not.toBeNull();
    expect(env!.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(env!.locator).not.toBeNull();
    const parsed = parseLocator(env!.locator!);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.bootstrapId).toBe(bootstrapId);
      expect(parsed.portalOrigin).toBe('https://mesh.example.test');
      expect(parsed.fingerprint).toBe(env!.fingerprint);
    }
    // Prefers an explicit server locator only if it is valid.
    const explicit = normalizeBundleEnvelope({ bundle, locator: env!.locator, bundle_fingerprint: env!.fingerprint });
    expect(explicit!.locator).toBe(env!.locator);
    expect(normalizeBundleEnvelope({ bundle, locator: 'ownmesh://join/v1?b=bad' })!.locator).toBe(env!.locator);

    expect(normalizeBundleEnvelope({ bundle: { ...bundle, bootstrap_id: 'NOT-HEX' } })).toBeNull();
    expect(normalizeBundleEnvelope({ ok: true, device: {} })).toBeNull();
    const action = normalizeDeviceAction({ ok: true, device: { id: 'd', name: 'n', kind: 'client', status: 'pending' } });
    expect(action).toMatchObject({ ok: true, bundle: null });
    expect(action.device?.status).toBe('pending');
  });
});

describe('access, sessions, trusted devices, instance + restore normalizers', () => {
  it('normalizes the access matrix with string or object parties and directional rules', () => {
    const m = normalizeAccess({
      sources: ['laptop', { id: 'd2', name: 'desktop', kind: 'target' }],
      targets: { d2: { id: 'd2', name: 'desktop', title: 'Desktop' } },
      rules: [{ source: 'laptop', target: 'desktop', source_id: 'd1', target_id: 'd2', remote: 'control', files: 'write', clipboard: true }, { bogus: true }],
      policy_revision: 12,
    });
    expect(m.sources.map((p) => p.name)).toEqual(['laptop', 'desktop']);
    expect(m.targets[0]).toMatchObject({ id: 'd2', name: 'desktop' });
    expect(m.rules).toHaveLength(1);
    expect(m.rules[0]).toMatchObject({ remote: 'control', files: 'write', clipboard: true });
    expect(m.policyRevision).toBe(12);
  });

  it('normalizes sessions and trusted devices', () => {
    const sessions = normalizeSessions({
      sessions: [
        { id: 's1', device: { name: 'laptop', kind: 'client' }, current: true, fresh: true, created_at: '2026-02-01T08:00:00Z' },
        { bogus: true },
      ],
      totp_enabled: true,
      https: false,
    });
    expect(sessions.sessions).toHaveLength(1);
    expect(sessions.sessions[0]).toMatchObject({ id: 's1', device: 'laptop', current: true, fresh: true });
    expect(sessions.totpEnabled).toBe(true);
    expect(sessions.https).toBe(false);

    const trusted = normalizeTrustedDevices({ keys: [{ id: 'k1', label: 'Work laptop', kind: 'client', device: 'laptop' }, { label: 'no id' }], limit: 8 });
    expect(trusted.keys).toEqual([{ id: 'k1', device: 'laptop', deviceId: null, kind: 'client', label: 'Work laptop', createdAt: null, lastUsedAt: null }]);
    expect(trusted.limit).toBe(8);
  });

  it('normalizes instance discovery, restore status and activity', () => {
    const info = normalizeInstanceInfo({ instance_id: 'inst_1', contract_version: '1.0.0', authority_keys: [{ kid: 'ta_k0', status: 'active', purpose: 'target-authority' }] });
    expect(info).toMatchObject({ instanceId: 'inst_1', contractVersion: '1.0.0' });
    expect(info.authorityKeys[0]).toMatchObject({ kid: 'ta_k0', status: 'active' });
    expect(normalizeRestoreStatus({ quarantined: true, restore_id: 'r1' })).toMatchObject({ quarantined: true, restoreId: 'r1' });
    expect(normalizeRestoreStatus({})).toMatchObject({ quarantined: false });
    expect(normalizeActivity('nope')).toEqual([]);
  });
});

describe('traffic normalizers (gaps are null, never zero)', () => {
  const points = [
    { at: '2026-02-01T10:00:00Z', upload_bps: 100, download_bps: 200 },
    null,
    { at: '2026-02-01T10:02:00Z', upload_bps: 0, download_bps: 0 },
    { at: '2026-02-01T10:03:00Z', upload_bps: null, download_bps: null },
  ];

  it('keeps explicit null points as gaps and zero rates as real zero samples', () => {
    const h = normalizeTrafficHistory(
      { range: '5m', generated_at: '2026-02-01T10:04:00Z', stale: false, interval: '30s', total: { upload_bytes: 100, download_bytes: 200 }, devices: [{ device: 'laptop', upload_bytes: 100, download_bytes: 200 }], points },
      { range: '5m', source: 'all' },
    );
    expect(h.points.map((p) => p.gap)).toEqual([false, true, false, true]);
    expect(h.points[1]).toMatchObject({ uploadBps: null, downloadBps: null, gap: true });
    expect(h.points[2]).toMatchObject({ uploadBps: 0, downloadBps: 0, gap: false });
    expect(h.hasGaps).toBe(true);
    expect(h.hasData).toBe(true);
    expect(h.total).toEqual({ uploadBytes: 100, downloadBytes: 200 });
    expect(h.devices).toEqual([{ device: 'laptop', uploadBytes: 100, downloadBytes: 200 }]);
    expect(h.points[0].epochMs).toBe(Date.parse('2026-02-01T10:00:00Z'));
  });

  it('reports hasData=false when every point is a gap and no device totals exist', () => {
    const h = normalizeTrafficHistory({ points: [null, { at: '2026-02-01T10:00:00Z', upload_bps: null, download_bps: null }], total: {} }, { range: '24h' });
    expect(h.hasData).toBe(false);
    expect(h.hasGaps).toBe(true);
    expect(h.total).toEqual({ uploadBytes: null, downloadBytes: null });
  });

  it('normalizes live snapshots with or without current and validates the numeric shape', () => {
    const live = normalizeTrafficLive({ range: 'live', generated_at: '2026-02-01T10:00:00Z', stale: false, current: { upload_bps: 12, download_bps: 34, at: '2026-02-01T10:00:00Z' } });
    expect(live).toMatchObject({ range: 'live', uploadBps: 12, downloadBps: 34, stale: false });
    const empty = normalizeTrafficLive({ range: 'live', stale: true });
    expect(empty).toMatchObject({ uploadBps: null, downloadBps: null, stale: true });
    expect(normalizeTrafficLive(null).uploadBps).toBeNull();
  });
});
