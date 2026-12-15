// SPDX-License-Identifier: GPL-3.0-or-later
// Feed directly from tools/mobile_profile_fixture.py. Never print the input,
// a parsed document, runner exceptions, credentials or materialized paths.
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { prepareMobileProfile } from '../entry/src/main/ets/core/mobileProfile.ts';
import { validateBundle } from '../entry/src/main/ets/core/bundleRules.ts';
import { parseLocator } from '../entry/src/main/ets/core/bootstrapLocator.ts';

let stage = 'fixture';
const checker = process.argv[2] === '--check-kernel' ? process.argv[3] : undefined;
let checks = 0;

function checkKernel(input, expected) {
  const result = spawnSync(checker, [], { input, timeout: 10000, windowsHide: true });
  if (result.status !== expected) throw new Error();
  checks++;
}

function verify(data, adopted) {
  const raw = JSON.stringify(data.bundle);
  stage = 'bundle';
  const locator = parseLocator(data.locator).locator;
  const checked = validateBundle(raw, { mode: 'locator', locator, nowSec: Math.floor(Date.now() / 1000) });
  if (!checked.ok) throw new Error();
  let persistent = '';
  for (const key of ['join', 'poll', 'overlay', 'hy2', 'socks', 'invalid_pin', 'invalid_dns']) {
    stage = key;
    const phase = key === 'join' || key === 'poll' ? key : 'final';
    const profile = prepareMobileProfile(JSON.stringify(data.profiles[key]), raw, phase, '/app/private/files', adopted);
    if (key.startsWith('invalid_')) {
      if (profile.ok || profile.kernelJson !== '') throw new Error();
      continue;
    }
    if (!profile.ok) throw new Error();
    if (key === 'poll') {
      if (profile.phase !== 'join' || profile.kernelJson !== '') throw new Error();
      continue;
    }
    const native = JSON.parse(profile.kernelJson);
    const endpoint = native.endpoints[0];
    if (native.profile || Boolean(endpoint.auth_key) !== (key === 'join')) throw new Error();
    if (!persistent) persistent = endpoint.state_directory;
    if (!persistent || persistent !== endpoint.state_directory || !persistent.startsWith('/app/private/files/mesh/')) {
      throw new Error();
    }
    const expected = key === 'hy2' || key === 'socks';
    if (profile.egressAvailable !== expected) throw new Error();
    if (expected && native.outbounds.find(o => o.tag === 'egress').default !== 'egress-' + key) throw new Error();
    if (phase === 'final' && native.route.rules[1].ip_cidr.length !== adopted.length) throw new Error();
    if (checker) {
      stage = key + ' raw config';
      checkKernel(profile.kernelJson, 0);
      stage = key + ' invalid endpoint type';
      const invalid = JSON.parse(profile.kernelJson);
      invalid.endpoints[0].type = 'invalid-protocol';
      checkKernel(JSON.stringify(invalid), 1);
      stage = key + ' raw envelope rejected';
      checkKernel(JSON.stringify(data.profiles[key]), 2);
    }
  }
}

try {
  const data = JSON.parse(readFileSync(0, 'utf8'));
  verify(data, ['100.64.0.11', 'fd7a:115c:a1e0::11']);
  verify(data.ipv4, ['100.64.0.11']);
  if (process.argv[2] === '--check-kernel') {
    if (!checker || checks !== 24) throw new Error();
    process.stdout.write('Host libbox checks passed (8 raw, 8 bad endpoints, 8 envelopes).\n');
  }
  process.stdout.write('Harmony dual-stack and IPv4-only compatibility passed (10 valid, 4 rejected).\n');
} catch {
  process.stderr.write('Harmony mobile profile compatibility failed at ' + stage + '.\n');
  process.exitCode = 1;
}
