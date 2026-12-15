// SPDX-License-Identifier: GPL-3.0-or-later
// The build feeds only the same public diagnostic case that is packaged in the HAP.
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { prepareMobileProfile } from '../../entry/src/main/ets/core/mobileProfile.ts';
import { checkLocalProfile } from './kernelCheck.ts';

const sample = JSON.parse(readFileSync(0, 'utf8'));
const prepared = prepareMobileProfile(sample.PUBLIC_PROFILE, sample.PUBLIC_BINDING, 'final',
  '/app/private/files', [sample.ADOPTED]);
const accepted = await checkLocalProfile(prepared, async () => raw => {
  const result = spawnSync(process.argv[2], [], { input: raw, timeout: 10000, windowsHide: true });
  return result.status === 0;
});
if (!accepted) process.exitCode = 1;
else process.stdout.write('Packaged public profile passed the host checker through the ArkTS adapter.\n');
