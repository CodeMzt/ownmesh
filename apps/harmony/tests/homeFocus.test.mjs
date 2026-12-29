// SPDX-License-Identifier: GPL-3.0-or-later
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { homeChoice, anchorY, beamPose, blendBeam } from '../entry/src/main/ets/core/homeFocus.ts';

test('both layouts use verified actions; network recovery takes priority over cached grants', () => {
  const control = { remote: 'control', files: 'write', clipboard: true };
  const reader = { remote: 'deny', files: 'read', clipboard: false };
  assert.deepEqual(homeChoice(control, true, false), { primary:'remote', showFiles:true, tone:'remote' });
  assert.deepEqual(homeChoice(reader, true, false), { primary:'files', showFiles:false, tone:'files' });
  assert.deepEqual(homeChoice(control, true, true), { primary:'connect', showFiles:false, tone:'quiet' });
  assert.equal(homeChoice({ ...reader, files:'deny' }, true, false).primary, 'details');
});

test('a cancelled preview returns to the same row and tone, even mid-flight', () => {
  const start = beamPose(anchorY(0, 62, 0, 186), 42, 'remote', false);
  const aim = beamPose(anchorY(2, 62, 0, 186), 42, 'quiet', true);
  const between = blendBeam(start, aim, .18);
  assert.ok(between.start > 31 && between.start < 155);
  assert.deepEqual(blendBeam(between, start, 0), between);
  assert.deepEqual(blendBeam(between, start, 1), start);
  assert.equal(anchorY(3, 62, 124, 186), 93);
});
