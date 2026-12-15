// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { StepUpScheduler } from '../entry/src/main/ets/core/stepUpScheduler.ts';
import { DeviceWriteIntents, createDeviceWriteBody } from '../entry/src/main/ets/core/deviceIntents.ts';
import { parseProblem } from '../entry/src/main/ets/core/problem.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..', '..');

function problemFor(status, code, retryAfterS = 0) {
  const body = { code, status, type: 'urn:ownmesh:problem:' + code };
  if (retryAfterS > 0) {
    body.retry_after_s = retryAfterS;
  }
  return parseProblem(status, JSON.stringify(body));
}

function stepUpCallbacks(overrides = {}) {
  return {
    onFresh: () => {},
    onInlineProblem: () => {},
    onSessionExpired: () => {},
    ...overrides,
  };
}

test('Fresh 403 opens step-up; inline 403/429 preserve session and draft; success retries once with same key', async () => {
  const scheduler = new StepUpScheduler();
  const intents = new DeviceWriteIntents();
  const scope = 'real|https://admin.example.test|dev_admin|dev_admin|ses_one';
  const draft = { name: 'tablet-one', kind: 'client', platform: 'harmonyos' };
  const draftBefore = JSON.stringify(draft);
  const body = createDeviceWriteBody(draft.name, draft.kind, draft.platform);
  const session = { authenticated: true, fresh: false, freshUntilMs: 0, active: true };
  const stepUp = { busy: true, errorKey: '' };
  const requests = [];
  const stepUpCalls = [];
  const events = [];
  const freshUpdates = [];
  const inlineErrors = [];
  const successes = [];
  const stepUpLabels = [];
  let expiredCount = 0;
  let keyCounter = 0;
  const makeKey = () => 'idem-stepup-' + (++keyCounter);
  const stepUpResponses = [
    { ok: false, freshUntilMs: 0, problem: problemFor(403, 'step_up_failed') },
    { ok: false, freshUntilMs: 0, problem: problemFor(429, 'rate_limited', 12) },
    { ok: true, freshUntilMs: 1893456000000, problem: null },
  ];

  const attempt = async (allowStepUp) => {
    const key = intents.keyFor(scope, '', 'create', body, makeKey);
    requests.push({ key, allowStepUp, draft: JSON.stringify(draft), body: { ...body } });
    events.push(allowStepUp ? 'attempt-initial' : 'retry');
    if (requests.length === 1) {
      return { ok: false, value: null, problem: problemFor(403, 'fresh_login_required') };
    }
    intents.resolve(scope, '', 'create', body, key);
    return { ok: true, value: { created: true }, problem: null };
  };

  await scheduler.runFresh('devices.addTitle', true, attempt, {
    onSuccess: async (value) => {
      successes.push(value);
    },
    onProblem: async () => {
      assert.fail('Fresh request must open step-up, not report a terminal problem');
    },
    onSessionExpired: () => {
      expiredCount++;
      session.active = false;
    },
    onStepUpRequired: (labelKey) => {
      stepUpLabels.push(labelKey);
      stepUp.busy = false;
    },
  }, () => true);

  assert.equal(requests.length, 1);
  assert.equal(requests[0].allowStepUp, true);
  assert.equal(scheduler.hasPending(), true);
  assert.equal(scheduler.pendingLabel(), 'devices.addTitle');
  assert.deepEqual(stepUpLabels, ['devices.addTitle']);
  assert.equal(session.active, true);
  assert.equal(JSON.stringify(draft), draftBefore);
  assert.equal(expiredCount, 0);
  const originalKey = requests[0].key;

  const stepUpCall = async (password, code) => {
    stepUpCalls.push({ password, code });
    return stepUpResponses.shift();
  };
  const submitCallbacks = stepUpCallbacks({
    onFresh: (freshUntilMs) => {
      events.push('fresh');
      freshUpdates.push(freshUntilMs);
      session.fresh = true;
      session.freshUntilMs = freshUntilMs;
    },
    onInlineProblem: (problem, messageKey) => {
      inlineErrors.push({ code: problem === null ? '' : problem.code, messageKey });
      stepUp.busy = false;
      stepUp.errorKey = messageKey;
    },
    onSessionExpired: () => {
      expiredCount++;
      session.active = false;
    },
  });

  let outcome = await scheduler.submitStepUp('bad-password', '000000', stepUpCall, submitCallbacks, () => true);
  assert.equal(outcome, 'inline_error');
  assert.deepEqual(inlineErrors[0], { code: 'step_up_failed', messageKey: 'errors.stepUpFailed' });
  assert.equal(stepUp.errorKey, 'errors.stepUpFailed');
  assert.equal(requests.length, 1);
  assert.equal(scheduler.hasPending(), true);
  assert.equal(session.active, true);
  assert.equal(JSON.stringify(draft), draftBefore);
  assert.equal(expiredCount, 0);

  outcome = await scheduler.submitStepUp('bad-password-2', '000000', stepUpCall, submitCallbacks, () => true);
  assert.equal(outcome, 'inline_error');
  assert.equal(inlineErrors[1].code, 'rate_limited');
  assert.equal(inlineErrors[1].messageKey, 'errors.rateLimited');
  assert.equal(stepUp.errorKey, 'errors.rateLimited');
  assert.equal(requests.length, 1);
  assert.equal(scheduler.hasPending(), true);
  assert.equal(session.active, true);
  assert.equal(JSON.stringify(draft), draftBefore);
  assert.equal(expiredCount, 0);

  outcome = await scheduler.submitStepUp('good-password', '123456', stepUpCall, submitCallbacks, () => true);
  assert.equal(outcome, 'success');
  assert.equal(requests.length, 2, 'step-up success retries the original request exactly once');
  assert.equal(requests[1].allowStepUp, false);
  assert.equal(requests[1].key, originalKey, 'retry keeps the same Idempotency-Key');
  assert.equal(requests[0].body.name, 'tablet-one');
  assert.deepEqual(requests[1].body, requests[0].body);
  assert.deepEqual(requests[1].draft, draftBefore);
  assert.equal(JSON.stringify(draft), draftBefore);
  assert.equal(successes.length, 1);
  assert.equal(freshUpdates.length, 1);
  assert.equal(session.fresh, true);
  assert.equal(session.active, true);
  assert.equal(expiredCount, 0);
  assert.equal(scheduler.hasPending(), false);
  assert.equal(stepUpCalls.length, 3);
  assert.equal(stepUpLabels.length, 1);
  assert.deepEqual(events, ['attempt-initial', 'fresh', 'retry']);
  const nextKey = intents.keyFor(scope, '', 'create', body, makeKey);
  assert.notEqual(nextKey, originalKey, 'successful intent resolves its idempotency key');
});

test('a Fresh retry that returns 403 fresh again does not open a second step-up or loop', async () => {
  const scheduler = new StepUpScheduler();
  let requests = 0;
  let stepUpOpened = 0;
  const problems = [];
  let expired = 0;
  const callbacks = {
    onSuccess: async () => {},
    onProblem: async (problem) => {
      problems.push(problem === null ? '' : problem.code);
    },
    onSessionExpired: () => {
      expired++;
    },
    onStepUpRequired: () => {
      stepUpOpened++;
    },
  };
  await scheduler.runFresh('devices.addTitle', true, async () => {
    requests++;
    return { ok: false, value: null, problem: problemFor(403, 'fresh_login_required') };
  }, callbacks, () => true);
  assert.equal(requests, 1);
  assert.equal(stepUpOpened, 1);
  await scheduler.submitStepUp('pw', '123456', async () => ({
    ok: true, freshUntilMs: 1000, problem: null,
  }), stepUpCallbacks(), () => true);
  assert.equal(requests, 2, 'only one automatic retry is allowed');
  assert.equal(stepUpOpened, 1);
  assert.deepEqual(problems, ['fresh_login_required']);
  assert.equal(expired, 0);
  assert.equal(scheduler.hasPending(), false);
});

test('only 401 session_invalid expires the session; 401 clears pending and never retries', async () => {
  const scheduler = new StepUpScheduler();
  let expired = 0;
  let opened = 0;
  const problems = [];
  await scheduler.runFresh('permissions.save', true, async () => ({
    ok: false,
    value: null,
    problem: problemFor(401, 'session_invalid'),
  }), {
    onSuccess: async () => {},
    onProblem: async (problem) => {
      problems.push(problem === null ? '' : problem.code);
    },
    onSessionExpired: () => {
      expired++;
    },
    onStepUpRequired: () => {
      opened++;
    },
  }, () => true);
  assert.equal(expired, 1);
  assert.equal(opened, 0);
  assert.deepEqual(problems, []);
  assert.equal(scheduler.hasPending(), false);

  const scheduler2 = new StepUpScheduler();
  let requests = 0;
  let expired2 = 0;
  let opened2 = 0;
  await scheduler2.runFresh('security.revoke', true, async () => {
    requests++;
    return { ok: false, value: null, problem: problemFor(403, 'fresh_login_required') };
  }, {
    onSuccess: async () => {},
    onProblem: async () => {},
    onSessionExpired: () => {
      expired2++;
    },
    onStepUpRequired: () => {
      opened2++;
    },
  }, () => true);
  const outcome = await scheduler2.submitStepUp('pw', '123456', async () => ({
    ok: false, freshUntilMs: 0, problem: problemFor(401, 'session_invalid'),
  }), stepUpCallbacks({
    onSessionExpired: () => {
      expired2++;
    },
  }), () => true);
  assert.equal(outcome, 'session_expired');
  assert.equal(expired2, 1);
  assert.equal(opened2, 1);
  assert.equal(requests, 1);
  assert.equal(scheduler2.hasPending(), false);
});

test('staged local Fresh precheck preserves inline failures and resumes exactly once', async () => {
  const scheduler = new StepUpScheduler();
  let resumes = 0;
  scheduler.stage('permissions.save', async () => {
    resumes++;
  });
  assert.equal(scheduler.hasPending(), true);
  assert.equal(scheduler.pendingLabel(), 'permissions.save');
  let outcome = await scheduler.submitStepUp('pw', '000000', async () => ({
    ok: false, freshUntilMs: 0, problem: problemFor(403, 'step_up_failed'),
  }), stepUpCallbacks(), () => true);
  assert.equal(outcome, 'inline_error');
  assert.equal(resumes, 0);
  assert.equal(scheduler.hasPending(), true);
  outcome = await scheduler.submitStepUp('pw', '123456', async () => ({
    ok: true, freshUntilMs: 1000, problem: null,
  }), stepUpCallbacks(), () => true);
  assert.equal(outcome, 'success');
  assert.equal(resumes, 1);
  assert.equal(scheduler.hasPending(), false);
});

test('stage replacement invalidates an in-flight old step-up success and never consumes the new pending action', async () => {
  const scheduler = new StepUpScheduler();
  let oldResume = 0;
  let nextResume = 0;
  let freshCount = 0;
  scheduler.stage('devices.addTitle', async () => {
    oldResume++;
  });
  let resolveOldStepUp;
  const oldStepUp = new Promise((resolve) => {
    resolveOldStepUp = resolve;
  });
  const oldSubmit = scheduler.submitStepUp('pw', '123456', () => oldStepUp, stepUpCallbacks({
    onFresh: () => {
      freshCount++;
    },
  }), () => true);

  scheduler.stage('permissions.save', async () => {
    nextResume++;
  });
  assert.equal(scheduler.pendingLabel(), 'permissions.save');
  assert.equal(scheduler.hasPending(), true);

  resolveOldStepUp({ ok: true, freshUntilMs: 1000, problem: null });
  assert.equal(await oldSubmit, 'stale');
  assert.equal(freshCount, 0, 'stale step-up success must not update the current session');
  assert.equal(oldResume, 0);
  assert.equal(nextResume, 0);
  assert.equal(scheduler.hasPending(), true);
  assert.equal(scheduler.pendingLabel(), 'permissions.save');

  const outcome = await scheduler.submitStepUp('pw', '123456', async () => ({
    ok: true, freshUntilMs: 2000, problem: null,
  }), stepUpCallbacks(), () => true);
  assert.equal(outcome, 'success');
  assert.equal(nextResume, 1);
  assert.equal(oldResume, 0);
  assert.equal(scheduler.hasPending(), false);
});

test('stale runFresh responses after cancel or replacement do not apply results, expire sessions or overwrite pending work', async () => {
  const callbacks = () => {
    const seen = { success: [], problem: [], expired: 0, opened: 0 };
    return {
      seen,
      value: {
        onSuccess: async (value) => {
          seen.success.push(value);
        },
        onProblem: async (problem) => {
          seen.problem.push(problem === null ? '' : problem.code);
        },
        onSessionExpired: () => {
          seen.expired++;
        },
        onStepUpRequired: () => {
          seen.opened++;
        },
      },
    };
  };

  // Cancel while runFresh is awaiting a successful response.
  const s1 = new StepUpScheduler();
  const c1 = callbacks();
  let resolve1;
  const p1 = s1.runFresh('devices.addTitle', true, () => new Promise((resolve) => {
    resolve1 = resolve;
  }), c1.value, () => true);
  s1.cancel();
  resolve1({ ok: true, value: 'old-success', problem: null });
  await p1;
  assert.deepEqual(c1.seen.success, []);
  assert.deepEqual(c1.seen.problem, []);
  assert.equal(c1.seen.expired, 0);
  assert.equal(c1.seen.opened, 0);
  assert.equal(s1.hasPending(), false);

  // Replace pending B with C while an older runFresh A is still in flight; even
  // a stale 401 or stale fresh-required result must not touch C or the session.
  const s2 = new StepUpScheduler();
  let bResume = 0;
  let cResume = 0;
  s2.stage('permissions.save', async () => {
    bResume++;
  });
  const c2 = callbacks();
  let resolve2;
  const p2 = s2.runFresh('devices.addTitle', true, () => new Promise((resolve) => {
    resolve2 = resolve;
  }), c2.value, () => true);
  s2.stage('security.revoke', async () => {
    cResume++;
  });
  resolve2({ ok: false, value: null, problem: problemFor(401, 'session_invalid') });
  await p2;
  assert.deepEqual(c2.seen.success, []);
  assert.deepEqual(c2.seen.problem, []);
  assert.equal(c2.seen.expired, 0);
  assert.equal(c2.seen.opened, 0);
  assert.equal(bResume, 0);
  assert.equal(cResume, 0);
  assert.equal(s2.hasPending(), true);
  assert.equal(s2.pendingLabel(), 'security.revoke');

  // Stale fresh-required result after cancel cannot open step-up or set pending.
  const s3 = new StepUpScheduler();
  const c3 = callbacks();
  let resolve3;
  const p3 = s3.runFresh('devices.addTitle', true, () => new Promise((resolve) => {
    resolve3 = resolve;
  }), c3.value, () => true);
  s3.cancel();
  resolve3({ ok: false, value: null, problem: problemFor(403, 'fresh_login_required') });
  await p3;
  assert.equal(c3.seen.opened, 0);
  assert.equal(s3.hasPending(), false);
  assert.equal(c3.seen.expired, 0);
  assert.deepEqual(c3.seen.problem, []);
  const cOutcome = await s2.submitStepUp('pw', '123456', async () => ({
    ok: true, freshUntilMs: 3000, problem: null,
  }), stepUpCallbacks(), () => true);
  assert.equal(cOutcome, 'success');
  assert.equal(cResume, 1);
  assert.equal(bResume, 0);
  assert.equal(s2.hasPending(), false);
});

test('AppStore uses the shared step-up scheduler for Fresh actions', () => {
  const store = readFileSync(join(repoRoot, 'apps/harmony/entry/src/main/ets/services/AppStore.ets'), 'utf8');
  assert.match(store, /from '\.\.\/core\/stepUpScheduler'/);
  assert.match(store, /new StepUpScheduler\(\)/);
  assert.match(store, /stepUpScheduler\.submitStepUp\(/);
  assert.match(store, /stepUpScheduler\.stage\(/);
  assert.ok((store.match(/stepUpScheduler\.runFresh/g) || []).length >= 4);
  assert.ok(!store.includes('resumeAction'));
});
