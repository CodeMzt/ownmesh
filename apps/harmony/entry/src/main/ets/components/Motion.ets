// SPDX-License-Identifier: GPL-3.0-or-later
import { appStore } from '../services/AppStore';
import { MOTION_FAST, MOTION_BASE } from '../theme/Tokens';

// Keep interpolations local to chrome. Never wrap navigation or network actions in animateTo.
export function settle(duration: number = MOTION_FAST): AnimateParam {
  return { duration: appStore.reduceMotion ? 0 : duration, curve: Curve.EaseOut };
}

// A page, sheet or notice can arrive gently. Its old data and input targets leave immediately.
export function arrive(y: number = 6): TransitionEffect {
  if (appStore.reduceMotion) return TransitionEffect.IDENTITY;
  const enter = TransitionEffect.translate({ y: y }).combine(TransitionEffect.OPACITY).animation(settle(MOTION_BASE));
  return TransitionEffect.asymmetric(enter, TransitionEffect.IDENTITY);
}
