// SPDX-License-Identifier: GPL-3.0-or-later
// Presentation only. The store still owns the current device, grants and session checks.
import { canReadFiles, canViewRemote } from './grants';
import type { Grant } from './grants';

export type HomeAction = 'connect' | 'remote' | 'files' | 'details';
export type BeamTone = 'remote' | 'files' | 'quiet';

export interface HomeChoice {
  primary: HomeAction;
  showFiles: boolean;
  tone: BeamTone;
}

export function homeChoice(access: Grant, online: boolean, needsConnection: boolean): HomeChoice {
  if (needsConnection) return { primary: 'connect', showFiles: false, tone: 'quiet' };
  const files = canReadFiles(access);
  if (canViewRemote(access)) return { primary: 'remote', showFiles: files, tone: online ? 'remote' : 'quiet' };
  if (files) return { primary: 'files', showFiles: false, tone: online ? 'files' : 'quiet' };
  return { primary: 'details', showFiles: false, tone: 'quiet' };
}

// The list and the action column use these same fractions in the ArkUI layout.
export const INDEX_PORTION: number = 0.36;
export const NARROW_INDEX_PORTION: number = 0.70;
export const ACTION_PORTION: number = 0.30;
export const ACTION_HEIGHT: number = 48;

export function anchorY(index: number, rowHeight: number, offset: number, listHeight: number): number {
  return Math.max(5, Math.min(listHeight - 5, (index + 0.5) * rowHeight - offset));
}

export interface BeamPose {
  start: number;
  end: number;
  press: number;
  files: number;
  quiet: number;
}

export function beamPose(start: number, end: number, tone: BeamTone, held: boolean): BeamPose {
  return { start, end, press: held ? 1 : 0, files: tone === 'files' ? 1 : 0, quiet: tone === 'quiet' ? 1 : 0 };
}

export function blendBeam(from: BeamPose, to: BeamPose, t: number): BeamPose {
  if (t <= 0) return from;
  if (t >= 1) return to;
  const u = 1 - t;
  const m = 1 - u * u * u * (1 - 2.5 * t);
  return {
    start: from.start + (to.start - from.start) * m,
    end: from.end + (to.end - from.end) * m,
    press: from.press + (to.press - from.press) * m,
    files: from.files + (to.files - from.files) * m,
    quiet: from.quiet + (to.quiet - from.quiet) * m,
  };
}
