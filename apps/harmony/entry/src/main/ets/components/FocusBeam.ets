// SPDX-License-Identifier: GPL-3.0-or-later
// A single non-interactive drawing plane joins the selected row to its primary action.
import { AnimatorResult } from '@kit.ArkUI';
import {
  BeamPose, BeamTone, beamPose, blendBeam, INDEX_PORTION, NARROW_INDEX_PORTION, ACTION_PORTION,
} from '../core/homeFocus';

// Four stops per route, from the highlighted tip into the shadow of the line.
const DESKTOP: number[] = [255, 197, 151, 255, 121, 85, 198, 55, 27, 99, 44, 37];
const FILES: number[] = [213, 249, 203, 134, 223, 183, 35, 128, 107, 24, 63, 55];
const MUTED: number[] = [213, 213, 203, 148, 152, 143, 90, 96, 89, 48, 51, 48];

function beamColor(stop: number, pose: BeamPose): string {
  const idle = Math.min(1, Math.max(0, pose.quiet));
  const file = Math.min(1 - idle, Math.max(0, pose.files));
  let hex = '#';
  for (let i = stop * 3; i < stop * 3 + 3; i++) {
    const channel = Math.round(DESKTOP[i] * (1 - file - idle) + FILES[i] * file + MUTED[i] * idle);
    hex += channel.toString(16).padStart(2, '0');
  }
  return hex;
}

@ComponentV2
export struct FocusBeam {
  @Param start: number = 0;
  @Param end: number = 0;
  @Param held: boolean = false;
  @Param tone: BeamTone = 'quiet';
  @Param wide: boolean = false;
  @Param reduce: boolean = false;
  @Param listOffset: number = 0;
  @Param listBottom: number = 0;

  private canvas: CanvasRenderingContext2D = new CanvasRenderingContext2D(new RenderingContextSettings(true));
  private motionPlayer: AnimatorResult | null = null;
  private pose: BeamPose | null = null;
  private visible: boolean = false;

  aboutToDisappear(): void {
    this.visible = false;
    this.stop();
  }

  private stop(): void {
    const player = this.motionPlayer;
    this.motionPlayer = null;
    player?.cancel();
  }

  @Monitor('wide', 'reduce', 'listOffset', 'listBottom')
  snap(): void {
    this.stop();
    if (this.visible) this.draw(beamPose(this.start, this.end, this.tone, this.held && !this.reduce), 0);
  }

  @Monitor('start', 'end', 'held', 'tone')
  moveToSelection(): void {
    if (!this.visible) return;
    const origin = this.pose;
    if (this.reduce || origin === null) {
      this.snap();
      return;
    }
    const target = beamPose(this.start, this.end, this.tone, this.held);
    // A scroll can also change the row's start. Never chase it with another motionPlayer.
    if (origin.start === target.start && origin.end === target.end && origin.press === target.press &&
      origin.files === target.files && origin.quiet === target.quiet) return;
    this.stop();
    const player = this.getUIContext().createAnimator({
      duration: this.held ? 170 : 245, easing: 'linear', delay: 0, fill: 'forwards',
      direction: 'normal', iterations: 1, begin: 0, end: 1,
    });
    this.motionPlayer = player;
    player.onFrame = (t: number): void => {
      if (this.motionPlayer === player) this.draw(blendBeam(origin, target, t), Math.sin(Math.PI * t) * (1 - t));
    };
    player.onFinish = (): void => {
      if (this.motionPlayer !== player) return;
      this.motionPlayer = null;
      if (this.pose !== target) this.draw(target, 0);
    };
    player.play();
  }

  private draw(p: BeamPose, lift: number): void {
    const ctx = this.canvas;
    const width = ctx.width;
    const h = ctx.height;
    if (width <= 0 || h <= 0) return;
    this.pose = p;
    const x0 = width * (this.wide ? INDEX_PORTION : NARROW_INDEX_PORTION) + 3;
    const x1 = width * (this.wide ? 1 - ACTION_PORTION : 0.5) - (this.wide ? 7 : 0);
    const y0 = p.start;
    const y1 = p.end;
    const w = x1 - x0;
    ctx.clearRect(0, 0, width, h);
    const highlight = beamColor(0, p);
    const accent = beamColor(1, p);
    const gradient = this.wide ? ctx.createLinearGradient(x0, y0, x1, y1) :
      ctx.createLinearGradient(0, 0, width, 0);
    gradient.addColorStop(0, beamColor(3, p));
    gradient.addColorStop(0.18, accent);
    gradient.addColorStop(0.4 + 0.31 * lift + 0.075 * p.press, highlight);
    gradient.addColorStop(0.56 + 0.26 * lift + 0.075 * p.press, accent);
    gradient.addColorStop(0.78, beamColor(2, p));
    gradient.addColorStop(1, highlight);
    ctx.strokeStyle = gradient;
    ctx.lineWidth = Math.max(0.72, Math.min(1.25, Math.abs(w) / 245));
    const tight = 1 - 0.21 * p.press - 0.22 * p.quiet;
    const twist = 1 - 2 * p.files - 0.55 * p.quiet;
    for (let i = 0; i < 42; i++) {
      const v = i / 41;
      const k = Math.sin(v * Math.PI);
      const s = (2 * v - 1) * tight;
      const swing = lift * 0.11 * Math.sin(v * 4.8) - p.press * 0.038;
      ctx.globalAlpha = Math.min(1, Math.max(0, (0.42 + 0.54 * k) * (i % 4 === 0 ? 1 : 1 - p.quiet)));
      ctx.beginPath();
      ctx.moveTo(x0, y0);
      if (this.wide) {
        const t = twist * 0.11 + swing;
        ctx.bezierCurveTo(x0 + w * 0.08, y0, x0 + w * (0.20 - 0.12 * s), h * (0.31 - 0.10 * k - t),
          x0 + w * (0.35 - 0.13 * s), h * (0.45 + 0.28 * s + swing));
        ctx.bezierCurveTo(x0 + w * (0.53 - 0.14 * s), h * (0.78 + 1.06 * s + t),
          x0 + w * (0.52 + 0.14 * s), h * (0.22 - 0.8 * s - t),
          x0 + w * (0.70 + 0.08 * s), h * (0.38 - 0.18 * s - swing));
        ctx.bezierCurveTo(x0 + w * (0.88 + 0.02 * s), h * (0.54 + 0.44 * s + t - 2 * swing), x0 + w * 0.86, y1, x1, y1);
      } else {
        // Follow the right margin past the list, then open across the available width.
        // Mirrored control points give both folds continuous tangents.
        const top = this.listBottom;
        const span = Math.max(1, y1 - top);
        const px = width * (0.97 + 0.025 * s);
        const py = top + span * (0.28 + 0.44 * s);
        const mx = width * (0.63 + 0.19 * s);
        const my = top + span * (0.36 + 0.17 * s + swing);
        const qx = width * (0.13 - 0.12 * s);
        const qy = top + span * (-0.06 + 0.10 * s - 0.11 * twist - swing);
        const nx = width * (0.095 + 0.04 * s);
        const ny = top + span * (0.36 - 0.18 * s);
        ctx.bezierCurveTo(width * 0.97, y0, px, py, mx, my);
        ctx.bezierCurveTo(2 * mx - px, 2 * my - py, qx, qy, nx, ny);
        ctx.bezierCurveTo(2 * nx - qx, 2 * ny - qy, x1, top + span * (0.68 + 0.13 * s), x1, y1);
      }
      ctx.stroke();
    }
    ctx.globalAlpha = 1;
    ctx.fillStyle = accent;
    ctx.fillRect(x0 - 1, y0 - 4, 2, 8);
    ctx.beginPath();
    ctx.arc(x1, y1, 2.6 + 1.7 * lift + 0.7 * p.press, 0, 2 * Math.PI);
    ctx.fillStyle = highlight;
    ctx.fill();
  }

  build() {
    Canvas(this.canvas)
      .width('100%')
      .height('100%')
      .hitTestBehavior(HitTestMode.None)
      .accessibilityLevel('no')
      .onReady(() => {
        this.visible = true;
        this.snap();
      })
  }
}
