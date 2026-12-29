import { useId, useLayoutEffect, useRef } from 'react';

const count = 42;
const strands = Array.from({ length: count }, (_, i) => i / (count - 1));
type Shape = { origin: number; destination: number; tension: number; twist: number };

function draw(svg: SVGSVGElement, shape: Shape, wave: number) {
  const { origin, destination, tension, twist } = shape;
  const paths = svg.querySelectorAll('path');
  const f = (v: number) => Math.round(v * 10) / 10;
  // A fixed coordinate system keeps the beam independent of screen density.
  strands.forEach((v, i) => {
    const s = (2 * v - 1) * (1 - .21 * tension);
    const lift = wave * 11 * Math.sin(v * 4.8) - 3.8 * tension;
    const turn = 11 * twist + lift;
    paths[i].setAttribute('d', `M0 ${f(origin)} C8 ${f(origin)} ${f(20 - 12*s)} ${f(31 - 10*Math.sin(v*Math.PI) - turn)} ${f(35 - 13*s)} ${f(45 + 28*s + lift)}
      C${f(53 - 14*s)} ${f(78 + 106*s + turn)} ${f(52 + 14*s)} ${f(22 - 80*s - turn)} ${f(70 + 8*s)} ${f(38 - 18*s - lift)}
      S86 ${f(destination)} 100 ${f(destination)}`);
  });
  const highlight = svg.querySelectorAll('stop');
  highlight[2].setAttribute('offset', String(.4 + .31 * wave + .075 * tension));
  highlight[3].setAttribute('offset', String(.56 + .26 * wave + .075 * tension));
}

// Only selection, contact, and window geometry change this graphic. A rapid
// reversal starts from the last painted path; nothing runs while at rest.
export function DeviceBeam({ target, pressed }: { target: string; pressed: boolean }) {
  const gradient = useId();
  const ref = useRef<SVGSVGElement>(null);
  const shape = useRef<Shape | null>(null);

  useLayoutEffect(() => {
    const svg = ref.current;
    const stage = svg?.parentElement;
    const from = stage?.querySelector('.desk-computer[data-aimed="true"]');
    const to = stage?.querySelector('.desk-open');
    if (!svg || !stage || !from || !to) return;

    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    let animation = 0;
    function aim(animate: boolean) {
      const box = svg!.getBoundingClientRect();
      if (!box.width || !box.height) return;
      const center = (rect: DOMRect) => 100 * (rect.top + rect.height / 2 - box.top) / box.height;
      const next = {
        origin: center(from!.getBoundingClientRect()),
        destination: center(to!.getBoundingClientRect()),
        tension: pressed && !reduced?.matches ? 1 : 0,
        twist: stage!.dataset.filesOnly === 'true' ? -1 : 1,
      };
      const start = shape.current;
      cancelAnimationFrame(animation);
      if (!animate || !start || reduced?.matches) {
        shape.current = next;
        draw(svg!, next, 0);
        return;
      }
      const begin = performance.now();
      const render = (time: number) => {
        const t = Math.min(1, Math.max(0, (time - begin) / (pressed ? 160 : 290)));
        const ease = 1 - (1 - t) ** 3 * (1 - t * 2.3);
        const mix = (a: number, b: number) => a + (b - a) * ease;
        shape.current = {
          origin: mix(start.origin, next.origin),
          destination: mix(start.destination, next.destination),
          tension: mix(start.tension, next.tension),
          twist: mix(start.twist, next.twist),
        };
        draw(svg!, shape.current, Math.sin(t * Math.PI) * (1 - t));
        animation = t < 1 ? requestAnimationFrame(render) : 0;
      };
      animation = requestAnimationFrame(render);
    }
    aim(true);
    const resize = () => aim(false);
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(() => {
      if (!animation) resize();
    });
    observer?.observe(stage);
    observer?.observe(from);
    observer?.observe(to);
    reduced?.addEventListener('change', resize);
    return () => {
      cancelAnimationFrame(animation);
      observer?.disconnect();
      reduced?.removeEventListener('change', resize);
    };
  }, [target, pressed]);

  return <svg className="desk-beam" ref={ref} viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
    <linearGradient id={gradient} gradientUnits="userSpaceOnUse" x2="100">
      <stop stopColor="var(--om-surface-card)" />
      <stop offset=".18" stopColor="var(--tone)" />
      <stop offset=".4" stopColor="var(--shine)" />
      <stop offset=".56" stopColor="var(--tone)" />
      <stop offset=".78" stopColor="var(--shade)" />
      <stop offset="1" stopColor="var(--shine)" />
    </linearGradient>
    <g stroke={`url(#${gradient})`} fill="none">
      {strands.map(v => <path key={v} opacity={.42 + .54 * Math.sin(Math.PI * v)} vectorEffect="non-scaling-stroke" />)}
    </g>
  </svg>;
}
