#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Generates the small 24x24 stroke icon set used by bottom/rail navigation and
// security entry points. These are plain UI glyphs (not brand marks); the OwnMesh
// Orbit logo assets under design/brand are copied verbatim into resources instead.
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const icons = {
  ic_overview: '<circle cx="12" cy="12" r="8.2"/><circle cx="12" cy="12" r="2.4" fill="STROKE" stroke="none"/><circle cx="19.1" cy="7.4" r="1.6" fill="ACCENT" stroke="none"/>',
  ic_devices: '<rect x="3.5" y="4.5" width="10.5" height="7.5" rx="2"/><rect x="9.5" y="11.5" width="11" height="8" rx="2"/><path d="M12.5 15.8h5"/>',
  ic_remote: '<rect x="3" y="4.5" width="18" height="11.5" rx="2"/><path d="M9 20h6M12 16v4"/>',
  ic_files: '<path d="M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"/>',
  ic_settings: '<path d="M4 7h9M18.5 7H20M4 12h3.5M11 12h9M4 17h7M16.5 17H20"/><circle cx="15.8" cy="7" r="2.2"/><circle cx="8.2" cy="12" r="2.2"/><circle cx="14.2" cy="17" r="2.2"/>',
  ic_security: '<path d="M12 3.5l7 2.6v5.4c0 4.4-2.9 7.6-7 9-4.1-1.4-7-4.6-7-9V6.1z"/><path d="M9 12l2.2 2.2L15.5 10"/>',
};
const variants = [
  ['base', '#141413', '#0066CC'],
  ['dark', '#F4F3EF', '#4DA3FF'],
];
for (const [dir, ink, accent] of variants) {
  const out = join(appRoot, 'entry/src/main/resources', dir, 'media');
  mkdirSync(out, { recursive: true });
  for (const [name, body] of Object.entries(icons)) {
    const svg = '<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="' + ink +
      '" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" xmlns="http://www.w3.org/2000/svg">' +
      body.split('STROKE').join(ink).split('ACCENT').join(accent) + '</svg>\n';
    writeFileSync(join(out, name + '.svg'), svg, 'utf8');
  }
}
console.log('icons generated:', Object.keys(icons).length, 'x', variants.length);
