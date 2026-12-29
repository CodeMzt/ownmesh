// Hand drawn prototype artwork. All sample illustrations are local.
'use strict';

const paths = {
  home: 'M3 10.5 12 3l9 7.5v8A2.5 2.5 0 0 1 18.5 21h-13A2.5 2.5 0 0 1 3 18.5z M9 16h6',
  devices: 'M14 17H4a2 2 0 0 1-2-2V6c0-1.1.9-2 2-2h13c1.1 0 2 .9 2 2v1M7 20h5M9 17v3 M16 9h4a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-4a2 2 0 0 1-2-2v-8c0-1.1.9-2 2-2ZM17.7 18.2h.6',
  files: 'M2 6.6A2.6 2.6 0 0 1 4.6 4h4l2.5 2.5h8.3A2.6 2.6 0 0 1 22 9.1v8.3a2.6 2.6 0 0 1-2.6 2.6H4.6A2.6 2.6 0 0 1 2 17.4zM2 10h19.6',
  settings: 'M10 2h4l.8 2a8 8 0 0 1 2 1.1l2.1-.3 2.1 3.6-1.4 1.8a8 8 0 0 1 0 3.6l1.4 1.8-2.1 3.6-2.1-.3a8 8 0 0 1-2 1.1l-.8 2h-4l-.8-2a8 8 0 0 1-2-1.1l-2.1.3L3 15.6l1.4-1.8a8 8 0 0 1 0-3.6L3 8.4l2.1-3.6 2.1.3a8 8 0 0 1 2-1.1ZM15.3 12a3.3 3.3 0 1 1-6.6 0 3.3 3.3 0 0 1 6.6 0Z',
  desk: 'M4.5 4h15A2.5 2.5 0 0 1 22 6.5v8a2.5 2.5 0 0 1-2.5 2.5h-15A2.5 2.5 0 0 1 2 14.5v-8A2.5 2.5 0 0 1 4.5 4ZM12 17v3m-4 0h8',
  remote: 'M12 17H4.5A2.5 2.5 0 0 1 2 14.5v-8A2.5 2.5 0 0 1 4.5 4h15A2.5 2.5 0 0 1 22 6.5v6M10 17v3m-3 0h6 M14.5 11l7 3-3.2 1.5L17 19z M18.5 16.5l3 3.5',
  laptop: 'M4 17V7a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v10M2 17h20a3 3 0 0 1-3 3H5a3 3 0 0 1-3-3Z',
  phone: 'M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2ZM11 19h2',
  workstation: 'M5 3h14v18H5zM9 7h6M9 11h6M9 17h.1',
  check: 'M4 12.5 9.5 18 20 6',
  up: 'M6 10l6-6 6 6m-6-6v12M3 15v3a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-3',
  down: 'M6 10l6 6 6-6M12 4v12M3 15v3a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-3',
  arrow: 'M9 5l7 7-7 7',
  back: 'M15 5l-7 7 7 7',
  drop: 'M5 9l7 7 7-7',
  plus: 'M4 12h16M12 4v16',
  minus: 'M4 12h16',
  close: 'M5 5l14 14M5 19 19 5',
  search: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM16 16l5 5',
  eye: 'M2 12Q12-3 22 12 12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z',
  scan: 'M3 8V5a2 2 0 0 1 2-2h3M16 3h3a2 2 0 0 1 2 2v3M21 16v3a2 2 0 0 1-2 2h-3M8 21H5a2 2 0 0 1-2-2v-3M3 12h18',
  link: 'M14 10 10 14m1-6 3-3a4.3 4.3 0 0 1 6 6l-3 3M13 16l-3 3a4.3 4.3 0 0 1-6-6l3-3',
  shield: 'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8.5 11.5l2.4 2.4L16 9',
  mesh: 'M15 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM8 17a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM22 17a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM10.6 7.6 6.4 14.4M13.4 7.6l4.2 6.8M8 17h8',
  power: 'M12 2v9m5-6a9 9 0 1 1-10 0',
  keyboard: 'M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Zm2 4h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M8 15h8',
  fit: 'M4 9V4h5m6 0h5v5m0 6v5h-5m-6 0H4v-5',
  zoom: 'M18 10.5a7.5 7.5 0 1 1-15 0 7.5 7.5 0 0 1 15 0ZM16 16l5 5M7 10.5h7m-3.5-3.5v7',
  more: 'M5 12h.1m6.9 0h.1m6.9 0h.1',
  exit: 'M9 4H5a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4M9 12h12m-5-5 5 5-5 5',
  sort: 'M4 6h10M4 12h7M4 18h4M18 5v14m-3-3 3 3 3-3'
};
function icon(name, size = 22) {
  return `<svg aria-hidden="true" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="${name === 'more' ? 3.5 : 1.75}"><path d="${paths[name]}"/></svg>`;
}
const mark = `<svg class="mark" aria-hidden="true" viewBox="5 5 22 22" fill="none"><path d="M25 14.655A9.1 9.1 0 1 1 17.658 7.052" stroke="currentColor" stroke-width="2.8" stroke-linecap="round"/><circle cx="22.546" cy="9.679" r="3" fill="var(--blue)"/></svg>`;

// A studio monitor at dusk, with the orbit and the two other computers around it.
function monitor(laptop) {
  return `<svg class="monitor" aria-hidden="true" viewBox="0 0 340 187" fill="none">
  <defs>
    <linearGradient id="sky" x2="0" y2="1"><stop stop-color="#789fff"/><stop offset=".65" stop-color="#c4e8ff"/><stop offset=".98" stop-color="#f6eee3"/></linearGradient>
    <linearGradient id="metal"><stop stop-color="#a1b4cc"/><stop offset=".12" stop-color="#dfeafa"/><stop offset=".55" stop-color="#f5f7ff"/><stop offset="1" stop-color="#9ab1cd"/></linearGradient>
    <linearGradient id="ridge" x2=".85" y2=".2"><stop stop-color="#2958bc"/><stop offset="1" stop-color="#488ffe"/></linearGradient>
    <linearGradient id="edge" x2=".84" y2=".8"><stop stop-color="#407beb"/><stop offset=".56" stop-color="#153f95"/><stop offset="1" stop-color="#1d3461"/></linearGradient>
    <radialGradient id="mist"><stop stop-color="#6c96fa" stop-opacity=".34"/><stop offset="1" stop-color="#699cff" stop-opacity="0"/></radialGradient>
    <clipPath id="panel"><rect x="75" y="25" width="190" height="110" rx="6"/></clipPath>
  </defs>
  <ellipse cx="170" cy="87" rx="167" ry="83" fill="url(#mist)"/>
  <g transform="rotate(-13 170 92)">
    <ellipse cx="170" cy="92" rx="157" ry="60" stroke="var(--blue)" stroke-opacity=".22"/>
    <circle cx="61" cy="49" r="3.4" fill="#78b9ff"/><circle cx="292" cy="130" r="4.2" fill="var(--blue)"/>
    <circle cx="36" cy="123" r="1.8" fill="var(--blue)"/>
  </g>
  <ellipse cx="170" cy="169" rx="100" ry="9" fill="url(#mist)"/>
  <g class="monitor-body" transform="${laptop ? 'translate(0 23)' : ''}">
    ${laptop ? '<path d="M53 140h234q-5 7-16 7H69q-11 0-16-7" fill="url(#metal)" stroke="#8ea1bf"/>' :
    '<path d="M151 132h38l1 26 15 8H135l15-8Z" fill="url(#metal)" stroke="#93a8c3"/><path d="M136 166h68" stroke="#94a9c8" stroke-width="3" stroke-linecap="round"/><path d="M151 139h38l.5 11h-39Z" fill="#1f4b78" opacity=".2"/>'}
    <rect x="69" y="19" width="202" height="122" rx="11" fill="#16294b" stroke="url(#metal)" stroke-width="2"/>
    <g clip-path="url(#panel)">
      <rect x="75" y="25" width="190" height="110" fill="url(#sky)"/>
      <circle cx="204" cy="67" r="19" fill="#fff8e8"/>
      <path d="M75 98Q110 78 128 84T177 81Q187 78 201 88T259 68L270 125H75Z" fill="#8eb9ff"/>
      <path d="M75 67Q101 61 132 82T194 91Q225 82 266 107V136H75Z" fill="#689afa"/>
      <path d="M75 101C118 72 135 118 186 94S251 68 266 68V139H75Z" fill="url(#ridge)"/>
      <path d="M75 126Q107 104 145 112Q190 120 226 96Q250 85 266 89V136H75Z" fill="url(#edge)"/>
      <path d="M76 119Q114 99 155 124Q167 129 205 136H75Z" fill="#153771"/>
      <path d="M115 55q5-2 8 2 3-5 8-5m5 10q4-2 6 1 3-4 6-3" stroke="#2456aa" stroke-width="1.4" stroke-linecap="round"/>
      <path d="M75 25h58L84 135h-9Z" fill="#fff" fill-opacity=".07"/>
    </g>
  </g>
  </svg>`;
}

function thumbnail(kind) {
  if (kind === 'folder') return `<svg aria-hidden="true" class="thumb" viewBox="0 0 40 40"><path d="M2 10Q2 6 6 6h10l4 4h14q4 0 4 4v15q0 4-4 4H6q-4 0-4-4Z" fill="#3476db"/><rect x="5" y="12" width="30" height="8" rx="2" fill="#d2edff"/><rect x="2" y="15" width="36" height="20" rx="4" fill="#78aeff"/></svg>`;
  if (kind === 'jpg') return `<svg aria-hidden="true" class="thumb" viewBox="0 0 40 40"><rect x="1" y="1" width="38" height="38" rx="7" fill="#60b8f2"/><circle cx="25" cy="11" r="5" fill="#fff3d0"/><path d="M1 19q5-8 10-4t10 4h18v14H1Z" fill="#3d87a9"/><path d="M1 21q12 1 21 0t17 0v11q0 7-7 7H8q-7 0-7-7Z" fill="#3bc2cb"/><path d="M1 26q12 0 20 4t18 1q0 8-7 8H8Q1 39 1 32Z" fill="#f1d7ae"/><path d="M1 26q12 0 20 4t18 1" stroke="#fff" stroke-width="2" fill="none"/></svg>`;
  return `<svg aria-hidden="true" class="thumb" viewBox="0 0 40 40" fill="none"><path d="M10 2h14l9 9v23q0 4-4 4H10q-4 0-4-4V6q0-4 4-4Z" fill="var(--card)" stroke="var(--line2)"/><path d="M24 2v9h9" fill="var(--soft)" stroke="var(--line2)"/><rect x="4" y="17" width="29" height="14" rx="3" fill="${kind === 'pdf' ? '#bd4545' : '#4276be'}"/><text x="18" y="27" text-anchor="middle" font-size="9" font-family="Arial" font-weight="700" fill="white">${kind.toUpperCase()}</text></svg>`;
}
