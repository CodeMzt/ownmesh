'use strict';

// Small vector etchings. Both the material highlights and the cast shadows use
// local coordinates, so a resized browser never has to rebuild the drawing.
function deviceArt(type, id) {
  const prefix='art'+id;
  const tablet=type==='tablet';
  const portable=tablet||type==='phone';
  const width=portable?(tablet?103:72):184;
  const height=portable?146:116;
  const x=(220-width)/2, y=portable?14:13;
  const r=portable?(tablet?10:14):7;
  const rim=portable?(tablet?6:3.6):4;
  const skew=portable?-3.2:3.1;
  const silver=type==='work';
  const layers = [
    ['#fdf4da','#e8d9be','#d5a882'],
    ['#f2d29f','#e5a776','#c5774e'],
    ['#ec9763','#af4d30','#64281c'],
    ['#b65032','#7e2819','#41180e'],
    ['#54291d','#301b15','#150f0e']
  ];
  const contours=[
    'M-20 72Q38 13 96 27T238 7V203H-20Z',
    'M-10 130C53 0 104 103 235 11V198H-10Z',
    'M-18 157C42 13 142 144 238 -11V203H-18Z',
    'M-14 176C62 69 138 146 239 3V211H-14Z',
    'M-10 182Q32 121 118 116T236 38V203H-10Z'
  ];
  const gradient=(name,colors,vertical=false)=>
    `<linearGradient id="${prefix}${name}" x2="${vertical?0:1}" y2="${vertical?1:0}">${colors.map((color,i)=>`<stop stop-color="${color}" offset="${i/(colors.length-1)}"/>`).join('')}</linearGradient>`;
  const paint=name=>`url(#${prefix}${name})`;
  const fabric=contours.map((d,i)=>`<path d="${d}" fill="${paint(i)}" stroke="#fff3cf" stroke-opacity=".33" stroke-width=".5"/>`).join('');
  const engraving=Array.from({length:18},(_,i)=>`<path d="M-6 ${126+i*2.3}C62 ${24+i*4.4} 152 ${142+i*.68} 234 ${3+i*.4}"/>`).join('');
  return `<svg viewBox="0 0 220 182" aria-hidden="true" fill="none">
  <defs>
    ${gradient('metal',['#545259','#c7c5bf','#eeece7','#aca9a3','#77746c'])}
    ${gradient('column',['#595652','#bbb9b6','#e6e4df','#a8a79f'],true)}
    ${gradient('edge',['#635e5a','#f6f3ed','#888981','#585754','#b5b6af','#464340'],true)}
    ${layers.map((colors,i)=>gradient(i,colors)).join('')}
    <radialGradient id="${prefix}shadow"><stop stop-color="#221613" stop-opacity=".53"/><stop offset="1" stop-color="#4d321c" stop-opacity="0"/></radialGradient>
    <linearGradient id="${prefix}glass" x2=".84" y2=".45">
      <stop stop-color="#fffcf1" stop-opacity=".35"/><stop offset=".65" stop-color="#fffef5" stop-opacity=".06"/>
      <stop offset=".66" stop-color="white" stop-opacity="0"/><stop offset="1" stop-color="#000" stop-opacity=".12"/>
    </linearGradient>
    <clipPath id="${prefix}cut"><rect x="${x+rim}" y="${y+rim}" width="${width-2*rim}" height="${height-2*rim}" rx="${r-rim+.5}"/></clipPath>
  </defs>
  <ellipse cx="112" cy="163" rx="${portable?width*.92:102}" ry="10" fill="${paint('shadow')}" opacity=".42"/>
  <ellipse cx="110" cy="162" rx="${portable?width*.62:50}" ry="3.7" fill="${paint('shadow')}"/>
  ${portable?'':`<g>
    <path d="M76 160 97 152 143 156 134 164 76 162Z" fill="#66625c"/>
    <path d="M76 160 97 152 143 156 134 162Z" fill="${paint('metal')}" stroke="#f0eae0" stroke-width=".6"/>
    <path d="M99 122 129 122 128 154Q128 157 125 158L90 157Q97 157 98 150Z" fill="${paint('column')}"/>
    <path d="M127 124v28q1 5-4 5" stroke="#888781"/>
  </g>`}
  <g transform="translate(0 ${-110*Math.tan(skew*Math.PI/180)}) skewY(${skew})">
    <rect x="${x+(portable?-3.5:4)}" y="${y+.5}" width="${width}" height="${height}" rx="${r}" fill="${paint('edge')}" stroke="#524e4a" stroke-width=".6"/>
    ${portable?`<path d="M${x-4} 46v13m0 7v11m0-46v5" stroke="#524c47" stroke-linecap="round" stroke-width="1.5"/>`:''}
    <rect x="${x}" y="${y}" width="${width}" height="${height}" rx="${r}" fill="#141516" stroke="${paint('metal')}" stroke-width="1.9"/>
    <g clip-path="url(#${prefix}cut)">
      <g class="${silver?'silver':''}" transform="${portable?'translate(220 2) scale(-1 1)':'translate(-4,-5)'}">
        <rect width="240" height="200" fill="#fcf2db"/>
        ${fabric}
        <g stroke="#fff1d5" opacity=".21" stroke-width=".35">${engraving}</g>
      </g>
      <path d="M0 0H220V180H0Z" fill="${paint('glass')}"/>
      <path class="reflection" d="M4 0h20l90 183H94Z" fill="#fffdf9" opacity=".08"/>
    </g>
    ${portable?`<circle cx="110" cy="${tablet?17:22}" r="${tablet?1.5:2.5}" fill="#171718"/>`:''}
  </g>
  </svg>`;
}

function relationArt(){
  // Ribbons converge at one arrowhead. Only a committed grant has a solid centre line.
  const strands=Array.from({length:13},(_,i)=>`<path d="M5 42 C45 ${i*7} 133 ${84-i*7} 174 42"/>`);
  return `<svg viewBox="0 0 200 84" fill="none" stroke="currentColor">
    <g stroke-width=".7" opacity=".45">${strands.join('')}</g>
    <circle cx="4" cy="42" r="2.2" fill="currentColor"/>
    <path class="signal" d="M4 42H190" stroke-width="1.45"/>
    <path d="m183 36 8 6-8 6" stroke-linejoin="round" stroke-linecap="round" stroke-width="1.8"/>
  </svg>`;
}
