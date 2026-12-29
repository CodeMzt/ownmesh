'use strict';
// Independent local previews. Only the review settings are reflected in the URL.
const byId = id => document.getElementById(id);
const q = new URLSearchParams(location.search);
for(const [key,value] of new URLSearchParams(location.hash.slice(1))) q.set(key,value);
const sizes = {
  phone: ['手机竖屏',390,844],
  landscape: ['手机横屏',844,390],
  tablet: ['平板横屏',1180,820],
  desktop: ['桌面',1280,800],
  compact: ['小窗',840,580],
};
const phones = ['phone','landscape','tablet'];
const platforms = {android:phones,harmony:phones,desktop:['desktop','compact']};
const early = q.get('edition')==='early'||q.has('variant');
if(early) {
  for(const item of byId('platform').querySelectorAll('button'))item.hidden=!platforms[item.value];
} else {
  platforms.linux=platforms.desktop;
  platforms.web=['desktop','compact','phone'];
}
if(!early){
  document.documentElement.classList.add('gallery');
  byId('presentation').append(byId('zoom'));
  document.querySelector('.toolbar').hidden=true;
  byId('lang').hidden=true;
  byId('a').querySelector('iframe').title='平台交互稿';
  byId('a').setAttribute('aria-label','平台交互稿');
}else{
  document.querySelector('.brand span').textContent='离线设计稿 · 早期探索';
  byId('single').hidden=true;
}
const screens = {home:'首页',remote:'远控',files:'文件',devices:'设备',start:'首次连接'};

const small = matchMedia('(max-width: 520px)');
const compareDefault = size => early && size==='phone' && !small.matches ? 'both' : 'a';
const read = (key,options,initial) => options.includes(q.get(key)) ? q.get(key) : initial;
const platform = read('platform',Object.keys(platforms),'android');
const size = platforms[platform].find(s=>[s,sizes[s].slice(1).join('x'),sizes[s].slice(1).join('×')].includes(q.get('size'))) || platforms[platform][0];
const state = {
  platform,size,screen:read('screen',Object.keys(screens),'home'),
  theme:read('theme',['light','dark'],'light'),
  lang:read('lang',['zh','en'],'zh'),
  motion:read('motion',['normal','reduce'],matchMedia('(prefers-reduced-motion: reduce)').matches?'reduce':'normal'),
  variant:read('variant',['a','b','both'],compareDefault(size)),
  zoom:read('zoom',Array.from(byId('zoom').options,o=>o.value),'fit'),
};
const previews = ['a','b'].map(id=>{
  const holder=byId(id);
  return {id,holder,frame:holder.querySelector('iframe'),label:holder.querySelector('.scene'),link:holder.querySelector('a'),screen:state.screen};
});
const panel = byId('viewport');
const stage = byId('stage');
const menu = byId('more');
let customCompare = q.has('variant');
function previewURL(variant, screen) {
  const url = new URL('./'+state.platform+(early?'/index.html':'/concept.html'),location.href);
  const {theme,lang,motion}=state;
  url.search = new URLSearchParams(early?{variant,screen,theme,lang,motion}:{theme,motion});
  return url.href;
}
function press(id,value) {
  for(const node of byId(id).querySelectorAll('button'))node.setAttribute('aria-pressed',String(node.value===value));
}
function syncAddress() {
  const url = new URL(location.href);
  url.hash='';
  const {platform,size,theme,motion,zoom}=state;
  url.search=new URLSearchParams(early?{edition:'early',...state}:{platform,size,theme,motion,zoom});
  const hasArchive=platform!=='web'&&platform!=='linux';
  byId('edition').href='./index.html?'+new URLSearchParams({platform:hasArchive?platform:'desktop',size,theme,motion,edition:early?'current':'early'});
  byId('edition').textContent=early?'平台专属设计':hasArchive?'早期探索':'早期探索 · Windows';
  byId('single').href=previewURL('a',state.screen);
  if (url.href===location.href) return;
  try {history.replaceState(null,'',url.href);}
  catch {
    // Some local-file origins cannot replace a query string.
    const hash = '#'+url.search.slice(1);
    if(location.hash!==hash) location.replace(hash);
  }
}
function captions() {
  const active=previews.filter(p=>!p.holder.hidden);
  const same=active.every(p=>p.screen===active[0].screen);
  for(const p of active) {
    p.link.href=previewURL(p.id,p.screen);
    p.label.textContent=same?'':screens[p.screen];
  }
  if(same)state.screen=active[0].screen;
  press('scenes',same?state.screen:'');
  syncAddress();
}
function fit() {
  const [,w,h]=sizes[state.size];
  const styles=getComputedStyle(stage);
  const x=parseFloat(styles.paddingLeft), y=parseFloat(styles.paddingTop);
  const gap=parseFloat(styles.columnGap);
  const cap=early?parseFloat(styles.getPropertyValue('--caption')):0;
  const count=state.variant==='both'?2:1;
  const availableW=(panel.clientWidth-2*x-(count-1)*gap)/count;
  const availableH=panel.clientHeight-2*y-cap;
  const ratio=state.zoom==='fit'?Math.max(.06,Math.min(1,availableW/w,availableH/h)):Number(state.zoom)/100;
  for(const p of previews) {
    if (p.holder.hidden) continue;
    const frame=p.frame;
    const viewport=frame.parentElement;
    const width=Math.floor(w*ratio), height=Math.floor(h*ratio);
    p.holder.style.width=width+'px';
    viewport.style.height=height+'px';
    frame.width=String(w);frame.height=String(h);
    frame.style.transform='scale('+ratio+')';
    p.label.hidden=width<215;
    p.link.classList.toggle('tight',width<146);
  }
}
function render(reset=true) {
  document.documentElement.dataset.theme=state.theme;
  document.documentElement.dataset.motion=state.motion;
  document.documentElement.dataset.form=state.size==='landscape'?'phone':state.size;
  press('platform',state.platform);press('variant',state.variant);press('formats',state.size);
  byId('theme').setAttribute('aria-pressed',String(state.theme==='dark'));
  byId('lang').textContent=state.lang==='zh'?'EN':'中文';
  byId('motion').checked=state.motion==='reduce';
  byId('size').value=state.size;byId('zoom').value=state.zoom;
  for(const p of previews){
    p.holder.hidden=state.variant!=='both' && state.variant!==p.id;
    if(reset) p.screen=state.screen;
    if(p.holder.hidden)continue;
    const href=previewURL(p.id,p.screen);
    if(p.frame.src!==href || reset)p.frame.src=href;
  }
  fit();captions();
  panel.scrollTo(0,0);
}
function controls() {
  if(!early) {
    byId('formats').replaceChildren(...platforms[state.platform].map(key=>{
      const [label,w,h]=sizes[key];
      const btn=document.createElement('button');
      btn.value=key;btn.title=label+' · '+w+' × '+h;
      btn.textContent=({phone:state.platform==='web'?'手机':'竖屏',landscape:'横屏',tablet:'平板',desktop:'常规',compact:'小窗'})[key];
      return btn;
    }));
    return;
  }
  byId('scenes').replaceChildren(...Object.entries(screens).map(([value,label])=>{
    const btn=document.createElement('button');btn.value=value;btn.textContent=label;return btn;
  }));
  byId('size').replaceChildren(...platforms[state.platform].map(key=>{
    const [label,w,h]=sizes[key];return new Option(label+' · '+w+' × '+h,key);
  }));
}
function changeSize(next){
  state.size=next;state.zoom='fit';
  if(!early){
    document.documentElement.dataset.form=next==='landscape'?'phone':next;
    press('formats',state.size);
    byId('zoom').value='fit';
    fit();syncAddress();panel.scrollTo(0,0);return;
  }
  if(!customCompare) state.variant=compareDefault(next);
  render(false);
}
byId('platform').addEventListener('click',e=>{
  const platform=e.target.closest('button')?.value;
  if(!platform || platform===state.platform)return;
  state.platform=platform;
  if(platform==='web'||!platforms[platform].includes(state.size))state.size=platforms[platform][0];
  state.zoom='fit';
  if(!customCompare)state.variant=compareDefault(state.size);
  controls();render();
});
byId('scenes').addEventListener('click',e=>{
  const screen=e.target.closest('button')?.value;if(!screen)return;
  state.screen=screen;render();
});
byId('variant').addEventListener('click',e=>{
  const variant=e.target.closest('button')?.value;if(!variant||variant===state.variant)return;
  customCompare=true;
  state.variant=variant;state.zoom='fit';render();
});
byId('theme').onclick=()=>{state.theme=state.theme==='light'?'dark':'light';render()};
byId('lang').onclick=()=>{state.lang=state.lang==='zh'?'en':'zh';render()};
byId('motion').onchange=e=>{state.motion=e.target.checked?'reduce':'normal';render()};
byId('zoom').onchange=e=>{state.zoom=e.target.value;fit();syncAddress()};
byId('size').onchange=e=>changeSize(e.target.value);
// Pointer rotation simulates resizing the same device. Do not move keyboard
// focus out of the live preview. Tab and genuine window blur stay untouched.
byId('formats').addEventListener('mousedown',event=>event.preventDefault());
byId('formats').onclick=e=>{
  const size=e.target.closest('button')?.value;
  if(size&&size!==state.size)changeSize(size);
};
document.addEventListener('click',e=>{if(!menu.contains(e.target)||e.target.closest('a'))menu.open=false});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&menu.open){menu.open=false;menu.querySelector('summary').focus()}});
window.addEventListener('blur',()=>{menu.open=false});
window.addEventListener('message',event=>{
  if(!early)return;
  const p=previews.find(item=>!item.holder.hidden && event.source===item.frame.contentWindow);
  if(!p||event.data?.type!=='ownmesh:screen'||!Object.hasOwn(screens,event.data.screen))return;
  p.screen=event.data.screen;
  captions();
});
controls();render();
new ResizeObserver(fit).observe(panel);
