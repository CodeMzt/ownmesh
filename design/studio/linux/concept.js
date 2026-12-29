// Local design study. Search and remote actions stay entirely in memory.
'use strict';
const $ = query=>document.querySelector(query);
const args = new URLSearchParams(location.search);
const root=document.documentElement;
const reduce=matchMedia('(prefers-reduced-motion: reduce)');
root.dataset.theme=args.get('theme')==='dark'?'dark':'light';
root.dataset.motion=args.get('motion')==='reduce'?'reduce':'normal';
const reduced=()=>root.dataset.motion==='reduce'||reduce.matches;
let english=args.get('lang')==='en';
const tr=(zh,en)=>english?en:zh;
const label=text=>tr(...text.split('|'));
const machines=[
  {title:'书房电脑|Study PC',os:'Windows 11',alias:'shufang',online:true,control:true},
  {title:'工作站|Workstation',os:'Ubuntu',alias:'gongzuozhan',online:true,control:false},
  {title:'旅行笔记本|Travel laptop',os:'Windows 11',alias:'lvxing',online:false,control:false}
];
const shell=$('#window'),viewer=$('#viewer'),viewport=$('#viewport');
const hosts=$('#hosts'),scale=$('#scale'),search=$('#search'),button=$('#connect');
const dialog=$('dialog');
const scene=$('#viewport img'),pointer=$('#pointer');
let index=0,stage='idle',generation=0,failOnce=args.get('fail')==='1';
let originalFocus=button,owned=false;
const selected=()=>machines[index];
const icon=id=>`<svg aria-hidden="true"><use href="#${id}"/></svg>`;
const animate=(node,frames,duration=180)=>{
  if(!reduced()) node.animate(frames,{duration,easing:'cubic-bezier(.2,.76,.18,1)'});
};
function localize() {
  root.lang=english?'en':'zh-CN';
  for(const node of document.querySelectorAll('[data-t]')) node.textContent=label(node.dataset.t);
  for(const node of document.querySelectorAll('[data-hint]')) {
    node.title=label(node.dataset.hint);
    node.setAttribute('aria-label',node.title);
  }
  search.placeholder=$('#find').title;
  search.setAttribute('aria-label',search.placeholder);
  hosts.replaceChildren();
  machines.forEach((m,id)=>{
    const row=document.createElement('button');
    row.role='option';
    row.className=m.online?'host':'host off';
    row.dataset.id=id;
    const detail=m.online?(m.control?m.os:m.os+' · '+tr('仅查看','View only')):tr('离线','Offline');
    row.innerHTML=`${icon(id===2?'laptop':'screen')}<span>${label(m.title)}<small>${detail}</small></span><b></b>`;
    row.onclick=event=>choose(id,event.detail>0);
    row.ondblclick=()=>{if(stage!=='connecting') start()};
    hosts.append(row);
  });
  filter();
}
function detail() {
  const m=selected();
  const pending=stage==='connecting',failed=stage==='failed';
  for(const row of hosts.children) {
    const active=Number(row.dataset.id)===index;
    row.setAttribute('aria-selected',String(active));
    row.tabIndex=active?0:-1;
  }
  $('.center').className='center'+(!m.online?' offline':pending?' busy':failed?' error':'');
  $('#name').textContent=label(m.title);
  const state=failed?tr('连接中断，请重试','Connection lost. Try again.'):pending?tr('正在连接…','Connecting…'):!m.online?tr('离线','Offline'):
    m.control?tr('在线','Online'):tr('仅查看','View only');
  $('.subtitle').innerHTML=(pending||failed?'':'<b></b>')+`${state} · ${m.os}`;
  button.classList.toggle('suggested',!pending && m.online);
  button.disabled=!m.online||!$('#empty').hidden;
  button.querySelector('svg').style.display=pending?'none':'';
  button.querySelector('span').textContent=pending?tr('取消','Cancel'):failed?tr('重试','Retry'):
    m.online?tr('连接','Connect'):tr('无法连接','Unavailable');
  $('#files').disabled=!m.online||pending||!$('#empty').hidden;
}
function choose(id,animated=false) {
  if(index===id)return;
  if(stage==='connecting')scene.removeAttribute('src');
  generation++;
  stage='idle';
  index=id;
  detail();
  for(const motion of $('#name').getAnimations())motion.cancel();
  if(animated)animate($('#name'),[{opacity:.25,transform:'translateY(4px)'},{opacity:1,transform:'none'}],135);
}
function filter() {
  const q=search.value.trim().toLowerCase();
  const matches=[];
  machines.forEach((m,i)=>{
    const found=(m.title+' '+m.os+' '+m.alias).toLowerCase().includes(q);
    hosts.children[i].hidden=!found;
    if(found) matches.push(i);
  });
  $('#empty').hidden=!!matches.length;
  if(!matches.length&&stage==='connecting')home();
  if(matches.length&&!matches.includes(index))choose(matches[0]);
  else detail();
}
function toggleSearch(open) {
  if(open) sidebar(true);
  $('#filter').hidden=!open;
  $('#find').setAttribute('aria-pressed',String(open));
  if(open) {search.focus();search.select()}
  else {search.value='';filter();hosts.children[index].focus()}
}
function sidebar(open) {
  shell.classList.toggle('reduced',!open);
  $('#sidebar').setAttribute('aria-expanded',String(open));
}
$('#sidebar').onclick=()=>sidebar(shell.classList.contains('reduced'));
$('#find').onclick=()=>toggleSearch($('#filter').hidden);
search.oninput=filter;
function home() {
  generation++;
  scene.removeAttribute('src');
  stage='idle';
  detail();
  originalFocus?.focus({preventScroll:true});
}
async function start() {
  if(!selected().online||!$('#empty').hidden)return;
  if(stage==='connecting'){home();return}
  originalFocus=document.activeElement.closest('.host, #search, #connect')||button;
  const token=++generation;
  stage='connecting';
  detail();
  const fail=failOnce;
  failOnce=false;
  scene.src='../assets/workspace.svg';
  const [ready]=await Promise.all([scene.decode().then(()=>true,()=>false),new Promise(done=>setTimeout(done,900))]);
  if(token!==generation)return;
  if(fail||!ready) {
    scene.removeAttribute('src');
    stage='failed';
    detail();
    return;
  }
  stage='view';
  $('#appmenu').hidePopover();
  shell.hidden=true;
  viewer.hidden=false;
  $('#title').textContent=label(selected().title);
  toolbar(!$('#focus').checked);
  fit(scale.value==='fit');
  ownership(false);
  viewport.focus({preventScroll:true});
  animate(viewer,[{opacity:.6,transform:'scale(.985)'},{opacity:1,transform:'none'}]);
}
button.onclick=start;
function fit(fitWindow) {
  viewport.classList.toggle('actual',!fitWindow);
  $('#size').setAttribute('aria-pressed',String(!fitWindow));
  $('#size').title=fitWindow?tr('原始大小','Actual size'):tr('适应窗口','Fit to window');
  $('#size').setAttribute('aria-label',$('#size').title);
  if(!fitWindow) {
    viewport.scrollLeft=(viewport.scrollWidth-viewport.clientWidth)/2;
    viewport.scrollTop=(viewport.scrollHeight-viewport.clientHeight)/2;
  }
}
function toolbar(open) {
  $('#viewer header').hidden=!open;
  $('#reveal').hidden=open;
}
function ownership(requested) {
  owned=Boolean(requested&&selected().control&&!viewer.hidden&&document.hasFocus()&&!document.hidden);
  const mode=owned?tr('控制中','In control'):tr('仅查看','View only');
  $('#mode').textContent=mode;
  $('#reveal span').textContent=mode;
  $('#take').hidden=!selected().control;
  $('#take').classList.toggle('suggested',!owned);
  $('#take span').textContent=owned?tr('释放控制','Release'):tr('接管控制','Take control');
  $('#take').title=owned?tr('右 Ctrl 或鼠标侧键释放','Right Ctrl or mouse back to release'):tr('接管控制','Take control');
  pointer.hidden=!owned;
  if(owned) {
    pointer.style.transform=`translate(${viewport.scrollLeft+viewport.clientWidth/2}px,${viewport.scrollTop+viewport.clientHeight/2}px)`;
    viewport.focus({preventScroll:true});
  }
}
function release() {
  if (owned) ownership(false);
}
function leave() {
  release();
  viewer.hidden=true;
  shell.hidden=false;
  home();
}
$('#take').onclick=()=>ownership(!owned);
$('#leave').onclick=leave;
$('#size').onclick=()=>fit(viewport.classList.contains('actual'));
$('#reveal').onclick=()=>toolbar(true);
$('#hide').onclick=()=>toolbar(false);
window.onblur=release;
document.onvisibilitychange=()=>{if(document.hidden) release()};
for(const name of ['mousedown','mouseup','auxclick']) window.addEventListener(name,e=>{
  if(viewer.hidden || (e.button!==3&&e.button!==4)) return;
  e.preventDefault();
  release();
});
viewport.onpointermove=e=>{
  if(!owned)return;
  const r=viewport.getBoundingClientRect();
  const tx=Math.max(12,Math.min(e.clientX-r.left,viewport.clientWidth-12));
  const ty=Math.max(12,Math.min(e.clientY-r.top,viewport.clientHeight-12));
  pointer.style.transform=`translate(${tx+viewport.scrollLeft}px,${ty+viewport.scrollTop}px)`;
};
function show(title,body) {
  $('dialog h1').textContent=title;
  $('#info').textContent='';
  $('#body').innerHTML=body;
  dialog.showModal();
}
function shortcuts() {
  show($('#shortcuts').title, [
    [tr('搜索电脑','Search computers'),'Ctrl + F'],
    [tr('选择电脑','Select computer'),'↑ / ↓'],
    [tr('连接','Connect'),'Enter'],
    [tr('显示工具栏','Toggle toolbar'),'F11'],
    [tr('释放控制','Release control'),tr('右 Ctrl / F8','Right Ctrl / F8')],
    [tr('取消或返回','Cancel or back'),'Esc'],
  ].map(([label,key])=>`<div class="pair"><span>${label}</span><kbd>${key}</kbd></div>`).join(''));
}
$('#files').onclick=()=>{
  show(label(selected().title),[tr('需求草案.pdf','Requirements.pdf'),tr('海边.jpg','Seaside.jpg')].map((file,id)=>
   `<button class="pair"><span>${file}</span><kbd>${id?'3.2 MB':'628 KB'}</kbd>${icon('download')}</button>`).join(''));
  for(const item of $('#body').children) item.onclick=()=>$('#info').textContent=tr('模拟下载完成','Demo download complete');
};
$('#close').onclick=()=>dialog.close();
$('#shortcuts').onclick=shortcuts;
$('#appmenu').onclick=e=>{
  const node=e.target.closest('button');
  if(!node)return;
  $('#appmenu').hidePopover();
  if(node.id==='keyboardMenu')shortcuts();
  if(node.id==='theme')root.dataset.theme=root.dataset.theme==='dark'?'light':'dark';
  if(node.id==='lang'){english=!english;localize()}
  if(node.id==='fail'){toggleSearch(false);failOnce=true;choose(0);start()}
};
document.addEventListener('keydown',e=>{
  if(dialog.open||$('#appmenu').matches(':popover-open')||e.isComposing)return;
  if(!viewer.hidden) {
    if(!['F11','Escape','F8','ControlRight','BrowserBack'].includes(e.code))return;
    e.preventDefault();
    if(e.repeat)return;
    if(e.code==='F11')toolbar($('#viewer header').hidden);
    else if(e.code==='Escape'&&!owned)leave();
    else release();
    return;
  }
  if(e.ctrlKey&&e.key.toLowerCase()==='f') {e.preventDefault();toggleSearch(true);return}
  if(e.ctrlKey&&e.key==='?') {e.preventDefault();shortcuts();return}
  if(e.key==='Escape'&&!e.repeat) {
    if(stage==='connecting'||stage==='failed')home();
    else if(!$('#filter').hidden)toggleSearch(false);
    return;
  }
  if(e.target.matches('select'))return;
  const visible=Array.from(hosts.children).filter(row=>!row.hidden);
  if(!visible.length)return;
  if(e.key==='ArrowDown'||e.key==='ArrowUp') {
    e.preventDefault();
    const next=(visible.indexOf(hosts.children[index])+(e.key==='ArrowDown'?1:-1)+visible.length)%visible.length;
    const row=visible[next]; choose(Number(row.dataset.id));
    if(e.target!==search)row.focus();
  }
  if(e.key==='Enter'&&(e.target===search||e.target===document.body||e.target.closest('.host'))) {
    e.preventDefault();if(!e.repeat)start();
  }
});
localize();
