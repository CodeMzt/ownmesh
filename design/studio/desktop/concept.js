'use strict';
const query = new URLSearchParams(location.search);
const $ = id => document.getElementById(id);
const root = document.documentElement;
const en = query.get('lang') === 'en';
const t = (zh,eng) => en ? eng : zh;
root.lang = t('zh-CN','en');
root.dataset.theme = query.get('theme')==='dark'?'dark':'light';
root.dataset.motion = query.get('motion')==='reduce'?'reduce':'normal';
const paths = {
  pc:'M4 3.5h16q2 0 2 2v11q0 2-2 2H4q-2 0-2-2v-11q0-2 2-2ZM12 19v2.5m-5 0h10',
  tower:'M7 2h10q2 0 2 2v13q0 2-2 2H7q-2 0-2-2V4q0-2 2-2ZM8 6h8m-8 3h8m-5 6h2m-5 4v2m8-2v2',
  laptop:'M5 4h14q2 0 2 2v11H3V6q0-2 2-2ZM1.5 20h21',
  gear:'M10 2h4l1 3 2 .9 3-.6 2 3.5-2 2.2v2l2 2.2-2 3.5-3-.6-2 .9-1 3h-4l-1-3-2-.9-3 .6-2-3.5L4 13v-2L2 8.8l2-3.5 3 .6L9 5ZM15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0Z',
  theme:'M21.5 12a9.5 9.5 0 1 0-19 0 9.5 9.5 0 0 0 19 0ZM12 2.5V21m3-17v16m3-15v14',
  plus:'M4 12h16M12 4v16',
  find:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
  network:'M12 8v4M6 16l6-4 6 4M15 5a3 3 0 1 1-6 0 3 3 0 1 1 6 0ZM8 18a3 3 0 1 1-6 0 3 3 0 1 1 6 0Zm14 0a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
  folder:'M2 8V6q0-2 2-2h5l3 3h8q2 0 2 2v9q0 2-2 2H4q-2 0-2-2ZM2 9h20',
  clip:'M8 4H6q-2 0-2 2v14q0 2 2 2h12q2 0 2-2V6q0-2-2-2h-2M8 3q0-1 1-1h6q1 0 1 1v2q0 1-1 1H9q-1 0-1-1ZM8 11h8m-8 4h6',
  clock:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2',
  arrow:'M19 12H4m7-7-7 7 7 7',caret:'m9 6 6 6-6 6',
  close:'M5 5l14 14M19 5 5 19',
  pointer:'M5 3 8 20l4-6 7-1ZM14 14l5 6',
  file:'M5 4q0-2 2-2h7l5 5v13q0 2-2 2H7q-2 0-2-2Zm9-2v6h5M8 12h7m-7 4h5',
  get:'M12 3v12m-5-5 5 5 5-5M3 16v4h18v-4',next:'M4 12h16m-7-7 7 7-7 7',
};
const icon = (name,size=18) => `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.52" stroke-linejoin="round" stroke-linecap="round" aria-hidden="true"><path d="${paths[name]}"/></svg>`;
const devices = [
  {name:t('书房电脑','Study PC'),os:'Windows 11',icon:'pc',color:'ice',online:true,control:true,last:t('今天 10:24','Today, 10:24')},
  {name:t('工作站','Workstation'),os:'Ubuntu',icon:'tower',color:'amber',online:true,control:false,last:t('昨天 17:31','Yesterday, 17:31')},
  {name:t('旅行笔记本','Travel laptop'),os:'Windows 11',icon:'laptop',color:'mist',online:false,control:true,last:t('周二 16:28','Tuesday, 16:28')}
];
const files = [
  {name:t('项目资料','Project files'),size:'',icon:'folder'},
  {name:t('需求草案.pdf','Requirements.pdf'),size:'628 KB',icon:'file'},
  {name:t('海边.jpg','Seaside.jpg'),size:'3.2 MB',icon:'file'}
];
const shell=$('shell'), list=$('list'), detail=$('detail'), session=$('session');
const filter=$('filter'), modal=$('dialog');
const folder=t('文件','Files'), remote=t('远程桌面','Remote desktop');
let selected=0, state='home', attempt=0, notification;
const active = () => devices[selected];
// Keep the device planes alive across selection and connection state changes.
const glass=$('glass').content.querySelector('svg');
const planes=Array.from(glass.querySelectorAll(':scope > g')).reverse();
const stack=[...planes];
function bringForward(index,animate){
  for(const item of planes)for(const previous of item.getAnimations())previous.cancel();
  const plane=planes[index], from=stack.indexOf(plane);
  if(!from)return;
  stack.splice(from,1);stack.unshift(plane);
  glass.append(plane);
  stack.forEach((item,depth)=>{
    const axis=depth===0?from:depth<=from?-1:0;
    item.setAttribute('class',['near','middle','far'][depth]);
    item.setAttribute('transform',`matrix(.96 .33 0 .98 ${99+depth*52} ${64-depth*25})`);
    if(animate && axis && root.dataset.motion!=='reduce' && !matchMedia('(prefers-reduced-motion: reduce)').matches){
      item.animate([{translate:`${52*axis}px ${-25*axis}px`},{translate:'0px 0px'}],
        {duration:210,easing:'cubic-bezier(.15,.72,.28,1)'});
    }
  });
}
function setup() {
  const decorate=(id,key,label)=>{
    const button=$(id);
    button.title=label;button.setAttribute('aria-label',label);button.innerHTML=icon(key);
  };
  decorate('appearance','theme',t('切换浅色与深色','Toggle theme'));
  decorate('settings','gear',t('设置','Settings'));
  decorate('add','plus',t('添加电脑','Add computer'));
  shell.querySelector('h1').textContent=t('我的电脑','My computers');
  filter.placeholder=t('搜索电脑','Find a computer');
  filter.setAttribute('aria-label',filter.placeholder);
  filter.nextElementSibling.nextElementSibling.innerHTML=icon('find',16);
  $('network').innerHTML=icon('network',19)+t('组网已连接','Mesh connected');
  list.innerHTML=devices.map((d,i)=>`<button data-device="${i}" class="item" title="${d.name}">
    <span class="glyph">${icon(d.icon,22)}<i class="${d.online?'live':''}"></i></span>
    <span>${d.name}<small>${d.os}${!d.online?' · '+t('离线','Offline'):!d.control?' · '+t('仅查看','View only'):''}</small></span><span class="sr">${d.online?t('在线','Online'):''}</span>
  </button>`).join('');
}
function inspect(i,animate=false) {
  selected=i;
  const d=active();
  for(const item of list.children) item.setAttribute('aria-pressed',String(Number(item.dataset.device)===i));
  detail.dataset.color=d.color;
  detail.innerHTML=`<div class="inner">
    <div class="device">
      <div class="hero">
        <div class="identity">
          <h2>${d.name}</h2>
          <p><i class="${d.online?'live':''}"></i>${d.online?t('在线','Online'):t('离线','Offline')}<span>${d.os}</span></p>
        </div>
        <div class="actions">
          <button data-action="connect" class="primary" ${d.online?'':'disabled'}>${icon('pc',17)}${d.control?remote:t('仅查看','View only')}</button>
          <button data-action="files" ${d.online?'':'disabled'}>${icon('folder',17)}${t('打开文件','Open files')}</button>
        </div>
        <div class="waiting" hidden><span role="status">${t('正在连接…','Connecting…')}</span>
          <button data-action="home">${t('取消','Cancel')}</button>
        </div>
      </div>
    </div>
    <div class="details">
      <h3>${t('访问权限','Permissions')}</h3>
      <dl>${[
        ['pointer',remote,d.control?t('可查看和控制','View and control'):t('仅查看','View only')],
        ['folder',t('共享文件','Shared files'),d.control?t('可读写','Read and write'):t('只读','Read only')],
        ['clip',t('剪贴板','Clipboard'),d.control?t('手动传送文本','Manual text sharing'):t('已关闭','Off')]
      ].map(([key,label,value])=>`<div><dt>${icon(key)}${label}</dt><dd>${value}</dd></div>`).join('')}</dl>
      <p class="last">${icon('clock',15)}${t('上次连接','Last connected')} · ${d.last}</p>
    </div>
  </div>`;
  detail.querySelector('.device').prepend(glass);
  bringForward(i,animate);
}
function tell(text) {
  clearTimeout(notification);$('notice').textContent=text;
  if (text) notification=setTimeout(()=>{$('notice').textContent='';},2400);
}
function showPane(next) {
  state=next;session.hidden=false;shell.hidden=true;
  if (parent!==window) parent.postMessage({type:'ownmesh:screen',screen:next==='files'?'files':'remote'},'*');
}
function home() {
  if(state==='connecting')linking(false);
  attempt++;state='home';session.replaceChildren();session.hidden=true;shell.hidden=false;
  tell('');
  list.children[selected].focus();
  if(parent!==window) parent.postMessage({type:'ownmesh:screen',screen:'home'},'*');
}
function drawControls() {
  const d=active(),control=state==='control';
  session.querySelector('.commands').innerHTML=`<strong>${d.name}</strong>
    <span>${control?t('控制中','Controlling'):t('仅查看','View only')}</span>
    ${d.control?`<button class="primary" data-action="capture">${icon('pointer',16)}${control?t('释放输入','Release input'):t('接管控制','Take control')}</button>`:''}
    <button data-action="files">${icon('folder',16)}${folder}</button>
    <button data-action="home">${icon('close',16)}${t('断开','Disconnect')}</button>`;
}
function release() {
  if(state==='control') {state='view';tell('');drawControls();}
}
function linking(busy) {
  shell.classList.toggle('connecting',busy);
  for(const element of shell.querySelectorAll('header,aside'))element.inert=busy;
  detail.querySelector('.actions').hidden=busy;
  detail.querySelector('.waiting').hidden=!busy;
  if(busy)detail.querySelector('.waiting button').focus({preventScroll:true});
}
async function connect() {
  if (!active().online || state==='connecting')return;
  const id=++attempt;
  state='connecting';session.hidden=true;shell.hidden=false;
  session.replaceChildren();linking(true);
  // Simulated connection latency only. No image or network request before Connect.
  await new Promise(resolve=>setTimeout(resolve,730));
  if(id!==attempt)return;
  const image=new Image();
  image.src='../assets/workspace.svg';
  image.alt=active().name;
  try {await image.decode();}catch{if(id===attempt){home();tell(t('预览不可用','Preview unavailable'));}return;}
  if(id!==attempt)return;
  linking(false);showPane('view');
  session.innerHTML='<div class="commands"></div>';
  session.append(image);
  drawControls();
  session.querySelector('button').focus({preventScroll:true});
}
function browse(nested=false) {
  if (!active().online) return;
  if(state==='connecting')linking(false);
  attempt++;
  showPane('files');tell('');
  const rows=nested?[{name:t('会议记录.txt','Notes.txt'),size:'18 KB',icon:'file'}]:files;
  session.innerHTML=`<div class="commands"><button data-action="${nested?'files':'home'}" aria-label="${t('返回','Back')}">${icon('arrow')}</button>
    <strong>${active().name}　/　${nested?files[0].name:folder}</strong>
    <span>${active().control?t('可读写','Read and write'):t('只读','Read only')}</span>
    <button data-action="connect">${icon('pc')}${remote}</button></div>
    <div class="files">${rows.map(item=>`<button data-action="${item.icon==='folder'?'open':'download'}">${icon(item.icon)}${item.name}<small>${item.size}</small>${icon(item.icon==='folder'?'caret':'get')}</button>`).join('')}</div>`;
  session.querySelector('button').focus({preventScroll:true});
}
function popup(title,content) {
  modal.innerHTML=`<h3>${title}</h3>${content}<button class="primary" data-action="close">${t('完成','Done')}</button>`;
  modal.showModal();
}
setup();inspect(selected);
$('appearance').onclick=()=>{root.dataset.theme=root.dataset.theme==='light'?'dark':'light';};
$('settings').onclick=()=>popup(t('设置','Settings'),`<label><input type="checkbox" ${root.dataset.motion==='reduce'?'checked':''}>${t('减少动态效果','Reduce motion')}</label>`);
modal.onchange=e=>{root.dataset.motion=e.target.checked?'reduce':'normal';};
$('add').onclick=()=>popup(t('添加电脑','Add computer'),`<p>${t('在管理台添加电脑后，在那台电脑上导入配置包并授权访问。','Add a computer in the console, then import its setup bundle and grant access.')}</p>`);
list.onclick=e=>{
  const item=e.target.closest('button');
  if(!item)return;
  const i=Number(item.dataset.device);
  if(selected===i){if(e.detail===2)connect();return;}
  inspect(i,e.detail>0);
};
document.addEventListener('click',e=>{
  const button=e.target.closest('[data-action]');
  if(!button)return;
  switch(button.dataset.action){
    case 'close':modal.close();break;
    case 'connect':connect();break;
    case 'files':browse();break;
    case 'open':browse(true);break;
    case 'download':tell(t('已模拟下载','Download simulated'));break;
    case 'home':home();break;
    case 'capture':
      if(!active().control||!document.hasFocus()||document.hidden)return;
      if(state==='view'){state='control';drawControls();tell(t('按右 Ctrl 释放输入','Press Right Ctrl to release input'));}
      else release();
      session.querySelector('[data-action=capture]')?.focus({preventScroll:true});
  }
});
filter.oninput=()=>{
  const text=filter.value.toLowerCase().trim();
  for(const item of list.children)item.hidden=!item.textContent.toLowerCase().includes(text);
  const first=list.querySelector('button:not([hidden])');
  if(first&&list.children[selected].hidden)inspect(Number(first.dataset.device));
  list.classList.toggle('empty',!first);
  detail.hidden=!first;
};
document.addEventListener('keydown',e=>{
  if(modal.open||e.isComposing)return;
  if(e.key==='Enter'&&e.repeat){e.preventDefault();return}
  if(state!=='home'){
    if(e.key==='Escape') {e.preventDefault();if(state==='control')release();else home();}
    if(e.code==='ControlRight')release();
    return;
  }
  if(e.ctrlKey&&e.key.toLowerCase()==='k'){e.preventDefault();filter.select();filter.focus();return;}
  if(e.key==='Escape'&&e.target===filter&&filter.value){
    e.preventDefault();filter.value='';filter.oninput();return;
  }
  if(!list.contains(e.target)&&e.target!==filter&&e.target!==document.body)return;
  const rows=Array.from(list.querySelectorAll('button:not([hidden])'));
  if(!rows.length)return;
  if(e.key==='Enter'&&e.target!==document.body){
    e.preventDefault();
    if(list.contains(e.target))inspect(Number(e.target.dataset.device));
    connect();
    return;
  }
  if(!['ArrowUp','ArrowDown'].includes(e.key))return;
  e.preventDefault();
  const index=e.target===document.body?rows.indexOf(list.children[selected]):rows.indexOf(e.target);
  const next=index<0?0:Math.max(0,Math.min(rows.length-1,index+(e.key==='ArrowDown'?1:-1)));
  rows[next].focus();
  inspect(Number(rows[next].dataset.device));
});
window.addEventListener('blur',release);
document.addEventListener('visibilitychange',()=>{if(document.hidden)release();});
if(query.get('screen')==='files')browse();
if(query.get('screen')==='remote')connect();
