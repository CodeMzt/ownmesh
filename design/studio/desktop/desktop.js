'use strict';
// Offline, in-memory design study. No native bridge, storage or data requests.
const params = new URLSearchParams(location.search);
const root = document.documentElement;
const app = document.getElementById('app');
const sheet = document.getElementById('sheet');
const notice = document.getElementById('notice');
const focus = params.get('variant') === 'b';
const en = params.get('lang') === 'en';
const t = (zh, eng) => en ? eng : zh;
root.lang = t('zh-CN', 'en');
root.dataset.variant = focus ? 'b' : 'a';
root.dataset.theme = params.get('theme') === 'dark' ? 'dark' : 'light';
root.dataset.motion = params.get('motion') === 'reduce' ? 'reduce' : 'normal';

const devices = [
  { name: t('书房电脑', 'Study PC'), os: 'Windows 11', status: 'online', mode: t('可控制 · 可读写', 'Control · Read & write') },
  { name: t('工作站', 'Workstation'), os: 'Ubuntu', status: 'online', mode: t('仅查看 · 只读', 'View only · Read only') },
  { name: t('旅行笔记本', 'Travel laptop'), os: 'Windows 11', status: 'offline', mode: t('2 小时前在线', 'Online 2 hours ago') },
];
const folder = t('项目资料', 'Project files');
const files = [
  { type:'folder', name:folder, size:'—', date:t('今天 10:18','Today, 10:18') },
  { type:'pdf', name:t('需求草案.pdf', 'Requirements.pdf'), size:'628 KB', date:t('昨天 16:20','Yesterday, 16:20') },
  { type:'photo', name:t('海边.jpg','Seaside.jpg'), size:'3.2 MB', date:t('昨天 14:32','Yesterday, 14:32') },
];
const nested = [{ type:'txt', name:t('会议记录.txt','Notes.txt'),size:'18 KB',date:t('周二 11:26','Tue, 11:26') }];
const names = {
  home:t('我的电脑','My computers'), files:t('文件','Files'), remote:t('远控','Remote'),
  devices:t('设备管理','Manage devices'), start:t('连接这台电脑','Connect this computer')
};
let screen = Object.hasOwn(names,params.get('screen')) ? params.get('screen') : 'home';
let current = 0, controlling = false, inFolder = false, tucked = false, last = 0, timer;
const icons = {
  back:'M20 12H4m7-7-7 7 7 7', next:'m9 6 6 6-6 6', down:'m6 9 6 6 6-6',
  plus:'M12 4v16M4 12h16', close:'M5 5l14 14M19 5 5 19',
  desktop:'M3 4h18v13H3zM12 17v4M8 21h8', laptop:'M4 5h16v13H4zM2 20h20',
  control:'M5 3 8 20l4-6 7-1ZM14 14l5 6', eye:'M2 12q10-15 20 0-10 15-20 0ZM15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z',
  folder:'M2 7V5q0-1 1-1h7l2 3h9q1 0 1 1v11q0 1-1 1H3q-1 0-1-1ZM2 9h20',
  get:'M12 3v12m-5-5 5 5 5-5M3 16v4h18v-4', upload:'M12 16V3M7 8l5-5 5 5M3 16v4h18v-4',
  sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1m0-14-1 1M6 18l-1 1',
  moon:'M20 15A9 9 0 0 1 9 4a9 9 0 1 0 11 11Z',
  devices:'M3 5h12v10H3ZM9 15v4m-4 0h8m4-10h5v11h-5z',
  search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
  clock:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 7v5l3 2',
  collapse:'m6 15 6-6 6 6', power:'M12 2v10M6 5a9 9 0 1 0 12 0',
  dots:'M4 12h.8m6.8 0h.8m6.8 0h.8', ok:'m4 12 5 5L20 6',
};
const icon = (id, size=18) => `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="${id==='dots'?3:1.7}" aria-hidden="true"><path d="${icons[id]}"/></svg>`;
const button = (action,label,id='',style='',title='') =>
  `<button data-act="${action}" class="${style}" ${title?`aria-label="${title}" title="${title}"`:''}>${id?icon(id):''}${label}</button>`;
const brand = `<div class="brand"><svg viewBox="0 0 32 32" width="31" height="31" aria-hidden="true"><path d="M26 14a10.5 10.5 0 1 1-9-8.5" fill="none" stroke="currentColor" stroke-width="3.2" stroke-linecap="round"/><circle cx="23.8" cy="7.8" r="3.5" fill="var(--blue)"/></svg>OwnMesh</div>`;
const theme = () => button('theme','',root.dataset.theme==='dark'?'sun':'moon','icon',t('切换外观','Change theme'));
const online = `<span class="online network">${t('已组网','Connected')}</span>`;
const presence = d => `<span class="${d.status}">${d.status==='online'?t('在线','Online'):t('离线','Offline')}</span>`;

function computer(i) {
  const color = [
    ['#2B8FFF','#083492','#29DBDF','#BCEBFF','#1D4FE3'],
    ['#F09866','#762058','#FFB05A','#FFE6BB','#D84258'],
    ['#B6C1D2','#798498','#E5ECF5','#F8FAFE','#97A6BB'],
  ][i];
  const id = 'device'+i;
  return `<svg class="computer" viewBox="0 0 400 280" fill="none" aria-hidden="true">
    <defs>
      <linearGradient id="${id}glass" x2=".8" y2="1"><stop stop-color="#5B6880"/><stop offset=".3" stop-color="#19283D"/><stop offset="1" stop-color="#0B1729"/></linearGradient>
      <linearGradient id="${id}case" x2=".1" y2="1"><stop stop-color="#778398"/><stop offset=".72" stop-color="#D8E1EC"/><stop offset="1" stop-color="#A2ADBE"/></linearGradient>
      <linearGradient id="${id}sky" x2=".8" y2="1"><stop stop-color="${color[0]}"/><stop offset="1" stop-color="${color[1]}"/></linearGradient>
      <linearGradient id="${id}a" x1=".3" x2=".4" y2=".95"><stop stop-color="${color[3]}"/><stop offset=".4" stop-color="${color[2]}"/><stop offset="1" stop-color="${color[4]}"/></linearGradient>
      <linearGradient id="${id}b" x2=".8" y2=".7"><stop stop-color="${color[3]}"/><stop offset=".56" stop-color="${color[0]}"/><stop offset="1" stop-color="${color[1]}"/></linearGradient>
      <radialGradient id="${id}shade"><stop stop-color="#1D365D" stop-opacity=".34"/><stop offset="1" stop-color="#1D365D" stop-opacity="0"/></radialGradient>
      <clipPath id="${id}screen"><rect x="28" y="16" width="344" height="194" rx="6"/></clipPath>
    </defs>
    <ellipse cx="200" cy="260" rx="188" ry="17" fill="url(#${id}shade)"/>
    ${i===2?'':`<path d="M166 214h68l5 37 14 6H147l14-6Z" fill="url(#${id}case)"/>
    <rect x="143" y="255" width="114" height="6" rx="3" fill="#ABB8CD"/>
    <path d="M145 256h110" stroke="#F2FAFF"/>`}
    <rect x="18" y="6" width="364" height="219" rx="15" fill="url(#${id}glass)" stroke="#7B899E" stroke-width="2"/>
    <g clip-path="url(#${id}screen)">
      <path d="M28 16H372V210H28Z" fill="url(#${id}sky)"/>
      <path d="M0 171C142 179 136 52 224-7L391-4V256H0Z" fill="url(#${id}a)"/>
      <path d="M0 203C187 172 120 37 392 6V235H0Z" fill="url(#${id}b)"/>
      <path d="M8 226C153 206 258 35 380 93V244H8Z" fill="url(#${id}a)"/>
      <path d="M25 210C186 175 208 54 396 174V220H20Z" fill="url(#${id}b)"/>
    </g>
    ${i===2?`<path d="M18 224h364l17 26q-4 7-16 7H17q-12 0-16-7Z" fill="url(#${id}case)"/><path d="M32 229h336l8 15H24Z" fill="#42536D"/>`:'<circle cx="364" cy="217" r="1.5" fill="#ACE5FF"/>'}
  </svg>`;
}

function nav() {
  return `<header class="navbar">${brand}
    <nav>${['home','devices'].map(n=>button(n,names[n],'',n===screen?'here':'')).join('')}</nav>
    <div class="right">${online}${theme()}</div>
  </header>`;
}
function rail() {
  return `<aside>${brand}
    <div class="rail-head">${button('home',names.home,'','bare') }
      ${button('add','','plus','icon',t('添加设备','Add device'))}</div>
    <nav>${devices.map((d,i)=>`<button class="rail-device ${i===current && screen!=='devices'?'here':''}" data-act="select:${i}">
      ${icon(i===2?'laptop':'desktop',23)}<span>${d.name}<small>${d.os}</small></span><i class="${d.status}" title="${d.status==='online'?t('在线','Online'):t('离线','Offline')}"></i></button>`).join('')}</nav>
    <div class="rail-end">${button('devices',names.devices,'devices',screen==='devices'?'here':'')}
      <div>${online}${theme()}</div>
    </div>
  </aside>`;
}

function actions(i) {
  const d=devices[i];
  if (d.status==='offline') return button('detail:'+i,t('查看详情','Details'),'next','ghost');
  return button('remote:'+i,i===1?t('仅查看','View only'):focus?t('远程控制','Control'):names.remote,i===1?'eye':'control',i===1&&!focus?'secondary':'primary') +
    button('files:'+i,focus?t('浏览文件','Browse files'):names.files,'folder','secondary');
}
function home() {
  if (focus) {
    const d=devices[current];
    return `<main class="focus-home">
      <div class="hero">
        ${computer(current)}
        <h1>${d.name}</h1>
        <p class="facts">${presence(d)}<span>${d.os}</span><span>${d.mode}</span></p>
        <div class="actions">${actions(current)}</div>
      </div>
    </main>`;
  }
  return `<main class="page list-home">
    <div class="heading"><h1>${names.home}</h1>
      <label class="search">${icon('search')}<input type="search" aria-label="${t('搜索电脑','Find a computer')}" placeholder="${t('搜索电脑','Find a computer')}"></label>
    </div>
    <ul class="list">${devices.map((d,i)=>`<li data-device="${i}">
      ${computer(i)}
      <div class="identity"><h2>${d.name}${last===i?`<small>${icon('clock',14)}${t('最近使用','Recent')}</small>`:''}</h2>
        <div class="facts">${presence(d)}<span>${d.os}</span>${i===0?'':`<span>${d.mode}</span>`}</div>
      </div>
      <div class="actions">${actions(i)}</div></li>`).join('')}</ul>
    <p id="no-match" hidden>${t('没有匹配的电脑','No matching computers')}</p>
  </main>`;
}
function devicesPage() {
  return `<main class="page">
    <div class="heading"><h1>${names.devices}</h1>${button('add',t('添加设备','Add device'),'plus','primary')}</div>
    <ul class="list managed">${devices.map((d,i)=>`<li>
      ${icon(i===2?'laptop':'desktop',25)}
      <div class="identity"><h2>${d.name}</h2><div class="facts">${presence(d)}<span>${d.os}</span></div></div>
      <span class="mode">${d.mode}</span>${button('detail:'+i,t('详情','Details'),'next','ghost')}
    </li>`).join('')}</ul>
  </main>`;
}

function start() {
  return `<main class="start"><div class="art"><img src="../assets/connected.svg" alt=""></div>
    <div class="intro">${brand}<h1>${names.start}</h1>
    <p>${t('从管理台下载这台电脑的配置包，或向管理员索取。','Download a setup bundle for this computer from the console, or ask your administrator for one.')}</p>
    ${button('import',t('导入配置包','Import setup bundle'),'get','primary')}
    </div>${theme()}</main>`;
}

function workstation() {
  return `<div class="workhead">
    ${button('home','','back','icon',names.home)}
    <strong>${devices[current].name}</strong>
    <nav>${['remote','files'].map(n=>button(n,names[n],n==='files'?'folder':'desktop',n===screen?'here':'')).join('')}</nav>
  </div>`;
}
function remote() {
  const allow=current===0;
  return `<main class="remote ${tucked?'tucked':''}">
    <div class="stage"><img src="../assets/workspace.svg" alt="${devices[current].name}" draggable="false"></div>
    <div class="tools">${workstation()}
      <div class="right">${allow ? button('control',controlling?t('释放输入','Release input'):t('接管控制','Take control'),'control','take') : ''}
        <span class="remote-state">${controlling?t('控制中','Controlling'):t('仅查看','View only')}</span>
        ${button('home',t('断开','Disconnect'),'power','leave')}
        ${focus?button('hide','','collapse','icon',t('收起工具栏','Hide controls')):''}
      </div>
    </div>
    ${focus && tucked?button('show','','down','reveal',t('展开工具栏','Show controls')):''}
  </main>`;
}
function itemArt(type) {
  if (type==='folder') return '<svg class="folder" viewBox="0 0 72 58" fill="none" aria-hidden="true"><path d="M2 52V8Q2 2 8 2H28l8 8h28q6 0 6 6v36q0 4-6 4H8q-6 0-6-4Z" fill="#3385D1"/><path d="M6 15h60v27H6Z" fill="#E9F6FD"/><rect x="2" y="19" width="68" height="37" rx="6" fill="#6EBBF2"/></svg>';
  return `<span aria-hidden="true" class="file-art ${type}">${type==='photo'?'':type.toUpperCase()}</span>`;
}
function filePage() {
  const title=t('共享目录','Shared folder');
  const list = inFolder?nested:files;
  return `<main class="file-page">
    ${workstation()}
    <div class="file-body">
      <div class="heading">
        <h1>${inFolder?button('up',title,'back','ghost')+icon('next',15)+folder:title}</h1>
        ${current===0?button('upload',t('上传文件','Upload file'),'upload','primary'):'<span>'+t('只读','Read only')+'</span>'}
      </div>
      <div class="file-list">
        <div class="table-head"><span>${t('名称','Name')}</span><span>${t('大小','Size')}</span><span>${t('修改时间','Modified')}</span></div>
        ${list.map((file,i)=>`<div class="file-item">
          <button class="file-name" data-act="${file.type==='folder'?'folder':'detailFile:'+i}">${itemArt(file.type)}${file.name}</button>
          <span>${file.size}</span><span>${file.date}</span>
          ${button(file.type==='folder'?'folder':'download:'+i,'',file.type==='folder'?'next':'get','icon',file.type==='folder'?folder:t('下载 ','Download ')+file.name)}
        </div>`).join('')}
      </div>
    </div>
  </main>`;
}

function render() {
  const visibleNav = !['start','remote'].includes(screen);
  const body = {home,devices:devicesPage,start,remote,files:filePage}[screen]();
  app.innerHTML = (visibleNav ? focus?rail():screen==='files'?'':nav() : '') + body;
  document.title='OwnMesh · '+names[screen];
  if (parent!==window) parent.postMessage({type:'ownmesh:screen',screen},'*');
}
function go(next, id=current) {
  if (['remote','files'].includes(next)) {
    if (devices[id].status==='offline') return;
    last=id;
  }
  if (sheet.open) sheet.close();
  hideNotice();
  current=id;screen=next;controlling=false;tucked=false;inFolder=false;
  render();
}
function showDialog(title, content, primary, label) {
  sheet.innerHTML=`<h2>${title}</h2><p>${content}</p>
    <div class="actions">${button('dismiss',t('取消','Cancel'),'','ghost')}${button(primary,label,'','primary')}</div>`;
  sheet.showModal();
}
function hideNotice(){clearTimeout(timer);notice.textContent='';}
function toast(msg) {
  if (sheet.open) sheet.close();
  hideNotice();
  notice.textContent=msg;
  timer=setTimeout(hideNotice,2600);
}
document.addEventListener('click',e=>{
  const trigger=e.target.closest('button[data-act]');
  if (!trigger) return;
  const [act,index]=trigger.dataset.act.split(':');
  const id=index===undefined?current:Number(index);
  const d=devices[id];
  switch(act) {
    case 'home': case 'devices': case 'files': case 'remote': case 'start': return go(act,id);
    case 'select':return go('home',id);
    case 'theme':root.dataset.theme=root.dataset.theme==='dark'?'light':'dark';trigger.innerHTML=icon(root.dataset.theme==='dark'?'sun':'moon');return;
    case 'detail':return showDialog(d.name,d.os+' · '+d.mode,d.status==='online'?'files:'+id:'dismiss',d.status==='online'?t('浏览文件','Browse files'):t('好','OK'));
    case 'add':return showDialog(t('添加设备','Add device'),t('先在管理台创建配置包，然后在新电脑上导入。','Create a setup bundle in the console, then import it on the new computer.'),'start',t('预览首次连接','Preview setup'));
    case 'import':return showDialog(t('核对设备信息','Verify device'),t('模拟配置包 · 书房电脑 · 访问设备','Demo bundle · Study PC · Access device'),'home',t('确认导入','Confirm import'));
    case 'dismiss':return sheet.close();
    case 'control':controlling=!controlling;render();document.querySelector('.take')?.focus({preventScroll:true});if (controlling) toast(t('按右 Ctrl 释放输入','Press Right Ctrl to release input'));return;
    case 'hide':case 'show':tucked=act==='hide';render();document.querySelector(tucked?'.reveal':'[data-act="hide"]')?.focus({preventScroll:true});return;
    case 'folder':case 'up':inFolder=act==='folder';render();return;
    case 'upload':return showDialog(t('上传文件','Upload file'),t('模拟文件 · 会议记录.txt','Demo file · Notes.txt'),'finish',t('模拟上传','Simulate upload'));
    case 'finish':return toast(t('已模拟上传','Upload simulated'));
    case 'detailFile':{
      const file=(inFolder?nested:files)[id];
      return showDialog(file.name,file.size+' · '+file.date,'download:'+id,t('下载','Download'));
    }
    case 'download':return toast(t('已模拟下载 · ','Download simulated · ')+(inFolder?nested:files)[id].name);
  }
});
document.addEventListener('keydown',e=>{
  if(screen!=='remote'||sheet.open||!(e.code==='ControlRight'||e.key==='Escape'))return;
  if(controlling||tucked){controlling=false;tucked=false;hideNotice();render();}
  else if(e.key==='Escape')go('home');
});
document.addEventListener('input',e=>{
  if (!e.target.matches('input[type=search]'))return;
  const query=e.target.value.trim().toLowerCase();
  let count=0;
  for(const item of app.querySelectorAll('[data-device]')){
    const d=devices[item.dataset.device];
    item.hidden=!(d.name+' '+d.os).toLowerCase().includes(query);
    if(!item.hidden)count++;
  }
  document.querySelector('#no-match').hidden=count>0;
});
render();
