// Interactive design study. State and sample data are discarded on reload.
'use strict';

const params = new URLSearchParams(location.search);
const focusMode = params.get('variant') === 'b';
const en = params.get('lang') === 'en';
const t = (zh, english) => en ? english : zh;
const root = document.documentElement;
root.lang = t('zh-CN', 'en');
root.dataset.variant = focusMode ? 'b' : 'a';
root.dataset.theme = params.get('theme') === 'dark' ? 'dark' : 'light';
root.dataset.motion = params.get('motion') === 'reduce' ? 'reduce' : 'normal';
const app = document.querySelector('#app');
const sheet = document.querySelector('#sheet');
const note = document.querySelector('#notice');
const labels = {
  home: t('首页', 'Home'), devices: t('设备', 'Devices'), files: t('文件', 'Files'),
  settings: t('设置', 'Settings'), remote: t('远控', 'Control'),
  network: t('组网', 'Network'), add: t('添加设备', 'Add device'), scan: t('扫描二维码', 'Scan QR code'),
  close: t('关闭', 'Close'), cancel: t('取消', 'Cancel'), back: t('返回', 'Back'),
  upload: t('上传', 'Upload'), download: t('下载', 'Download'), connect: t('连接组网', 'Connect'),
  watch: t('仅查看', 'View only'), keyboard: t('键盘', 'Keyboard'), exit: t('结束', 'End'),
  fit: t('适应', 'Fit'), fill: t('铺满', 'Fill'), more: t('更多', 'More')
};
const computers = [
  {name:t('书房电脑', 'Study PC'), os:'Windows 11', glyph:'desk'},
  {name:t('工作站', 'Workstation'), os:'Ubuntu', glyph:'workstation'},
  {name:t('旅行笔记本', 'Travel laptop'), os:'Windows 11', glyph:'laptop'},
  {name:t('随身手机', 'My phone'), os:'HarmonyOS', glyph:'phone'}
];
const project = t('项目资料', 'Projects');
const draft = t('需求草案.pdf', 'Requirements.pdf');
const photo = t('海边.jpg', 'Seaside.jpg');
const shared = [
  [project, 'folder', ''], [t('图像归档', 'Image archive'), 'folder', ''],
  [draft, 'pdf', '628 KB'], [photo, 'jpg', '3.2 MB'], [t('会议记录.txt', 'Meeting notes.txt'), 'txt', '18 KB']
];
const directories = () => ({
  '': [...shared],
  [project]: [[t('需求变更.pdf','Changes.pdf'),'pdf','821 KB'], [t('访谈记录.docx','Interviews.docx'),'doc','58 KB']],
  [shared[1][0]]: [[t('封面.jpg','Cover.jpg'),'jpg','1.6 MB']]
});
const drives=[directories(),directories()];
let current = 0, connected = true, exitNode = false, page, entry = 'welcome', folder = '', reverse = false;
let fit = true, keyboard = false, control = true, showBar = true;
let noticeTimer, pendingTransfer;
const brand = `<span class="brand">${mark}OwnMesh</span>`;
const arrow = icon('arrow', 15);
const btn = (act, html, css = '', a11y = '') =>
  `<button type="button" data-act="${act}" class="${css}" ${a11y ? `aria-label="${a11y}" title="${a11y}"` : ''}>${html}</button>`;
const tool = (act, glyph, label, css = '') => btn(act, icon(glyph), 'tool ' + css, label);
const status = (online, text = online ? t('在线','Online') : t('离线','Offline')) =>
  `<span class="status ${online ? 'live' : ''}">${text}</span>`;
const deviceStatus = id => connected ? status(id !== 2) : status(false, t('未连接','Disconnected'));
const title = (text, end='') => `<header><h1>${text}</h1>${end}</header>`;
const caption = (text, end='') => `<div class="caption"><h2>${text}</h2>${end}</div>`;
const summary = (name, detail) => `<span class="summary"><strong>${name}</strong><small>${detail}</small></span>`;
const row = (act, glyph, name, end = arrow) => btn(act, icon(glyph) + `<span>${name}</span>` + end, 'row');
const meta = (label, value) => `<div class="meta"><span>${label}</span><b>${value}</b></div>`;
const netButton = () => btn('network', status(connected, connected ? t('已组网','Connected') : t('未连接','Disconnected')) + icon('drop',14), 'net-label');

function toast(text) {
  clearTimeout(noticeTimer);
  note.textContent = text;
  note.classList.add('show');
  noticeTimer = setTimeout(() => note.classList.remove('show'), 2000);
}

function modal(name, content) {
  sheet.innerHTML = `<header><h2>${name}</h2>${tool('close', 'close', labels.close)}</header>${content}`;
  sheet.setAttribute('aria-label', name);
  if (!sheet.open) sheet.showModal();
  sheet.scrollTop = 0;
}

function navigation() {
  return `<nav aria-label="${t('主导航','Main')}"><span class="nav-logo">${brand}</span>
    ${['home','devices','files','settings'].map(key => btn('page:'+key, icon(key, 24) + labels[key], page === key ? 'active' : '')).join('')}
  </nav>`;
}

function deviceHeading(id) {
  const d = computers[id];
  return `<span class="glyph ${id === 2 ? 'muted' : ''}">${icon(d.glyph,25)}</span>` +
    summary(d.name, `${deviceStatus(id)}<span>${d.os}</span>`);
}

function actions(id, primary = true) {
  if (id === 2 || id === 3) return '';
  if (!connected) return btn('connect', labels.connect, 'primary full');
  return `<div class="actions">
    ${btn('remote:'+id, icon(id ? 'eye' : 'remote',20) + (id ? labels.watch : labels.remote), primary ? 'primary' : 'secondary')}
    ${btn('files:'+id, icon('files',20) + (id ? t('只读文件','Read-only files') : labels.files), 'secondary')}
  </div>`;
}

function computer(id) {
  return `<div class="computer">
    ${btn('info:'+id, deviceHeading(id) + arrow,'device-head')}
    ${connected ? actions(id, id === 0) : ''}
  </div>`;
}

function topology() {
  return `<div class="map ${connected ? '' : 'offline'}">
    <svg viewBox="0 0 300 160" preserveAspectRatio="none" aria-hidden="true" fill="none" stroke="currentColor">
      <path d="M150 40 51 105M150 40l99 65" stroke-width="1.4" stroke-dasharray="4 5"/>
      <ellipse cx="150" cy="82" rx="138" ry="62" stroke-opacity=".23"/>
    </svg>
    ${[3,0,1].map(i => btn('info:'+i, icon(computers[i].glyph) + `<span>${computers[i].name}</span>`, 'node')).join('')}
  </div>`;
}

function networkBlock() {
  return `<aside>
    ${caption(t('我的组网','My network'),btn('network',(connected ? (exitNode ? t('已启用出口','Exit node on') : t('仅连接组网','Private network only')) : t('未连接','Disconnected')) + arrow, 'link'))}
    <div class="group">${topology()}</div>
  </aside>`;
}

function home() {
  const others = [0,1,2].filter(id => id !== current);
  const focus = `<div class="hero ${current===1?'work':'study'}">
    ${btn('info:'+current, monitor(false) + `<strong>${computers[current].name}</strong>
      <small>${deviceStatus(current)}<span>${computers[current].os}</span></small>`,'hero-device')}
    ${actions(current)}
  </div>`;
  const list = `<section class="others">
    ${caption(t('其他电脑','Other computers'),btn('page:devices',t('全部','See all') + arrow,'link'))}
    <div class="group">${others.map(id => btn(id === 2 ? 'info:2' : 'pick:'+id, deviceHeading(id) + arrow,'device-head')).join('')}</div>
  </section>`;
  const direct = `<section class="direct">
    ${!connected ? btn('connect', labels.connect, 'primary full') : ''}
    <div class="group">${[0,1,2].map(computer).join('')}</div>
  </section>`;
  return `<div class="home-top">${brand}${netButton()}</div>
    ${title(t('我的电脑','My computers'),tool('add','plus',labels.add,'add'))}
    <div class="home-grid">
      ${focusMode ? focus + `<div>${list}${networkBlock()}</div>` : direct + networkBlock()}
    </div>`;
}

function devices() {
  return title(labels.devices,tool('add','plus',labels.add,'add')) +
    `<label class="search">${icon('search',20)}<input type="search" id="query" autocomplete="off" placeholder="${t('搜索名称或系统','Search by name or OS')}" aria-label="${t('搜索设备','Search devices')}"></label>
    <div class="device-grid"><div>
    ${caption(t('电脑','Computers'))}
    <div class="group">${[0,1,2].map(computer).join('')}</div>
    <p id="empty" hidden>${t('未找到电脑','No computers found')}</p></div>
    <div>${caption(t('本机','This device'))}
      <div class="group">${computer(3)}</div>${networkBlock()}</div></div>`;
}

function showDevice(id) {
  const d = computers[id];
  modal(d.name, `<div class="detail">${meta(t('系统','System'),d.os)}${meta(t('连接状态','Status'),deviceStatus(id))}
    ${id === 3 ? '' : meta(t('远程桌面','Remote desktop'),id === 1 ? labels.watch : t('可控制','Control')) +
    meta(labels.files, id === 1 ? t('只读','Read only') : t('可读写','Read & write'))}
    </div>${id !== 3 ? actions(id) : ''}`);
}

function network() {
  modal(t('我的组网','My network'), topology() +
    meta(t('本机','This device'),computers[3].name) +
    `<div class="detail">${connected ? row('toggleExit','mesh',t('使用网络出口','Use exit node'),switchIcon(exitNode)) : ''}</div>` +
    btn('connect', connected ? t('断开组网','Disconnect') : labels.connect, 'full ' + (connected ? 'secondary' : 'primary')));
}

const switchIcon = on => `<span class="toggle ${on ? 'on' : ''}">${on ? icon('check',12) : ''}</span>`;
function settings() {
  return title(labels.settings) + `<div class="settings">
    <div class="group">${computer(3)}${row('network','mesh',labels.network,netButtonText())}</div>
    ${caption(t('外观','Appearance'))}
    <div class="group">
    ${row('theme','eye',t('深色模式','Dark theme'), switchIcon(root.dataset.theme==='dark'))}
    ${row('motion','fit',t('减少动效','Reduce motion'), switchIcon(root.dataset.motion==='reduce'))}
    </div>
    ${caption(t('设备设置','Setup'))}
    <div class="group">${row('page:start','scan',t('导入配置','Import setup'))}</div>
  </div>`;
}
const netButtonText = () => status(connected,connected?t('已连接','Connected'):t('已断开','Disconnected'));

function folderItems() {
  return drives[current][folder];
}

function directory() {
  if (!connected) return btn('connect',labels.connect,'primary full');
  const items = folderItems();
  const order = items.map((item,i) => i);
  if (reverse) order.reverse();
  const path = folder ? btn('up',icon('back',18)+t('共享目录','Shared'),'link') + arrow + `<strong>${folder}</strong>` : t('共享目录','Shared');
  return `<div class="path"><div>${path}</div>${tool('sort','sort',t('反向排列','Reverse order'))}</div>
    <div class="group">${order.map(i => {
      const [name,kind,size] = items[i];
      const dir = kind === 'folder';
      return btn('item:'+i, thumbnail(kind) + (dir ? `<b>${name}</b>` : summary(name,size)) + (dir ? arrow : icon('down',19)), 'item');
    }).join('')}</div><div id="transfer" aria-live="polite"></div>`;
}

function browserFiles() {
  const d = computers[current];
  const host = btn('switch',icon(d.glyph,20)+d.name+icon('drop',15),'host');
  return title(labels.files, connected && current === 0 ? btn('upload',icon('up',18)+labels.upload,'primary compact') : '') +
    `<div class="file-grid"><div class="sources">${caption(t('电脑','Computers'))}
      ${[0,1].map(i => btn('files:'+i,deviceHeading(i),'device-head '+(i===current?'chosen':''))).join('')}
    </div><div><div class="file-head">${host}${current === 1 ? `<small>${t('只读','Read only')}</small>` : ''}</div>
    ${directory()}</div></div>`;
}

function renamedDraft() {
  const copy=folderItems().filter(f=>f[0].startsWith(draft.slice(0,-4))).length;
  return draft.replace('.pdf',` (${copy}).pdf`);
}

function transfer(name, sending) {
  clearTimeout(pendingTransfer);
  const target = folderItems();
  const bar = document.getElementById('transfer');
  bar.innerHTML = `<div>${summary(name,sending ? t('正在上传','Uploading') : t('正在下载','Downloading'))}${btn('cancel',labels.cancel,'link')}</div><progress></progress>`;
  bar.scrollIntoView({block:'nearest'});
  pendingTransfer = setTimeout(() => {
    if (sending) target.push([name,'pdf','628 KB']);
    render();
    toast(sending ? t('上传完成','Upload complete') : t('已保存到下载目录','Saved to Downloads'));
  }, 2100);
}

function setup() {
  const first = entry === 'welcome';
  const header = `<div class="setup-top">${first ? brand : tool('back','back',labels.back)}${first ? '' : brand}</div>`;
  const description = t('先在管理台添加设备，再扫描二维码。','Add this device in the console, then scan the QR code shown there.');
  const heading = `<h1>${t('加入你的组网','Join your network')}</h1><p>${description}</p>`;
  const art = '<img class="connected" alt="" src="../assets/connected.svg">';
  const modes = `<div class="methods">
    ${btn('start:scan',icon('scan')+labels.scan,'primary full')}
    <div class="group">
      ${row('paste','link',t('粘贴设置链接','Paste setup link'))}
      ${row('import','files',t('导入配置包','Import setup file'))}
    </div></div>`;
  if (first) return header + `<div class="onboard">
    ${focusMode ? art : ''}<div>${heading}${modes}</div>
    </div>`;
  if (entry === 'scan') return header + `<div class="scan-page">
    <div class="scan-box">${icon('scan',146)}<i></i></div>
    <div><h1>${labels.scan}</h1><p>${t('模拟取景，不会使用相机。','Simulated scanner. Camera stays off.')}</p>
    ${btn('start:review',t('识别示例二维码','Read sample code'),'primary full')}
    ${btn('paste', t('改用设置链接','Use setup link'),'link full')}</div></div>`;
  const review = entry === 'review';
  const fingerprint = '7C4A 805C 9BDE 1073 3045 3C42 6548 E522 C017 6AAF 1216 2459 0BDF 2792 72D0 823E';
  return header + `<div class="verify">
    <div>${icon('shield',38)}<h1>${review ? t('核对服务器','Check server') : t('确认加入组网','Confirm setup')}</h1>
    <p>${review ? t('请向管理员核对地址和指纹。确认后再获取配置。','Check the address and fingerprint with your administrator before fetching the setup file.') :
     t('配置签名已验证。加入时需允许 VPN 连接，上网出口保持不变。','Signature verified. Allow the VPN to connect. Your internet route stays unchanged.')}</p></div>
    <div><div class="group">
      ${review ? '' : meta(t('设备名称','Device name'),computers[3].name)}
      ${meta(t('服务器','Server'),'mesh.example')}
      ${review ? `<div class="fingerprint">${t('指纹','Fingerprint')}<code>${fingerprint}</code></div>` :
        `<details class="fingerprint"><summary>${t('完整指纹','Full fingerprint')}</summary><code>${fingerprint}</code></details>`}
    </div>
    ${btn(review?'start:confirm':'joined',review ? t('核对无误，获取配置','Fetch setup') : t('加入组网','Join network'),'primary full')}
    ${btn('start:welcome',labels.cancel,'link full')}</div></div>`;
}

function remote() {
  const rbtn = (act,key,txt,cls='') => btn(act,icon(key,21)+`<span>${txt}</span>`, 'rbtn '+cls,txt);
  const host = computers[current].name;
  const toolbar = `<div class="tools">
    ${!control ? `<small class="r-label">${labels.watch}</small>` : ''}
    ${focusMode ? tool('hide','drop',t('收起工具栏','Hide toolbar'),'collapse') : ''}
    ${current===0 ? rbtn('control',control?'eye':'remote',control?t('释放','Release'):labels.remote) : ''}
    ${control ? rbtn('keyboard','keyboard',labels.keyboard) : ''}
    ${rbtn('fit',fit?'zoom':'fit',fit?labels.fill:labels.fit)}
    ${rbtn('more','more',labels.more)}${rbtn('exit','power',labels.exit,'danger')}</div>`;
  const keys = keyboard ? `<section class="keyboard"><div>
    ${tool('fit',fit?'zoom':'fit',fit?labels.fill:labels.fit)}
    ${['Esc','Tab','Ctrl','Alt','Shift','←','→','⌫'].map(k=>btn('key:'+k,k)).join('')}
    ${btn('keyboard',t('完成','Done'),'done')}</div>
    ${['QWERTYUIOP','ASDFGHJKL','ZXCVBNM'].map(s=>`<div>${[...s].map(k=>btn('key:'+k,k)).join('')}</div>`).join('')}
    </section>` : '';
  return `<div class="session ${keyboard?'typing':''}">
    <div class="remote-head">${btn('more',status(true,host)+icon('drop',14),'session-name')}
      ${!control ? `<small>${labels.watch}</small>` : ''}</div>
    <div id="viewport" class="${fit?'fit':'fill'}">
      <img draggable="false" src="../assets/workspace.svg" alt="${t('模拟远程桌面','Sample desktop')}">
      ${control ? '<svg id="cursor" width="26" height="29" viewBox="0 0 26 29" aria-hidden="true"><path d="M2 2 23 16 13 17 8 26Z" fill="#1567d8" stroke="#fff" stroke-width="2" stroke-linejoin="round"/></svg>' : ''}
    </div>
    ${keyboard ? keys : showBar ? toolbar : tool('expand','drop',t('展开工具栏','Show toolbar'),'expand')}
  </div>`;
}

// The mock workspace pans under a drag in fill mode. No input is forwarded.
function bindViewport() {
  const viewport = document.querySelector('#viewport');
  const cursor = viewport.querySelector('#cursor');
  const image = viewport.querySelector('img');
  let last, x = 50, y = 50;
  viewport.onpointerdown = e => {
    viewport.setPointerCapture(e.pointerId);
    last = e;
  };
  viewport.onpointermove = e => {
    if (!viewport.hasPointerCapture(e.pointerId)) return;
    if (fit && cursor) {
      const rect = viewport.getBoundingClientRect();
      const w = Math.min(rect.width,rect.height*1.6), h = w/1.6;
      cursor.style.left = Math.max((rect.width-w)/2,Math.min((rect.width+w)/2,e.clientX-rect.left))+'px';
      cursor.style.top = Math.max((rect.height-h)/2,Math.min((rect.height+h)/2,e.clientY-rect.top))+'px';
    } else if (!fit) {
      x = Math.max(0,Math.min(100,x+(last.clientX-e.clientX)/4));
      y = Math.max(0,Math.min(100,y+(last.clientY-e.clientY)/4));
      image.style.objectPosition = x+'% '+y+'%';
    }
    last = e;
  };
}

function render() {
  const inShell = page !== 'start' && page !== 'remote';
  const views = {home, start:setup, remote, devices, files:browserFiles, settings};
  app.className = inShell ? 'shell' : '';
  app.innerHTML = inShell ? `<main class="${page}"><div class="wrap">${views[page]()}</div></main>${navigation()}` :
    `<main class="${page}">${views[page]()}</main>`;
  if (page === 'remote') bindViewport();
  if (page === 'devices') {
    const search = document.querySelector('#query');
    search.oninput = () => {
      const list = document.querySelectorAll('.device-grid > div:first-child .computer');
      let count=0;
      list.forEach((el,i) => {
        const d = computers[i];
        el.hidden = !(d.name+' '+d.os).toLowerCase().includes(search.value.trim().toLowerCase());
        if (!el.hidden) count++;
      });
      document.querySelector('#empty').hidden = !!count;
    };
  }
}

function go(target) {
  clearTimeout(pendingTransfer);
  page = target;
  render();
  if (parent !== window) parent.postMessage({type:'ownmesh:screen',screen:page},'*');
}

function act(action) {
  const [key,value] = action.split(':');
  const id = Number(value);
  if (sheet.open) sheet.close();
  switch(key) {
    case 'page': entry = 'welcome'; go(value); break;
    case 'add':
      modal(labels.add, `<p>${t('在管理台添加电脑，再用那台电脑导入配置。','Add a computer in the console, then import its setup there.')}</p>` +
        btn('page:start',t('在本机导入配置','Import on this device'),'secondary full'));
      break;
    case 'info': showDevice(id); break;
    case 'pick': current=id; render(); break;
    case 'network': network(); break;
    case 'connect':
      connected=!connected; exitNode=false; render(); toast(connected?t('已连接组网','Connected'):t('已断开组网','Disconnected')); break;
    case 'toggleExit': exitNode=!exitNode; render(); network(); break;
    case 'theme': root.dataset.theme=root.dataset.theme==='dark'?'light':'dark'; render(); break;
    case 'motion': root.dataset.motion=root.dataset.motion==='reduce'?'normal':'reduce'; render(); break;
    case 'start': entry=value; render(); break;
    case 'back': entry='welcome'; render(); break;
    case 'paste':
      modal(t('粘贴设置链接','Paste setup link'),'<div class="sample">ownmesh://join/…</div>' +
        btn('start:review',t('使用示例链接','Use sample link'),'primary full'));
      break;
    case 'import':
      modal(t('导入配置包','Import setup file'),btn('start:confirm',thumbnail('json')+' setup.example.json'+arrow,'row'));
      break;
    case 'joined': connected=true; go('home'); toast(t('已加入组网','Joined')); break;
    case 'files': current=id; folder=''; go('files'); break;
    case 'switch':
      modal(t('切换电脑','Select computer'),[0,1].map(i=>btn('files:'+i,deviceHeading(i)+(current===i?icon('check') : ''),'device-head')).join('')); break;
    case 'sort': reverse=!reverse; render(); break;
    case 'up': folder=''; render(); break;
    case 'item': {
      const [name,kind,size] = folderItems()[id];
      if (kind==='folder') {folder=name; render();}
      else modal(labels.download, `<div class="sample">${thumbnail(kind)}${summary(name,size)}</div>` +
        btn('download:'+id,t('保存到下载目录','Save to Downloads'),'primary full'));
      break;
    }
    case 'download': transfer(folderItems()[id][0],false); break;
    case 'upload':
      modal(t('选择本机文件','Choose a local file'),btn('send',thumbnail('pdf')+draft+arrow,'row')); break;
    case 'send': {
      if (!folderItems().some(item=>item[0]===draft)) {transfer(draft,true); break;}
      const name=renamedDraft();
      modal(t('已存在同名文件','File already exists'),`<p>${draft}</p>`+
        btn('rename',t('另存为 ','Save as ')+name,'primary full')+btn('close',labels.cancel,'link full')); break;
    }
    case 'rename': transfer(renamedDraft(),true); break;
    case 'cancel': clearTimeout(pendingTransfer); render(); break;
    case 'remote': current=id; control=id===0; fit=true; keyboard=false; showBar=true; go('remote'); break;
    case 'control': control=!control; keyboard=false; render(); break;
    case 'fit': fit=!fit; render(); break;
    case 'keyboard': keyboard=!keyboard; render(); break;
    case 'key': toast(value); break;
    case 'more':
      modal(computers[current].name,
        row('fit',fit?'zoom':'fit',fit?labels.fill:labels.fit)+
        (current===0 ? row('control','remote',t('控制输入','Control input'),switchIcon(control)) : '')+
        row('hide','more',t('收起工具栏','Hide toolbar'))+row('exit','power',t('结束远控','End session')));
      break;
    case 'hide': showBar=false; keyboard=false; render(); break;
    case 'expand': showBar=true; render(); break;
    case 'exit':
      modal(t('结束远控？','End session?'),`<p>${computers[current].name}</p>`+
        btn('page:home',t('结束远控','End session'),'primary full')+btn('close',labels.cancel,'link full')); break;
  }
}

document.addEventListener('click',e => {
  const button=e.target.closest('button[data-act]');
  if(button) act(button.dataset.act);
  else if(e.target===sheet) {
    const r=sheet.getBoundingClientRect();
    if(e.clientY<r.top || e.clientY>r.bottom || e.clientX<r.left || e.clientX>r.right) sheet.close();
  }
});
document.addEventListener('keydown',e=>{
  if(e.key!=='Escape'||sheet.open) return;
  if(page==='remote') act(keyboard?'keyboard':'exit');
  if(page==='start' && entry!=='welcome') act('back');
});
const initial=params.get('screen');
go(['home','remote','files','start','devices'].includes(initial)?initial:'home');
