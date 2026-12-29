// Android interaction study. All device, file and transfer state stays in this page.
const root = document.documentElement;
const app = document.querySelector('#app');
const sheet = document.querySelector('#sheet');
const feedback = document.querySelector('#feedback');
const params = new URLSearchParams(location.search);
const setting = (key, ...allowed) => allowed.includes(params.get(key)) ? params.get(key) : allowed[0];
let variant = setting('variant', 'a', 'b');
let screen = setting('screen', 'home', 'remote', 'files', 'start', 'devices');
let theme = setting('theme', 'light', 'dark');
let lang = setting('lang', 'zh', 'en');
let motion = setting('motion', 'normal', 'reduce');
const t = (zh, en) => lang === 'zh' ? zh : en;
let host = 0, folder = false, setup = false, online = true;
let transfer = null, messageTimer, uploaded = false;
const machines = () => [
  [t('书房电脑', 'Study PC'), 'Windows 11', 'desktop'],
  [t('工作站', 'Workstation'), 'Ubuntu', 'tower'],
  [t('旅行笔记本', 'Travel laptop'), 'Windows 11', 'laptop'],
  [t('随身手机', 'My phone'), 'Android', 'phone'],
];
const names = () => [t('项目资料', 'Projects'), t('需求草案.pdf', 'Requirements.pdf'), t('海边.jpg', 'Seaside.jpg'), t('会议纪要.md', 'Minutes.md'), t('演示文稿.pdf','Slides.pdf')];
const paths = {
 home:'M3 10 12 3l9 7v10q0 1-1 1h-5v-7H9v7H4q-1 0-1-1z',
 desktop:'M4 4h16q1 0 1 1v10q0 1-1 1H4q-1 0-1-1V5q0-1 1-1ZM12 16v4m-4 0h8',
 eye:'M2 12q10-15 20 0-10 15-20 0Zm10-3a3 3 0 1 0 .01 0',
 laptop:'M4 16V5q0-1 1-1h14q1 0 1 1v11M2 17h20l-1 3H3Z',
 tower:'M6 3h12v18H6zM9 7h6M9 11h6M9 17h1',
 phone:'M7 2h10q1 0 1 1v18q0 1-1 1H7q-1 0-1-1V3q0-1 1-1ZM11 19h2',
 devices:'M10 5H3v12h7m-8 3h8M14 7h7v14h-7zM17 18h1',
 sliders:'M3 6h8m4 0h6M11 4v4h4V4ZM3 12h2m4 0h12M5 10v4h4v-4ZM3 18h11m4 0h3M14 16v4h4v-4Z',
 link:'m10 14 4-4m-7 0-3 3a5 5 0 0 0 7 7l3-3m-4-10 3-3a5 5 0 0 1 7 7l-3 3',
 remote:'M10 17H4q-1 0-1-1V5q0-1 1-1h16q1 0 1 1v6M13 12l3 9 1.8-4 4.2-1.7z',
 folder:'M3 6a1 1 0 0 1 1-1h6l2.5 3H20a1 1 0 0 1 1 1v10H3Z',
 file:'M5 3h9l5 5v13H5Zm9 0v5h5M9 12h6M9 16h4',
 upload:'M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5',
 download:'M12 3v13m-5-5 5 5 5-5M4 16v4h16v-4',
 plus:'M12 4v16M4 12h16', back:'m11 5-7 7 7 7m-7-7h16',
 next:'m9 6 6 6-6 6', prev:'m15 6-6 6 6 6', check:'m4 12 5 5 11-11',
 refresh:'M20 9a8 8 0 1 0 0 6M20 4v5h-5',
 lock:'M5 10h14v11H5zM8 10V7a4 4 0 1 1 8 0v3m-4 5v2',
 close:'m6 6 12 12M6 18 18 6', more:'M4 12h.1M12 12h.1M20 12h.1',
 keyboard:'M2 5h20v14H2Zm4 4h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M6 12h.1m3.9 0h.1m3.9 0h.1m3.9 0h.1M9 15h6',
 fill:'M4 9V4h5m6 0h5v5m0 6v5h-5m-6 0H4v-5', fit:'M4 9h5V4m6 0v5h5m0 6h-5v5m-6 0v-5H4',
 scroll:'m7 8 5-5 5 5M7 16l5 5 5-5', pause:'M8 5v14m8-14v14',
 cursor:'M5 4 20 10l-7 3-3 7zM14 14l6 6', hide:'m6 9 6 6 6-6',
 shift:'M9 20v-8H4l8-9 8 9h-5v8z', erase:'M3 12l6-7h12v14H9zM12 9l6 6m-6 0 6-6',
 enter:'M20 5v10H4m6-6-6 6 6 6', clock:'M12 4a8 8 0 1 0 .01 0M12 8v5l3 2',
};
function icon(key, size = 22) {
  return `<svg width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="${key === 'more' ? 3.5 : 1.85}" stroke-linecap="round" stroke-linejoin="round"><path d="${paths[key]}"/></svg>`;
}
const mark = `<svg class="mark" viewBox="0 0 36 36" fill="none" aria-hidden="true"><path d="M29.5 9A14.2 14.2 0 1 0 31.8 21" stroke="currentColor" stroke-width="3.9" stroke-linecap="round"/><circle cx="29.5" cy="9" r="4.8" fill="var(--accent)"/></svg>`;
const brand = () => `<div class="brand">${mark}OwnMesh</div>`;
const btn = (action, label, key, cls = '') => `<button class="btn ${cls}" aria-label="${label}" data-act="${action}">${key ? icon(key, 20) : ''}${label}</button>`;
const tap = (action, key, label) => `<button class="tap" data-act="${action}" aria-label="${label}" title="${label}">${icon(key)}</button>`;
const stateDot = (on = true) => `<span class="dot ${on ? '' : 'off'}"></span>`;
function nav() {
  const tabs = [['home','home',t('首页','Home')], ['devices','devices',t('设备','Devices')], ['preferences','sliders',t('设置','Settings')]];
  return `<nav>${mark}${tabs.map(([route,key,label]) => `<button data-act="${route}" ${route === screen ? 'aria-current="page"' : ''}><i>${icon(key)}</i>${label}</button>`).join('')}</nav>`;
}
function machineIcon(index) {
  return `<span class="machine ${index === 2 ? 'offline' : ''}">${icon(machines()[index][2], 26)}${stateDot(index !== 2 && online)}</span>`;
}
function identity(index, devices = false) {
  const [name, platform] = machines()[index];
  const state = index === 3 ? t('本机','This device') : index === 2 ? t('离线','Offline') :
    !online ? t('未连接','Disconnected') : t('在线','Online');
  return `${machineIcon(index)}<span class="info"><strong>${name}</strong><small>${platform} · ${state}</small></span>`;
}
function actions(index) {
  if (!online || index === 2) return '';
  return `<div class="actions">${btn('remote:'+index, index ? t('仅查看','View only') : t('远控','Control'), index?'eye':'remote',index?'secondary':'primary')}${btn('files:'+index,t('文件','Files'),'folder','secondary')}</div>`;
}
function computer(index, compact = false) {
  return `<article class="computer ${compact ? 'compact' : ''}">
    <button class="who" data-act="details:${index}">${identity(index)}${compact && index !== 2 && online ? '' : icon('next',18)}</button>
    ${actions(index)}</article>`;
}
function network() {
  return `<button class="network" data-act="network">${stateDot(online)}${online ? t('组网已连接','Mesh connected') : t('连接组网','Connect mesh')}${icon('next',15)}</button>`;
}
function mainHeader(title) {
  return `<header class="bar">${brand()}${network()}</header><div class="heading"><h1>${title}</h1>${tap('add','plus',t('添加设备','Add device'))}</div>`;
}
function home() {
  const focus = variant === 'b';
  const featured = focus ? `<article class="hero panel">
    <button data-act="details:0" class="study">
      <img src="monitor.svg" alt="">
      <strong>${machines()[0][0]}</strong><small>${stateDot(online)} Windows 11 · ${online ? t('可控制','Control allowed') : t('未连接','Disconnected')}</small>
    </button>${actions(0)}</article>` : '';
  const list = `<section class="panel computers">${focus ? '' : computer(0)}${computer(1,focus)}${computer(2,true)}</section>`;
  const local = `<section class="recent"><div class="subhead"><h2>${t('本机','This device')}</h2></div><div class="panel"><button class="who" data-act="network">${machineIcon(3)}<span class="info"><strong>${machines()[3][0]}</strong><small>${t('仅组网 · 上网出口不变','Mesh only · internet unchanged')}</small></span>${icon('next',18)}</button></div></section>`;
  return `<div class="page home"><div class="content">${mainHeader(t('我的电脑','Computers'))}
    <div class="grid">${featured}<div class="stack">${focus ? `<h2>${t('其他电脑','Other computers')}</h2>` : ''}${list}</div>
      ${online ? local : btn('network',t('连接组网','Connect mesh'),'link','primary')}</div></div></div>${nav()}`;
}
function devices() {
  const list = [3,0,1,2].map(i=>`<button class="who" data-act="details:${i}">${identity(i,true)}${icon('next',18)}</button>`).join('');
  return `<div class="page devices"><div class="content">${mainHeader(t('设备','Devices'))}
    <div class="grid"><div class="panel">${list}</div>
    <aside><h2>${t('本机连接','This device')}</h2>
      <div class="panel">${row('network','link',t('组网','Mesh'),online ? t('已连接','Connected') : t('未连接','Disconnected'))}
      ${row('details:3','phone',machines()[3][0],'Android')}</div>
    </aside></div></div></div>${nav()}`;
}
function row(act,key,label,value = '') {
  return `<button data-act="${act}" class="row">${icon(key,20)}<span>${label}</span><small>${value}</small>${icon('next',17)}</button>`;
}
function entry(index, cls = '') {
  const file = names()[index];
  const meta = [t('1 个文件','1 file'),'628 KB','3.2 MB','28 KB','6.4 MB'][index];
  const svg = index === 0 ? icon('folder',25) : index === 1 ? '<b>PDF</b>' : index === 2 ? '' : icon('file',22);
  return `<button class="entry ${cls}" data-act="${index === 0 ? 'folder' : 'download:'+index}" aria-label="${index ? t('下载','Download') : t('打开','Open')} ${file}">
    <span class="file file${index}">${svg}</span>
    <span class="info"><strong>${file}</strong><small>${meta} · ${[t('昨天','Yesterday'),'14:32',t('周三','Wed'),'09:16',t('刚刚','Just now')][index]}</small></span>
    ${icon(index ? 'download' : 'next',20)}</button>`;
}
function files() {
  const title = folder ? names()[0] : t('共享文件','Shared files');
  return `<div class="page files"><div class="content">
    <header class="filetop">${tap('back','back',t('返回','Back'))}<strong>${machines()[host][0]}</strong>${tap('refresh','refresh',t('刷新','Refresh'))}</header>
    <div class="heading"><h1>${title}</h1>${host ? `<small>${t('只读','Read only')}</small>` : ''}</div>
    <div class="filegrid"><section class="panel">${folder ? entry(3) : [0,1,2].map(i=>entry(i)).join('')}${uploaded && host===0 && folder===uploaded.folder ? entry(4):''}</section>
    <aside>${host ? '' : btn('upload', t('上传到此处','Upload here'), 'upload', 'primary')}
      <section id="transfer" aria-live="polite"></section></aside></div>
    </div></div>`;
}
function progress() {
  const target = document.querySelector('#transfer');
  if (!target) return;
  if (!transfer || transfer.host !== host) {target.replaceChildren(); return}
  const {file,upload,start} = transfer;
  const pct = Math.min(100, Math.floor((Date.now()-start)/51));
  const done = pct === 100;
  if (upload && done && !transfer.added) {
    uploaded = {folder:transfer.folder};
    transfer.added = true;
    if (folder === uploaded.folder) render();
  }
  const state = done ? (upload ? t('上传完成','Uploaded') : t('已保存到下载','Saved in Downloads')) : upload ? t('正在上传','Uploading') : t('正在下载','Downloading');
  target.innerHTML = `<div class="tray"><div class="entry">${icon(done ? 'check' : upload ? 'upload':'download')}<div class="info"><strong>${file}</strong><small>${state} ${done ? '' : pct+'%'}</small></div>${btn('cancel',done?t('完成','Done'):t('取消','Cancel'))}</div>
     ${done ? '' : `<progress value="${pct}" max="100"></progress>`}</div>`;
  if (!done) transfer.timer = setTimeout(progress,150);
}
function startTransfer(file, upload = false) {
  clearTimeout(transfer?.timer);
  transfer = {host,file,upload,folder,start: Date.now()};
  if(screen !== 'files') navigate('files');
  else progress();
}
function welcome() {
  return `<div class="page start"><div class="content">
    <header class="bar">${brand()}${tap('home','close',t('关闭','Close'))}</header>
    <div class="intro"><img src="../assets/connected.svg" alt="">
      <section><h1>${setup ? t('确认加入','Confirm setup') : t('连接你的电脑','Your computers, anywhere')}</h1>
      ${setup ? `<div class="panel pair">${identity(3,true)}</div><p>${t('使用本地示例预览连接后的界面。','Preview a connection using local sample data.')}</p>` :
        `<p>${t('从管理台获取本机的一次性设置链接，确认服务器和指纹后加入组网。','Get a one-time link from your console. Confirm the server and fingerprint before joining your mesh.')}</p>`}
      ${btn(setup?'consent':'demo', setup?t('连接组网','Connect to mesh'):t('打开设置链接','Open setup link'),'link','primary')}
      ${btn(setup?'start':'demo',setup?t('返回','Back'):t('导入配置包','Import setup file'),setup?'back':'file')}</section>
    </div></div></div>`;
}

function display(title, body) {
  sheet.innerHTML = `<header><h2>${title}</h2>${tap('dismiss','close',t('关闭','Close'))}</header>${body}`;
  if (!sheet.open) sheet.showModal();
}
function options() {
  display(t('设计预览','Design preview'), row('variant','home',t('方向','Direction'),variant === 'a' ? t('直达','Direct') : t('聚焦','Focus'))+
    row('theme','sliders',t('外观','Appearance'),theme === 'light' ? t('浅色','Light') : t('深色','Dark'))+
    row('lang','keyboard',t('语言','Language'),lang === 'zh' ? '简体中文':'English')+
    row('motion','cursor',t('减少动态','Reduce motion'),motion === 'reduce' ? t('开','On') : t('关','Off'))+
    row('start','link',t('首次设置','Initial setup')));
}
function notify(label) {
  feedback.textContent = label;
  clearTimeout(messageTimer);
  messageTimer = setTimeout(()=>feedback.textContent = '', 1800);
}
function skin() {
  Object.assign(root.dataset,{variant,theme,motion,screen});
  root.lang = lang === 'zh' ? 'zh-CN' : 'en';
}
function render() {
  skin();
  app.innerHTML = ({home, devices, files, start:welcome, remote})[screen]();
  if (screen === 'remote') remoteSurface();
  if (screen === 'files') {
    clearTimeout(transfer?.timer);
    progress();
  }
}
function navigate(to) {
  if (sheet.open) sheet.close();
  if (screen === 'remote') resetRemote();
  screen = to;
  render();
  if (parent !== window) parent.postMessage({type:'ownmesh:screen',screen}, '*');
}
function act(raw) {
  const [key, arg] = raw.split(':');
  const index = Number(arg);
  const preview = ['preferences','theme','variant','motion','lang'];
  if (preview.includes(key)) {
    if (key === 'theme') theme = theme === 'light' ? 'dark' : 'light';
    if (key === 'variant') variant = variant === 'a' ? 'b' : 'a';
    if (key === 'motion') motion = motion === 'reduce' ? 'normal' : 'reduce';
    if (key === 'lang') lang = lang === 'zh' ? 'en' : 'zh';
    if (key !== 'preferences') render();
    options();
    return;
  }
  if (sheet.open) sheet.close();
  switch(key) {
    case 'dismiss': break;
    case 'start': case 'add': setup = false; navigate('start'); break;
    case 'demo': setup = true; render(); break;
    case 'consent':
      display(t('允许 VPN 连接？','Allow a VPN connection?'),
        `<p>${t('允许后仅连接组网，上网出口不变。此为界面演示，不会更改系统设置。','Mesh only. Your internet route stays the same. This preview never changes your settings.')}</p>
        <div class="actions">${btn('denied',t('拒绝','Deny'),null,'secondary')}${btn('accept',t('允许','Allow'),null,'primary')}</div>`);
      break;
    case 'denied':
      display(t('尚未连接组网','Not connected'),`<p>${t('VPN 授权未通过，已保留配置。','VPN permission was denied. Your configuration is saved.')}</p>`+
        btn('consent',t('重新授权','Try again'),'refresh','primary')+btn('dismiss',t('稍后再试','Later')));
      break;
    case 'accept': online = true; navigate('home'); break;
    case 'home': case 'devices': navigate(key); break;
    case 'remote': case 'files':
      if (!online) return;
      host = index;
      folder = false;
      resetRemote();
      navigate(key);
      break;
    case 'details': {
      const grant = [t('可控制 · 读写文件','Control · Read and write'), t('仅查看 · 只读文件','View only · Read files'), t('离线','Offline'),t('本机','This device')][index];
      display(machines()[index][0], `<p>${machines()[index][1]} · ${grant}</p>`+(index === 3 ? row('network','link',t('组网','Mesh')) : actions(index)));
      break;
    }
    case 'network':
      display(machines()[3][0],`<p>${online ? t('仅连接组网，上网出口保持不变。','Mesh connected. Your internet route is unchanged.') : t('尚未连接组网。','Mesh disconnected.')}</p>`+btn('toggle',online?t('断开组网','Disconnect'):t('连接组网','Connect'),'link','secondary'));
      break;
    case 'toggle':
      online = !online;
      if (!online) transfer = null;
      render();
      break;
    case 'folder': folder = true; render(); break;
    case 'back': if (folder) { folder = false; render() } else navigate('home'); break;
    case 'refresh': notify(t('文件已是最新','Files up to date')); break;
    case 'upload': display(t('从手机上传','Upload from phone'),row('send','file',t('演示文稿.pdf','Slides.pdf'),'6.4 MB')); break;
    case 'send':
      if (uploaded && uploaded.folder === folder) {
        display(t('存在同名文件','File already exists'), `<p>${names()[4]} · ${t('原文件未被覆盖。','No changes were made.')}</p>` + btn('dismiss',t('取消','Cancel'),null,'secondary'));
      } else startTransfer(names()[4],true);
      break;
    case 'download':
      if (screen === 'home') {host = 0; folder = false}
      startTransfer(names()[index]); break;
    case 'cancel':
      clearTimeout(transfer?.timer);
      transfer = null;
      progress(); break;
    default: remoteAction(key,arg);
  }
}
document.addEventListener('click', e => {
  if (e.target === sheet && !e.target.closest('button')) {
    const r = sheet.getBoundingClientRect();
    if (e.clientX<r.left || e.clientX>r.right || e.clientY<r.top || e.clientY>r.bottom) sheet.close();
  }
  const button = e.target.closest('[data-act]');
  if (button) act(button.dataset.act);
});
document.addEventListener('keydown', e => {
  if (sheet.open || e.key !== 'Escape') return;
  if (screen === 'remote' && session.keyboard) remoteAction('keyboard');
  else act(screen === 'files' ? 'back' : 'home');
});
document.addEventListener('DOMContentLoaded',render);
