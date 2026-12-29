'use strict';
const query=new URLSearchParams(location.search);
const zh=query.get('lang')!=='en';
const t=(a,b)=>zh?a:b;
const by=id=>document.getElementById(id);
const doc=document.documentElement;
doc.lang=t('zh-CN','en');
doc.classList.toggle('dark',query.get('theme')==='dark');
doc.classList.toggle('reduce',query.get('motion')==='reduce');
const paths={
  plus:'M4 12h16M12 4v16',
  right:'M9 5l7 7-7 7',
  down:'M5 9l7 7 7-7',
  close:'M5 5l14 14M5 19 19 5',
  fit:'M3 3l7 7M4 10h6V4m11 17-7-7m6 0h-6v6',
  fill:'M10 10 3 3m0 6V3h6m5 11 7 7m-6 0h6v-6',
  end:'M12 2v9M7 5a8.8 8.8 0 1 0 10 0',
  home:'M10 2.4a3 3 0 0 1 4 0l7 6A3.5 3.5 0 0 1 22 11v7.4a3.3 3.3 0 0 1-3.3 3.3H5.3A3.3 3.3 0 0 1 2 18.4V11a3.5 3.5 0 0 1 1-2.6ZM9.5 16.3a.85.85 0 0 0 0 1.7h5a.85.85 0 0 0 0-1.7Z',
  devices:'M13 17H5a3 3 0 0 1-3-3V7a3 3 0 0 1 3-3h12a3 3 0 0 1 3 3M9 17v3m-3 0h6M17 9h3a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-3a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2Zm1 9.4h1',
  files:'M2 7.2C2 5 3.2 4 5 4h3.8l2.5 2.5H19c1.8 0 3 1.2 3 3V17c0 2-1 3-3 3H5q-3 0-3-3ZM2 10h20',
  settings:'M9.4 3.1q2.6-1.5 5.2 0l5.2 3q1.4.9 1.4 2.5v6.8q0 1.6-1.4 2.5l-5.2 3q-2.6 1.5-5.2 0l-5.2-3q-1.4-.9-1.4-2.5V8.6q0-1.6 1.4-2.5ZM15.5 12a3.5 3.5 0 1 1-7 0 3.5 3.5 0 1 1 7 0Z',
  connect:'M12 17H5q-3 0-3-3V7q0-3 3-3h14q3 0 3 3v5M10 17v3m-3 0h6 M14 11l2.5 9 1.9-4.2L22 14zM18.5 16.5l3.2 3.5',
  eye:'M2 12Q12-3 22 12 12 27 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z'
};
const icon=(key,s=22)=>`<svg aria-hidden="true" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" fill-rule="evenodd" stroke="currentColor" stroke-width="1.65" stroke-linejoin="round" stroke-linecap="round"><path d="${paths[key]}"/></svg>`;
function hardware(id){
  const vent=Array.from({length:5},(_,i)=>`<path d="M19 ${13+i*2}h11" stroke="#7c8787" stroke-width=".7"/>`).join('');
  const desktop='<rect x="5" y="10" width="42" height="26" rx="2" fill="#233"/><path d="M22 36v5h-4v2h16v-2h-4v-5" fill="url(#silver)"/><rect x="7" y="12" width="38" height="22" rx="1" fill="#829699"/>';
  const tower=`<path d="M13 11 18 6H37V42L32 46H13Z" fill="#768285"/><path d="M13 11 18 6H37L32 11Z" fill="#e4e9e8"/><rect x="13" y="10" width="19" height="36" rx="1.6" fill="url(#silver)"/>${vent}<circle cx="22.5" cy="38" r="1.8" stroke="#798484" fill="#a6b1b1"/><path d="M17 31h4m3 0h4" stroke="#647170"/>`;
  const laptop='<rect x="7" y="10" width="38" height="27" rx="2.3" fill="url(#silver)" stroke="#616a6b" stroke-width=".5"/><rect x="8" y="11" width="36" height="25" rx="1" fill="#434e4f"/><rect x="9" y="12" width="34" height="23" rx="1" fill="url(#glass)"/><path d="M7 36h38l5 5H2Z" fill="url(#silver)"/><path d="M2 41h48l-1 1H3Z" fill="#8b9195"/><path d="M9 37h34l2 1.5H7Z" fill="#6d7878"/>';
  return `<svg class="hardware" viewBox="0 0 52 52" aria-hidden="true">
  <ellipse cx="26" cy="45" rx="21" ry="3" fill="var(--shadow)"/>${[desktop,tower,laptop][id]}</svg>`;
}
const metals=`<svg class="paint-defs" width="0" height="0" aria-hidden="true"><defs><linearGradient id="silver"><stop stop-color="#aeb9bc"/><stop offset=".16" stop-color="#d9e0df"/><stop offset="1" stop-color="#a9b4b6"/></linearGradient><linearGradient id="glass" x2=".8" y2="1"><stop stop-color="#bcc9ca"/><stop offset=".5" stop-color="#9babab"/><stop offset=".51" stop-color="#8d9da0"/><stop offset="1" stop-color="#5e6d71"/></linearGradient></defs></svg>`;
const devices=[t('书房电脑','Study PC'),t('工作站','Workstation'),t('旅行笔记本','Travel laptop')];
const systems=['Windows 11','Ubuntu','Windows 11'];
const files=t('文件','Files'),watch=t('仅查看','View only'),close=t('关闭','Close');
const button=(action,content,css='',label='')=>`<button data-act="${action}" class="${css}" ${label?`aria-label="${label}" title="${label}"`:''}>${content}</button>`;
const dialog=document.querySelector('dialog');
const session=by('session');
const main=document.querySelector('main');
const nav=document.querySelector('nav');
let current=0,connected=true,pending,control=false;
const status=(id)=>`<span class="status ${!connected||id===2?'off':''}">${!connected?t('未连接','Disconnected'):id===2?t('离线','Offline'):t('在线','Online')}</span>`;
function row(id) {
  return button('choose'+id,hardware(id)+`<span><strong>${devices[id]}</strong><small>${systems[id]} ${status(id)}${connected&&id===1?' · '+watch:''}</small></span>`+icon('right',15),'device');
}
function draw() {
  const name=devices[current];
  by('network').innerHTML=`<span class="status ${connected?'':'off'}">${connected?t('已组网','Connected'):t('未连接','Offline')}</span>${icon('down',13)}`;
  by('hero').setAttribute('aria-label',name+' · '+(current===0?t('远程控制','Control'):watch));
  by('computer').innerHTML=button('info',name+icon('right',15))+`<small>${systems[current]} ${status(current)}</small>`;
  by('actions').innerHTML=!connected ? button('toggle',t('连接组网','Connect'),'primary') : pending ?
    button('cancel',t('连接中 · 取消','Connecting · Cancel'),'primary') :
    button('connect',icon(current?'eye':'connect',21)+(current?watch:t('远程控制','Remote control')),'primary')+
    button('files',icon('files',21),'round',current?t('只读文件','Read-only files'):files);
  by('devices').innerHTML=metals+[0,1,2].filter(i=>i!==current).map(row).join('');
  by('hero').classList.toggle('work',current===1);
  main.classList.toggle('contact',!!pending);
}
function panel(label,body){
  dialog.innerHTML=`<h2>${label}${button('close',icon('close',18),'round',close)}</h2>${body}`;
  dialog.showModal();
}
function cancel(){
  clearTimeout(pending);
  pending=null;
  if(session.hidden)desktop.removeAttribute('src');
  draw();
}
function end() {
  session.hidden=true;
  pad.control(false);
  main.inert=nav.inert=false;
  control=false;
  cancel();
  by('hero').focus({preventScroll:true});
}
function tools(){
  const focus=session.contains(document.activeElement)?document.activeElement.dataset.act:null;
  const fill=pad.cropped();
  session.querySelector('.session-tools').innerHTML=
    `<b>${devices[current]}<small>${control?t('控制中','Controlling'):watch}</small></b>`+
    button('zoom',icon(fill?'fit':'fill',19)+(fill?t('适应','Fit'):t('铺满','Fill')))+
    (current===0?button('take',icon(control?'eye':'connect',19)+(control?t('释放','Release'):t('接管','Control')),'take'):'')+
    button('end',icon('end',18)+t('退出','Exit'));
  if(focus)session.querySelector(`[data-act=${focus}]`)?.focus({preventScroll:true});
}
function connect(){
  if(!connected){action('network');return;}
  if(pending)return;
  const failed=()=>{
    cancel();
    panel(devices[current],`<p>${t('暂时无法连接，请重试。','Connection failed. Try again.')}</p>`+button('connect',t('重试','Retry'),'primary'));
  };
  // This timeout represents the mock handshake. There is no timer after the first frame.
  pending=setTimeout(()=>{
    if(!desktop.naturalWidth){failed();return;}
    pending=null;
    draw();
    control=false;
    main.inert=nav.inert=true;
    session.hidden=false;
    pad.reset();
    session.querySelector('button').focus({preventScroll:true});
  },850);
  desktop.src='../assets/workspace.svg';
  draw();
  by('actions').querySelector('[data-act=cancel]').focus({preventScroll:true});
}
function action(act) {
  if(dialog.open)dialog.close();
  if(act!=='connect'&&pending)cancel();
  if(act.startsWith('choose')){
    const id=Number(act.at(-1));
    if(id===2){
      panel(devices[id],`<p>${t('电脑已离线。请检查电源和网络，再试一次。','This computer is offline. Check power and network, then retry.')}</p>`+button('close',t('返回','Back'),'primary'));
    }else{
      current=id;
      draw();
      by('actions').querySelector('button').focus();
    }
  }
  if(act==='info')panel(devices[current],`<p>${systems[current]} · ${current?t('仅查看 · 只读文件','View only · Read-only files'):t('可控制 · 可读写文件','Control · Read & write files')}</p>`+button('connect',current?watch:t('连接','Connect'),'primary'));
  if(act==='home')window.scrollTo(0,0);
  if(act==='devices')panel(t('全部电脑','All computers'),[0,1,2].map(row).join(''));
  if(act==='add')panel(t('添加设备','Add device'),`<p>${t('先在管理台添加设备，再扫描二维码。','Add a device in the console, then scan the QR code.')}</p>`+button('close',t('知道了','OK'),'primary'));
  if(act==='network')panel(t('我的组网','Network'),`<p>${connected?t('仅连接组网，上网出口不变。','Connected without changing your internet route.'):t('组网已断开。','Disconnected.')}</p>`+button('toggle',connected?t('断开组网','Disconnect'):t('连接组网','Connect'),'primary'));
  if(act==='toggle'){connected=!connected;draw()}
  if(act==='files'){
    if(!connected){action('network');return}
    panel(devices[current]+' · '+(current?t('只读文件','Read-only files'):files),
      button('folder',t('项目资料','Projects')+icon('right',15),'row')+
      button('preview',t('需求草案.pdf','Requirements.pdf')+'<small>628 KB</small>','row')+
      button('preview',t('海边.jpg','Seaside.jpg')+'<small>3.2 MB</small>','row'));
  }
  if(act==='folder')panel(t('项目资料','Projects'),button('files',t('返回','Back'),'row'));
  if(act==='preview')panel(files,`<p>${t('这是示例文件，不会下载到本机。','Sample files are not saved to your device.')}</p>`+button('files',t('返回','Back'),'primary'));
  if(act==='settings')panel(t('设置','Settings'),button('theme',t('切换深浅色','Switch theme')+icon('right',15),'row')+button('motion',doc.classList.contains('reduce')?t('恢复动效','Restore motion'):t('减少动效','Reduce motion'),'row'));
  if(act==='theme'){doc.classList.toggle('dark');paintLandscape(doc.classList.contains('dark'))}
  if(act==='motion')doc.classList.toggle('reduce');
  if(act==='connect')connect();
  if(act==='zoom')pad.toggle();
  if(act==='take'&&current===0&&document.hasFocus()&&!document.hidden){
    control=!control;
    pad.control(control);
    tools();
  }
  if(act==='end')end();
}

by('add').innerHTML=icon('plus',20);
by('add').setAttribute('aria-label',t('添加设备','Add device'));
by('others-title').innerHTML=`<h2>${t('其他电脑','Other computers')}</h2>`+button('devices',t('全部','See all')+icon('right',14));
nav.innerHTML=['home','devices','files','settings'].map((name,i)=>button(name,icon(name,23)+[t('首页','Home'),t('设备','Devices'),files,t('设置','Settings')][i])).join('');
const screenArea=session.querySelector('.screen');
const desktop=screenArea.querySelector('img');
const pad=trackpad(screenArea,desktop,by('pointer'),{onZoom:tools});
document.addEventListener('click',e=>{
  const el=e.target.closest('button[data-act]');
  if(el)action(el.dataset.act);
});
function release(){
  pad.control(false);
  if(control){control=false;tools()}
}
document.addEventListener('keydown',e=>{
  if(e.repeat||dialog.open)return;
  if(e.code==='ControlRight')release();
  if(e.key==='Escape'&&(!session.hidden||pending)){
    if(control)release();else end();
  }
});
window.addEventListener('blur',release);
document.addEventListener('visibilitychange',()=>{
  if(!document.hidden)return;
  if(pending)cancel();
  release();
});
paintLandscape(doc.classList.contains('dark'));
draw();
