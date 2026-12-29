(() => {
  'use strict';
  const modules = {};
  const root = document.documentElement;
  const query = new URLSearchParams(root.dataset.preview || location.search);
  const systems = {android:'Android', harmony:'鸿蒙', windows:'Windows', linux:'Linux', web:'浏览器'};
  const routes = {
    overview:'overview', remote:'remote', files:'files', transfers:'files',
    devices:'manage', permissions:'manage', host:'manage', security:'manage',
    network:'connect', traffic:'connect', settings:'connect', onboarding:'connect', login:'connect'
  };
  const platform = ['phone','tablet','desktop','web'].includes(query.get('platform')) ? query.get('platform') :
    matchMedia('(pointer:fine) and (min-width:840px)').matches ? 'desktop' :
      Math.min(innerWidth,innerHeight) >= 640 ? 'tablet' : 'phone';
  const state = {
    theme:query.get('theme') === 'field' ? 'field' : 'lines', motion:query.get('motion') === 'reduce' ? 'reduce' : 'auto',
    text:'normal', platform, system:'android', route:'overview', params:{}, connected:true, egress:false, systemMesh:false,
    authenticated:query.get('route') !== 'login', loginKey:true, accessKey:true, authMethod:'password', quarantined:false, trafficMissing:false,
    selectedId:'study', selfId:'self',
    self:{id:'self', name:'本机', os:'Android', online:true, remote:'deny', files:'deny', clipboard:false, host:false, status:'active'},
    devices:[
      {id:'study', name:'书房电脑', os:'Windows', online:true, remote:'control', files:'write', clipboard:true, host:true, status:'active'},
      {id:'work', name:'工作站', os:'Linux', online:true, remote:'deny', files:'read', clipboard:false, host:true, status:'active'},
      {id:'laptop', name:'随身本', os:'Windows', online:false, remote:'control', files:'write', clipboard:true, host:true, status:'active'}
    ]
  };
  const paths={
   link:'M10 5 12 3a5.7 5.7 0 0 1 8 8l-4 4a5.6 5.6 0 0 1-8 0m6 4-2 2a5.7 5.7 0 1 1-8-8l4-4a5.6 5.6 0 0 1 8 0',
   down:'m6 9 6 6 6-6',refresh:'M20 10A8 8 0 1 0 19 16M20 4v6h-6',
   pc:'M7 21h10m-5 0v-4M4 3.5h16q2 0 2 2V15q0 2-2 2H4q-2 0-2-2V5.5q0-2 2-2z',
   pointer:'M5 3v16l5-5 4 7 3-1.8L13 12l7-1z',
   control:'M9.4 17H4q-2 0-2-2V5q0-2 2-2h16q2 0 2 2v7M7 21h4m-1-4v4M14 10l1 10 2.4-4.1 4.6-1.4Z M17.4 15.9l4 5',
   keyboard:'M4 5h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V7Q2 5 4 5zM6 9h.1m3 0h.1m3 0h.1m3 0h.1m3 0h.1M6 12h.1m3 0h.1m3 0h.1m3 0h.1m3 0h.1M9 15h6',
   transfer:'M7 3v17m-4-4 4 4 4-4M17 21V4m-4 4 4-4 4 4',
   folder:'M2 7V5q0-2 2-2h4l3 3h9q2 0 2 2v10q0 2-2 2H4q-2 0-2-2ZM2 10h20',
   back:'m10 5-7 7 7 7M3 12h18',expand:'M3 9V4h5m8 0h5v5M3 15v5h5m8 0h5v-5',
   forward:'M3 12h18m-7-7 7 7-7 7',download:'M12 3v12m-5-5 5 5 5-5M3 15v5h18v-5',
   close:'m6 6 12 12M6 18 18 6',done:'m4 12 5 5L20 6',more:'M5 12h.1m6.9 0h.1m6.9 0h.1',
  };
  Object.assign(paths,{
    arrow:paths.forward, desktop:paths.pc, check:paths.done, files:paths.folder,
    next:'m9 5 7 7-7 7', add:'M5 12h14M12 5v14',
    settings:'M3 6h4M13 6h8M3 18h9m6 0h3M10 3a3 3 0 1 1-.01 0M15 15a3 3 0 1 1-.01 0',
    overview:'M3 11 12 3l9 8v9H3ZM9 20v-6h6v6',
    devices:'M11 16H3V4h16v3M7 20h4M8 16v4M14 10h7v11h-7ZM17 18h1',
    traffic:'M2 14h5l3-9 4 14 3-9 2 4h3',
    security:'M12 2 3.8 5v6c0 5 3.2 8 8.2 11 5-3 8.2-6 8.2-11V5ZM9 12l2 2 4-4',
    upload:'M12 16V3M6 9l6-6 6 6M3 15v5h18v-5',
    trash:'M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7',
    edit:'M4 16 17 3l4 4L8 20l-5 1ZM14 6l4 4',
    key:'M14 13a6 6 0 1 0-3-3L3 18v3h4v-3h3v-2Z M17 7h.1',
    lock:'M5 10h14v11H5ZM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
    eye:'M2 12q10-16 20 0-10 16-20 0M9 12a3 3 0 1 1 6 0 3 3 0 1 1-6 0',
    copy:'M8 8h13v13H8ZM4 15H3V3h12v1',
    qr:'M3 3h7v7H3ZM14 3h7v7h-7ZM3 14h7v7H3ZM14 14h3v3h4m-7 0v4m4 0h3M21 14v1',
    search:'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0Zm-2 5 6 6',
    logout:'M11 4H4v16h7M10 12h11m-4-4 4 4-4 4',
    alert:'M12 3 1.5 21h21ZM12 9v5m0 3h.1',
    info:'M12 2a10 10 0 1 1-.01 0M12 11v6m0-10h.1',
    network:'M2 8q10-9 20 0M5 12q7-6 14 0M8 16q4-3 8 0M11.5 19.5h1',
    phone:'M6 2h12v20H6ZM11 18h2',
    terminal:'M3 4h18v16H3ZM7 9l3 3-3 3m6 0h4',
    pause:'M8 5v14M16 5v14', play:'M7 4v16l13-8Z',
    external:'M14 3h7v7M20 4l-9 9M10 5H4v15h15v-6',
    sun:'M7 12a5 5 0 1 0 10 0 5 5 0 1 0-10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l1 1m14 14 1 1',
    moon:'M20 15A9 9 0 1 1 9 3 9 9 0 0 0 20 15Z',
    user:'M8 7a4 4 0 1 0 8 0 4 4 0 1 0-8 0M4 21a8 7 0 0 1 16 0',
    clock:'M12 2a10 10 0 1 1-.01 0M12 6v6l4 2',
    scan:'M3 8V3h5m8 0h5v5m0 8v5h-5m-8 0H3v-5M3 12h18',
    globe:'M12 2a10 10 0 1 1-.01 0M12 2q-8 10 0 20 8-10 0-20M2 12h20',
    file:'M5 2h9l5 5v15H5ZM14 2v6h5M9 13h6M9 17h4',
    frame:'M3 9V4h5m8 0h5v5M3 15v5h5m8 0h5v-5M8 12h8m-4-4v8',
    minus:'M5 12h14'
  });
  paths.shield = paths.security;
  const icon = k => '<svg class="om-icon" aria-hidden="true" viewBox="0 0 24 24"><path d="'+(paths[k]||paths.info)+'"/></svg>';
  const escape = value => String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const systemMotion = matchMedia('(prefers-reduced-motion: reduce)');
  const reduced = () => state.motion === 'reduce' || systemMotion.matches;
  function preference(key,value){
    state[key] = value;
    root.dataset[key] = value;
    root.dataset.reduced = reduced();
    api.changed?.(key);
  }
  function screen(kind,os){
    const allowed = kind==='web' ? ['web'] : kind==='desktop' ? ['windows','linux'] : ['android','harmony'];
    state.platform = root.dataset.platform = kind;
    state.system = root.dataset.system = allowed.includes(os) ? os : allowed[0];
    state.self.os = systems[state.system];
    if (kind==='web' || kind==='desktop') state.egress = false;
    api.changed?.('platform');
  }
  const api = {
    state,icon,escape,reduced,
    current:(id = state.selectedId)=>state.devices.find(d=>d.id===id),
    setTheme:v=>preference('theme',v==='field'?'field':'lines'),
    setMotion:v=>preference('motion',v==='reduce'?'reduce':'auto'),
    setText:v=>preference('text',v==='large'?'large':'normal')
  };
  screen(platform, query.get('system'));
  api.setTheme(state.theme);
  api.setMotion(state.motion);
  api.setText(state.text);
  systemMotion.addEventListener('change',()=>api.setMotion(state.motion));
  window.OM = {api, query, routes, modules, screen, systems, register:(name,handler)=>{ modules[name]=handler }};
})();
