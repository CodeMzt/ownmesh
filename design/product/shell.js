(() => {
  'use strict';
  const {api, modules, routes, screen, systems, query} = OM;
  const {state:S,icon} = api;
  const $ = id => document.getElementById(id);
  const roots = {overview:'概览', devices:'设备', traffic:'流量', security:'安全'};
  const workspace = route => ['files','remote','transfers'].includes(route);
  const nav = $('destinations'), preview = $('preview');
  const trail = [];
  let current = null, noteTimer, effect, pressed, contact = null;
  api.brand = '<svg viewBox="0 0 36 36" width="28" height="28" fill="currentColor"><path d="M0 22 12 3h9L9 22l6 10H6zM36 14 24 33h-9l12-19-6-10h9z"/></svg>OwnMesh';
  nav.innerHTML = '<span class="om-brand">'+api.brand+'</span>'+
    Object.entries(roots).map(([r,t])=>'<button data-place="'+r+'">'+icon(r)+t+'</button>').join('')+
    '<button data-place="settings" class="om-app-settings">'+icon('settings')+'设置</button>';
  nav.onclick = e => {
    const r = e.target.closest('[data-place]')?.dataset.place;
    if(r && S.route!==r) go(r);
  };
  function notify(text) {
    const target = $('notification');
    clearTimeout(noteTimer);
    target.textContent=text;
    target.hidden=!text;
    if(text)noteTimer=setTimeout(()=>target.hidden=true,2300);
  }
  function blocked(d,section){
    if(S.platform==='web') return '请在客户端访问这台电脑';
    if(S.quarantined) return '恢复隔离中，先到安全页核对设备';
    if(!S.connected) return '请先连接组网';
    if(!S.accessKey) return '请先配对本机';
    if(!d?.host || d.status!=='active') return '这台电脑暂不可用';
    if(!d.online) return '这台电脑已离线';
    if(d[section]==='deny') return section==='files'?'未获文件权限':'未获查看桌面的权限';
    return '';
  }
  function changed(change){
    if(change==='loginKey' && !S.loginKey && S.authMethod==='key') {
      S.authenticated=false;
      change='auth';
    }
    if(change==='theme' || change==='motion' || change==='platform') finishEffect();
    if(!S.authenticated && change==='auth'){
      trail.length=0;
      S.connected=false;
      S.egress=false;
      go('login',{},'force');
    }
    if(change==='platform' && S.platform==='web' && workspace(S.route)){
      trail.length=0;
      go('overview',{},'force');
    }
    for(const mod of Object.values(modules)) mod.sync?.(change);
    if(change==='accessKey' || change==='devices' || change==='quarantine'){
      const error = ['remote','files'].includes(S.route) && blocked(api.current(),S.route);
      if(error) {
        trail.length=0;
        go('overview',{},'force');
        notify(error);
      }
    }
    updatePreview();
  }
  function finishEffect(){
    if(!effect)return;
    const {motion,shade,under,upper} = effect;
    effect=null;
    motion.cancel();
    shade.cancel();
    for(const panel of [under,upper]){
      panel.hidden=panel!==current;
      panel.inert=panel!==current;
      panel.style.zIndex='';
    }
  }
  function reveal(old, next, reverse, source, anchor){
    if(effect && source!=='force' && !api.reduced() &&
       ((effect.upper===next && effect.under===old) ||
        (effect.upper===old && effect.under===next))) {
      effect.motion.reverse();
      effect.shade.reverse();
      return;
    }
    finishEffect();
    if(!old || old===next || api.reduced() || source==='force' || source==='replace'){
      if(old && old!==next)old.hidden=true;
      return;
    }
    const [upper,under] = reverse ? [old,next] : [next,old];
    under.hidden=upper.hidden=false;
    const box=upper.getBoundingClientRect(), h=box.height;
    const hit=anchor?.getBoundingClientRect();
    const point=hit?{x:hit.x+hit.width/2,y:hit.y+hit.height/2}:contact;
    const x=Math.round(100*Math.min(1,Math.max(0,point?(point.x-box.left)/box.width:.5)));
    const y=Math.min(h-2,Math.max(0,point?point.y-box.top:h*.5));
    let frames;
    if(S.theme==='field') {
      const edge=x>50?100:0;
      frames=[{clipPath:'polygon('+edge+'% 0,'+edge+'% 0,'+edge+'% 100%,'+edge+'% 100%)'},
        {clipPath:edge ? 'polygon(30% 0,100% 0,100% 100%,48% 100%)':'polygon(0 0,61% 0,43% 100%,0 100%)',offset:.27},
        {clipPath:'polygon(0 0,100% 0,100% 100%,0 100%)'}];
    } else {
      frames=[{clipPath:'inset('+y+'px '+(100-x)+'% '+(h-y)+'px '+x+'%)'},
        {clipPath:'inset('+y*.84+'px 0 '+(h-y)*.84+'px 0)',offset:.18},
        {clipPath:'inset(0px 0 0px 0)'}];
    }
    if(reverse){
      frames.reverse();
      frames[1].offset=.76;
    }
    upper.style.zIndex=2;
    under.style.zIndex=1;
    const timing={duration:reverse?230:335,easing:'cubic-bezier(.24,.68,.18,1)',fill:'both'};
    const motion=upper.animate(frames,timing);
    // Quiet the old layer before the cutting edge reaches its type.
    const tones=reverse ? [{opacity:.07},{opacity:.82,offset:.57},{opacity:1}]
      : [{opacity:1},{opacity:.22,offset:.21},{opacity:.07}];
    const shade=under.animate(tones,timing);
    effect={motion,shade,upper,under};
    motion.onfinish=()=>{if(effect?.motion===motion)finishEffect()};
  }
  function go(route,params={},mode='push',restore){
    if(!routes[route])route='overview';
    if(!S.authenticated && !['login','onboarding','settings','network'].includes(route)) route='login';
    if(workspace(route) && S.platform==='web') route='overview';
    const next=$(routes[route]), old=current, previous=S.route;
    if(mode!=='force' && previous!==route && modules[old?.id]?.leave?.(route,params)===false) return false;
    if(route==='remote' || route==='files') {
      const target=api.current(params.id);
      const error=blocked(target,route);
      if(error) {
        notify(error);
        if(!old || mode==='back')return go('overview',{},'force');
        return false;
      }
      S.selectedId=target.id;
      params={...params,id:target.id};
    }
    if(previous!==route) notify('');
    if(old && mode==='push' && previous!==route) {
      if(roots[route] && !Object.keys(params).length)trail.length=0;
      else trail.push({route:previous,params:S.params,focus:old.contains(document.activeElement)?document.activeElement:contact?.button});
    }
    if(mode==='force' || ['login','onboarding'].includes(route))trail.length=0;
    if(old && old!==next){
      modules[old.id]?.hide?.(route);
      old.inert=true;
    }
    S.route=route;
    S.params=params;
    current=next;
    next.inert=false;
    next.hidden=false;
    nav.hidden=!roots[route];
    nav.querySelectorAll('[data-place]').forEach(b=>{
      if(b.dataset.place===route)b.setAttribute('aria-current','page');
      else b.removeAttribute('aria-current');
    });
    document.documentElement.dataset.route=route;
    modules[next.id].show(route,params);
    const origin=restore && (modules[next.id].focusTarget?.(restore) || restore);
    const anchor=origin && next.contains(origin) && origin.getClientRects().length ? origin : null;
    anchor?.focus({preventScroll:true});
    reveal(old,next,mode==='back',mode,anchor);
    if(old && !Object.keys(params).length && roots[route] && !next.contains(document.activeElement)){
      const heading=next.querySelector('h1');
      if(heading){heading.tabIndex=-1;heading.focus({preventScroll:true})}
    }
    return true;
  }
  function back(){
    if(preview.querySelector('dialog[open]')){preview.querySelector('dialog').close();return}
    if(modules[current?.id]?.back?.())return;
    const last=trail.pop();
    if(last){
      if(!go(last.route,last.params,'back',last.focus))trail.push(last);
    }else if(S.route!=='overview' && S.authenticated)go('overview',{},'back');
    else if(!S.authenticated && S.route!=='login')go('login',{},'back');
  }
  Object.assign(api,{go,back,notify,changed,blocked});
  function lift(){
    pressed?.classList.remove('om-pressed');
    pressed=null;
  }
  function touch(e){
    if(!pressed)return;
    const rect=pressed.getBoundingClientRect();
    pressed.style.setProperty('--contact',e.clientX-rect.x+'px');
    pressed.style.setProperty('--height',e.clientY-rect.y+'px');
    if(e.clientX<rect.x-4 || e.clientX>rect.right+4 || e.clientY<rect.y-6 || e.clientY>rect.bottom+6)lift();
  }
  document.addEventListener('pointerdown',e=>{
    lift();
    const target=e.target.closest('button:not(:disabled)');
    contact={x:e.clientX,y:e.clientY,button:target};
    if(!target || target.closest('.om-plain') || !e.isPrimary)return;
    pressed=target;
    pressed.classList.add('om-pressed');
    touch(e);
  },true);
  document.addEventListener('pointermove',touch,{passive:true});
  for(const event of ['pointercancel','pointerup'])document.addEventListener(event,lift,true);
  addEventListener('blur',lift);

  function group(name,title,values){
    return '<fieldset><legend>'+title+'</legend>'+Object.entries(values).map(([id,label])=>
      '<button data-setting="'+name+'" data-value="'+id+'">'+label+'</button>').join('')+'</fieldset>';
  }
  preview.innerHTML='<button class="tab" title="预览选项 (P)" aria-label="预览选项">'+icon('settings')+'</button>'+
    '<dialog aria-labelledby="preview-heading"><header><strong id="preview-heading">离线样片</strong>'+
    '<button data-value="close" class="om-action" aria-label="关闭预览选项">'+icon('close')+'</button></header>'+
    group('theme','主题',{lines:'行间',field:'焦域'})+
    group('platform','使用场景',{phone:'手机',tablet:'平板',desktop:'桌面',web:'浏览器'})+
    group('system','系统',systems)+
    group('motion','动态效果',{auto:'跟随系统',reduce:'减少动态'})+
    group('scenario','演练',{connected:'断开组网',quarantined:'恢复隔离',traffic:'流量缺报',desktopPassword:'需要桌面密码',reselect:'文件需重选',first:'首次入网'})+
    '<div class="pair"><span class="om-muted">全部为样例数据</span><button class="om-link" data-value="reset">重置样片</button></div></dialog>';
  const options=preview.querySelector('dialog');
  function updatePreview(){
    const mobile=['phone','tablet'].includes(S.platform);
    for(const b of preview.querySelectorAll('[data-setting]')){
      const {setting:k,value:v}=b.dataset;
      if(k==='system') b.hidden=!(mobile?['android','harmony']:S.platform==='desktop'?['windows','linux']:['web']).includes(v);
      if(k==='scenario'){
        if(v==='connected')b.textContent=S.connected?'断开组网':'恢复连接';
        if(v==='quarantined')b.textContent=S.quarantined?'结束隔离':'恢复隔离';
        if(v==='traffic')b.textContent=S.trafficMissing?'恢复采样':'流量缺报';
        if(v==='desktopPassword')b.textContent=S.desktopPassword?'取消密码演练':'需要桌面密码';
        if(v==='reselect'||v==='desktopPassword')b.hidden=S.platform==='web';
        continue;
      }
      b.setAttribute('aria-pressed',S[k]===v);
    }
  }
  function togglePreview(){
    if(options.open){options.close();return}
    updatePreview();
    options.showModal();
  }
  function simulate(v){
    if(v==='first'){
      S.authenticated=false;S.connected=false;S.egress=false;trail.length=0;
      go('onboarding',{fresh:true},'force');
      changed('network');
    } else if(v==='connected'){
      S.connected=!S.connected;S.egress=false;changed('network');
    } else if(v==='traffic'){
      S.trafficMissing=!S.trafficMissing;
      changed('traffic');
      if(S.route!=='traffic')go('traffic');
    } else if(v==='quarantined'){
      S.quarantined=!S.quarantined;
      changed('quarantine');
      if(S.quarantined)go('security',{intent:'quarantine'});
    } else if(v==='desktopPassword' && S.platform!=='web'){
      S.desktopPassword=!S.desktopPassword;
      changed('desktopPassword');
      if(S.desktopPassword && S.route!=='remote')go('remote',{id:'study'});
    } else if(v==='reselect'){
      modules.files?.reselect?.();
    }
  }
  preview.addEventListener('click',e=>{
    if(e.target===options){
      const r=options.getBoundingClientRect();
      if(e.clientX<r.x || e.clientX>r.right || e.clientY<r.y || e.clientY>r.bottom)options.close();
      return;
    }
    const b=e.target.closest('button');
    if(!b)return;
    const {setting:k,value:v}=b.dataset;
    if(!v || v==='close') return togglePreview();
    if(v==='reset')return location.reload();
    if(k==='theme')api.setTheme(v);
    if(k==='motion')api.setMotion(v);
    if(k==='platform')screen(v,S.system);
    if(k==='system')screen(S.platform,v);
    if(k==='scenario'){options.close();simulate(v)}
  });
  document.addEventListener('keydown',e=>{
    if((e.key==='Enter'||e.key===' ') && e.target.matches('button')){
      const rect=e.target.getBoundingClientRect();
      contact={x:rect.x+rect.width/2,y:rect.y+rect.height/2,button:e.target};
    }
    if(!e.isComposing && e.altKey && e.code==='KeyT'){
      e.preventDefault();api.setTheme(S.theme==='field'?'lines':'field');return;
    }
    if(e.defaultPrevented || e.isComposing || document.querySelector('dialog[open]'))return;
    if(e.key==='Escape' || e.key==='BrowserBack' || e.altKey && e.key==='ArrowLeft'){
      e.preventDefault();back();return;
    }
    if(e.repeat || e.ctrlKey || e.altKey || e.metaKey || e.target.closest('input,textarea,select,[contenteditable]') || modules.remote?.captured?.())return;
    if(e.key.toLowerCase()==='p')togglePreview();
    if(e.key.toLowerCase()==='t')api.setTheme(S.theme==='field'?'lines':'field');
  });
  for(const [id,mod] of Object.entries(modules))mod.mount($(id),api);
  const params={};
  for(const key of ['id','intent']) if(query.has(key))params[key]=query.get(key);
  go(query.get('route')||'overview',params,'force');
  if(query.has('state'))simulate(query.get('state'));
  updatePreview();
})();
