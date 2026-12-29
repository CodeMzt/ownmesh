(() => {
  'use strict';
  const {api} = OM;
  const {icon,escape,state:S} = api;
  const $ = key => document.getElementById('ov-'+key);
  const clamp = (n,l=0,h=1) => Math.min(h, Math.max(l,n));
  let root, computers=[], selected=0;
  const media = {get matches(){return api.reduced()}};
  const vertical = matchMedia('(orientation:portrait), (max-width:685px)');
  const label = record => record.status==='disabled'?'已停用':record.status==='pending'?'待导入':
    record.needsAuth?'待重新授权':!record.online?'离线':record.remote==='control'?'在线 · 可接管':
    record.remote==='view'?'在线 · 仅观看':record.files!=='deny'?'在线 · 仅文件':'在线';
  function options(device){
    if(S.quarantined) return [['isolation','安全检查','security']];
    if(device.status!=='active' || device.needsAuth || (!device.host && (!['Windows','Linux'].includes(device.os)||device.kind!=='target')))return [['devices','查看设备','devices']];
    if(S.platform==='web')return device.host
      ? [['devices','查看设备','devices'],['permissions','权限','key']]
      : [['host','开启远程访问','desktop'],['devices','查看设备','devices']];
    if(!device.host && S.platform!=='desktop')return [['devices','查看设备','devices']];
    if(!S.connected) return [['network','连接组网','link']];
    if(!S.accessKey) return [['pair','配对本机','key']];
    if(!device.online)return [['retry','重新检查','refresh']];
    const actions=[];
    if(device.host && device.remote!=='deny')actions.push(['remote','查看桌面','control']);
    if(device.host && device.files!=='deny')actions.push(['files','文件','folder']);
    if(!actions.length)actions.push(device.host ? ['permissions','申请权限','key']:['host','设置访问','desktop']);
    return actions;
  }
  function lineButtons(d,primary){
    return d.actions.map(([id,text,symbol])=>'<button data-open="'+id+'" data-id="'+escape(d.id)+'" aria-label="'+text+' · '+escape(d.name)+'">'+
      (primary?'<span class="body"></span>':'')+'<svg class="nib" aria-hidden="true" width="100%" height="100%"><path/></svg>'+
      icon(symbol)+'<span class="caption">'+text+'</span>'+(primary?icon('arrow'):'')+'</button>').join('');
  }
  function fieldButtons(index=selected,preview=false){
    const d=computers[index],box=$('launch');
    if(!d)return;
    $('home').style.setProperty('--tone',tones[d.mode][1]);
    const commit=box.inert&&!preview&&$('open')?.dataset.id===d.id;
    box.inert=preview;
    if(commit)return;
    box.innerHTML=d.actions.map(([id,text,sym],i)=>'<button class="open-action" data-open="'+id+'" data-id="'+escape(d.id)+'"'+
      ' aria-label="'+text+' · '+escape(d.name)+'"'+(i?'':' id="ov-open"')+'>'+icon(sym)+text+(i?'':icon('arrow'))+'</button>').join('');
  }
  // The overview is rebuilt on return. Find the same action, even in the other layout.
  function focusTarget(origin){
    if(root.contains(origin)&&!origin.closest('[hidden],[inert]'))return origin;
    const matches=[...root.querySelectorAll('button[data-id]')].filter(b=>
      b.dataset.id===origin.dataset.id && !b.closest('[hidden],[inert]'));
    return matches.find(b=>origin.dataset.open && b.dataset.open===origin.dataset.open)
      || matches.find(b=>b.matches('.station,.title'));
  }
  function refresh(){
    if(!root || root.hidden)return;
    resetPress();
    endPress(true);
    const field=S.theme==='field', web=S.platform==='web';
    const previousScroll=$('list').scrollTop;
    const focused=document.activeElement?.closest('#ov-list button,#ov-launch button');
    computers=S.devices.filter(d=>d.status!=='revoked' && (web || d.host || d.kind==='target')).map(d=>{
      const actions=options(d);
      const mode=actions[0][0]==='files'?1:d.status!=='active' || !d.online || S.quarantined || !S.connected?2:0;
      return {...d,actions,mode};
    });
    selected=Math.max(0,computers.findIndex(d=>d.id===S.selectedId));
    const net=S.quarantined?'恢复隔离':!S.connected?'未连接':web?'已连接':S.egress?'使用出口':
      S.platform==='desktop'?(S.systemMesh?'系统组网':'应用组网'):'仅组网';
    $('network').dataset.open=S.quarantined?'isolation':'network';
    $('network').innerHTML=icon(S.quarantined?'alert':'link')+escape(net)+icon('down');
    $('network').classList.toggle('off',!S.connected || S.quarantined);
    $('transfer').hidden=web;
    $('list-title').textContent=web?'我的设备':'我的电脑';
    $('field').hidden=$('launch').hidden=!field || !computers.length;
    $('list').classList.toggle('om-plain',true);
    $('list').innerHTML=computers.map((d,i)=>{
      const local=escape(d.name),os=escape(d.os),id=escape(d.id),off=d.status!=='active'||!d.online;
      const detail='<span class="detail"><span class="os">'+os+'</span><span class="live'+(off?' off':'')+'">'+
        (web?(off?label(d):'在线'):label(d))+'</span></span>';
      if(field)return '<button class="station" data-id="'+id+'" data-select="'+i+'" aria-current="'+(i===selected)+'">'+
        '<span class="axis"></span><span class="station-info"><b title="'+local+'">'+local+'</b>'+detail+'</span></button>';
      const primary=!i || d.actions.length>1;
      return '<div class="entry'+(primary?' featured':'')+(off?' offline':'')+'" aria-current="'+(i===selected)+'" data-id="'+id+'">'+
        '<div class="tie"><svg aria-hidden="true"><path d="M0 0h8v42h9"/></svg></div>'+
        '<button class="title" data-id="'+id+'" data-open="devices" aria-label="设备详情 · '+local+'">'+local+'</button>'+detail+
        '<div class="'+(primary?'controls':'simple')+'">'+lineButtons(d,primary)+'</div></div>';
    }).join('');
    if(!computers.length)$('list').innerHTML='<button class="om-primary" data-open="devices">'+icon('add')+'添加电脑</button>';
    if(field)fieldButtons();
    $('list').scrollTop=previousScroll;
    if(focused)focusTarget(focused)?.focus({preventScroll:true});
    layout();
  }
  function layout(){
    if(!root || root.hidden)return;
    const list=$('list');
    list.classList.toggle('scrollable',list.scrollHeight>list.clientHeight+1);
    if(S.theme==='field')drawField();
    else for(const row of $('list').querySelectorAll('.entry')){
      const h=row.querySelector('.title').getBoundingClientRect();
      const y=h.bottom-row.getBoundingClientRect().top-9;
      row.querySelector('.tie path').setAttribute('d','M0 0h8v'+y+'h10');
    }
  }
  function choose(i){
    if(!computers[i])return;
    selected=i;
    S.selectedId=computers[i].id;
    [...$('list').children].forEach((b,j)=>b.setAttribute('aria-current',i===j));
    fieldButtons();
    drawField(370);
  }
  function act(e){
    const b=e.target.closest('button');
    if(!b)return;
    if(e.detail && (discardTap || abortedPress===b)){discardTap=false;abortedPress=null;return}
    const {open:r,id,select}=b.dataset;
    if(select!==undefined){choose(Number(select));return}
    if(!r)return;
    if(id){
      S.selectedId=id;
      for(const row of $('list').children)row.setAttribute('aria-current',row.dataset.id===id);
    }
    if(r==='retry'){
      b.disabled=true;
      b.setAttribute('aria-busy','true');
      const before=b.innerHTML;
      b.textContent='检查中…';
      setTimeout(()=>{
        b.disabled=false;b.removeAttribute('aria-busy');b.innerHTML=before;
        if(!root.hidden)api.notify((api.current(id)?.name||'电脑')+(api.current(id)?.online?'已上线':'仍离线，请在电脑上检查组网'));
      },490);
      return;
    }
    if(r==='pair')return api.go('settings',{intent:'pair'});
    if(r==='isolation')return api.go('security',{intent:'quarantine'});
    api.go(r,id?{id}:{});
  }

  root=document.getElementById('overview');
  root.innerHTML='<div id="ov-home">'+
    '<header id="ov-mast"><div id="ov-brand" class="om-brand"></div>'+
    '<button id="ov-network" data-open="network"></button>'+
    '<button id="ov-settings" data-open="settings" class="om-action" aria-label="设置">'+icon('settings')+'</button></header>'+
    '<div id="ov-selection"><div class="eyebrow"><h1 id="ov-list-title"></h1>'+
    '<button id="ov-transfer" data-open="transfers" aria-label="传输">'+icon('transfer')+'传输<small></small></button></div>'+
    '<div id="ov-list"></div></div><div id="ov-field" hidden><svg id="ov-ranges" aria-hidden="true"></svg></div>'+
    '<footer id="ov-launch" hidden></footer></div>';
  // The same displacement drives the selection mark, tension and release.
  const tones=[['#ffc597','#ff734f','#c6371b','#632c25'],['#d5f9cb','#86dfb7','#23806b','#183f37'],['#d5d5cb','#94988f','#5a6059','#303330']]
  const range=$('ranges')
  const steps=42
  range.innerHTML='<defs><linearGradient id="ov-beams" gradientUnits="userSpaceOnUse">'+
    [0,.18,.40,.56,.78,1].map(offset=>'<stop offset="'+offset+'"/>').join('')+
    '</linearGradient></defs><g fill="none" stroke="url(#ov-beams)">'+
    '<path/>'.repeat(steps)+'</g><path id="ov-tail" d="M-3 4l3-8h3l-3 8z"/><circle id="ov-knot" r="2.6"/>'
  const strands=Array.from(range.querySelectorAll('g path'))
  const stops=Array.from(range.querySelectorAll('stop'))
  let drawn=0,spin=0,shape=null
  function scheduleField(){
    if(drawn)return
    drawn=requestAnimationFrame(()=>{drawn=0;drawField()})
  }
  function drawField(duration=0,idx=selected,press=0){
    if(root.hidden||S.theme!=='field'||!computers[idx])return
    const box=range.getBoundingClientRect(), list=$('list').getBoundingClientRect()
    if(!box.width||!box.height)return
    const row=$('list').children[idx].getBoundingClientRect()
    const action=$('open').getBoundingClientRect(),tall=vertical.matches
    const mode=computers[idx].mode
    const y=clamp(row.top+row.height/2,list.top+6,list.bottom-6)
    const next={
      x0:list.right-box.left-(tall?8:5), y0:y-box.top,
      x1:action.left-box.left+(tall?action.width*.5:-9), y1:action.top-box.top+(tall?-8:action.height*.5),
      w:box.width,h:box.height, tall,press,
      quiet:mode===2?1:0,twist:mode===1?-1:mode===2?.45:1,
      color:tones[mode].flatMap(hex=>hex.substring(1).match(/../g).map(c=>parseInt(c,16)))
    }
    cancelAnimationFrame(spin)
    const start=shape
    if(media.matches)next.press=0
    if(!duration||media.matches||!start||start.tall!==tall){
      shape=next;paint(shape,0);return
    }
    const clock=performance.now()
    function change(now){
      if(root.hidden||S.theme!=='field'||!computers[idx])return
      const t=clamp((now-clock)/duration,0,1)
      const ease=1-(1-t)**3*(1-t*2.5)
      const mix=(a,b)=>a+(b-a)*ease
      shape={...next,color:start.color.map((v,i)=>mix(v,next.color[i]))}
      for(const key of ['x0','y0','x1','y1','press','quiet','twist'])shape[key]=mix(start[key],next[key])
      paint(shape,Math.sin(Math.PI*t)*(1-t)*Math.min(1,duration/300))
      if(t<1)spin=requestAnimationFrame(change)
    }
    spin=requestAnimationFrame(change)
  }
  const stopColors=[3,1,0,1,2,0]
  let paintedQuiet
  function setIfChanged(el,name,value){
    const next=String(value)
    if(el.getAttribute(name)!==next)el.setAttribute(name,next)
  }
  function paint(shape,surge){
    const {x0,y0,x1,y1,w,h,tall,press,twist,quiet,color}=shape
    const f=n=>Math.round(n*10)/10
    const rgb=[0,1,2,3].map(n=>'rgb('+color.slice(n*3,n*3+3).map(Math.round)+')')
    setIfChanged($('beams'),'x2',w)
    stops.forEach((stop,i)=>setIfChanged(stop,'stop-color',rgb[stopColors[i]]))
    stops[2].setAttribute('offset',.4+.31*surge+.075*press)
    stops[3].setAttribute('offset',.56+.26*surge+.075*press)
    setIfChanged(strands[0].parentNode,'stroke-width',f(Math.max(.76,Math.min(w,h)/250)))
    const tight=1-.21*press-.22*quiet
    for(let i=0;i<steps;i++){
      const v=i/(steps-1),s=(2*v-1)*tight,k=Math.sin(v*Math.PI)
      const lift=surge*.11*Math.sin(v*4.8)-press*.038
      const twistY=twist*.11+lift
      let line
      if(tall){
        line='M'+x0+' '+y0+' C'+[x0,h*.10,w*(.97+.025*s),h*(.28+.44*s),w*(.63+.19*s),h*(.36+.17*s+lift)].map(f)+
          ' S'+[w*(.13-.12*s),h*(-.06+.10*s-twistY),w*(.095+.04*s),h*(.36-.18*s)].map(f)+
          ' S'+[x1,h*(.68+.13*s),x1,y1].map(f)
      }else{
        line='M'+x0+' '+y0+' C'+[w*.08,y0,w*(.20-.12*s),h*(.31-.10*k-twistY),w*(.35-.13*s),h*(.45+.28*s+lift)].map(f)+
          ' C'+[w*(.53-.14*s),h*(.78+1.06*s+twistY),w*(.52+.14*s),h*(.22-.8*s-twistY),w*(.70+.08*s),h*(.38-.18*s-lift)].map(f)+
          ' S'+[w*.86,y1,x1,y1].map(f)
      }
      strands[i].setAttribute('d',line)
      // Pressure changes the path. Only entering or leaving quiet mode changes opacity.
      if(quiet!==paintedQuiet){
        const bright=(.42+.54*k)*(i%4?1-quiet:1)
        setIfChanged(strands[i],'opacity',f(clamp(bright,0,1)))
      }
    }
    paintedQuiet=quiet
    setIfChanged($('tail'),'transform','translate('+x0+' '+y0+')')
    setIfChanged($('tail'),'fill',rgb[1])
    setIfChanged($('knot'),'cx',x1)
    setIfChanged($('knot'),'cy',y1)
    $('knot').setAttribute('r',2.6+1.7*surge+.7*press)
    setIfChanged($('knot'),'fill',rgb[0])
  }
  let held=null,discardTap=false;
  // Show where the beam leads while held. A slide out restores the old destination.
  function aim(inside){
    if(held.inside===inside)return;
    held.inside=inside;
    held.button.classList.toggle('pressed',inside);
    const index=inside?held.index:selected;
    if(held.index!==selected)fieldButtons(index,inside);
    drawField(inside?170:235,index,inside?1:0);
  }
  function endPress(cancel=false){
    if(!held)return;
    const {button,index,inside}=held;
    held=null;
    button.classList.remove('pressed');
    const station=button.dataset.select!==undefined;
    discardTap=cancel || !inside || station;
    if(!cancel && inside && station)choose(index);
    else if(inside){
      if(index!==selected)fieldButtons();
      drawField(300);
    }
  }
  root.addEventListener('pointerdown',e=>{
    discardTap=false;
    const b=e.target.closest('.station,.open-action');
    if(!b||!e.isPrimary||e.button!==0)return;
    held={button:b,rect:b.getBoundingClientRect(),id:e.pointerId,index:Number(b.dataset.select??selected)};
    if(b.dataset.select!==undefined)b.setPointerCapture(e.pointerId);
    aim(true);
  });
  document.addEventListener('pointermove',e=>{
    if(e.pointerId!==held?.id)return;
    const r=held.rect;
    aim(e.clientX>=r.left && e.clientX<=r.right && e.clientY>=r.top && e.clientY<=r.bottom);
  },{passive:true});
  document.addEventListener('pointerup',e=>{if(e.pointerId===held?.id)endPress()},true);
  document.addEventListener('pointercancel',e=>{if(e.pointerId===held?.id)endPress(true)},true);
  window.addEventListener('blur',()=>endPress(true));
  // One pressure value deforms the baseline, the folding corner, and the text.
  let press=null,abortedPress=null;
  function resetPress(){
   if(!press)return;
   const {b,row,frame}=press;press=null;
   cancelAnimationFrame(frame);
   for(const n of b.querySelectorAll('.om-icon,.caption'))n.style.removeProperty('transform');
   b.querySelector('.nib path').removeAttribute('d');
   b.style.removeProperty('--press');b.style.removeProperty('--finger');
   row.style.removeProperty('--lift');
  }
  function drawPressure(now){
   const g=press;
   if(!g)return;
   const {b,row,rect,goal}=g;
   const dt=clamp(now-g.time,0,48);
   g.time=now;
   g.x+= (g.aim-g.x)*(1-Math.exp(-dt/18));
   g.depth+=(goal-g.depth)*(1-Math.exp(-dt/(goal?33:47)));
   const x=g.x,f=g.depth,w=rect.width,h=rect.height;
   row.style.setProperty('--lift',f);b.style.setProperty('--finger',x*100+'%');
   b.style.setProperty('--press',f);
   b.querySelectorAll('.caption,.om-icon').forEach((n,i)=>{
    const d=(g.positions[i]-x);
    n.style.transform='translateY('+(f*(.55+2.2*Math.exp(-d*d*10)))+'px)';
   });
   const y=h-5;
   const pos=x*w,half=w*.43,mid=clamp(pos,7,w-8),r1=Math.max(1,mid-half),r2=Math.min(w-1,mid+half),drop=y+f*3.65;
   b.querySelector('.nib path').setAttribute('d','M1 '+y+' H'+r1+' C'+(r1+mid)/2+' '+y+' '+(r1+mid)/2+' '+drop+' '+mid+' '+drop+' S'+(mid+r2)/2+' '+y+' '+r2+' '+y+' H'+(w-1)+'v-'+(8+7*f));
   if(Math.abs(f-goal)>.007||Math.abs(g.aim-x)>.003)g.frame=requestAnimationFrame(drawPressure);
   else if(!goal&&g.done)resetPress();
  }
  function shadeAt(e){
   const g=press;
   if(!g||e.pointerId!==g.id||g.done)return;
   const x=(e.clientX-g.rect.left)/g.rect.width,y=(e.clientY-g.rect.top)/g.rect.height;
   g.aim=clamp(x);g.goal=x>=0&&x<=1&&y>=0&&y<=1?1:0;
   cancelAnimationFrame(g.frame);
   g.frame=requestAnimationFrame(drawPressure);
  }
  function releasePress(){
   if(!press||press.done)return;
   if(!press.goal)abortedPress=press.b;
   press.done=true;press.goal=0;press.time=performance.now();
   cancelAnimationFrame(press.frame);
   press.frame=requestAnimationFrame(drawPressure);
  }
  $('list').onpointerdown=e=>{
   discardTap=false;abortedPress=null;
   const b=e.target.closest('.controls button,.simple button');
   if(!b||e.button!==0||!e.isPrimary||media.matches)return;
   resetPress();
   const rect=b.getBoundingClientRect(),x=clamp((e.clientX-rect.left)/rect.width);
   const positions=[...b.querySelectorAll('.om-icon,.caption')].map(n=>{
    const r=n.getBoundingClientRect();return (r.left+r.width/2-rect.left)/rect.width;
   });
   press={b,rect,positions,id:e.pointerId,row:b.closest('.entry'),depth:.17,x,aim:x,goal:1,time:performance.now()};
   drawPressure(press.time);
  };
  window.addEventListener('pointermove',shadeAt);
  for(const event of ['pointerup','pointercancel','blur'])window.addEventListener(event,releasePress);
  OM.register('overview',{
    mount(){
      $('brand').innerHTML=api.brand;
      root.addEventListener('click',act);
      $('list').addEventListener('scroll',scheduleField,{passive:true});
      new ResizeObserver(layout).observe(root);
      document.fonts.ready.then(layout);
    },
    show:refresh,
    focusTarget,
    hide(){resetPress();endPress(true);cancelAnimationFrame(spin);cancelAnimationFrame(drawn);drawn=0},
    sync(change){
      if(change==='transfers'){
        const n=OM.modules.files?.count?.();
        $('transfer').querySelector('small').textContent=n||'';
      }else if(change==='motion'){
        resetPress();endPress(true);layout();
      }else if(change!=='traffic') refresh();
    }
  });
})();
