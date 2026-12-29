(() => {
  'use strict';
  const {api} = OM;
  const {state:S,icon}=api;
  const root=document.getElementById('remote');
  const $=id=>id==='app'?document.getElementById('application'):root.querySelector('#'+id);
  const $$=s=>[...root.querySelectorAll(s)];
  const reduced={get matches(){return api.reduced()}};
  const shown=()=>S.route==='remote' && !root.hidden;
  let connected=false, deviceId=null, framing=false, fullscreen=false, verified=false;
  root.innerHTML=`
<header class="bar">
   <button data-go="back" aria-label="返回">${icon('back')}</button>
   <div class="owner"><b id="owner"></b><span id="mode" role="status">仅观看</span></div>
   <div class="tools">
    <button data-go="full" aria-label="全屏" title="全屏 · F11">${icon('expand')}<span>全屏</span></button>
    <button data-go="frame" aria-label="取景">${icon('frame')}<span>取景</span></button>
    <button data-go="keys" aria-label="键盘" hidden>${icon('keyboard')}<span>键盘</span></button>
    <button data-go="files" aria-label="文件">${icon('folder')}<span>文件</span></button>
    <button data-go="control" class="cta">${icon('pointer')}<span>接管</span><kbd>右 Ctrl</kbd></button>
   </div>
  </header>
  <div id="minimap" aria-hidden="true"><div id="bounds"></div></div>
  <div id="stage" tabindex="0" role="application" aria-label="远端桌面">
   <div id="report" class="frame">
    <div class="document-roll">
    <div class="paper">
     <div class="lead">
      <div class="source">东港观测站　·　六月十八日</div>
      <h1>近岸潮位记录</h1>
      <p>上午持续涨潮六小时。首次高潮在 <b>08:24</b>，水位为 <b>3.82 米</b>，比昨日早十二分钟。</p>
      <div class="note"></div>
     </div>
     <div class="plot"><div class="measure">潮位变化<span>实测值（米）</span></div>
      <svg class="chart" viewBox="0 0 480 220" xmlns="http://www.w3.org/2000/svg"></svg>
     </div>
    </div>
    <div class="observations">
      <header><h2>实测记录</h2><span>东港观测站　·　六月十八日</span></header>
      <div class="observed"></div>
    </div>
    </div>
   </div>
   <div id="loupe" hidden></div>
   <svg id="threads" aria-hidden="true" hidden><path stroke="#334eaa88" stroke-width="1.2" fill="none"/><path stroke="#2446bf" stroke-width="2" fill="none"/><circle r="3.2" fill="#2446bf"/></svg>
   <div id="callout" hidden></div>
   <div id="remote-popup" hidden>
    <button data-go="annotate">${icon('edit')}添加批注</button>
    <button data-go="table">${icon('file')}查看实测记录</button>
    <button data-go="plot">${icon('back')}回到图表</button>
   </div>
   <span id="cursor"><svg width="19" height="25" viewBox="0 0 20 26"><path d="M2 2L2 21l5-4 3.4 7.2 4-1.9-3.7-7.4 6.7-.9Z" stroke="white" stroke-linejoin="round" stroke-width="1.8" fill="#171c2b"/></svg></span>
  </div>
  <div id="gutter"><button data-go="fit" aria-label="切换缩放">${icon('expand')}<span id="scale">1×</span></button><button id="thumb" class="om-plain" aria-label="按住拖动放大"><span></span><i>取景</i></button></div>
  <form id="keys" hidden>
   <button type="button" data-go="hidekeys" aria-label="收起键盘">${icon('down')}</button>
   <button type="button" data-go="shortcuts" aria-label="快捷键" aria-expanded="false"><span>快捷键</span>${icon('keyboard')}</button>
   <button type="button" class="command" data-go="tab">Tab</button>
   <button type="button" class="command" data-go="escape">Esc</button>
   <button type="button" class="command" data-go="select-all">全选<kbd>Ctrl+A</kbd></button>
   <button type="button" class="command" data-go="copy-text">复制<kbd>Ctrl+C</kbd></button>
   <button type="button" data-go="left" aria-label="左方向键">${icon('back')}</button>
   <button type="button" data-go="right" aria-label="右方向键">${icon('forward')}</button>
   <button type="button" data-go="clipboard" title="文本剪贴板" aria-label="文本剪贴板" aria-haspopup="dialog" hidden>${icon('copy')}<span>剪贴板</span></button>
   <input id="text" inputmode="text" maxlength="48" placeholder="添加批注" aria-label="批注文字" autocomplete="off" enterkeyhint="send">
   <button type="submit" id="send" class="cta" disabled>发送</button>
  </form>
  <dialog id="clip-panel" aria-labelledby="clip-title">
   <header><h2 id="clip-title">文本剪贴板</h2><button data-go="clip-close" aria-label="关闭剪贴板">${icon('close')}</button></header>
   <p class="om-muted">仅交换本页的示例文字，不读写系统剪贴板。</p>
   <div class="clip-line"><span>本机</span><b id="clip-local"></b><button class="om-link" data-go="clip-next">换示例</button></div>
   <div class="clip-line"><span id="clip-name"></span><b id="clip-far"></b><button class="om-link" id="clip-insert" data-go="clip-insert" hidden>填入批注</button></div>
   <p id="clip-status" role="status"></p>
   <footer><button class="om-secondary" data-go="clip-copy">${icon('download')}从电脑复制</button><button class="om-primary" data-go="clip-send">${icon('upload')}发送到电脑</button></footer>
  </dialog>
  <section id="desk-gate" hidden aria-labelledby="desk-title">
   <form id="desk-form">
    <div class="desk-host">${icon('lock')}<span id="desk-host"></span></div>
    <h2 id="desk-title">验证桌面密码</h2>
    <p>本次演示密码为 <b>0824</b>，只需选择示例。</p>
    <div class="desk-options" role="radiogroup" aria-label="示例密码">
     <label><input type="radio" name="sample" value="0824">0824</label>
     <label><input type="radio" name="sample" value="1523">1523</label>
    </div>
    <p id="desk-error" role="alert"></p>
    <footer><button type="button" data-go="back" class="om-link">取消</button><button id="desk-verify" class="om-primary" disabled>验证并查看</button></footer>
   </form>
  </section>
 <div id="reconnect" hidden><h2>连接已断开</h2><button class="om-primary" data-go="rejoin">重新连接</button><button class="om-link" data-go="back">回到概览</button></div>
  `;

  const path=Array.from({length:241},(_,i)=>(i?'L':'M')+(25+i*446/240).toFixed(2)+' '+(184-42*chartValue(i*6)).toFixed(2)).join('');
  root.querySelector('.chart').innerHTML='<defs><linearGradient id="flood" x2="0" y2="1"><stop stop-color="#7085eb" stop-opacity=".31"/><stop offset="1" stop-color="#7085eb" stop-opacity=".02"/></linearGradient></defs>'+
   [0,1,2,3,4].map(n=>'<path d="M25 '+(16+n*42)+'H471" stroke="#e2e6ee"/><text x="0" y="'+(20+n*42)+'" fill="#6b7583" font-family="Arial" font-size="13">'+(4-n)+'</text>').join('')+
   ['00:00','06:00','12:00','18:00','24:00'].map((v,n)=>'<text x="'+(25+n*111.5)+'" y="211" font-family="Arial" font-size="13" text-anchor="'+(n===0?'start':n===4?'end':'middle')+'" fill="#606d7f">'+v+'</text>').join('')+
   '<path d="'+path+'V184H25Z" fill="url(#flood)"/><path d="'+path+'" fill="none" stroke="#2348cf" stroke-width="2.7"/><path d="M181 24V184" stroke="#647de0" stroke-dasharray="4 4"/><circle cx="181" cy="24" r="6.2" fill="#2348cf" stroke="#fff" stroke-width="2"/><text x="196" y="13" font-size="16" fill="#1a39b7" font-weight="600" font-family="Arial">3.82</text>';
  root.querySelector('.observed').innerHTML=Array.from({length:12},(_,i)=>{
   const time=i*120;
   return '<div><time>'+String(i*2).padStart(2,'0')+':00</time><b>'+chartValue(time).toFixed(2)+' 米</b></div>';
  }).join('');
  const portrait=matchMedia('(max-width:900px) and (orientation:portrait)');
  const clamp=(x,lo=0,hi=1)=>Math.min(hi,Math.max(lo,x));
  let manual=false,anchor=null,W,H,fit,z=1,s,ox,oy,px=.69*1280,py=.60*720;
  function duplicate(target){
   const copy=$('report').cloneNode(true);
   copy.removeAttribute('id');
   copy.querySelectorAll('[id]').forEach(n=>n.removeAttribute('id'));
   target.append(copy);
   return copy;
  }
  const mini=duplicate($('minimap'));
  // Place the controls in the letterbox of the *unzoomed* frame. Its size is
  // independent of the current gesture, even when a pinch crosses the fit scale.
  function phoneDock(){
   const w=root.clientWidth,h=root.clientHeight;
   let dock='',rail=0;
   if(S.platform==='phone' && w>h && !portrait.matches && !fullscreen){
    const space=w-h*1280/720;
    // A system keyboard can leave less than one rail of actions above it.
    if(!$('keys').hidden && h<264) {dock='input';rail=clamp(Math.floor(space)-64,0,312)}
    else if(space>=96 && h>=216) {dock='sides';rail=Math.min(76,Math.floor(space/2))}
    else if(h-w*720/1280>=48 || h<318) dock='bottom';
    else {dock='single';rail=clamp(Math.floor(space),46,66)}
   }
   if((root.dataset.dock||'')!==dock){
    cancelLens();cancelGesture();closeMenu();setFrame(false);
    if(dock)root.dataset.dock=dock;else delete root.dataset.dock;
   }
   if(rail)root.style.setProperty('--pocket',rail+'px');
   root.classList.toggle('split-input',dock==='input' && rail>=200);
  }
  const bottomRail=()=>portrait.matches||root.dataset.dock==='bottom';
  function resetView(){
   if(!shown()||!connected)return;
   phoneDock();
   W=$('stage').clientWidth;H=$('stage').clientHeight;
   if(!W||!H)return;
   fit=Math.min(W/1280,H/720);
   const v=manual?anchor:null;
   if(grip&&(grip.W!==W||grip.H!==H))cancelLens();
   const fill=clamp(Math.max(W/1280,H/720)/fit,1,4);
   const auto=portrait.matches?Math.max(1.8,fill):1;
   setView(v?.z??auto,v?.x??px,v?.y??py,false);
  }
  function setView(zoom,x,y,touched=true){
   if(touched)manual=true;
   root.classList.toggle('global',portrait.matches && zoom<=1.002);
   z=zoom;s=fit*z;
   const X=W-1280*s,Y=H-720*s;
   ox=X>0?X/2:clamp(W/2-s*x,X,0);
   oy=Y>0?Y/2:clamp(H/2-s*y,Y,0);
   if(touched || !anchor)anchor={x:(W/2-ox)/s,y:(H/2-oy)/s,z:zoom};
   $('report').style.transform='translate('+ox+'px,'+oy+'px) scale('+s+')';
   placeCursor();
   if(!framing)root.querySelector('[data-go=frame] span').textContent=z>1.05?'全局':'取景';
   const scale=Number(z.toFixed(1))+'×';
   if($('scale').textContent!==scale)$('scale').textContent=scale;
   if(portrait.matches){
    const ratio=$('minimap').clientWidth/1280;
    mini.style.transform='scale('+ratio+')';
    $('bounds').style.cssText='left:'+Math.max(0,-ox/s*ratio)+'px;top:'+Math.max(0,-oy/s*ratio)+'px;width:'+Math.min(1280,W/s)*ratio+'px;height:'+Math.min(720,H/s)*ratio+'px';
   }
  }
  function placeCursor(){
   const x=px*s+ox,y=py*s+oy;
   $('cursor').style.transform='translate('+x+'px,'+y+'px)';
   $('cursor').hidden=x<0||y<0||x>=W||y>=H;
  }
  const viewport=new ResizeObserver(resetView);
  viewport.observe(root);viewport.observe($('stage'));

  let composing=false,controlling=false,sentTimer=0,flight=0,grip=null,readAt=504;
  const stage=$('stage'),pointers=new Map();
  const atCenter=()=>({x:(W/2-ox)/s,y:(H/2-oy)/s});
  const spot=(e,el=stage)=>{const box=el.getBoundingClientRect();return {x:e.clientX-box.left,y:e.clientY-box.top}};
  const point=(p)=>({x:clamp((p.x-ox)/s,0,1280),y:clamp((p.y-oy)/s,0,720)});
  function glide(duration,update,finish=()=>{}){
   cancelAnimationFrame(flight);
   if(reduced.matches){update(1);finish();return}
   const start=performance.now();
   function step(now){
    const t=clamp((now-start)/duration);
    update(1-(1-t)**3);
    if(t<1)flight=requestAnimationFrame(step);else {flight=0;finish()}
   }
   flight=requestAnimationFrame(step);
  }
  function zoomTo(amount,center){
   cancelLens();
   const start=z,from=atCenter();
   glide(280,t=>setView(start*(amount/start)**t,from.x+(center.x-from.x)*t,from.y+(center.y-from.y)*t));
  }
  function toggleZoom(){
   zoomTo(z>1.05?1:portrait.matches?2.5:1.8,z>1.05?{x:640,y:360}:{x:px,y:py});
  }
  function nudge(el,frames,duration=210){
   if(reduced.matches)return;
   el.getAnimations().forEach(a=>{if(!('transitionProperty' in a))a.cancel()});
   el.animate(frames,{duration,easing:'cubic-bezier(.19,.78,.26,1)'});
  }
  function updateControl(value){
   clearTimeout(sentTimer);
   const changed=value!==controlling;
   if(changed){closeMenu();cancelLens();cancelGesture()}
   controlling=value;
   for(const handle of handles){
    handle.querySelector('i').textContent=value?'滚动':'取景';
    handle.setAttribute('aria-label',value?'拖动滚动远端':'按住拖动放大');
   }
   if(value && $('cursor').hidden){const c=atCenter();moveCursor(c.x,c.y)}
   root.classList.toggle('control',value);
   $('mode').textContent=value?'控制中':'仅观看';
   root.querySelector('[data-go="control"] span').textContent=value?'释放':'接管';
   const keyboard=root.querySelector('[data-go="keys"]');
   keyboard.hidden=!value;
   syncClipboard();
   if(value)stage.focus({preventScroll:true});
   if(!value){hideKeyboard();delete root.dataset.focus}
   if(changed&&shown()&&!document.hidden){
    nudge($('mode'),[{clipPath:'inset(0 100% 0 0)'},{clipPath:'inset(0)'}]);
    if(value)nudge(keyboard,[{translate:'0 -5px',clipPath:'inset(0 0 100% 0)'},{translate:'0',clipPath:'inset(0)'}]);
   }
  }
  function keyboardOpen(open){
   if(open===!$('keys').hidden)return;
   const prev=$('report').getBoundingClientRect();
   $('keys').hidden=!open;
   root.classList.toggle('typing',open);
   if(open){
    cancelLens();closeMenu();scrollToOffset(0);
    $('text').focus({preventScroll:true});
    syncSend();
    nudge($('keys'),[{translate:'0 80%'},{translate:'0'}]);
   }else{
    shortcuts(false);
    $('text').blur();$('app').style.height='';$('app').classList.remove('small');endComposition();
    if(controlling)stage.focus({preventScroll:true});
   }
   resetView();
   const rect=stage.getBoundingClientRect();
   if(prev.width&&rect.width&&Math.abs(prev.width-1280*s)>1){
    nudge($('report'),[
     {transform:'translate('+(prev.left-rect.left)+'px,'+(prev.top-rect.top)+'px) scale('+prev.width/1280+')'},
     {transform:$('report').style.transform}
    ],195);
   }
  }
  function showKeyboard(){if(controlling)keyboardOpen($('keys').hidden)}
  function hideKeyboard(){keyboardOpen(false)}
  // The two buffers only contain local examples. Neither side follows the system clipboard.
  const samples=['请核对东港实测记录。','六月简报已更新。'];
  const clips=$('clip-panel');
  let localText='',farText='',draftRange;
  function canShare(){
   const d=api.current(deviceId);
   return shown() && connected && controlling && S.authenticated &&
    d?.remote==='control' && d.clipboard && !api.blocked(d,'remote');
  }
  function syncClipboard(){
   const allowed=canShare();
   root.querySelector('[data-go="clipboard"]').hidden=!allowed;
   if(allowed)return;
   if(clips.open)clips.close();
   localText=farText='';
   $('clip-insert').hidden=true;
   for(const id of ['clip-name','clip-local','clip-far','clip-status'])$(id).textContent='';
  }
  function share(action){
   if(!canShare()){syncClipboard();return}
   if(composing)return;
   const draft=$('text');
   if(action==='clipboard'){
    draftRange=[draft.selectionStart,draft.selectionEnd];
    hideKeyboard();
    stage.focus({preventScroll:true});
    if(!localText)localText=samples[0];
    $('clip-name').textContent=api.current(deviceId).name;
    $('clip-status').textContent='';
    clips.showModal();
   }else if(!clips.open)return;
   else if(action==='clip-insert'){
    if(!farText)return;
    const [start,end]=draftRange, value=farText.replace(/\n/g,' ');
    if(draft.value.length-(end-start)+value.length>draft.maxLength){
     $('clip-status').textContent='内容超出批注的 '+draft.maxLength+' 字限制。';
     return;
    }
    clips.close();
    keyboardOpen(true);
    draft.setRangeText(value,start,end,'end');
    syncSend();
    return;
   }else if(action==='clip-next'){
    localText=localText===samples[0]?samples[1]:samples[0];
    $('clip-status').textContent='已更换本机示例';
   }else if(action==='clip-copy'){
    if(!farText)farText='08:24 · 潮位 3.82 米';
    localText=farText;
    $('clip-status').textContent='已从电脑复制到本机';
   }else if(action==='clip-send'){
    farText=localText;
    $('clip-status').textContent='已发送到电脑剪贴板';
   }
   $('clip-local').textContent=localText;
   $('clip-far').textContent=farText||'尚未读取';
   $('clip-insert').hidden=!farText;
   if(action!=='clipboard')nudge($(action==='clip-send'?'clip-far':'clip-local'),[{opacity:.4,translate:'0 3px'},{opacity:1,translate:'0'}]);
  }
  window.visualViewport?.addEventListener('resize',()=>{if(!$('keys').hidden)$('app').style.height=visualViewport.height+'px'});
  const keyset=root.querySelector('[data-go=shortcuts]');
  function shortcuts(open){
   $('keys').classList.toggle('commands',open);
   keyset.setAttribute('aria-expanded',open);
   keyset.setAttribute('aria-label',open?'返回输入':'快捷键');
  }
  function syncSend(){
   $('send').disabled=composing||!$('text').value.trim();
   for(const button of $('keys').querySelectorAll('[data-go]:not([data-go=hidekeys])'))button.disabled=composing;
  }
  // Committed annotations belong to the simulated desktop, drafts to the current visit.
  const notes=new Map();
  const clearDraft=()=>{$('text').value='';endComposition()};
  function pruneNotes(){
   for(const id of notes.keys()){
    const d=api.current(id);
    if(!S.authenticated || S.quarantined || !S.accessKey || !d?.host ||
       d.status!=='active' || d.needsAuth || d.remote!=='control')notes.delete(id);
   }
  }
  // The event that confirms an IME candidate can also submit its containing form.
  let commitTimer;
  function endComposition(){clearTimeout(commitTimer);composing=false;syncSend()}
  $('text').addEventListener('compositionstart',()=>{clearTimeout(commitTimer);composing=true;syncSend()});
  $('text').addEventListener('compositionend',()=>{commitTimer=setTimeout(endComposition,0)});
  $('text').oninput=syncSend;
  $('keys').onsubmit=e=>{
   e.preventDefault();
   const value=$('text').value.trim();
   if(!value||composing||!controlling||$('keys').hidden||$('keys').classList.contains('commands'))return;
   hideKeyboard();
   delete root.dataset.focus;
   const note=$('report').querySelector('.note');
   notes.set(deviceId,value);
   $$('.note').forEach(el=>el.textContent=value);
   clearDraft();
   nudge(note,[{clipPath:'inset(0 100% 0 0)',translate:'0 5px'},{clipPath:'inset(0)',translate:'0'}],340);
   feedback('已发送');
  };
  function feedback(message){
   clearTimeout(sentTimer);$('mode').textContent=message;
   nudge($('mode'),[{translate:'0 4px'},{translate:'0'}]);
   sentTimer=setTimeout(()=>{if(controlling)$('mode').textContent='控制中'},1400);
  }
  // Only the sample document receives these keys. Copy stays on its side of the clipboard.
  function command(key,reverse=false){
   if(!controlling||!connected||composing||api.blocked(api.current(deviceId),'remote'))return;
   const focus=root.dataset.focus;
   if(key==='escape'){
    closeMenu();
    delete root.dataset.focus;
    feedback(focus?'已取消':'Esc');
    return;
   }
   if(key==='copy-text'){
    if(focus!=='all')return feedback('未选择');
    farText=[...$('report').querySelectorAll('.lead > *')].map(el=>el.textContent.trim()).filter(Boolean).join('\n');
    feedback('已复制');
    return;
   }
   const next=key==='select-all'?'all':focus==='plot'?'body':(focus||reverse)?'plot':'body';
   root.dataset.focus=next;
   const target=$('report').querySelector(next==='plot'?'.plot':'.lead');
   if(scroll)scrollToOffset(0,true);
   if(z>1.01)zoomTo(Math.min(z,W/(target.offsetWidth*fit)),{
     x:target.offsetLeft+target.offsetWidth/2,y:target.offsetTop+target.offsetHeight/2
   });
   feedback(next==='all'?'已全选':next==='plot'?'图表':'正文');
  }
  function chartValue(t){
   const points=[[0,1.71],[191,.98],[504,3.82],[923,1.08],[1256,3.26],[1440,1.95]];
   const i=points.findIndex(([x])=>x>=t);
   if(i<=0)return points[0][1];
   const [a,l]=points[i-1],[b,r]=points[i];
   return l+(r-l)*(.5-.5*Math.cos((t-a)*Math.PI/(b-a)));
  }
  function readChart(t){
   readAt=clamp(Math.round(t),0,1440);
   const x=25+readAt/1440*446,v=chartValue(readAt),y=184-42*v;
   const time=[Math.floor(readAt/60),readAt%60].map(a=>String(a).padStart(2,'0')).join(':');
   $$('.chart').forEach(svg=>{
    const dot=svg.querySelector('circle'),line=svg.querySelector('path[stroke-dasharray]'),label=svg.lastElementChild;
    dot.setAttribute('cx',x);dot.setAttribute('cy',y);
    line.setAttribute('d','M'+x+' '+y+'V184');
    label.setAttribute('x',x+(x>400?-13:13));label.setAttribute('y',y-11);
    label.setAttribute('text-anchor',x>400?'end':'start');label.textContent=v.toFixed(2);
   });
   $$('.measure span').forEach(el=>el.textContent=time+'  ·  '+v.toFixed(2)+' 米');
  }
  function moveCursor(x,y){
   px=clamp(x,0,1278);py=clamp(y,0,718);
   placeCursor();
  }
  const popup=$('remote-popup'),rolls=$$('.document-roll');
  let scroll=0,rail=null,holdTimer=0,lastTap=null,wheelLatch=0;
  function scrollToOffset(value,animate=false){
    scroll=clamp(value,0,720);
    for(const roll of rolls){
      const from=roll.style.transform||'translateY(0px)';
      roll.style.transform='translateY('+(-scroll)+'px)';
      if(animate)nudge(roll,[{transform:from},{transform:roll.style.transform}],285);
      else roll.getAnimations().forEach(a=>a.cancel());
    }
    for(const handle of handles)handle.style.setProperty('--position',scroll/720);
  }
  function recover(){
    if(!$('cursor').hidden)return false;
    const c=atCenter();moveCursor(c.x,c.y);
    nudge($('cursor'),[{scale:1.8},{scale:1}],215);
    return true;
  }
  function closeMenu(){
    if(popup.hidden)return false;
    popup.hidden=true;
    return true;
  }
  function context(){
    if(!controlling||recover())return;
    hideKeyboard();
    popup.hidden=false;
    popup.querySelector('[data-go=table]').hidden=scroll>360;
    popup.querySelector('[data-go=plot]').hidden=scroll<=360;
    popup.style.left=clamp(ox+s*px,6,W-popup.offsetWidth-6)+'px';
    popup.style.top=clamp(oy+s*py,6,H-popup.offsetHeight-6)+'px';
    nudge(popup,[{clipPath:'inset(0 55% 72% 0)'},{clipPath:'inset(0)'}],145);
  }
  function readUnderCursor(drag=false){
    const rect=$('report').querySelector('.chart').getBoundingClientRect();
    const base=$('report').getBoundingClientRect();
    const u=(px*s+base.x-rect.x)/rect.width;
    const v=(py*s+base.y-rect.y)/rect.height;
    if(!drag && (u<-.02||u>1.03||v<-.24||v>1.15))return false;
    readChart((u*480-25)/446*1440);
    return true;
  }
  function clickRemote(){
    if(recover())return;
    delete root.dataset.focus;
    if(scroll>360){
      const col=px<640?0:1;
      const row=clamp(Math.floor((py+scroll-720-151)/77),0,5);
      readChart((col*6+row)*120);
      scrollToOffset(0,true);
    }else if(!readUnderCursor() && px<550)showKeyboard();
    nudge($('cursor'),[{scale:1},{scale:.78},{scale:1}],150);
  }
  function cancelGesture(){
    clearTimeout(holdTimer);
    rail=null;lastTap=null;pointers.clear();
    root.classList.remove('dragging');
  }
  function moveRelative(dx,dy){
    moveCursor(px+dx/s,py+dy/s);
    const edge=12;
    const x=px*s+ox,y=py*s+oy;
    const ax=x<edge?x-edge:x>W-edge?x-W+edge:0,ay=y<edge?y-edge:y>H-edge?y-H+edge:0;
    if(ax||ay){
      const c=atCenter();setView(z,c.x+ax/s,c.y+ay/s);
    }
  }
  const thumb=$('thumb'),mirror=thumb.cloneNode(true),handles=[thumb,mirror];
  mirror.id='thumb-left';$('gutter').append(mirror);
  const lens=$('loupe'),lines=$('threads'),tag=$('callout');
  function cancelLens(){
   cancelAnimationFrame(flight);flight=0;grip=null;
   lens.hidden=tag.hidden=true;lines.setAttribute('hidden','');
   for(const handle of handles)handle.style.removeProperty('--pull');
  }
  function drawLens(g,power=1){
   const w=Math.min(W,1280*s,W*z/g.zoom),h=Math.min(H,720*s,H*z/g.zoom);
   const left=clamp(g.x*s+ox-w/2,Math.max(0,ox),Math.min(W-w,ox+1280*s-w));
   const top=clamp(g.y*s+oy-h/2,Math.max(0,oy),Math.min(H-h,oy+720*s-h));
   const right=left+w,bottom=top+h,vertical=bottomRail();
   const a=clamp(power);
   lens.hidden=false;
   lens.style.cssText='inset:'+top+'px '+(W-right)+'px '+(H-bottom)+'px '+left+'px;opacity:'+a;
   lines.removeAttribute('hidden');
   lines.style.opacity=a;
   const ax=vertical?left+w/2:g.left?left:right,ay=vertical?bottom:top+h/2;
   const bx=g.placed?clamp(g.pos.x,4,W-4):vertical?clamp(g.pos.x,10,W-10):g.left?4:W-4;
   const by=g.placed?clamp(g.pos.y,4,H-4):vertical?H-4:clamp(g.pos.y,10,H-10);
   lines.firstElementChild.setAttribute('d','M'+ax+' '+ay+' Q'+bx+' '+ay+' '+bx+' '+by);
   lines.children[1].setAttribute('d','M'+(left+19)+' '+(top+1)+'h-18v18M'+(right-19)+' '+(bottom-1)+'h18v-18');
   lines.lastElementChild.setAttribute('cx',bx);lines.lastElementChild.setAttribute('cy',by);
   tag.hidden=!grip||power<.6;
   if(tag.hidden)return;
   const hint=g.cancel?'松开取消':g.moved?'松开放大 '+g.zoom.toFixed(1)+'×':vertical?'↑ 拖动定位':g.left?'→ 拖动定位':'← 拖动定位';
   if(tag.textContent!==hint)tag.textContent=hint;
   tag.style.left=clamp(left+w/2-51,4,W-110)+'px';
   tag.style.top=clamp(bottom+30<=H?bottom+4:top-28,3,H-27)+'px';
  }
  function aim(e){
   const q=spot(e),v=bottomRail(),g=grip;
   g.pos=q;
   const dx=q.x-g.start.x,dy=q.y-g.start.y;
   const pull=v?-dy:g.left?dx:-dx,dist=Math.hypot(dx,dy);
   if(dist>10)g.moved=true;
   g.cancel=(g.moved&&dist<9)||pull < -12||(v?q.x<0||q.x>=W:q.y<2||q.y>H-2);
   const p=clamp((pull-15)/(Math.min(W,730)*.207));
   const rx=W/(2*fit*g.zoom),ry=H/(2*fit*g.zoom);
   const center=atCenter();
   const x=v?g.cx+dx/s:g.cx+(g.left?-1:1)*(.5-p*p*(3-2*p))*2*Math.max(0,Math.min(640,W*.5/s)-rx);
   const y=v?g.cy+Math.min(0,dy+32)*.6/s:g.cy+dy/s;
   g.x=rx>=640?640:clamp(x,Math.max(rx,center.x-W*.5/s+rx),Math.min(1280-rx,center.x+W*.5/s-rx));
   g.y=ry>=360?360:clamp(y,Math.max(ry,center.y-H*.5/s+ry),Math.min(720-ry,center.y+H*.5/s-ry));
   g.handle.style.setProperty('--pull',clamp(pull/100,0,1));
   drawLens(g,g.cancel?.74:1);
  }
  function startHandle(e){
   if(!e.isPrimary||e.button!==0||pointers.size||grip||rail)return;
   const handle=e.currentTarget;
   setFrame(false);
   cancelLens();handle.setPointerCapture(e.pointerId);
   closeMenu();
   if(controlling){
    if(recover())return;
    rail={id:e.pointerId,start:spot(e),scroll};
    return;
   }
   const center=atCenter();
   grip={id:e.pointerId,W,H,handle,left:handle===mirror,zoom:Math.min(4,Math.max(z*1.34,portrait.matches?2.5:1.8)),start:spot(e),cx:center.x,cy:center.y};
   aim(e);
   if(!reduced.matches){
    nudge(lens,[{opacity:0},{opacity:1}],150);
    nudge(lines,[{opacity:0},{opacity:1}],150);
   }
  }
  function moveHandle(e){
   if(rail?.id===e.pointerId){
    const p=spot(e),d=bottomRail()?p.x-rail.start.x:rail.start.y-p.y;
    scrollToOffset(rail.scroll+d*720/Math.min(156,bottomRail()?W*.32:H*.44));
    return;
   }
   if(grip?.id===e.pointerId)aim(e);
  }
  function finishLens(cancel=false){
   const g=grip;if(!g)return;
   grip=null;tag.hidden=true;
   g.handle?.style.removeProperty('--pull');
   if(cancel||g.cancel){
    glide(150,t=>drawLens(g,(1-t)*(g.cancel?.74:1)),cancelLens);
    return;
   }
   if(!g.moved&&z>=3.99){toggleZoom();return}
   const from=z,center=atCenter();
   glide(295,t=>{
    setView(from*(g.zoom/from)**t,center.x+(g.x-center.x)*t,center.y+(g.y-center.y)*t);
    drawLens(g,1-t);
   },cancelLens);
  }
  for(const handle of handles){
   // The handle owns this gesture. Avoid the browser treating a short fling
   // as pending page scroll and consuming the next tap on a nearby action.
   handle.addEventListener('touchstart',e=>{if(e.cancelable)e.preventDefault()},{passive:false});
   handle.onpointerdown=startHandle;
   handle.onpointermove=moveHandle;
   handle.onpointerup=e=>{if(rail?.id===e.pointerId)rail=null;if(grip?.id===e.pointerId){aim(e);finishLens()}};
   handle.onpointercancel=handle.onlostpointercapture=e=>{
    if(rail?.id===e.pointerId)rail=null;
    if(grip?.id===e.pointerId)finishLens(true);
   };
   handle.onclick=e=>{if(e.detail===0){if(controlling)scrollToOffset(scroll>360?0:720,true);else toggleZoom()}};
  }
  const map=$('minimap');
  function chooseArea(e){
   const p=spot(e,map);
   setView(Math.max(1.84,z),1280*p.x/map.clientWidth,720*p.y/map.clientHeight);
  }
  map.onpointerdown=e=>{
   cancelLens();map.setPointerCapture(e.pointerId);chooseArea(e);
  };
  map.onpointermove=e=>{if(map.hasPointerCapture(e.pointerId))chooseArea(e)};
  function distance(){
   const [a,b]=pointers.values();
   return {x:(a.x+b.x)/2,y:(a.y+b.y)/2,d:Math.hypot(a.x-b.x,a.y-b.y)||1};
  }
  let gesture;
  stage.onpointerdown=e=>{
   if(e.button!==0||pointers.size>=2||!connected||rail||popup.contains(e.target))return;
   if(closeMenu())return;
   clearTimeout(holdTimer);
   if(framing && pointers.size===0){
    stage.setPointerCapture(e.pointerId);
    grip={id:e.pointerId,W,H,zoom:Math.min(4,Math.max(1.85,z*1.5)),placed:true,moved:true};
    placeAim(e);return;
   }
   $('report').getAnimations().forEach(a=>a.cancel());
   cancelLens();stage.setPointerCapture(e.pointerId);
   const p=spot(e);
   pointers.set(e.pointerId,p);
   if(pointers.size===2){
    const d=distance();
    gesture={pinch:true,z,d:d.d,anchor:point(d),start:d,scroll};
    root.classList.remove('dragging');
   }else{
    const mouse=e.pointerType==='mouse';
    const second=lastTap && performance.now()-lastTap.time<345 && Math.hypot(p.x-lastTap.x,p.y-lastTap.y)<35;
    gesture={start:p,moved:false,mouse,mayDrag:mouse||second};
    if(controlling && mouse){
      const q=point(p);
      moveCursor(q.x,q.y);
    }
    if(controlling && !mouse && !second){
      holdTimer=setTimeout(()=>{gesture.held=true;context()},490);
    }
   }
  };
  stage.onpointermove=e=>{
   if(grip?.placed && grip.id===e.pointerId){placeAim(e);return}
   const p=spot(e),prev=pointers.get(e.pointerId);
   if(!prev){
    if(controlling&&popup.hidden&&e.pointerType==='mouse'&&!e.buttons&&!grip){const cur=point(p);moveCursor(cur.x,cur.y)}
    return;
   }
   pointers.set(e.pointerId,p);
   if(pointers.size===2){
    const d=distance();
    if(controlling){
      if(!gesture.kind){
       if(Math.abs(d.d-gesture.d)>Math.max(8,gesture.d*.065))gesture.kind='zoom';
       else if(Math.abs(d.y-gesture.start.y)>8)gesture.kind=recover()?'restored':'scroll';
       else return;
      }
      if(gesture.kind==='restored')return;
      if(gesture.kind==='scroll'){
       scrollToOffset(gesture.scroll+(gesture.start.y-d.y)/s);
       return;
      }
    }
    const amount=clamp(gesture.z*d.d/gesture.d,1,4);
    setView(amount,gesture.anchor.x+(W/2-d.x)/(fit*amount),gesture.anchor.y+(H/2-d.y)/(fit*amount));return;
   }
   if(gesture.pinch||gesture.held)return;
   const dx=p.x-prev.x,dy=p.y-prev.y;
   if(Math.hypot(p.x-gesture.start.x,p.y-gesture.start.y)>4)gesture.moved=true;
   if(!gesture.moved)return;
   clearTimeout(holdTimer);
   if(controlling){
    if(gesture.mayDrag && !gesture.dragging){
      if(recover()){gesture.held=true;return}
      gesture.dragging=readUnderCursor();
      gesture.mayDrag=false;
      root.classList.toggle('dragging',gesture.dragging);
    }
    if(gesture.mouse){const next=point(p);moveCursor(next.x,next.y)}
    else moveRelative(dx,dy);
    if(gesture.dragging)readUnderCursor(true);
   }else{
    const c=atCenter();setView(z,c.x-dx/s,c.y-dy/s);
   }
  };
  stage.onpointerup=e=>{
   if(grip?.placed && grip.id===e.pointerId){placeAim(e);finishLens();setFrame(false);return}
   if(!pointers.has(e.pointerId))return;
   pointers.delete(e.pointerId);
   clearTimeout(holdTimer);
   root.classList.remove('dragging');
   lastTap=null;
   if(!gesture.pinch&&!gesture.moved&&!gesture.held){
    if(controlling){
     if(gesture.mouse){
      const p=spot(e),u=point(p);
      if(p.x<ox || p.x>ox+1280*s || p.y<oy || p.y>oy+720*s)return;
      moveCursor(u.x,u.y);
     }
     if(!gesture.mouse)lastTap={...gesture.start,time:performance.now()};
     clickRemote();
    }
    else if(z>1.05)toggleZoom();
    else zoomTo(2.5,point(spot(e)));
   }
  };
  stage.onpointercancel=()=>{cancelGesture();if(grip?.placed){finishLens(true);setFrame(false)}};
  stage.oncontextmenu=e=>{
   e.preventDefault();
   if(e.pointerType==='touch'||!controlling||popup.contains(e.target))return;
   if(e.pointerType==='mouse'){const q=point(spot(e));moveCursor(q.x,q.y)}
   context();
  };
  stage.onwheel=e=>{
   e.preventDefault();cancelLens();closeMenu();
   if(controlling&&!e.ctrlKey){
    if(recover() || performance.now()<wheelLatch){wheelLatch=performance.now()+135;return}
    scrollToOffset(scroll+e.deltaY/s);
    return;
   }
   const p=spot(e),origin=point(p),amount=clamp(z*Math.exp(-.002*e.deltaY),1,4);
   setView(amount,origin.x+(W/2-p.x)/(amount*fit),origin.y+(H/2-p.y)/(amount*fit));
  };
  function release(){
   cancelLens();cancelGesture();closeMenu();setFrame(false);updateControl(false);
  }

  function setFrame(active){
   framing=active;
   const b=root.querySelector('[data-go=frame]');
   b.setAttribute('aria-pressed',active);
   b.querySelector('span').textContent=active?'取消':z>1.05?'全局':'取景';
   root.classList.toggle('framing',active);
   if(active&&controlling)updateControl(false);
  }
  function placeAim(e){
   const q=spot(e),g=grip;
   const p=point(q);
   Object.assign(g,p,{pos:q,cancel:q.x<0||q.x>W||q.y<0||q.y>H});
   drawLens(g,g.cancel?.74:1);
  }
  function full(active){
   fullscreen=active;
   root.classList.toggle('wide',active);
   const b=root.querySelector('[data-go="full"]');
   b.setAttribute('aria-label',active?'退出全屏':'全屏');
   b.querySelector('span').textContent=active?'退出全屏':'全屏';
   b.setAttribute('aria-pressed',active);
  }
  function regain(){
   if(S.quarantined || !S.accessKey || !api.current(deviceId)?.online)return api.back();
   S.connected=true;api.changed('network');
   if(shown() && connected)api.notify('已恢复连接 · 仅观看');
  }
  const gate=$('desk-gate'), form=$('desk-form');
  function resetGate(){
   form.reset();
   $('desk-error').textContent='';
   $('desk-verify').disabled=true;
   $('desk-verify').textContent='验证并查看';
  }
  form.onchange=()=>{
   $('desk-verify').disabled=false;
   $('desk-error').textContent='';
  };
  form.onsubmit=e=>{
   e.preventDefault();
   if(!shown() || gate.hidden || !S.desktopPassword || api.blocked(api.current(deviceId),'remote'))return;
   if(form.elements.sample.value!=='0824'){
    $('desk-error').textContent='密码不匹配，请改选示例再试。';
    $('desk-verify').textContent='重试并查看';
    form.querySelector(':checked')?.focus();
    return;
   }
   verified=true;
   refresh();
   stage.focus({preventScroll:true});
  };
  function refresh(){
   const d=api.current(deviceId);
   if(!d)return;
   const reason=api.blocked(d,'remote');
   if(reason)verified=false;
   const locked=!reason && !!S.desktopPassword && !verified;
   connected=!reason && !locked;
   root.classList.toggle('disconnected',!!reason);
   $('reconnect').hidden=!reason;
   const wasLocked=!gate.hidden;
   if(locked!==wasLocked){
    resetGate();
    gate.hidden=!locked;
    root.classList.toggle('locked',locked);
   }
   $$('.note').forEach(el=>el.textContent=connected?notes.get(deviceId)||'':'');
   if(!connected){
    release();
    full(false);
    clearDraft();
    if(locked)$('desk-host').textContent=d.name;
    if(locked && !wasLocked)form.querySelector('input').focus({preventScroll:true});
    return;
   }
   $('owner').textContent=d.name;
   root.querySelector('[data-go="control"]').hidden=d.remote!=='control';
   root.querySelector('[data-go="files"]').hidden=d.files==='deny';
   const wide=['desktop','tablet'].includes(S.platform);
   root.querySelector('[data-go="full"]').hidden=!wide;
   root.querySelector('[data-go="full"]').title=S.system==='harmony'?'当前窗口内全屏':'全屏 · F11';
   root.querySelector('[data-go="control"]').title=wide?'右 Ctrl 可释放键鼠':'';
   if(d.remote!=='control'){clearDraft();if(controlling)release()}
   syncClipboard();
   resetView();
  }
  function closeAccess(){
   release();
   full(false);
   verified=false;
   resetGate();
   clearDraft();
   anchor=null;manual=false;
   deviceId=null;
   $$('.note').forEach(el=>el.textContent='');
   readChart(504);scrollToOffset(0);
  }
  function back(){
   if(clips.open){clips.close();return true}
   if(!gate.hidden)return false;
   if(closeMenu())return true;
   if(!$('keys').hidden){hideKeyboard();return true}
   if(grip||framing){finishLens(true);setFrame(false);return true}
   if(controlling){release();return true}
   if(fullscreen){full(false);return true}
   return false;
  }
  root.addEventListener('click',e=>{
   const b=e.target.closest('button[data-go]');
   if(!b)return;
   const action=b.dataset.go;
   closeMenu();
   switch(action){
    case 'table':scrollToOffset(720,true);break;
    case 'plot':scrollToOffset(0,true);break;
    case 'annotate':scrollToOffset(0,true);keyboardOpen(true);break;
    case 'back':api.back();break;
    case 'full':full(!fullscreen);break;
    case 'control':if(connected&&api.current(deviceId)?.remote==='control'){setFrame(false);updateControl(!controlling)}break;
    case 'keys':showKeyboard();break;
    case 'clipboard':case 'clip-copy':case 'clip-send':case 'clip-next':case 'clip-insert':share(action);break;
    case 'clip-close':clips.close();break;
    case 'hidekeys':hideKeyboard();break;
    case 'shortcuts':{
      const open=!$('keys').classList.contains('commands');
      shortcuts(open);
      if(open)nudge(keyset.nextElementSibling,[{translate:'-5px 0'},{translate:'0'}],150);
      else $('text').focus({preventScroll:true});
      break;
    }
    case 'tab':case 'escape':case 'select-all':case 'copy-text':command(action);break;
    case 'left':case 'right':readChart(readAt+(action==='left'?-15:15));break;
    case 'fit':setFrame(false);toggleZoom();break;
    case 'frame':if(z>1.05){setFrame(false);toggleZoom()}else setFrame(!framing);break;
    case 'files':api.go('files',{id:deviceId});break;
    case 'rejoin':regain();break;
   }
  });
  function loseFocus(){
   if(!shown())return;
   release();
  }
  document.addEventListener('visibilitychange',()=>{if(document.hidden)loseFocus()});
  window.addEventListener('blur',loseFocus);
  document.addEventListener('keydown',e=>{
   if(!shown()||!connected)return;
   if(e.code==='ControlRight' && controlling){
    e.preventDefault();release();return;
   }
   if(document.querySelector('dialog[open]'))return;
   if(composing||e.isComposing||e.keyCode===229){
    e.stopImmediatePropagation();
    return;
   }
   if(controlling && e.target===stage && !e.metaKey && !e.altKey){
    let key;
    if(e.ctrlKey && !e.shiftKey){
     if(e.key.toLowerCase()==='a')key='select-all';
     if(e.key.toLowerCase()==='c')key='copy-text';
    }else if(!e.ctrlKey){
     if(e.key==='Tab')key='tab';
     if(e.key==='Escape' && root.dataset.focus)key='escape';
    }
    if(key){e.preventDefault();command(key,e.shiftKey);return}
   }
   if(e.key==='F11'&&['desktop','tablet'].includes(S.platform)){
    e.preventDefault();full(!fullscreen);return;
   }
   if(e.target.closest('input,textarea,[contenteditable]') || e.ctrlKey || e.altKey || e.metaKey)return;
   if(controlling){
    if(e.key==='PageUp'||e.key==='PageDown'){
     e.preventDefault();if(!recover())scrollToOffset(e.key==='PageUp'?0:720,true);
    }else if(e.key==='ArrowLeft' || e.key==='ArrowRight'){
     e.preventDefault();readChart(readAt+(e.key==='ArrowLeft'?-15:15));
    }else if(e.key==='Enter' && !e.target.closest('button')){
     e.preventDefault();clickRemote();
    }else if(e.key.length===1 && !e.target.closest('button')){
     e.preventDefault();showKeyboard();$('text').value+=e.key;syncSend();
    }
   }else if(['+','=','-','0'].includes(e.key)){
    e.preventDefault();zoomTo(e.key==='0'?1:clamp(z*(e.key==='-'?.8:1.25),1,4),atCenter());
   }
  });
  OM.register('remote',{
   mount(){},
   show(route,params){
    if(params.id!==deviceId){verified=false;anchor=null;manual=false;px=902;py=420;root.classList.remove('global')}
    deviceId=params.id;
    refresh();
    if(connected)stage.focus({preventScroll:true});
    else if(!gate.hidden)form.querySelector('input').focus({preventScroll:true});
   },
   hide(next){
    if(next==='files'){
     release();clearDraft();
     $$('.note').forEach(el=>el.textContent='');
    }else closeAccess();
   },
   sync(change){
    pruneNotes();
    if(!deviceId)return;
    if(change==='desktopPassword'||change==='platform')verified=false;
    if(!shown() && ['auth','accessKey','devices','quarantine','network'].includes(change) &&
      (!S.authenticated || api.blocked(api.current(deviceId),'remote')))closeAccess();
    if(!shown())return;
    if(change==='motion' && reduced.matches)cancelLens();
    if(change==='platform')release();
    refresh();
    if(change==='desktopPassword' && connected)stage.focus({preventScroll:true});
   },
   back,
   captured:()=>controlling
  });
})();
