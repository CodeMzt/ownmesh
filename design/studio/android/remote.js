// The mock desktop is a local 1600x1000 illustration. Nothing can leave this viewport.
let session = {};
let observer;
function resetRemote() {
  observer?.disconnect();
  session = {control:host === 0, fill:false, keyboard:false, dock:true, x:805,y:508, panX:0, panY:0, zoom:1, scale:1};
}
const own = () => session.control ? t('控制中','Controlling') : t('仅查看','View only');
function tool(action,key,word,hint,cls='') {
  return `<button class="tool ${cls}" data-act="${action}" title="${hint}" aria-label="${hint}">${icon(key)}<span>${word}</span></button>`;
}
function tools() {
  const {control,fill,keyboard,dock,zoom} = session;
  if (session.lost) return tool('home','close',t('结束','End'),t('结束会话','End session'),'end');
  const full = fill || zoom !== 1;
  const fit = full ? t('适应','Fit') : t('铺满','Fill');
  if (variant === 'b' && !dock) return tool('dock','prev','',t('展开工具栏','Show toolbar'),'expand') + (full ? tool('fit','fit','',fit,'active') : '');
  return [
    variant === 'b' && !keyboard ? tool('dock','next','',t('收起工具栏','Hide toolbar'),'collapse'):'',
    !host ? tool('control',control?'pause':'cursor',control?t('释放','Release'):t('接管','Control'),control?t('释放控制','Release control'):t('接管控制','Take control'),'active') : '',
    control?tool('keyboard','keyboard',keyboard?t('收起','Hide'):t('键盘','Keyboard'),keyboard?t('收起键盘','Hide keyboard'):t('打开键盘','Show keyboard'),keyboard?'active':''):'',
    tool('fit',full?'fit':'fill',fit,fit,full?'active':''),
    control && !keyboard ? `<div class="wheel" aria-label="${t('滑动滚屏','Slide to scroll')}" title="${t('上下滑动滚屏','Slide to scroll')}">${icon('scroll')}</div>` : '',
    tool('more','more',t('更多','More'),t('更多','More')),
    tool('home','close',t('结束','End'),t('结束会话','End session'),'end')
  ].join('');
}
function remote() {
  if (!session.scale) resetRemote();
  return `<section class="remote">
    <div class="scene">
      <header>${icon('desktop',20)}<strong>${machines()[host][0]}</strong><span class="ownership"></span></header>
      <div class="stage">
        <div class="pad"><span>${t('触控板','Trackpad')}</span></div>
        <img id="desktop" src="../assets/workspace.svg" alt="${t('示例桌面','Sample desktop')}" draggable="false">
        <span class="cursor"></span>
        <div class="lost-note"><strong>${t('连接中断','Connection lost')}</strong>${btn('restore',t('重新连接','Reconnect'),'refresh','primary')}</div>
      </div>
      <div class="tools"></div>
    </div>
    <div class="typing">
      <div class="shortcuts">${['Esc','Ctrl','Alt','Shift','Tab','←','↑','↓','→'].map(k=>`<button data-act="key">${k}</button>`).join('')}</div>
      <div class="keyboard">${['QWERTYUIOP','ASDFGHJKL','⇧ZXCVBNM⌫'].map(line=>`<div>${Array.from(line, c=>`<button data-act="key">${c==='⇧'?icon('shift',17):c==='⌫'?icon('erase',18):c}</button>`).join('')}</div>`).join('')}
        <div><button data-act="key">?123</button><button data-act="key">,</button><button data-act="key" class="space">${t('空格','Space')}</button><button data-act="key">.</button><button data-act="key">${icon('enter',17)}</button></div>
      </div>
    </div>
  </section>`;
}
function drawTools() {
  const view = app.querySelector('.remote');
  view.classList.toggle('withKeys',session.keyboard);
  view.classList.toggle('collapsed',variant === 'b' && !session.dock);
  view.classList.toggle('controlling',session.control);
  view.querySelector('.tools').innerHTML = tools();
  view.querySelector('.ownership').textContent = own();
  const wheel = view.querySelector('.wheel');
  if (!wheel) return;
  wheel.onpointerdown = e => {
    wheel.setPointerCapture(e.pointerId);
    wheel.classList.add('drag');
    wheel.onpointermove = m => {
      if(!wheel.hasPointerCapture(e.pointerId)) return;
      wheel.style.setProperty('--offset',clamp(m.clientY-e.clientY,-13,13)+'px');
    };
  };
  wheel.onlostpointercapture=()=>{
    wheel.classList.remove('drag');
    wheel.style.setProperty('--offset','0px');
  };
}
const clamp = (n,min,max) => Math.max(min, Math.min(n,max));
function project() {
  const stage = app.querySelector('.stage');
  if (!stage) return;
  const w=stage.clientWidth,h=stage.clientHeight;
  const portrait = innerHeight > innerWidth;
  if (portrait && !session.dock) {session.dock=true; drawTools()}
  const fit = Math.min(w/1600,h/1000), cover = Math.max(w/1600,h/1000);
  const s = session;
  if (!s.keyboard) s.scale = (s.fill ? cover : fit)*s.zoom;
  const width = 1600*s.scale,height = 1000*s.scale;
  let left = (w-width)/2 + s.panX;
  let top = (h-height)/2 + s.panY;
  const px = s.x*s.scale, py = s.y*s.scale;
  if (s.control) {
    const margin=Math.min(54,h*.23);
    left=clamp(left,margin-px,w-margin-px);
    top=clamp(top,margin-py,h-margin-py);
  }
  left = width<=w ? (w-width)/2 : clamp(left,w-width,0);
  top = height<=h ? (portrait ? 0 : (h-height)/2) : clamp(top,h-height,0);
  s.panX = width<=w ? 0 : left-(w-width)/2;
  s.panY = height<=h ? 0 : top-(h-height)/2;
  // Keep the floating palette clear of the pointer, even at a cropped desktop edge.
  if (variant === 'b' && !portrait) {
    const tools = app.querySelector('.tools');
    if (px + left > w - 88) tools.classList.add('left');
    if (px + left < w - 168) tools.classList.remove('left');
  }
  const picture = stage.querySelector('#desktop');
  picture.style.transform=`translate3d(${left}px,${top}px,0) scale(${s.scale})`;
  stage.querySelector('.cursor').style.transform=`translate3d(${left+px}px,${top+py}px,0)`;
  const pad = stage.querySelector('.pad');
  pad.style.top=Math.min(h,height+top)+'px';
  pad.classList.toggle('hint',portrait && h-height>100 && s.control);
}
function remoteSurface() {
  const stage = app.querySelector('.stage');
  drawTools();
  project();
  observer = new ResizeObserver(project);
  observer.observe(stage);
  let moved = 0;
  const fingers = new Map();
  const distance = () => {
    const [a,b] = fingers.values();
    return Math.hypot(a.x-b.x,a.y-b.y);
  };
  stage.onpointerdown = e => {
    moved=0;
    stage.setPointerCapture(e.pointerId);
    fingers.set(e.pointerId,{x:e.clientX,y:e.clientY});
  };
  stage.onpointermove = e => {
    const prev = fingers.get(e.pointerId);
    if (!prev || session.lost) return;
    const dx=e.clientX-prev.x, dy=e.clientY-prev.y;
    const pinch=fingers.size===2?distance():0;
    fingers.set(e.pointerId,{x:e.clientX,y:e.clientY});
    moved+=Math.abs(dx)+Math.abs(dy);
    const s = session;
    if (pinch && !s.keyboard) {
      const [a,b]=fingers.values();
      const rect=stage.getBoundingClientRect();
      const x=(a.x+b.x)/2-rect.left-rect.width/2;
      const y=(a.y+b.y)/2-rect.top-rect.height/2;
      const ratio=clamp(s.zoom*distance()/pinch,1,4)/s.zoom;
      s.panX=x+(s.panX-x)*ratio;
      s.panY=y+(s.panY-y)*ratio;
      s.zoom*=ratio;
      if (s.zoom>1 && !s.fill && stage.querySelector('#desktop')) {
        const b=app.querySelector('[data-act="fit"]');
        if (b && !b.classList.contains('active')) drawTools();
      }
    } else if (s.control) {
      s.x=clamp(s.x+dx/s.scale,0,1599);
      s.y=clamp(s.y+dy/s.scale,0,999);
    } else {
      s.panX+=dx; s.panY+=dy;
    }
    project();
  };
  stage.onlostpointercapture = e => {
    fingers.delete(e.pointerId);
    if(moved<5 && session.control) {
      const point = stage.querySelector('.cursor');
      point.classList.add('pressed');
      setTimeout(()=>point.classList.remove('pressed'),160);
    }
  };
}
function remoteAction(key) {
  if (screen !== 'remote') return;
  const s = session;
  switch(key) {
    case 'key': notify(t('模拟输入','Sample input'));return;
    case 'keyboard': s.keyboard=!s.keyboard;break;
    case 'control': s.control=!s.control; s.keyboard=false; break;
    case 'dock': s.dock=!s.dock;break;
    case 'fit':
      s.fill=!s.fill && s.zoom===1;
      s.zoom=1;s.panX=0;s.panY=0;
      if (s.keyboard) {
        const stage=app.querySelector('.stage');
        s.scale=(s.fill?Math.max:Math.min)(stage.clientWidth/1600,stage.clientHeight/1000);
      }
      break;
    case 'more':
      display(machines()[host][0],`<p>${own()} · 1600 × 1000</p>`+
        row('files:'+host,'folder',t('打开文件','Open files'))+
        row('drop','link',t('模拟连接中断','Simulate interruption')));
      return;
    case 'drop':
      display(t('连接中断','Connection lost'),`<p>${t('已释放控制，重新连接后可再次接管。','Input released. Reconnect to take control again.')}</p>`+btn('restore',t('重新连接','Reconnect'),'refresh','primary')+btn('home',t('返回首页','Back home')));
      s.control=false;s.keyboard=false;s.lost=true;
      app.querySelector('.stage').classList.add('lost');
      break;
    case 'restore': s.lost=false; app.querySelector('.stage').classList.remove('lost');break;
    default:return;
  }
  drawTools();
  project();
}
