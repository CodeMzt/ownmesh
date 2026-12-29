// Local prototype. A desktop is decoded only when its connection is requested.
const $ = selector => document.querySelector(selector);
const root = document.documentElement;
const args = new URLSearchParams(location.search);
const hero = $('#hero'), viewer = $('#viewer'), desk = $('.desk');
const systemReduce = matchMedia('(prefers-reduced-motion: reduce)');
const options = $('#options');
const reduced = () => root.dataset.motion === 'reduce';
let attempt = 0, selected, transition, canControl = false, controlling = false;
let failOnce = args.get('fail') === '1';
function preference(theme, reduce) {
  root.dataset.variant = 'c';
  root.dataset.theme = theme;
  root.dataset.motion = systemReduce.matches || reduce ? 'reduce' : 'normal';
}
preference(args.get('theme') === 'dark'?'dark':'light',args.get('motion')==='reduce');
systemReduce.onchange=()=>preference(root.dataset.theme,args.get('motion')==='reduce');

// A continuous contour field bends around two peaks; no frame-by-frame paint.
const paper = $('#contours');
let print = '';
for (let i=0;i<18;i++) {
  const path = `M${60+i*7} -11 C${34+i*8} ${47+i*3},${151+i*2} ${8+i*10},${171+i*2.8} ${52+i*7.8} S${231+i*2} ${96+i*5},279 ${67+i*8}`;
  print += `<path d="${path}" opacity="${.19+i*.017}"/>`;
}
paper.innerHTML=print;
hero.onpointerdown=e=>{
  if(hero.dataset.state!=='ready') return;
  const rect=hero.getBoundingClientRect();
  const x=(e.clientX-rect.left)/rect.width, y=(e.clientY-rect.top)/rect.height;
  hero.style.setProperty('--x',100*x+'%');
  hero.style.setProperty('--y',100*y+'%');
  hero.style.setProperty('--rx',(0.5-y)*6+'deg');
  hero.style.setProperty('--ry',(x-0.5)*5+'deg');
  hero.classList.add('held');
};
for(const event of ['pointerup','pointercancel','pointerleave','lostpointercapture']) {
  hero.addEventListener(event,()=>hero.classList.remove('held'));
}
const animate = (target,frames,duration) => reduced() ? null :
  target.animate(frames,{duration,easing:'cubic-bezier(.22,.7,.15,1)'});
function state(name) {
  hero.dataset.state=name;
  $('.progress').hidden=name==='ready';
  $('#retry').hidden=name!=='failed';
  $('#connection').textContent=name==='connecting'?'正在连接…':name==='failed'?'连接中断，请重新连接':'';
  $('#cancel').textContent=name==='failed'?'返回':'取消';
  if(name!=='ready') animate($('.progress'),[{opacity:0,transform:'translateY(5px)'},{opacity:1,transform:'none'}],160);
}
function home() {
  attempt++;
  state('ready');
  if(selected) selected.focus({preventScroll:true});
}
const surface=$('#surface'), wheel=$('#wheel');
const clamp=(v,lo,hi)=>Math.max(lo,Math.min(v,hi));
const portrait=()=>matchMedia('(orientation:portrait)').matches;
const pad=trackpad(surface,desk,$('.point'),{
  alignTop:portrait,
  onZoom(cropped){
    viewer.classList.toggle('cropped',cropped);
    const caption=cropped?'适应':'铺满';
    for(const key of ['#portraitZoom','#landscapeZoom']) {
      $(key).setAttribute('aria-label',caption);
      $(key+' use').setAttribute('href',cropped?'#fit':'#cover');
    }
    $('#landscapeZoom span').textContent=caption;
  },
  onLayout({w,h,px,bottom,visible}){
    $('#hint').style.top=Math.min(h,bottom)+'px';
    $('#hint').hidden=bottom>h-70;
    if(visible && viewer.classList.contains('folded')) {
      if(px>w-72) viewer.classList.add('swap');
      if(px<w-150) viewer.classList.remove('swap');
    }
  }
});
function fold(value) {
  viewer.classList.toggle('folded',value);
  viewer.classList.remove('swap');
  $('#fold').setAttribute('aria-expanded',String(!value));
  $('#fold').setAttribute('aria-label',value?'展开工具栏':'收起工具栏');
  pad.measure();
}
function control(enabled) {
  controlling=enabled && canControl;
  viewer.classList.toggle('controlled',controlling);
  $('#control use').setAttribute('href',controlling?'#release':'#pointer');
  $('#control').hidden=!canControl;
  $('#verb').textContent=controlling?'释放':'接管';
  $('#control').setAttribute('aria-label',controlling?'释放控制':'接管控制');
  $('#status').textContent=enabled?'控制中':'仅查看';
  $('#hint').textContent=enabled?'触控板':canControl?'接管后可操作电脑':'此设备仅允许查看';
  pad.control(controlling);
}
function region() {
  const r=(canControl ? hero : selected).getBoundingClientRect(), v=viewer.getBoundingClientRect();
  return {transform:`translate(${r.left-v.left}px,${r.top-v.top}px) scale(${r.width/v.width},${r.height/v.height})`,
          opacity:.18, borderRadius:'28px'};
}
const full={transform:'none',opacity:1,borderRadius:'0px'};
async function openDesktop(button) {
  const id=++attempt;
  selected=button;
  canControl=button!==$('#work');
  const fail=failOnce && canControl;
  if(canControl) {
    failOnce=false;
    state('connecting');
    animate($('.glint'),[{opacity:.28},{opacity:0}],210);
    $('#cancel').focus({preventScroll:true});
  }
  const photo=new Image();
  photo.src='../assets/workspace.svg';
  const [ok]=await Promise.all([photo.decode().then(()=>true,()=>false),
    new Promise(done=>setTimeout(done,canControl?850:120))]);
  if(id!==attempt) return;
  if(!ok || fail) {
    state('failed');
    $('#retry').focus({preventScroll:true});
    return;
  }
  $('#hostname').textContent=canControl?'书房电脑':'工作站';
  desk.style.backgroundImage='url("../assets/workspace.svg")';
  $('main').inert=true;
  viewer.hidden=false;
  pad.reset();
  fold(false);
  control(false);
  transition=animate(viewer,[region(),full],230);
  $('#exit').focus({preventScroll:true});
}
async function exit() {
  const id=++attempt;
  transition?.cancel();
  transition=null;
  control(false);
  state('ready');
  transition=animate(viewer,[full,region()],180);
  if(transition) await transition.finished.catch(()=>{});
  if(id!==attempt) return;
  viewer.hidden=true;
  desk.style.backgroundImage='';
  $('main').inert=false;
  home();
}
for(const button of [$('#connect'),$('#study'),$('#work')]) button.onclick=()=>openDesktop(button);
$('#retry').onclick=()=>openDesktop(selected);
$('#cancel').onclick=home;
$('#exit').onclick=$('#end').onclick=exit;
$('#control').onclick=()=>control(!controlling);
wheel.onpointerdown=e=>{
  wheel.setPointerCapture(e.pointerId);
  wheel.onpointermove=m=>{
    if(wheel.hasPointerCapture(e.pointerId)) wheel.style.setProperty('--drag',clamp(m.clientY-e.clientY,-16,16)+'px');
  };
};
wheel.onlostpointercapture=()=>wheel.style.setProperty('--drag','0px');
$('#portraitZoom').onclick=$('#landscapeZoom').onclick=pad.toggle;
$('#fold').onclick=()=>fold(!viewer.classList.contains('folded'));
function release() {
  hero.classList.remove('held');
  if(controlling) control(false);
  else if(!viewer.hidden) pad.control(false);
}
window.onblur=release;
document.onvisibilitychange=()=>{if(document.hidden) release()};
function openSheet(dialog) {
  if (hero.dataset.state!=='ready') home();
  dialog.showModal();
}
const local=$('#local');
const list=$('#list');
function line(name, subtitle, icon, action) {
  const row=document.createElement('button');
  row.type='button';
  row.className='device';
  row.innerHTML=`<svg><use href="#${icon}"/></svg><span><strong>${name}</strong><small>${subtitle}</small></span><svg><use href="#arrow"/></svg>`;
  row.onclick=action;
  return row;
}
function directory(nested) {
  const result=$('#result');
  $('#local h2').textContent=nested?'项目资料':'书房电脑';
  const file=(name,size)=>line(name,size,'file',()=>{ result.textContent='已模拟保存到下载 · '+name; });
  result.textContent='';
  if(nested) list.replaceChildren(line('返回','书房电脑','back',()=>directory(false)),file('会议纪要.txt','18 KB'));
  else list.replaceChildren(line('项目资料','文件夹','folder',()=>directory(true)),file('需求草案.pdf','628 KB'),file('海边.jpg','3.2 MB'));
}
$('#files').onclick=()=>{directory(false);openSheet(local)};
$('#devices').onclick=()=>{
  $('#local h2').textContent='设备';
  $('#result').textContent='';
  const choose=button=>()=>{local.close();openDesktop(button)};
  list.replaceChildren(line('书房电脑','Windows 11 · 在线','monitor',choose($('#study'))),
    line('工作站','Ubuntu · 仅查看','monitor',choose($('#work'))),
    line('旅行笔记本','Windows 11 · 离线','laptop',()=>{ $('#result').textContent='旅行笔记本当前离线，请在电脑启动后重试。'; }));
  openSheet(local);
};
$('#settings').onclick=$('#menu').onclick=()=>openSheet(options);
options.onclose=()=>{
  const action=options.returnValue;
  options.returnValue='';
  if(action==='theme') preference(root.dataset.theme==='dark'?'light':'dark',reduced());
  if(action==='motion') preference(root.dataset.theme,!reduced());
  if(action==='fail') {failOnce=true;openDesktop($('#study'))}
};
document.addEventListener('keydown',e=>{
  if(e.repeat || e.key!=='Escape' || options.open || local.open) return;
  if(viewer.hidden) home();
  else if(viewer.classList.contains('folded') && !portrait()) fold(false);
  else if(controlling) control(false);
  else exit();
});
