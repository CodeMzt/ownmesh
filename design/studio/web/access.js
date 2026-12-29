'use strict';

// This file contains only sample policy data. Nothing is persisted or submitted.
const query=new URLSearchParams(location.search);
const root=document.documentElement;
root.classList.toggle('dark',query.get('theme')==='dark');
root.classList.toggle('reduce',query.get('motion')==='reduce');
let english=query.get('lang')==='en';
const t=(zh,en)=>english?en:zh;
const el=id=>document.getElementById(id);
const dialog=document.querySelector('dialog');
const icons={
  theme:'M20.7 14.3A9 9 0 0 1 9.7 3.3 9 9 0 1 0 20.7 14.3Z',
  sun:'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0ZM12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5',
  keys:'M4 5h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Zm2 4h.1M10 9h.1M14 9h.1M18 9h.1M6 12h.1M10 12h.1M14 12h.1M18 12h.1M8 15h8',
  phone:'M8 2h8a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2ZM11 19h2',
  tablet:'M6 2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2ZM10 19h4',
  display:'M4.5 4h15A2.5 2.5 0 0 1 22 6.5v8a2.5 2.5 0 0 1-2.5 2.5h-15A2.5 2.5 0 0 1 2 14.5v-8A2.5 2.5 0 0 1 4.5 4ZM12 17v3m-4 0h8',
  files:'M2 7Q2 4 5 4h4l2.5 2.5H19q3 0 3 3V17q0 3-3 3H5q-3 0-3-3ZM2 10h20',
  clip:'M8 5H6q-2 0-2 2v12q0 2 2 2h12q2 0 2-2V7q0-2-2-2h-2M9 3h6q1 0 1 1v2q0 1-1 1H9Q8 7 8 6V4q0-1 1-1Zm-1 9h8m-8 4h5',
  go:'M3 12h17m-6-6 6 6-6 6',
  drop:'m5 9 7 7 7-7',
  check:'M4 12l5 5 11-11',
  preset:'M5 4v6m-3-3h6m10 6v7m-3.5-3.5h7M4 20l10-10m-2-2 4 4m-5-5 6-5 4 4-5 6Z',
  lock:'M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2Zm1 0V7a5 5 0 1 1 10 0v3m-5 5v2',
  close:'M5 5l14 14M5 19 19 5',
  remove:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM5.7 5.7l12.6 12.6',
};
const icon=(name,size=18)=>`<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[name]}"/></svg>`;
const nameOf=id=>({
  phone:t('随身手机','My phone'),tablet:t('轻薄平板','Tablet'),
  study:t('书房电脑','Study PC'),work:t('工作站','Workstation')
})[id];
const systems={phone:'HarmonyOS',tablet:'Android',study:'Windows 11',work:'Ubuntu'};
const grants=new Map([['phone:work',[1,1,false]],['tablet:study',[2,1,true]]]);
const empty=[0,0,false];
const preset=[2,2,true];
let source='phone',target='study',draft=[...empty],pending=null,returnFocus;
const key=()=>source+':'+target;
const active=(pair=key())=>grants.get(pair)||empty;
const equal=(a,b)=>a.every((value,i)=>value===b[i]);
const dirty=()=>!equal(active(),draft);
const levels=()=>[
  [t('关闭','Off'),t('仅查看','View'),t('可控制','Control')],
  [t('关闭','Off'),t('只读','Read'),t('读写','Read & write')],
  [t('关闭','Off'),t('开启','On')]
];
const headings=()=>[t('远程桌面','Remote desktop'),t('文件访问','Shared files'),t('文本剪贴板','Text clipboard')];
const pairName=pair=>pair.split(':').map(nameOf).join(' → ');
const action=(id,text,cls='')=>`<button id="${id}" data-act="${id}" class="${cls}">${text}</button>`;
function summarize([r,f,c]){
  return [
    r===2?t('控制','Control'):r?t('查看','View'):'',
    f===2?t('文件读写','Read & write'):f?t('文件只读','Read files'):'',
    c?t('剪贴板','Clipboard'):''
  ].filter(Boolean).join(' · ');
}

function setup(){
  root.lang=english?'en':'zh-CN';
  document.title=t('访问权限','Access')+' · OwnMesh';
  el('console').textContent=t('管理台','Console');
  el('keys').innerHTML=icon('keys',20);
  el('keys').title=t('键盘快捷键 (?)','Keyboard shortcuts (?)');
  el('keys').setAttribute('aria-label',el('keys').title);
  el('language').textContent=t('English','简体中文');
  el('theme').innerHTML=icon(root.classList.contains('dark')?'sun':'theme',19);
  el('theme').title=t('切换外观','Change theme');
  el('theme').setAttribute('aria-label',el('theme').title);
  document.querySelector('h1').textContent=t('访问权限','Device access');
  el('fromRole').textContent=t('发起设备','Access from');
  el('toRole').textContent=t('被访问电脑','Access to');
  el('scope').textContent=t('权限范围','Permissions');
  el('preset').innerHTML=icon('preset',17)+t('允许我操作这台电脑','Apply personal preset');
  el('preset').title=t('允许我操作这台电脑，保存前可调整','Grant full access in the draft. Review before saving.');
  for(const [id,ids] of [['source',['phone','tablet']],['target',['study','work']]]){
    el(id).innerHTML=ids.map(k=>`<option value="${k}">${nameOf(k)} · ${systems[k]}</option>`).join('');
    el(id).setAttribute('aria-label',id==='source'?t('选择访问设备','Select source device'):t('选择目标电脑','Select target computer'));
  }
  el('bridge').innerHTML=relationArt();
  el('options').innerHTML=[0,1].map(i=>{
    const group=i?'files':'remote';
    return `<fieldset><legend>${icon(i?'files':'display')}${headings()[i]}</legend>
      <div class="levels">${levels()[i].map((v,j)=>`<label><input type="radio" name="${group}" value="${j}"><span>${v}</span></label>`).join('')}</div>
    </fieldset>`;
  }).join('')+
    `<label class="clipboard">${icon('clip')}${headings()[2]}<input id="clipboard" type="checkbox" role="switch"><span></span></label>`;
  renderPair();
}
function renderPair(){
  for(const [role,id,field] of [['from',source,'source'],['to',target,'target']]){
    el(field).value=id;
    el(role+'Art').innerHTML=deviceArt(id,role);
    el(role+'Name').innerHTML=nameOf(id)+icon('drop',15);
    el(role+'OS').textContent=systems[id];
  }
  render();
}

function render(){
  el('notice').classList.remove('show');
  const changed=dirty(),granted=grants.has(key()),revoke=equal(draft,empty);
  const state=changed?'draft':granted?'active':'none';
  el('pair').dataset.state=state;
  el('state').innerHTML=changed?t('草稿 · 未生效','Draft · Not saved'):granted?icon('check',15)+t('已授权','Granted'):t('未授权','No access');
  el('source').disabled=el('target').disabled=changed;
  el('preset').disabled=equal(draft,preset);
  for(const [i,group] of ['remote','files'].entries()){
    document.querySelector(`input[name="${group}"][value="${draft[i]}"]`).checked=true;
  }
  el('clipboard').checked=draft[2];
  el('clipboard').disabled=draft[0]!==2;
  const hint=changed?t('切换设备前，请先保存或放弃这份草稿。','Save or discard this draft before switching devices.'):
    draft[0]!==2?t('允许控制桌面后，可单独开启剪贴板。','Clipboard sharing requires control access.'):
    t('授权方向仅从左向右。','Access is granted from left to right only.');
  el('tip').innerHTML=(changed?icon('lock',14):'')+hint;
  el('savebar').innerHTML=(changed?action('discard',t('放弃更改','Discard')):granted?action('remove',t('撤回授权','Revoke'),'warning'):'')+
    action('save',changed&&revoke?t('核对撤回','Review removal'):t('核对授权','Review access'),'primary');
  el('save').disabled=!changed;
  el('jump').innerHTML=t('已授权','Grants')+' '+grants.size+icon('drop',14);
  el('liveTitle').innerHTML=t('现有授权','Granted access')+`<span>${grants.size}</span>`;
  el('live').innerHTML=[...grants].map(([pair,p])=>{
    const [from,to]=pair.split(':');
    const remove=t('撤回','Revoke');
    const disabled=changed?'disabled':'';
    return `<div class="grant" data-pair="${pair}">
      <button class="edit" data-act="edit" aria-pressed="${pair===key()}" ${disabled} aria-label="${t('编辑','Edit')} ${pairName(pair)}">
        <span class="direction">${icon(from,17)}${nameOf(from)}${icon('go',16)}${nameOf(to)}</span>
        <span class="rights">${summarize(p)}</span>
      </button>
      <button class="revoke" data-act="revoke" ${disabled} aria-label="${remove} ${pairName(pair)}">${remove}</button>
    </div>`;
  }).join('') || `<p>${t('还没有设备获得授权。','No access granted yet.')}</p>`;
}

function choose(pair){
  if(dirty())return;
  [source,target]=pair.split(':');
  draft=[...active()];
  renderPair();
}
function openReview(pair,next){
  el('notice').classList.remove('show');
  const before=active(pair);
  const revoke=equal(next,empty);
  const title=revoke?t('撤回这项授权？','Revoke this access?'):t('确认访问权限','Review access');
  const cta=revoke?t('确认撤回','Revoke access'):t('确认保存','Save access');
  const desc=revoke?t('保存后，这个方向的远控和文件访问都将停止。','This stops remote access and file transfers in this direction.'):
    t('仅授予以下权限，不会同时开放反向访问。','Only the permissions below apply. Reverse access is unchanged.');
  pending={pair,next:[...next]};
  const [from,to]=pair.split(':');
  dialog.setAttribute('aria-describedby','review-summary');
  dialog.dataset.review=revoke?'revoke':'save';
  returnFocus=document.activeElement;
  dialog.innerHTML=`<h2 id="modal-title">${title}</h2>
    <div class="pair-name"><strong>${icon(from,19)}${nameOf(from)}</strong>${icon('go',18)}<strong>${icon('display',20)}${nameOf(to)}</strong></div>
    <p id="review-summary">${desc}</p>
    <div class="diff">${headings().map((heading,i)=>{
      const names=levels()[i], a=names[Number(before[i])],b=names[Number(next[i])];
      return `<div><span>${heading}</span>${a===b?'':`<s>${a}</s>${icon('go',14)}`}<b>${b}</b></div>`;
    }).join('')}</div>
    <footer>${action('cancel',t('取消','Cancel'))}${action('confirm',cta,revoke?'primary destructive':'primary')}</footer>`;
  dialog.showModal();
  el('cancel').focus();
}
let noticeTimer;
function commit(){
  const {pair,next}=pending;
  const removed=equal(next,empty);
  if(removed)grants.delete(pair);
  else grants.set(pair,next);
  const origin=returnFocus?.closest('.grant');
  const sibling=origin?.nextElementSibling||origin?.previousElementSibling;
  returnFocus=null;
  dialog.close();
  draft=[...active()];
  render();
  const fallback=origin&&sibling
    ?el('live').querySelector(`[data-pair="${sibling.dataset.pair}"] .edit`)
    :el('source');
  fallback?.focus({preventScroll:true});
  const notice=el('notice');
  notice.textContent=pairName(pair)+' · '+(removed?t('已撤回','Revoked'):t('已授权','Saved'));
  notice.classList.add('show');
  clearTimeout(noticeTimer);
  noticeTimer=setTimeout(()=>notice.classList.remove('show'),2300);
}

function shortcuts(){
  returnFocus=document.activeElement;
  dialog.removeAttribute('aria-describedby');
  delete dialog.dataset.review;
  const combos=[['Tab',t('移动焦点','Move focus')],['← / →',t('调整权限','Change level')],['Ctrl + Enter',t('核对更改','Review changes')],['Esc',t('取消确认','Cancel review')]];
  dialog.innerHTML=`<h2 id="modal-title">${t('键盘快捷键','Keyboard shortcuts')}</h2>
    <div class="diff">${combos.map(([k,v])=>`<div><span>${v}</span><kbd>${k}</kbd></div>`).join('')}</div>
    <footer>${action('cancel',t('关闭','Close'),'primary')}</footer>`;
  dialog.showModal();
}

document.addEventListener('change',e=>{
  const input=e.target;
  if(input.id==='source'||input.id==='target')return choose(el('source').value+':'+el('target').value);
  if(input.name==='remote'){
    draft[0]=Number(input.value);
    if(draft[0]!==2)draft[2]=false;
  }
  if(input.name==='files')draft[1]=Number(input.value);
  if(input.id==='clipboard')draft[2]=input.checked;
  render();
});
document.addEventListener('click',e=>{
  const b=e.target.closest('[data-act]');
  if(!b||b.disabled)return;
  const pair=b.closest('.grant')?.dataset.pair;
  switch(b.dataset.act){
    case 'theme':root.classList.toggle('dark');setup();break;
    case 'language':english=!english;setup();break;
    case 'keys':shortcuts();break;
    case 'history':el('grants').scrollIntoView({block:'nearest'});break;
    case 'edit':choose(pair);el('pair').scrollIntoView({block:'nearest'});el('source').focus({preventScroll:true});break;
    case 'preset':draft=[...preset];render();document.querySelector('input[name=remote]:checked').focus({preventScroll:true});break;
    case 'discard':draft=[...active()];render();el('target').focus({preventScroll:true});break;
    case 'save':openReview(key(),draft);break;
    case 'remove':openReview(key(),empty);break;
    case 'revoke':openReview(pair,empty);break;
    case 'confirm':commit();break;
    case 'cancel':dialog.close();break;
  }
});
dialog.addEventListener('close',()=>{
  pending=null;
  if(returnFocus?.isConnected)returnFocus.focus({preventScroll:true});
  returnFocus=null;
});
document.addEventListener('keydown',e=>{
  if(dialog.open){
    if(e.key==='Tab'){
      const items=dialog.querySelectorAll('button');
      const first=items[0],last=items[items.length-1];
      if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus()}
      else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus()}
    }
    return;
  }
  if(e.repeat||e.isComposing)return;
  if(e.key==='?'&&!e.ctrlKey&&!e.metaKey)shortcuts();
  if(e.key==='Enter'&&(e.ctrlKey||e.metaKey)&&dirty()){
    e.preventDefault();
    openReview(key(),draft);
  }
});
setup();
