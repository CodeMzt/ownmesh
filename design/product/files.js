(() => {
  'use strict';
  const {api}=OM;
  const {state:S,icon,escape:esc}=api;
  const root=document.getElementById('files');
  const files=new Map(), jobs=[], copies=[];
  const $=id=>root.querySelector('#fs-'+id);
  const open=()=>!root.hidden && ['files','transfers'].includes(S.route);
  const source=()=>api.current(deviceId);
  const write=()=>source()?.files==='write' && !api.blocked(source(),'files');
  const active=j=>j.state==='running'||j.state==='checking';
  const busy=id=>jobs.some(j=>j.device===id && active(j));
  const permissions=j=>{
    const d=api.current(j.device);
    return !S.authenticated?'请重新登录':api.blocked(d,'files') || (j.upload && d.files!=='write'?'上传权限已撤销':'');
  };
  let deviceId=null, folder=null, mode='files', sequence=0, tickTimer, viewPosition=0;
  const localFiles=[
    {name:'潮位记录.xlsx',size:3.2},
    {name:'航线修订.pdf',size:7.8},
    {name:'六月备忘.txt',size:.06}
  ];
  const locations={
    android:['下载 / OwnMesh','文档 / 观测资料'],
    harmony:['我的文件 / 下载','我的文件 / 工作'],
    windows:['下载\\OwnMesh','文档\\观测资料'],
    linux:['~/Downloads/OwnMesh','~/Documents/观测资料']
  };
  const locationNames=()=>locations[S.system]||locations.android;
  function folderNode(parent,name){
    return {id:++sequence,parent,name,items:[]};
  }
  function populate(id){
    const root=folderNode(null,'共享文件');
    root.trash=[];
    const records=folderNode(root,'观测资料');
    const previous=folderNode(records,'五月');
    previous.items.push({id:++sequence,parent:previous,name:'五月潮位记录.xlsx',size:2.8});
    records.items.push(previous,{id:++sequence,parent:records,name:'六月简报.pdf',size:1.4});
    root.items.push(records,...(id==='work'?
      [{name:'测站校准结果.csv',size:1.2},{name:'观测台日志.txt',size:.4}]:
      [{name:'潮位记录.xlsx',size:3.2},{name:'东港实测图.pdf',size:8.6},{name:'交接说明.txt',size:.08}]
    ).map(x=>({...x,id:++sequence,parent:root})));
    files.set(id,root);
    return root;
  }
  function fullName(node){
    const stack=[];
    for(let f=node;f;f=f.parent)stack.unshift(f.name);
    return stack.join(' / ');
  }
  function size(n){
    return n>=1?n.toFixed(1)+' MB':Math.max(1,Math.round(n*1024))+' KB';
  }
  function action(key,label,symbol='',className='om-action',title='',data=''){
    return '<button type="button" class="'+className+'" data-action="'+key+'" '+data+
      (title?' aria-label="'+esc(title)+'" title="'+esc(title)+'"':'')+'>'+
      (symbol? icon(symbol):'')+(label?'<span>'+esc(label)+'</span>':'')+'</button>';
  }
  function itemLabel(d,sub){
    return '<div class="fs-name"><strong>'+esc(d.name)+'</strong><span>'+esc(sub)+'</span></div>';
  }
  function paintRow(d,reader){
    const detail=d.items?d.items.length+' 项':size(d.size);
    const sub=mode==='trash'?fullName(d.parent):detail;
    const mark='<span class="fs-kind'+(d.items?' dir':'')+'">'+icon(d.items?'files':'file')+'</span>';
    const pending=jobs.find(j=>j.fileId===d.id && (active(j)||j.state==='paused'||j.state==='reselect'));
    const read=mode==='trash'?'inspect':d.items?'folder':pending?'jobs':'inspect';
    const right=mode==='trash'?
      action('restore','恢复','','om-link','恢复 '+d.name):
      (pending?action('jobs',pending.state==='paused'?'已暂停':pending.state==='reselect'?'待重选':'传输中','transfer','om-link fs-pending'):
        d.items?action('folder','','next','om-action','打开 '+d.name):
        action('download','取回','download','om-link fs-download','取回 '+d.name))+
      (reader?'':action('more','','more','om-action','更多操作 · '+d.name));
    return '<div class="fs-row" data-item="'+d.id+'"'+(pending?' data-pending="'+pending.id+'"':'')+'>'+
      '<button data-action="'+read+'" class="fs-select">'+mark+itemLabel(d,sub)+'</button>'+right+'</div>';
  }
  function jobLabel(j){
    return ({running:(j.upload?'上传中':'取回中')+' · '+Math.floor(100*j.value)+'%',checking:'正在核对文件',
      paused:'已暂停 · '+Math.floor(100*j.value)+'%',reselect:'请重新选择'+(j.upload?'文件':'保存位置'),
      cancelled:'已取消',complete:j.upload?'已上传到 '+fullName(j.folder):'已保存到 '+j.location,
      denied:j.reason||'权限已撤销',conflict:'发现同名文件'})[j.state];
  }
  function jobActions(j){
    switch(j.state){
      case 'running':return [['pause','暂停','pause'],['cancel','取消','close']];
      case 'checking':return [['cancel','取消','close']];
      case 'paused':return [['resume','继续','play'],['cancel','取消','close']];
      case 'reselect':return [['reselect','重新选择'],['cancel','取消','close']];
      case 'cancelled':return [['retry','重试','refresh']];
      case 'complete':return [[j.upload?'visit':'open',j.upload?'查看位置':'打开',j.upload?'folder':'external']];
      case 'conflict':return [['conflict','改名'],['cancel','取消','close']];
      default:return [];
    }
  }
  function paintJob(j,compact=false){
    const main=compact?'job':'inspectJob';
    const actions=jobActions(j).map(([k,v,s])=>action(k,v,s,'om-link fs-job-action fs-'+k,v+' · '+j.name)).join('');
    const status=jobLabel(j);
    return '<div class="fs-job'+(compact?' compact':'')+'" data-job="'+j.id+'" data-state="'+j.state+'">'+
      '<button class="fs-select" data-action="'+main+'"><span class="fs-kind">'+icon(j.upload?'upload':'download')+'</span>'+
      '<div class="fs-name"><strong>'+esc(j.name)+'</strong><span data-progress>'+esc(status)+'</span></div></button>'+
      '<div class="fs-job-actions">'+actions+'</div>'+
      ((active(j)||j.state==='paused')?'<progress value="'+j.value+'" max="1" aria-label="'+esc(status)+'"></progress>':'')+
      '</div>';
  }
  function draw(keep=true){
    if(!open())return;
    const list=$('list'), previous=keep?list.scrollTop:0;
    const focus=document.activeElement?.closest('[data-action]');
    const selected=focus?.closest('[data-item],[data-job]')?.dataset;
    const transfer=mode==='transfers', trash=mode==='trash', reader=!write();
    const error=transfer?'':api.blocked(source(),'files');
    const home=files.get(deviceId);
    const title=transfer?'传输':trash?'回收站':folder?.name;
    const container=transfer?'':trash?source()?.name:folder?.parent?source()?.name+' / '+fullName(folder.parent):source()?.name;
    const sub=reader && !transfer?' · 只读':'';
    $('route').textContent=container ? container+sub : '我的文件';
    $('title').textContent=title;
    $('view').dataset.mode=mode;
    $('tools').innerHTML=transfer?'':trash?
      action('parent','共享文件','files','om-link'):
      action('jobs','传输','transfer','om-link','传输')+
      (reader||error?'':action('fileMenu','','more','om-action','文件夹操作'));
    $('create').innerHTML=(transfer||trash||reader||error)?'':action('upload','上传','upload','om-primary');
    const items=transfer?jobs:trash?home.trash:folder.items;
    if(error){
      list.innerHTML='<div class="fs-empty"><p>'+esc(error)+'</p>'+action('network','网络设置','network','om-link')+'</div>';
    }else if(!items.length){
      list.innerHTML='<div class="fs-empty"><p>'+(transfer?'还没有传输记录':trash?'回收站为空':'文件夹为空')+'</p></div>';
    }else{
      list.innerHTML=items.map(d=>transfer?paintJob(d):paintRow(d,reader)).join('');
    }
    const current=jobs.find(j=>j.device===deviceId && active(j))||jobs.find(j=>j.device===deviceId);
    const prior=$('bar').querySelector('[data-job]');
    const previousJob=prior?.dataset.job, previousState=prior?.dataset.state;
    const previousValue=prior?.querySelector('progress')?.value;
    $('bar').hidden=transfer || !current || Boolean(error);
    $('bar').innerHTML=$('bar').hidden?'':paintJob(current,true);
    list.scrollTop=previous;
    if(!$('bar').hidden && (previousJob!==String(current.id) || current.state!==previousState)){
      const bar=$('bar').firstElementChild;
      if(!api.reduced()){
        const symbol=bar.querySelector('.fs-kind');
        symbol.animate([{transform:'translateY(-6px) scale(.89)'},{transform:'translateY(2px)',offset:.6},{transform:'none'}],{duration:260,easing:'ease-out'});
        bar.querySelector('.fs-name').animate([{clipPath:'inset(0 95% 0 0)'},{clipPath:'inset(0)'}],{duration:235,easing:'cubic-bezier(.19,.81,.22,1)'});
        if(current.state==='cancelled' && previousValue){
          const retract=document.createElement('i');
          retract.className='fs-retract';
          retract.style.width=(previousValue*100)+'%';
          bar.append(retract);
          retract.animate([{transform:'scaleX(1)'},{transform:'scaleX(0)'}],{duration:220,easing:'ease-out',fill:'both'}).onfinish=()=>retract.remove();
        }
      }
    }
    connectRow();
    if(focus && selected){
      const row=selected.item?'[data-item="'+selected.item+'"]':'[data-job="'+selected.job+'"]';
      root.querySelector(row+' [data-action="'+focus.dataset.action+'"]')?.focus({preventScroll:true});
    }
  }
  // Keep the originating row paired with the operation at the thumb edge.
  function connectRow(){
    const trace=$('trace');
    const job=$('bar').firstElementChild;
    const row=job && $('list').querySelector('[data-pending="'+job.dataset.job+'"]');
    if(!row || !open() || $('bar').hidden){trace.setAttribute('hidden','');return}
    const bounds=$('view').getBoundingClientRect(), r=row.getBoundingClientRect(), list=$('list').getBoundingClientRect();
    if(r.bottom<=list.top || r.top>=list.bottom){trace.setAttribute('hidden','');return}
    const a=Math.max(list.top,Math.min(list.bottom,r.top+r.height/2))-bounds.y;
    const b=job.getBoundingClientRect().top-bounds.y+job.clientHeight/2;
    const x=list.right-bounds.x+2, reach=Math.min(22,(bounds.width-list.right+bounds.x)*.68);
    trace.removeAttribute('hidden');
    trace.dataset.state=job.dataset.state;
    const fresh=trace.dataset.job!==job.dataset.job;
    trace.dataset.job=job.dataset.job;
    const field=S.theme==='field';
    for(const [i,path] of [...trace.children].entries()){
      path.style.display=!field && i?'none':'';
      if(!field&&i)continue;
      const start=x+reach*(.4+i*.12);
      const middle=(a+b)/2;
      path.setAttribute('d',field?
        'M'+x+' '+a+' C'+(start+6)+' '+a+' '+(x+reach-i*3)+' '+middle+' '+(x+reach*.56)+' '+middle+
        ' S'+(start+7)+' '+b+' '+(x-12)+' '+b:
        'M'+x+' '+a+' h'+reach*.6+' V'+b+' H'+(x-12));
      if(fresh && !api.reduced()){
        path.animate([{strokeDashoffset:1},{strokeDashoffset:0}],{duration:320,easing:'ease-in-out'});
      }
    }
  }
  function refresh(){
    draw();
    api.changed('transfers');
  }
  function processJobs(){
    clearTimeout(tickTimer);
    if(document.hidden)return;
    let redraw=false;
    const now=performance.now();
    for(const j of jobs){
      if(!active(j)) continue;
      if(j.state==='checking' && now>=j.checkEnd){
        put(j);
        redraw=true;
      }else if(j.state==='running'){
        j.value=Math.min(1,j.carried+(now-j.start)/j.duration);
        if(j.value>=1){ j.state='checking';j.checkEnd=now+410;redraw=true }
        else if(open()){
          for(const el of root.querySelectorAll('[data-job="'+j.id+'"]')){
            const bar=el.querySelector('progress');
            if(!bar)continue;
            bar.value=j.value;
            bar.setAttribute('aria-label',jobLabel(j));
            el.querySelector('[data-progress]').textContent=jobLabel(j);
          }
        }
      }
    }
    if(redraw)refresh();
    if(jobs.some(active))tickTimer=setTimeout(processJobs,125);
  }
  function put(j){
    const reason=permissions(j);
    if(reason){j.state='denied';j.reason=reason;return}
    if(taken(j)){j.state='conflict';return}
    j.state='complete';
    if(j.upload){
      j.folder.items.push({id:++sequence,name:j.name,parent:j.folder,size:j.size});
    }else copies.push({name:j.name,location:j.location});
  }
  function taken(j){
    const other=j.upload?j.folder.items:copies.filter(c=>c.location===j.location);
    return other.some(f=>f.name.toLowerCase()===j.name.toLowerCase());
  }
  function run(j){
    const error=permissions(j);
    if(error){api.notify(error);return}
    if(taken(j))return conflict(j);
    if(!j.upload && jobs.some(x=>x.id!==j.id && x.fileId===j.fileId && (active(x)||['paused','reselect'].includes(x.state)))){
      closeDialog();api.go('transfers');return;
    }
    // A changed destination stays a draft until the last conflict is resolved.
    const index=jobs.findIndex(x=>x.id===j.id);
    if(index<0)jobs.unshift(j);
    else jobs[index]=j;
    j.carried=j.value;
    j.start=performance.now();
    j.state='running';
    closeDialog();
    refresh();
    processJobs();
  }
  function start(file,upload=false){
    const j={name:file.name,original:file.name,size:file.size,value:0,id:++sequence,fileId:file.id,folder,device:deviceId,
      upload,location:upload?fullName(folder):'',state:'ready',duration:4400+Math.min(3600,file.size*300)};
    if(upload)run(j);
    else savePicker(j);
  }
  function cancel(j){
    j.state='cancelled';j.value=0;
    closeDialog();refresh();processJobs();
  }
  function changeState(j,state){
    j.state=state;
    refresh();processJobs();
  }
  document.addEventListener('visibilitychange',processJobs);
  let submit,options;
  function closeDialog(){
    if($('dialog').open)$('dialog').close();
    submit=null;options=null;
  }
  function panel(title,sub,html,confirm,apply){
    $('dialog').innerHTML='<form><header><h2 id="fs-dialog-title">'+esc(title)+'</h2>'+
      action('dismiss','','close','om-action','关闭')+'</header>'+
      (sub?'<p>'+esc(sub)+'</p>':'')+html+'<p id="fs-error" role="alert"></p>'+
      (confirm?'<footer>'+action('dismiss','取消','','om-link')+
        '<button type="submit" class="om-primary">'+esc(confirm)+'</button></footer>':'')+'</form>';
    submit=apply;
    if(!$('dialog').open)$('dialog').showModal();
    else $('dialog').querySelector('input,button')?.focus({preventScroll:true});
  }
  function pick(title,sub,items){
    options=items;
    panel(title,sub,'<div class="fs-options">'+items.map(([name,key,fn,detail],i)=>
      '<button type="button" data-action="choice" data-choice="'+i+'">'+icon(key)+
      itemLabel({name},detail||'')+icon('next')+'</button>').join('')+'</div>');
  }
  const error=t=>{$('error').textContent=t};
  const valid=name=>name && !/[<>:"/\\|?*]/.test(name) && !name.startsWith('.') && !/[. ]$/.test(name);
  function rename(title,sub,name,button,apply){
    panel(title,sub,'<label class="fs-label">名称<input class="om-input" name="name" type="text" maxlength="96" autocomplete="off"></label>',button,()=>{
      const text=$('dialog').querySelector('input').value.trim();
      if(!valid(text))return error('请输入有效名称，避开路径符号和开头的点。');
      apply(text);
    });
    const input=$('dialog').querySelector('input');
    input.value=name;input.focus();input.setSelectionRange(0,name.lastIndexOf('.')>0?name.lastIndexOf('.'):name.length);
  }
  function conflict(j){
    const dot=j.original.lastIndexOf('.');
    const [stem,ext]=dot>0?[j.original.slice(0,dot),j.original.slice(dot)]:[j.original,''];
    let index=2,newName;
    do{newName=stem+' ('+index+')'+ext;index++}while(taken({...j,name:newName}));
    rename('已有同名文件',j.location+' 中已有「'+j.name+'」，原文件将保留。',newName,
      j.upload?'改名上传':'改名取回',value=>{
        if(taken({...j,name:value}))return error('这个名称已用过，请换一个。');
        j.name=value;
        run(j);
      });
  }
  function localPicker(j=null){
    const title={android:'从文件中选择',harmony:'从我的文件选择',windows:'从这台电脑选择',linux:'选择本地文件'}[S.system];
    pick(title,'本机样例文件',localFiles.map(x=>[x.name,'file',()=>{
      if(!j)return start(x,true);
      if(x.name===j.original && x.size===j.size)return run(j);
      panel('文件与原来不同','选择「'+x.name+'」将从头上传，原进度不再保留。','','重新上传',()=>{
        run({...j,name:x.name,original:x.name,size:x.size,value:0});
      });
    },size(x.size)]));
  }
  function savePicker(j){
    const title=j.location?'重新选择保存位置':S.platform==='desktop'?'选择本地文件夹':'选择保存位置';
    const detail=api.current(j.device).name+' · '+j.name+' · '+(j.location||size(j.size));
    pick(title,detail,locationNames().map(path=>[path,'folder',()=>{
      if(path===j.location)return run(j);
      const begin=()=>run({...j,location:path,value:0});
      if(!j.value)return begin();
      panel('保存位置已变更','将从头取回到 '+path,'','重新取回',begin);
    }]));
  }
  function preview(j){
    const content=j.name.endsWith('.xlsx')?
      '<table><caption>近岸潮位记录</caption><thead><tr><th>时间</th><th>潮位（米）</th></tr></thead><tbody>'+
      [['03:11','0.98'],['08:24','3.82'],['15:23','1.08'],['20:56','3.26']].map(([t,v])=>'<tr><td>'+t+'</td><td>'+v+'</td></tr>').join('')+'</tbody></table>':
      '<p>东港观测站 · '+esc(j.name)+' · '+size(j.size)+'</p>';
    panel(j.name,j.location+' · 样例预览',content);
  }
  function ensureWrite(){
    if(!write()){api.notify('没有更改文件的权限');return false}
    if(busy(deviceId)){api.notify('传输时无法修改，请先暂停');return false}
    return true;
  }
  function altered(){
    closeDialog();draw();
  }
  function folderMenu(){
    const entries=[['回收站','trash',()=>{mode='trash';altered()},'可以恢复移入的项目']];
    if(!busy(deviceId))entries.unshift(['新建文件夹','add',()=>rename('新建文件夹',fullName(folder),'','新建',value=>{
      if(!ensureWrite())return;
      if(folder.items.some(d=>d.name===value))return error('已有同名项目');
      folder.items.push(folderNode(folder,value));altered();
    })]);
    pick('文件夹操作',fullName(folder),entries);
  }
  function nameTaken(parent,name,except=null){
    return parent.items.some(x=>x!==except && x.name.toLowerCase()===name.toLowerCase());
  }
  function remove(d){
    d.parent.items=d.parent.items.filter(x=>x!==d);
  }
  function moveOrCopy(d,copy){
    const targets=[];
    function visit(f){
      if(f===d)return;
      if(f!==d.parent)targets.push([fullName(f),'folder',()=>{
        if(!ensureWrite())return;
        if(nameTaken(f,d.name))return error('已有同名项目，无法覆盖');
        if(!copy)remove(d);
        const item=copy?{...d,id:++sequence}:d;
        item.parent=f;
        f.items.push(item);altered();api.notify((copy?'已复制到 ':'已移到 ')+f.name);
      }]);
      f.items.filter(x=>x.items).forEach(visit);
    }
    visit(files.get(deviceId));
    if(!targets.length)return error('没有其它文件夹，请先新建文件夹');
    pick(copy?'复制到':'移动到',d.name,targets);
  }
  function editItem(d){
    if(!ensureWrite())return;
    rename('重命名',fullName(d.parent),d.name,'保存',value=>{
      if(!ensureWrite())return;
      if(nameTaken(d.parent,value,d))return error('已有同名项目');
      d.name=value;altered();
    });
  }
  function itemMenu(d){
    if(!ensureWrite())return;
    const entries=[['重命名','edit',()=>editItem(d)],['移动','arrow',()=>moveOrCopy(d,false)]];
    if(!d.items)entries.push(['复制','copy',()=>moveOrCopy(d,true)]);
    entries.push(['移入回收站','trash',()=>panel('移入回收站？',d.name+' 可从这台电脑的回收站恢复。','','移入',()=>{
      if(!ensureWrite())return;
      remove(d);files.get(deviceId).trash.unshift(d);altered();api.notify('已移入回收站');
    })]);
    pick(d.name,d.items?'文件夹':size(d.size),entries);
  }
  function restore(d){
    if(!ensureWrite())return;
    const home=files.get(deviceId);
    const detached=node=>node && (home.trash.includes(node)||detached(node.parent));
    const parent=detached(d.parent)?home:d.parent;
    const finish=name=>{
      if(nameTaken(parent,name))return error('已有同名项目');
      d.name=name;d.parent=parent;parent.items.push(d);
      home.trash=home.trash.filter(x=>x!==d);
      altered();api.notify('已恢复到 '+fullName(parent));
    };
    if(nameTaken(parent,d.name))rename('恢复时遇到同名项目',fullName(parent),d.name,'改名恢复',finish);
    else finish(d.name);
  }
  function activate(e){
    const b=e.target.closest('button[data-action]');
    if(!b)return;
    e.preventDefault();
    const id=Number(b.closest('[data-item]')?.dataset.item);
    const d=id?(mode==='trash'?files.get(deviceId)?.trash:folder?.items)?.find(x=>x.id===id):null;
    const j=jobs.find(j=>j.id===Number(b.closest('[data-job]')?.dataset.job));
    switch(b.dataset.action){
      case 'back':api.back();break;
      case 'jobs':case 'job':api.go('transfers');break;
      case 'folder':folder=d;draw(false);break;
      case 'parent':mode='files';draw(false);break;
      case 'network':api.go('network');break;
      case 'inspect':
        if(mode==='trash')panel(d.name,fullName(d.parent),'','恢复',()=>restore(d));
        else start(d);
        break;
      case 'fileMenu':folderMenu();break;
      case 'more':itemMenu(d);break;
      case 'restore':restore(d);break;
      case 'choice':options[Number(b.dataset.choice)][2]();break;
      case 'dismiss':closeDialog();break;
      case 'download':start(d);break;
      case 'upload':if(write())localPicker();break;
      case 'pause':changeState(j,'paused');break;
      case 'cancel':cancel(j);break;
      case 'resume':case 'retry':run(j);break;
      case 'reselect':j.upload?localPicker(j):savePicker(j);break;
      case 'conflict':conflict(j);break;
      case 'open':preview(j);break;
      case 'visit':
        if(permissions(j))return api.notify(permissions(j));
        if(mode==='transfers')api.go('files',{id:j.device});
        folder=j.folder;mode='files';draw(false);break;
      case 'inspectJob':
        if(j.state==='complete' && !j.upload)preview(j);
        else panel(j.name,jobLabel(j),'<p>'+esc(api.current(j.device)?.name||'原设备')+' · '+size(j.size)+'</p>');
        break;
    }
  }
  function back(){
    if($('dialog').open){closeDialog();return true}
    if(mode==='trash'){mode='files';draw();return true}
    if(mode==='files' && folder?.parent){folder=folder.parent;draw(false);return true}
    return false;
  }
  function show(route,params){
    const fromTransfers=mode==='transfers' && route==='files' && deviceId===params.id;
    mode=route;
    if(route==='files'){
      deviceId=params.id;
      if(!fromTransfers)folder=files.get(deviceId)||populate(deviceId);
    }else viewPosition=$('list').scrollTop;
    draw(false);
    if(fromTransfers)$('list').scrollTop=viewPosition;
  }
  function sync(change){
    if(change==='transfers')return;
    let changed=false;
    if(['auth','network','devices','accessKey','quarantine','platform'].includes(change)){
      if(!S.authenticated || !S.accessKey || S.quarantined || S.platform==='web' || !S.connected ||
        (deviceId && !write()))closeDialog();
      for(const j of jobs){
        if(!['running','checking','paused','reselect','conflict'].includes(j.state))continue;
        if(!S.connected && S.authenticated && !S.quarantined && S.accessKey){
          if(active(j)){j.state='paused';changed=true}
          continue;
        }
        const reason=permissions(j);
        if(reason){j.state='denied';j.reason=reason;changed=true}
      }
    }
    if(changed){refresh();processJobs()}
    else if(['network','platform','devices','quarantine','accessKey','auth'].includes(change))draw();
    else if(open())connectRow();
  }
  function reselect(){
    const j=jobs.find(j=>j.state==='running'||j.state==='paused');
    if(!j)return api.notify('请先开始取回或上传文件');
    changeState(j,'reselect');
    if(!open())api.go('transfers');
  }
  function mount(){
    root.innerHTML='<div id="fs-view"><header>'+
      action('back','','back','om-action','返回')+'<span id="fs-route"></span><div id="fs-tools"></div></header>'+
      '<div id="fs-meta"><h1 id="fs-title" class="om-title"></h1><div id="fs-create"></div></div>'+
      '<div id="fs-list"></div><footer id="fs-bar" hidden></footer></div>'+
      '<svg id="fs-trace" aria-hidden="true" hidden>'+('<path pathLength="1"/>'.repeat(5))+'</svg>'+
      '<dialog id="fs-dialog" aria-labelledby="fs-dialog-title"></dialog>';
    $('view').append($('trace'));
    new ResizeObserver(connectRow).observe($('view'));
    $('list').addEventListener('scroll',connectRow,{passive:true});
    root.addEventListener('click',activate);
    $('dialog').addEventListener('submit',e=>{e.preventDefault();submit?.()});
    root.addEventListener('keydown',e=>{
      if(e.key!=='F2'||mode!=='files'||!write())return;
      const id=Number(e.target.closest('[data-item]')?.dataset.item);
      const d=folder.items.find(f=>f.id===id);
      if(d){e.preventDefault();editItem(d)}
    });
  }
  OM.register('files',{mount,show,back,sync,hide:closeDialog,reselect,count:()=>jobs.filter(active).length});
})();
