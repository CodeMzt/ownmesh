(() => {
  'use strict'

  let root, api, state, page, route, section = 'trusted'
  let host, permission, search = '', filter = 'all', freshUntil = 0
  let serial = 0, writing = false
  const grants = new Map(), activity = []
  const sessions = [
    { id: 'trusted', method: '登录密钥', loginKey:true, since:'今天 08:24', ago:'8 分钟前' },
    { id: 'password', method: '管理密码', loginKey:false, since:'昨天 16:10', ago:'昨天' }
  ]
  const kinds = { client: '访问设备', target: '受管主机', proxy_only: '仅代理', infrastructure: '基础设施' }
  const remoteNames = { deny: '关闭', view: '仅查看', control: '可控制' }
  const fileNames = { deny: '关闭', read: '只读', write: '读写' }
  const deny = { remote: 'deny', files: 'deny', clipboard: false }
  const mobile = () => state.platform === 'phone' || state.platform === 'tablet'
  const computers = () => [state.self, ...state.devices].filter(d => d.status !== 'revoked')
  const device = id => computers().find(d => d.id === id)
  const self = d => d.id === state.selfId
  const pc = d => self(d) ? state.platform === 'desktop' : /windows|linux/i.test(d.os)
  const active = d => d?.status === 'active'
  const source = d => active(d) && ['client', 'target'].includes(d.kind)
  const target = d => source(d) && d.host && (!self(d) || pc(d) && state.systemMesh)
  const eligible = (s,t) => s !== t && source(device(s)) && target(device(t))
  const pair = (s,t) => s + '>' + t
  const rule = (s,t) => grants.get(pair(s,t)) || deny
  const hasAccess = r => r.remote !== 'deny' || r.files !== 'deny'
  const same = (a,b) => a.remote === b.remote && a.files === b.files && a.clipboard === b.clipboard
  const summary = r => [r.remote === 'control' ? '可控制' : r.remote === 'view' ? '仅查看' : '',
    r.files === 'read' ? '文件只读' : r.files === 'write' ? '文件读写' : '', r.clipboard ? '剪贴板' : ''].filter(Boolean).join(' · ') || '无访问权限'
  const esc = value => api.escape(String(value ?? ''))
  const icon = name => api.icon(name)
  const glyph = d => d.kind === 'proxy_only' ? 'globe' : d.kind === 'infrastructure' ? 'terminal' : pc(d) ? 'desktop' : self(d) && state.platform === 'web' ? 'globe' : 'phone'
  const note = text => `<p class="mg-note">${text}</p>`
  const hint = (text,kind='info') => `<div class="mg-hint ${kind==='alert'?'mg-alert':''}">${icon(kind)}<span>${text}</span></div>`
  const button = (id,label,type='secondary',symbol='',disabled=false,ref='') =>
    `<button type="button" class="mg-btn om-${type}" data-m="${id}" ${disabled?'disabled':''} ${ref?`data-ref="${esc(ref)}"`:''}>${symbol?icon(symbol):''}<span>${label}</span></button>`
  const action = (id,name,label) => `<button class="om-action mg-btn" type="button" data-m="${id}" aria-label="${label}" title="${label}">${icon(name)}</button>`
  const options = (obj,value) => Object.entries(obj).map(([k,v])=>`<option value="${esc(k)}"${k===value?' selected':''}>${esc(v)}</option>`).join('')
  const field = (label,control) => `<label class="mg-field"><span>${label}</span>${control}</label>`
  const actions = (...items) => `<div class="mg-actions">${items.join('')}</div>`
  const heading = (name,tools='',sub=false) => `<header class="mg-head om-titlebar">${sub?action('back','back','返回'):''}<h1 class="om-title" tabindex="-1">${name}</h1>${tools}</header>`
  const pick = (el,name) => el.querySelector(`[data-m="${name}"]`)
  const focus = el => { if (el && !el.disabled && el.isConnected) el.focus({preventScroll:true}) }
  const online = () => state.connected && state.authenticated
  const locked = () => !online() || state.quarantined

  function bind(el,handlers) {
    for (const b of el.querySelectorAll('[data-m]')) {
      const fn = handlers[b.dataset.m]
      if (fn) b.onclick = () => fn(b.dataset.ref,b)
    }
  }

  function report(topic) {
    writing = true
    try { api.changed(topic) } finally { writing = false }
  }

  function publishDevices() {
    for (const d of state.devices) {
      Object.assign(d, target(d) && !d.needsAuth ? rule(state.selfId,d.id) : deny)
    }
    report('devices')
  }

  function feedback(message,notice=message) {
    activity.unshift({ message, time:new Date().toLocaleTimeString('zh-CN',{hour:'2-digit',minute:'2-digit'}) })
    activity.length = Math.min(activity.length,12)
    if(notice) api.notify(notice)
  }

  function blockReason() {
    if (state.quarantined) return '恢复隔离中，核对服务器后才能更改访问。'
    return online() ? '' : '当前仅能查看，连接组网并登录后重试。'
  }

  function banner() {
    if (!locked()) return ''
    if (state.quarantined) return `<aside class="mg-banner" role="status">${hint('实例处于恢复隔离。远控、文件和授权已暂停。','alert')}${button('recovery','查看恢复状态','link','next')}</aside>`
    return `<aside class="mg-banner">${hint(blockReason())}${button('connect',state.authenticated?'前往网络':'登录','link','next')}</aside>`
  }

  function draw(html,handlers) {
    page.innerHTML = banner() + html
    bind(page,{back:()=>api.back(),recovery:recoveryDialog,connect:()=>api.go(state.authenticated?'network':'login'),...handlers})
  }

  // Native dialogs keep keyboard focus and preserve the frozen form underneath a verification.
  const layers = () => [...root.querySelectorAll('dialog[open]')]
  const clearLayers = () => layers().reverse().forEach(d=>d.close())
  function sheet(title,html,handlers={},opts={}) {
    const d = document.createElement('dialog')
    d.className = 'mg-dialog' + (opts.side?' mg-inspector':'')
    d.setAttribute('aria-labelledby','mg-title-'+(++serial))
    d.innerHTML = `<header><h2 id="mg-title-${serial}">${title}</h2>${action('close','close','关闭')}</header>
      <div class="mg-body">${html}<div class="mg-error" role="alert"></div></div>`
    root.appendChild(d)
    bind(d,{close:()=>d.close(),cancel:()=>d.close(),...handlers})
    d.addEventListener('close',()=>{d.remove();opts.closed?.()},{once:true})
    d.showModal()
    focus(d.querySelector('[data-initial]') || pick(d,'cancel') || pick(d,'close'))
    return d
  }

  function warn(d,message) {
    const slot = d.querySelector('.mg-error')
    slot.textContent = message
    slot.scrollIntoView({block:'nearest'})
  }

  function navigate(next,params) {
    clearLayers()
    api.go(next,params)
  }

  function verify(reason,commit,details='') {
    if (locked()) {
      const d = layers().at(-1)
      if (d) warn(d,blockReason())
      else api.notify(blockReason())
      return
    }
    if (Date.now() < freshUntil) return commit()
    const d = sheet('验证你的身份',
      `<strong class="mg-subject">${esc(reason)}${details?`<small class="mg-review">${esc(details)}</small>`:''}</strong>${note(state.authMethod==='key'?'当前通过可信设备登录。本示例已启用两步验证，需核对管理密码和验证码。':'本示例已启用两步验证，需核对管理密码和验证码。')}
       ${hint('使用演示凭据，无需输入任何密码。','lock')}
       ${actions(button('cancel','取消'),button('verify','用示例验证并继续','primary','shield'))}`,
      {verify:()=>{
        if (locked()) return warn(d,blockReason())
        freshUntil = Date.now()+300000
        d.close()
        commit()
      }})
  }

  function confirmChange(title,description,label,commit,{danger=true,fresh=true,match=''}={}) {
    const d = sheet(esc(title),`${note(description)}
      ${match ? field(`输入固定名称 <bdi>${esc(match)}</bdi> 确认`, '<input class="om-input" name="match" autocomplete="off" spellcheck="false">'):''}
      ${actions(button('cancel','取消'),button('confirm',label,danger?'danger':'primary','',!!match))}`,
      {confirm:()=>{
        if (match && d.querySelector('input').value !== match) return
        const apply = ()=>{d.close();commit()}
        if (fresh) verify(title,apply)
        else apply()
      }})
    if (match) d.querySelector('input').oninput = e=>{pick(d,'confirm').disabled=e.target.value!==match}
  }

  function recoveryDialog() {
    if (!state.quarantined) return
    const d = sheet('恢复隔离',`<strong class="mg-subject">先在服务器核对恢复结果</strong>
      ${note('恢复备份后，需要运维人员核对设备和签名记录。此处不能直接解除隔离。')}
      ${hint('核对期间保留现有设置。恢复后如收到信任失效提示，请重新获取配置包。','shield')}
      <label class="mg-check"><input type="checkbox">演练运维人员已完成核对</label>
      ${actions(button('cancel','稍后'),button('check','重新检查','primary','refresh'))}`,
      {check:()=>{
        if (!d.querySelector('input').checked) return warn(d,'服务器仍处于隔离。请等待运维人员核对。')
        clearLayers()
        state.quarantined=false
        freshUntil=0
        report('quarantine')
        refresh()
        feedback('已核对恢复结果，隔离已解除')
      }})
  }

  const stateText = d => d.status==='pending'?'待注册':d.status==='disabled'?'已停用':
    d.needsAuth?'待重新授权':d.kind==='proxy_only'?'仅代理':d.online&&(!self(d)||state.connected)?'在线':'离线'
  const indicator = d => `<span class="mg-status" data-tone="${stateText(d)==='在线'?'ok':active(d)&&!d.needsAuth?'quiet':'hold'}">${stateText(d)}</span>`
  const systemMesh = d => self(d) ? state.systemMesh && pc(d) : d.kind==='target' || d.host
  const canConfigure = d => source(d) && pc(d) && systemMesh(d) && !mobile() && !d.needsAuth
  const nameOf = d => self(d)?'本机':d.name
  const duplicate = d => computers().some(item=>item!==d && nameOf(d)===nameOf(item))
  const distinguish = d => nameOf(d)+(duplicate(d)?' · '+(d.address||d.slug):'')
  const nameTag = d => `<bdi>${esc(distinguish(d))}</bdi>`
  const deviceMark = d => `<span class="mg-device-icon">${icon(glyph(d))}</span>`
  const item = (id,title,description,symbol,ref='',disabled=false,warning=false) =>
    `<button type="button" class="mg-item${warning?' mg-risk':''}" data-m="${id}" data-ref="${esc(ref)}" ${disabled?'disabled':''}>
      ${icon(symbol)}<span><strong>${title}</strong>${description?`<small>${description}</small>`:''}</span>${icon('next')}</button>`

  function deviceList() {
    const filters={all:'全部',online:'在线',offline:'离线',pending:'待注册',disabled:'已停用',proxy:'仅代理'}
    draw(`${heading('设备',button('add','添加设备','primary','add',locked()))}
      <div class="mg-filters"><label class="mg-search">${icon('search')}
        <input type="search" autocomplete="off" placeholder="名称、系统或地址" aria-label="搜索设备" value="${esc(search)}"></label>
        <select class="om-input" aria-label="筛选状态">${options(filters,filter)}</select></div>
      <section class="mg-list" aria-label="我的设备"></section>
      ${item('rules','访问权限','查看哪台设备能操作哪台电脑','shield')}`,
      {add:()=>deviceForm(),rules:()=>navigate('permissions')})
    const input=page.querySelector('input'), list=page.querySelector('.mg-list')
    function update() {
      const words=search.trim().toLowerCase()
      const rows=computers().filter(d=>
        (filter==='all'||stateText(d)===filters[filter]||(filter==='proxy'&&d.kind==='proxy_only')) &&
        [d.os,d.name,d.slug,d.address,kinds[d.kind]].join(' ').toLowerCase().includes(words))
      list.innerHTML = rows.map(d=>`<button class="mg-device" type="button" data-m="details" data-ref="${esc(d.id)}">
        ${deviceMark(d)}<span class="mg-identity"><strong><bdi>${esc(nameOf(d))}</bdi></strong>
        <small>${esc(d.os)}${d.address?' · '+esc(d.address):' · '+kinds[d.kind]}</small></span>
        <span class="mg-tag">${self(d)?'当前设备':d.host?'受管主机':kinds[d.kind]}</span>
        ${indicator(d)}${icon('next')}</button>`).join('') ||
        `<div class="mg-empty"><h2>未找到设备</h2>${button('reset','清除筛选','link','refresh')}</div>`
      bind(list,{details:(id)=>details(id),reset:()=>{search='';filter='all';deviceList();focus(page.querySelector('input'))}})
    }
    input.oninput=()=>{search=input.value;update()}
    page.querySelector('select').onchange=e=>{filter=e.target.value;update()}
    update()
  }

  function details(id) {
    const d=device(id)
    if (!d) return
    const running=active(d), enrolled=running && !d.needsAuth
    const ready=target(d)&&enrolled&&!self(d)&&state.platform!=='web'&&state.accessKey&&d.online
    const access=rule(state.selfId,id)
    const link=(cmd,text,sub,symbol,warning=false)=>item(cmd,text,sub,symbol,'',locked(),warning)
    const personal=self(d)
    const configure=pc(d)&&enrolled&&source(d)
    let next=''
    if (d.status==='pending') next=link('enroll','生成注册包','会替换上一次尚未使用的注册包。','add')
    else if (d.status==='disabled') next = !d.nodeValid && d.kind!=='proxy_only' ?
      link('reset','重置注册','原组网地址已失效，请重新注册。','refresh',true) :
      link('enable','启用设备','保留原设置。启用后需要重新授权。','play')
    else if (d.needsAuth) next=link('reauth','生成重新授权包','在原设备上导入，不能用注册二维码代替。','refresh')
    else if (ready && hasAccess(access)) next=actions(
      access.remote!=='deny'?button('view','查看桌面','primary','desktop',locked()):'',
      access.files!=='deny'?button('files','文件',access.remote==='deny'?'primary':'secondary','files',locked()):'')
    else if (target(d)&&!personal&&state.platform!=='web'&&!state.accessKey) next=item('pair','配对本机','本机缺少远控和文件密钥。','key')
    else if (target(d)&&!personal&&state.platform==='web') next=note('请在已配对的手机、平板或桌面应用中访问这台电脑。')
    const canSetUp=canConfigure(d)
    let hostBlock=''
    if (configure && !systemMesh(d)) {
      hostBlock=personal?item('network','需要系统组网','仅在应用内组网时无法作为主机。','network'):
        item('addHost','添加受管主机','保留现有应用内组网身份，在独立电脑上注册。','add','',locked())
    } else if (canSetUp && !d.host) hostBlock=link('host','开启远程访问','设置共享目录并核对主机指纹。','desktop')
    else if (configure && !d.host && mobile()) hostBlock=note('请在桌面端或浏览器中完成主机设置。')

    const popup=sheet(nameTag(d),`<div class="mg-profile">${deviceMark(d)}<div>${esc(d.os)} · ${kinds[d.kind]}<small>${d.address?esc(d.address)+' · ':''}固定名称 ${esc(d.slug)}</small></div>${indicator(d)}</div>
      ${state.quarantined?hint(blockReason(),'alert'):''}${next}
      ${target(d)&&enrolled?item('permissions','访问权限',personal?'管理哪些设备可访问本机':`本机 · ${summary(access)}`,'shield'):''}
      ${hostBlock}
      ${enrolled&&d.host&&configure?`<details class="mg-extra"><summary>主机设置</summary>
        ${note(`证书修订 ${d.revision} · 指纹示例 ${d.print}`)}
        ${canSetUp?link('config','重新准备配置','请沿用原来配置中的共享目录。','download')+link('rotate','更换主机密钥','仅在主机更换密钥后操作。','key',true):note('请在桌面端或浏览器中更改主机设置。')}</details>`:''}
      ${personal? item('security','登录与可信密钥','分别管理登录、远控和文件访问。','lock')+note('请在其他已登录设备上停用或撤销本机。'):
        `${link('rename','改名','只改显示名称，固定名称保持不变。','edit')}
         ${running?link('disable','停用设备','暂时断开，保留密钥和已保存的权限。','pause'):''}
         <details class="mg-extra"><summary>更多管理操作</summary>
          ${enrolled?link('token','轮换令牌','旧令牌立即失效，需在设备上重新授权。','refresh')+
            link('credential','轮换凭据','设备下次同步时更新，无需导入配置包。','key'):''}
          ${link('revoke','撤销设备','永久移除这个身份。','trash',true)}</details>`}`,
      {view:()=>navigate('remote',{id}),files:()=>navigate('files',{id}),
        pair:()=>navigate('settings',{intent:'pair'}),network:()=>navigate('network'),
        permissions:()=>navigate('permissions',{id}),security:()=>navigate('security',{intent:'trusted'}),
        addHost:()=>deviceForm(null,'target'),rename:()=>deviceForm(d),host:()=>navigate('host',{id}),
        config:()=>navigate('host',{id,mode:'config'}),rotate:()=>navigate('host',{id,mode:'rotate'}),
        enroll:()=>verify('生成注册包',()=>issue(d,false)),reauth:()=>verify('生成重新授权包',()=>issue(d,true)),
        ...Object.fromEntries(['disable','enable','token','credential','reset','revoke'].map(op=>[op,()=>lifecycle(d,op)]))
      },{side:true})
    popup.dataset.device=id
  }

  function deviceForm(d=null,kind='client') {
    const title=d?'改名':'添加设备'
    const panel=sheet(title,`<div class="mg-form">
      ${!d?field('类型',`<select class="om-input" name="kind">${options(kinds,kind)}</select>`)+`<p class="mg-note" id="mg-kind"></p>`+
        field('平台','<select class="om-input" name="platform"></select>')+
        field('固定名称','<input class="om-input" name="slug" data-initial placeholder="例如 studio-pc" maxlength="32" autocomplete="off" autocapitalize="none" spellcheck="false">')+
        note('2 至 32 位小写字母、数字或连字符。建立后不能更改。'):''}
      ${field('显示名称'+(d?'':'（可选）'),`<input class="om-input" name="name" ${d?'data-initial':''} value="${esc(d?.name||'')}" placeholder="例如 录音室电脑" maxlength="48" autocomplete="off">`)}
      ${actions(button('cancel','取消'),button('save',d?'保存':'创建并生成注册包','primary','',true))}</div>`,
      {save:()=>{
        const title=name.value.trim()
        if (!valid()) return
        if (d) {
          d.name=title
          return refreshDevice(d,`显示名称已改为${title}`)
        }
        const slug=panel.querySelector('[name=slug]').value.trim(),os=panel.querySelector('[name=platform]').value
        verify(`添加${title||slug}`,()=>{
          const item={id:`local-${++serial}`,slug,name:title||slug,os,kind:kindSelect.value,status:'pending',online:false,host:false,...deny}
          state.devices.push(item)
          issue(item,false)
        })
      }})
    const name=panel.querySelector('[name=name]'),kindSelect=panel.querySelector('[name=kind]')
    function valid() {
      let error=''
      const text=name.value.trim()
      let ready=!d||!!text&&d.name!==text
      if (/[\x00-\x1f\x7f]/.test(text)||[...text].length>48) error='请输入不超过 48 个字符的显示名称。'
      if (!d) {
        const slug=panel.querySelector('[name=slug]').value.trim()
        ready=!!slug
        if (slug&&!/^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$/.test(slug)) error='固定名称格式有误，首尾需使用字母或数字。'
        if ([state.self,...state.devices].some(item=>item.slug===slug)) error='该固定名称已使用，请换一个。'
      }
      panel.querySelector('.mg-error').textContent=error
      pick(panel,'save').disabled=!!error||!ready||locked()
      return !pick(panel,'save').disabled
    }
    if (!d) {
      const platforms={Windows:'Windows',Linux:'Linux',Android:'Android',HarmonyOS:'HarmonyOS',Other:'其他'}
      const systems=panel.querySelector('[name=platform]')
      kindSelect.onchange=()=>{
        const host=kindSelect.value==='target'
        systems.innerHTML=options(host?{Windows:'Windows',Linux:'Linux'}:platforms,host&&!['Windows','Linux'].includes(systems.value)?'Windows':systems.value)
        panel.querySelector('#mg-kind').textContent={
          client:'用这台设备访问其他电脑。桌面应用内组网不能直接作为主机。',
          target:'通过系统组网，让其他设备远控这台电脑或访问共享文件。',
          infrastructure:'用于网络服务，不参与远控和文件授权。',
          proxy_only:'只使用出口代理，不分配组网地址。'
        }[kindSelect.value]
      }
      kindSelect.onchange()
    }
    panel.oninput=valid
  }

  function refreshDevice(d,text,inspect=true) {
    clearLayers()
    if (d.status==='revoked'||filter!=='all'||!d.name.toLowerCase().includes(search.trim().toLowerCase())) {
      filter='all'; search=''
    }
    publishDevices()
    refresh()
    feedback(text, d.status==='revoked'?'设备已撤销':inspect?'':text)
    if (d.status==='revoked') focus(pick(page,'add'))
    else {
      focus(page.querySelector(`[data-ref="${d.id}"]`))
      if (inspect) details(d.id)
    }
  }

  function issue(d,reauth) {
    clearLayers()
    const expires=Date.now()+15*60*1000
    if (reauth) {d.needsAuth=true;d.online=false}
    filter='all'; search=''
    publishDevices()
    deviceList()
    const handoff=reauth?'在原设备中导入重新授权包':state.platform==='web'?'在新设备上扫描注册定位器或导入配置包':mobile()?'在新设备上扫描注册定位器':'把配置包保存后交给新设备'
    const panel=sheet(reauth?'重新授权包':'一次性注册包',`
      <div class="mg-packet">${icon(reauth||state.platform==='desktop'?'files':'scan')}<div><strong>${nameTag(d)}</strong><small>${esc(d.os)} · ${kinds[d.kind]}</small></div></div>
      <h3>${handoff}</h3>
      ${note(reauth?'旧令牌已失效。本次不提供注册二维码，无需重新注册。':'请先核对设备名称和实例指纹。首次获取配置后，注册包即失效。')}
      ${hint('有效期 15 分钟。关闭后不能再次查看，只能重新生成。演练不传递真实配置。','clock')}
      ${actions(button('cancel','稍后处理'),button('consume','模拟设备已导入','primary','check'))}`,
      {consume:()=>{
        if (locked()) return warn(panel,blockReason())
        if (Date.now()>=expires) {pick(panel,'consume').disabled=true;return warn(panel,'此配置包已过期，请重新生成。')}
        d.status='active'
        d.needsAuth=false
        d.nodeValid=true
        d.online=true
        if (d.kind!=='proxy_only'&&!d.address) d.address=`100.64.0.${20+state.devices.indexOf(d)}`
        refreshDevice(d,`${d.name}${reauth?'已重新授权':'已注册'}`)
      }})
  }

  function lifecycle(d,op) {
    const config={
      disable:['停用','该设备将失去组网、远控、文件和登录会话。原密钥和权限会保留。'],
      enable:['启用','原权限会保留。请再生成重新授权包并在这台设备上导入。'],
      token:['轮换令牌','旧令牌立即失效。需要将新的重新授权包导入这台设备。'],
      credential:['轮换凭据','设备在下次同步时更新凭据，无需重新导入。'],
      reset:['重置注册','将清空组网地址、密钥、证书、会话和双向授权。保留设备名称，需要重新注册。'],
      revoke:['撤销','该身份无法恢复。组网、登录、远控和文件访问都会失效，密钥、证书和双向授权也将被撤销。']
    }
    const [verb,body]=config[op]
    confirmChange(`${verb}「${distinguish(d)}」？`,body,verb,()=>{
      if(op==='token') return issue(d,true)
      if(op==='credential') {
        d.epoch=(d.epoch||1)+1
        return refreshDevice(d,'凭据已轮换，下次同步时更新',false)
      }
      if (['disable','reset','revoke'].includes(op)) {
        d.online=false
      }
      if(op==='reset'||op==='revoke') {
        for(const key of grants.keys()) if(key.split('>').includes(d.id)) grants.delete(key)
        Object.assign(d,{host:false,address:'',revision:0,print:'',needsAuth:false,nodeValid:false})
      }
      d.status={enable:'active',disable:'disabled',reset:'pending',revoke:'revoked'}[op]
      if(op==='enable')d.needsAuth=true
      refreshDevice(d,`${d.name}已${verb}`)
    },{danger:op!=='enable'&&op!=='credential',match:op==='revoke'?d.slug:''})
  }

  // These deliberately short sample marks cannot serve as real fingerprints.
  const printMark = (d,n) => `${d.slug.toUpperCase()} · ${(1823+n*519)%10000} · ${(7525+n*427)%10000}`
  const folder = os => os==='Linux'?'/home/user/OwnMesh':'D:\\Share\\OwnMesh'
  function safeFolder(value,os) {
    if (!value || /[\x00-\x1f\x7f]/.test(value)) return false
    const linux=os==='Linux'
    if (!(linux ? /^\/(?!\/)/ : /^[a-z]:[\\/]/i).test(value)) return false
    const path=(linux?value:value.toLowerCase().replace(/\\/g,'/')).replace(/\/+$/,'')
    if (!path||/^[a-z]:$/.test(path)||/\/\.\.?($|\/)/.test(path)) return false
    const reserved=linux?['/var/lib/ownmesh/host-agent','/etc/ownmesh','/usr/local/bin/ownmesh-host-agent']:
      ['c:/programdata/ownmesh','c:/program files/ownmesh/host-agent']
    return !reserved.some(s=>s===path||s.startsWith(path+'/')||path.startsWith(s+'/'))
  }

  function hostPage() {
    const d=device(host.id)
    const rotate=host.mode==='rotate', config=host.mode==='config'
    const title=rotate?'更换主机密钥':config?'准备主机配置':'开启远程访问'
    if (!canConfigure(d)) {
      const needsNetwork=self(d||{})&&pc(d)&&!systemMesh(d)
      draw(heading(title,'',true)+hint(mobile()?'请在桌面端或浏览器的设备详情中设置主机。':'需要一台已接入系统组网的 Windows 或 Linux 电脑。')+
        actions(button('choose',needsNetwork?'查看组网方式':'查看设备','primary','next')),
        {choose:()=>needsNetwork?navigate('network'):navigate('devices',{id:d?.id})})
      return
    }
    const os=host.os
    const mark=printMark(d,(d.revision||0)+1)
    const subtitle=`<div class="mg-context">${deviceMark(d)}<strong>${nameTag(d)}</strong><small>${esc(d.address)}</small></div>`
    const caption=host.done?'指纹已登记':host.step===1?'准备专用共享目录':'核对主机指纹'
    const step=!rotate&&!config?`<div class="mg-stage" data-stage="${host.done?'3':host.step}" aria-label="第 ${Math.min(2,host.step)} 步，共 2 步"><span>1　主机配置</span><span>2　确认指纹</span></div>`:''
    const wrap=html=>heading(title,'',true)+`<section class="mg-guide">${subtitle}${step}<h2 tabindex="-1">${caption}</h2>${html}</section>`
    if(host.done) {
      draw(wrap(`${note(`已登记第 ${d.revision} 版主机证书。请在${nameTag(d)}上启动主机程序。`)}
        ${hint('先确认主机收到访问规则，再试文件。远控还需要仅监听本机回环地址的 VNC 服务。','desktop')}
        ${actions(button('back','返回设备'),button('rules','去设置权限','primary','shield',locked()))}`),
        {rules:()=>navigate('permissions',{id:d.id})})
    } else if(host.step===1) {
      draw(wrap(`<div class="mg-form">${field('主机系统',`<select class="om-input" name="system">${options({Windows:'Windows',Linux:'Linux'},os)}</select>`)}
        ${field('共享目录',`<input name="folder" class="om-input" maxlength="512" value="${esc(host.path)}" placeholder="${esc(folder(os))}" autocomplete="off">`)}
        ${note(config?'控制台不保存共享目录。请填写原配置中使用的专用目录。':'只共享专用目录。请把主机程序和配置文件放在目录外。')}
        <div class="mg-error" role="alert"></div>
        ${actions(button('prepare','准备配置','primary','files',locked()))}</div>`),
        {prepare:()=>{
          if (!safeFolder(host.path,os)) {
            page.querySelector('.mg-error').textContent=`请填写${os}专用目录的绝对路径，避开磁盘根目录和主机程序目录。`
            return focus(page.querySelector('input'))
          }
          const path=os==='Linux'?'/etc/ownmesh/host-agent.json':'C:\\ProgramData\\OwnMesh\\host-agent.json'
          const d2=sheet('主机配置',`<strong>${nameTag(d)} · ${os}</strong>${note(`共享目录　${esc(host.path)}`)}
            ${hint('按主机包指南安装，将 host-agent.json 保存至以下位置。此处只演练步骤，不写入真实文件。','files')}
            <code>${esc(path)}</code>
            ${actions(button('cancel','返回'),button('saved',config?'模拟保存配置':'模拟已保存，核对指纹','primary','next'))}`,
            {saved:()=>{
              d2.close()
              if(config){api.notify('配置已演练保存，原授权不变');api.back();return}
              host.step=2
              hostPage()
            }})
        }})
      const file=page.querySelector('input'),system=page.querySelector('select')
      file.oninput=()=>{host.path=file.value.trim();page.querySelector('.mg-error').textContent=''}
      system.onchange=()=>{
        if (host.path===folder(host.os)) host.path=folder(system.value)
        host.os=system.value
        hostPage()
        focus(page.querySelector('select'))
      }
    } else {
      draw(wrap(`${rotate?hint('更换后旧证书失效，主机更新访问规则时会断开受影响的会话。','alert'):''}
        ${note('在这台电脑上查看主机程序输出的指纹，逐段核对。不要输入私钥或密码。')}
        <div class="mg-mark"><span>电脑上 · 示例</span><bdi>${esc(mark)}</bdi><span>待登记 · 示例</span><bdi>${esc(mark)}</bdi></div>
        <label class="mg-check"><input type="checkbox" ${host.checked?'checked':''}>已在这台电脑上核对一致</label>
        ${actions(rotate?button('back','取消'):button('prev','上一步'),button('pin',rotate?'确认更换':'确认登记','primary','check',!host.checked||locked()))}`),
        {prev:()=>{host.step=1;host.checked=false;hostPage()},
          pin:()=>verify(`${rotate?'更换':'登记'}${d.name}的主机指纹`,()=>{
            d.host=true
            d.revision=(d.revision||0)+1
            d.print=mark
            d.os=os
            host.done=true
            publishDevices()
            feedback(`${d.name}的主机指纹已${rotate?'更换':'登记'}`,'')
            hostPage()
          })})
      page.querySelector('input').onchange=e=>{
        host.checked=e.target.checked
        pick(page,'pin').disabled=!host.checked||locked()
      }
    }
    root.scrollTop=0
    focus(page.querySelector('h2'))
  }

  const dirty = () => route==='permissions' && permission && !same(permission,rule(permission.s,permission.t))
  function selectPair(s,t) {
    const src=computers().filter(source),dst=computers().filter(target)
    // A link naming a device must never open another host's saved permissions.
    if (t===undefined) t=dst.find(d=>d.id!==s)?.id
    if (!src.some(d=>d.id===s)||s===t) s=src.find(d=>d.id!==t)?.id
    permission={s,t,...rule(s,t)}
  }

  function relationship() {
    const targets=computers().filter(target)
    const {s,t}=permission
    const link=dirty()?'draft':hasAccess(permission)?'active':'off'
    function endpoint(id,caption,items,key) {
      const d=device(id)
      return `<label class="mg-end">
        <span class="mg-anchor">${icon(self(d)&&state.platform==='web'?'desktop':glyph(d))}</span>
        <span class="mg-choice"><bdi>${esc(nameOf(d))}</bdi>${dirty()?'':icon('down')}</span>
        <small>${duplicate(d)?esc(d.address||d.slug):self(d)&&state.platform==='web'?'浏览器所在设备':esc(d.os)}</small>
        <select name="${key}" ${dirty()?'disabled':''} aria-label="${caption}">${options(Object.fromEntries(items.map(d=>[d.id,distinguish(d)])),id)}</select>
      </label>`
    }
    return `<div class="mg-path">
      ${endpoint(s,'从这台设备',computers().filter(d=>source(d)&&targets.some(host=>host.id!==d.id)),'source')}
      <div class="mg-flow" data-link="${link}" aria-hidden="true">
        <svg viewBox="0 0 220 54" preserveAspectRatio="none">
          <path class="mg-straight" d="M0 27 H220"/>
          <g class="mg-ribbon">${Array.from({length:16},(_,i)=>`<path d="M0 27C37 ${28-i*1.3} 59 ${-8+i*5} 97 24S153 ${67-i*6} 176 31S205 ${14+i} 220 27"/>`).join('')}</g>
        </svg>${link==='off'?'':icon('arrow')}<span>${link==='draft'?'草稿':link==='off'?'未授权':'访问'}</span>
      </div>
      ${endpoint(t,'访问这台电脑',targets.filter(d=>d.id!==s),'target')}
    </div>`
  }
  function difference(was,next) {
    const bits=[]
    if (was.remote!==next.remote) bits.push(`${was.remote==='deny'?'未开放桌面':remoteNames[was.remote]} → ${next.remote==='deny'?'关闭远控':remoteNames[next.remote]}`)
    if (was.files!==next.files) bits.push(`文件${fileNames[was.files]} → ${fileNames[next.files]}`)
    if (was.clipboard!==next.clipboard) bits.push(next.clipboard?'共享剪贴板':'停用剪贴板')
    return bits.join(' · ')
  }
  function grantedRows() {
    const rows=[]
    for (const [key,value] of grants) {
      const [s,t]=key.split('>')
      if(!eligible(s,t))continue
      rows.push(item('edit',`${nameTag(device(s))} <em>→</em> ${nameTag(device(t))}`,summary(value),glyph(device(s)),key,dirty()))
    }
    return rows.length ? `<section class="mg-grants"><h2>已保存的访问</h2>${rows.join('')}</section>`:''
  }

  function permissionsPage(focusName='',reason='') {
    const p=permission
    const {s,t}=p
    const saved=rule(s,t)
    const title=heading('访问权限','',true)
    if (!eligible(s,t)) {
      const d=device(t), setup=canConfigure(d) && !d.host
      draw(title+(d?nameTag(d):'')+note('需要一台已开启远程访问的电脑和另一台来源设备。')+
        actions(setup?button('choose','开启远程访问','primary','desktop',locked()):button('choose','查看设备','primary','devices')),
        {choose:()=>navigate(setup?'host':'devices',{id:d?.id})})
      return
    }
    const edit=dirty(), full=p.remote==='control'&&p.files==='write'&&p.clipboard
    const reverse=eligible(t,s)
    const control=(name,label,choices)=>`<fieldset class="mg-control"><legend>${label}</legend><div>
      ${Object.entries(choices).map(([k,v])=>`<label><input type="radio" name="${name}" value="${k}" ${p[name]===k?'checked':''}><span>${p[name]===k?'<i aria-hidden="true"></i>':''}${v}</span></label>`).join('')}
      </div></fieldset>`
    const message=edit?'尚未保存':reason|| (hasAccess(saved)?'当前权限':'尚未授权')
    const noLocalKey=s===state.selfId&&!state.accessKey
    draw(`${title}<div class="mg-layout">
      <section class="mg-editor">
        <div class="mg-direction">
          ${relationship()}
          <div class="mg-pair-aux">
            ${full?`<span class="mg-full">${icon('check')}已选全部权限</span>`:button('full','填入全部权限','link','add',locked())}
            ${reverse?button('swap','反向设置','link','transfer',edit):''}
          </div>
        </div>
        <div class="mg-choices">
          ${control('remote','远程桌面',remoteNames)}${control('files','文件访问',fileNames)}
          <label class="mg-check mg-clip"><input type="checkbox" name="clipboard" ${p.clipboard?'checked':''} ${p.remote!=='control'?'disabled':''}>
            <span>文本剪贴板<small>${p.remote==='control'?(p.clipboard?'允许共享':'不共享'):'仅可控制时能共享'}</small></span></label>
        </div>
        ${noLocalKey?hint('保存授权后，仍需在本机应用中配对远控和文件密钥。','key'):''}
        <div class="mg-delta" role="status" tabindex="-1" data-edited="${edit}">
          <strong>${message}</strong><span>${edit?esc(difference(saved,p)):summary(p)}</span>
        </div>
        <div class="mg-save">
          ${hasAccess(saved)&&!edit?button('remove','撤销授权','link','trash',locked()):''}
          ${edit?button('discard','放弃更改','secondary'):''}
          ${edit?button('save',!hasAccess(p)?'保存并撤销':'保存权限','primary','check',locked()):''}
        </div>
      </section>
      <aside class="mg-side">${grantedRows()}
      ${note('仅改变上方方向。反向访问需要单独授权，两台电脑都需配对来源密钥。')}</aside>
    </div>`,
      {full:()=>{Object.assign(p,{remote:'control',files:'write',clipboard:true});permissionsPage('remote')},
        swap:()=>{selectPair(t,s);permissionsPage('swap');animateFlow()},
        discard:()=>{selectPair(s,t);permissionsPage('remote');animateFlow(true)},
        save:()=>saveRule(!hasAccess(p)),remove:()=>saveRule(true),
        edit:key=>{selectPair(...key.split('>'));permissionsPage('source');root.scrollTop=0;animateFlow()}})
    for(const input of page.querySelectorAll('.mg-editor select, .mg-editor input')) input.onchange=()=>{
      const k=input.name
      if(k==='source'||k==='target') {
        const next=k==='source'?input.value:s
        selectPair(next,k==='target'?input.value:t===next?undefined:t)
        permissionsPage(k)
        animateFlow()
      } else {
        const from=p[k]
        p[k]=k==='clipboard'?input.checked:input.value
        if(p.remote!=='control') p.clipboard=false
        permissionsPage(k)
        if (!api.reduced()) {
          const selected=page.querySelector(`input[name="${k}"]:checked+span i`)
          if (selected) {
            const values=Object.keys(k==='remote'?remoteNames:fileNames)
            const travel=values.indexOf(from)-values.indexOf(p[k])
            selected.animate([{transform:`translateX(${travel*100}%)`},{transform:'none'}],
              {duration:175,easing:'cubic-bezier(.2,.8,.2,1)'})
          }
          page.querySelector('.mg-delta span').animate([{opacity:.55,transform:'translateY(4px)'},{opacity:1,transform:'none'}],160)
          if(k==='remote')page.querySelector('.mg-clip').animate([{opacity:.58},{opacity:1}],190)
        }
      }
    }
    if (focusName) focus(focusName==='result'?page.querySelector('.mg-delta'):pick(page,focusName)||
      page.querySelector(`[name="${focusName}"]:checked,select[name="${focusName}"],input[type="checkbox"][name="${focusName}"]`))
  }

  function animateFlow(reverse=false) {
    if (api.reduced()) return
    page.querySelector('.mg-flow svg')?.animate([{clipPath:reverse?'inset(0 0 0 100%)':'inset(0 100% 0 0)'},{clipPath:'inset(0)'}],{duration:235,easing:'ease-out'})
  }

  function saveRule(remove) {
    const {s,t,remote,files,clipboard}=permission
    const path=`${distinguish(device(s))} → ${distinguish(device(t))}`
    const commit=()=>{
      if (!eligible(s,t)) return api.notify('设备已变化，请重新选择。')
      if(remove)grants.delete(pair(s,t))
      else grants.set(pair(s,t),{remote,files,clipboard:remote==='control'&&clipboard})
      selectPair(s,t)
      publishDevices()
      const result=remove?'已撤销':'已保存'
      feedback(`${path} ${result}`,'')
      permissionsPage('result',result)
      animateFlow()
    }
    if(remove) {
      confirmChange(`撤销 ${path}？`,
        `将取消${esc(summary(rule(s,t)))}。主机更新规则后，受影响的访问会断开。反向授权不会改变。`,'撤销授权',commit)
    } else {
      const review=`桌面${remoteNames[remote]} · 文件${fileNames[files]} · ${clipboard?'共享':'不共享'}剪贴板`
      verify(`保存 ${path} 的访问权限`,commit,review)
    }
  }


  const keyTypes = {
    loginKey:{label:'登录密钥',icon:'key',purpose:'用于登录管理台'},
    accessKey:{label:'远控和文件密钥',icon:'desktop',purpose:'让本机应用访问其他电脑'}
  }
  function trustedKeys() {
    const web=state.platform==='web'
    const rows=Object.entries(keyTypes).filter(([key])=>state[key]).map(([key,meta])=>
      `<div class="mg-key"><span class="mg-symbol">${icon(meta.icon)}</span>
        <div><strong>${meta.label}</strong><small>${meta.purpose}</small></div>
        <button type="button" class="om-link" aria-label="撤销本机的${meta.label}" data-m="revokeKey" data-ref="${key}" ${locked()?'disabled':''}>撤销</button>
      </div>`).join('')
    const title=web?'本机 · 浏览器所在设备':`本机 · ${esc(state.self.os)}`
    const repair=!state.loginKey || (!state.accessKey && !web)
    return `<section class="mg-group"><header>${deviceMark(state.self)}<div>
      <h2>${title}</h2><small>这里只管理当前组网设备的密钥。</small></div></header>
      <div>${rows || note('本机暂未登记任何密钥。')}
        ${repair?item('pair',web?'登记浏览器登录密钥':'管理本机配对',!web&&!state.accessKey?'重新登录不会恢复远控和文件访问。':'本机没有登录密钥。','shield','',locked()):''}
        ${web&&!state.accessKey?hint('远控与文件访问需在本机的原生应用中检查配对，浏览器不能替它登记。','desktop'):''}
      </div></section>`
  }

  function removeTrustedKey(key) {
    if(!state[key]||!keyTypes[key])return
    const login=key==='loginKey'
    const currentLogin=login && state.authMethod==='key'
    const effect=login?`用这把密钥登录的会话会立即结束。${currentLogin?'包括当前会话。':''}`:
      `其他电脑更新访问规则后，本机将失去远控和文件访问。重新登录不能恢复。${state.platform==='web'?'需要在本机的原生应用中处理。':''}`
    const kept=login?'远控和文件密钥不受影响。':'登录密钥和已保存的授权不受影响。'
    const consequence=`<span class="mg-impact">${icon(login?'logout':'desktop')}<span>${effect}</span></span>
      <span class="mg-kept">${icon('check')}<span>${kept}</span></span>`
    confirmChange(`撤销本机的${keyTypes[key].label}？`,consequence,`撤销${keyTypes[key].label}`,()=>{
      state[key]=false
      if(login) {
        for(let i=sessions.length-1;i>=0;i--) if(sessions[i].loginKey)sessions.splice(i,1)
      }
      report(key)
      if(currentLogin)freshUntil=0
      feedback(`已撤销${keyTypes[key].label}`)
      if(route==='security') {
        securityPage()
        focus(page.querySelector('[aria-pressed="true"]'))
      }
    })
  }

  function sessionList() {
    const row=(title,detail,action='')=>`<div class="mg-session">${icon('user')}<div><strong>${title}</strong><small>${detail}</small></div>${action}</div>`
    return `<section class="mg-sessions">${row('本机 · '+esc(state.self.os),
      (state.authMethod==='key'?'登录密钥':'管理密码')+' · 当前会话'+(Date.now()<freshUntil?' · 最近已验证':''),
      '<span class="mg-current">使用中</span>')}
      ${sessions.map(s=>row(`本机 · ${s.method}`,`${s.since} 登录 · ${s.ago}使用`,
        button('end','下线','link','',!online(),s.id))).join('')}
      ${sessions.length?actions(button('endAll','下线其他会话','secondary','logout',!online())):note('没有其他登录会话。')}
      </section>`
  }
  function endSession(id) {
    const s=sessions.find(row=>row.id===id)
    if (!online()||(id&&!s)) return
    confirmChange(s?`让本机${s.since}的会话下线？`:'下线其他登录会话？',
      '只结束登录。保留设备、可信密钥和访问权限。','确认下线',()=>{
        if(s)sessions.splice(sessions.indexOf(s),1)
        else sessions.length=0
        securityPage()
        feedback(s?'已下线该会话':'已下线其他会话')
        focus(page.querySelector('[aria-pressed="true"]'))
      },{fresh:false})
  }

  function securityPage() {
    const tabs={trusted:'可信设备',sessions:'登录会话',audit:'最近变更'}
    const audit=activity.length?activity.map(a=>`<div class="mg-session">${icon('clock')}<div>${esc(a.message)}</div><small>${esc(a.time)}</small></div>`).join(''):note('本次体验尚无更改。')
    draw(`${heading('安全',action('settings','settings','设置'))}
      ${item('permissions','访问权限','指定来源设备和可访问的电脑。','shield')}
      <nav class="mg-tabs" aria-label="安全设置">${Object.entries(tabs).map(([k,v])=>
        `<button data-m="tab" data-ref="${k}" type="button" aria-pressed="${section===k}">${v}</button>`).join('')}</nav>
      ${section==='trusted'?trustedKeys():section==='sessions'?sessionList():audit}`,
      {settings:()=>navigate('settings'),permissions:()=>navigate('permissions'),
        tab:key=>{section=key;securityPage();focus(page.querySelector('[aria-pressed="true"]'))},
        pair:()=>navigate('settings',{intent:'pair'}),revokeKey:removeTrustedKey,
        end:id=>endSession(id),endAll:()=>endSession()})
  }

  function refresh() {
    if(route==='devices')deviceList()
    if(route==='security')securityPage()
    if(route==='host')hostPage()
    if(route==='permissions')permissionsPage()
  }
  function leaveDraft(resume) {
    if (!dirty()) return true
    confirmChange('放弃未保存的权限？','本次修改还未生效。保留原有授权并离开此页。','放弃并离开',()=>{
      selectPair(permission.s,permission.t)
      resume()
    },{fresh:false})
    return false
  }

  OM.register('manage',{
    mount(element,shared) {
      root=element
      api=shared
      state=api.state
      page=document.createElement('div')
      page.className='om-page mg-page'
      root.appendChild(page)
      computers().forEach((d,i)=>{
        Object.assign(d,{slug:d.id,kind:d.host?'target':'client',nodeValid:true,address:`100.64.0.${10+i}`})
        if(d.host)Object.assign(d,{revision:1,print:printMark(d,1)})
        if(!self(d)) {
          if(hasAccess(d))grants.set(pair(state.selfId,d.id),{remote:d.remote,files:d.files,clipboard:!!d.clipboard})
        }
      })
      root.addEventListener('keydown',e=>{
        if (route==='devices'&&e.key==='/'&&!layers().length&&!e.target.matches('input,select,textarea')) {
          e.preventDefault()
          page.querySelector('input')?.focus()
        }
      })
    },
    show(next,params={}) {
      clearLayers()
      route=next
      if(route==='permissions'){
        const preferred=target(device(state.selectedId))?state.selectedId:undefined
        selectPair(params.source||state.selfId,params.id??preferred)
      }
      if(route==='security'&&['trusted','sessions','audit'].includes(params.intent))section=params.intent
      if(route==='host') {
        const d=params.id===undefined?computers().find(canConfigure):device(params.id)
        const mode=d?.host?(params.mode==='rotate'?'rotate':'config'):'setup'
        const os=d?.os==='Linux'?'Linux':'Windows'
        host={id:d?.id,mode,step:mode==='rotate'?2:1,os,path:mode==='config'?'':folder(os)}
      }
      refresh()
      root.scrollTop=0
      focus(page.querySelector('h1'))
      if(route==='devices'&&params.id)details(params.id)
      if(route==='security'&&params.intent==='quarantine')recoveryDialog()
    },
    hide() {clearLayers();route=''},
    back() {
      const d=layers().at(-1)
      if (d) {d.close();return true}
      if (dirty()) {leaveDraft(()=>api.back());return true}
      return false
    },
    leave(next,params) {return leaveDraft(()=>api.go(next,params))},
    sync(change) {
      if (change==='auth'||change==='quarantine')freshUntil=0
      if (writing || !route || !['platform','devices','network','accessKey','loginKey','quarantine','auth'].includes(change))return
      if (change==='platform' && route==='devices'&&layers().length===1) {
        const id=layers()[0].dataset.device
        if(id){clearLayers();details(id)}
      }
      refresh()
    }
  })

})()
