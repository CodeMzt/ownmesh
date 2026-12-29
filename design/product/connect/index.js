// SPDX-License-Identifier: GPL-3.0-or-later
// Local interaction study. No account fields, device permissions, or network I/O.
(() => {
  'use strict';
  let root, api, state, route = '', step = '', timer = 0, task = '', pending = false;
  let entry = '', full = false, quiet = false, range = 1, source = 0, point = -1, table = false;
  let chart, grip, previousFocus, savedTop = 0, pinned = -1;
  let enrolled = true, hostBundle = false;
  let egressAllowed = true, timedOut = false;
  const mobile = () => state.system === 'android' || state.system === 'harmony';
  const web = () => state.platform === 'web';
  const system = () => ({android:'Android', harmony:'HarmonyOS', linux:'Linux', windows:'Windows', web:'浏览器'})[state.system];
  const name = () => api.escape(state.self.name);
  const icon = key => key ? api.icon(key) : '';
  const btn = (id, text, glyph = '', kind = 'secondary', extra = '') =>
    `<button class="om-${kind}" data-cn="${id}" ${extra}>${icon(glyph)}${text}</button>`;
  const primary = (id, text, glyph) => btn(id, text, glyph, 'primary');
  const action = (id, text, glyph) => btn(id, '', glyph, 'action', `aria-label="${text}" title="${text}"`);
  const link = (id, text) => btn(id, text, '', 'link');
  const heading = (title, extra = '', back = true) => `<header class="om-titlebar cn-title">
      ${back ? action('back','返回','back') : ''}<h1 class="om-title" tabindex="-1">${title}</h1>${extra}</header>`;
  const line = (title, value, first = '') => `<div class="cn-line">${icon(first)}<span>${title}</span><strong>${value}</strong></div>`;
  const row = (id, title, first, detail = '') => `<button class="cn-row" data-cn="${id}">${icon(first)}
      <span>${title}</span>${detail ? `<small>${detail}</small>` : ''}${icon('next')}</button>`;
  const pane = (title, copy, actions, body = '', mark = '', context = '') => `<div class="cn-pair">
      <div class="cn-lead">${mark}<h2>${title}</h2><p>${copy}</p>${context}</div>
      <div class="cn-side">${body}<div class="cn-actions">${actions}</div></div></div>`;
  const cancel = () => btn('back','取消');
  const details = (label, body) => `<details class="cn-detail"><summary>${label}${icon('down')}</summary>${body}</details>`;
  const quarantine = () => pane('服务器正在恢复', '完成恢复确认前，设备配对、远控与文件访问均已暂停。',
    primary('recover', '查看恢复状态', 'shield'), '', sign('warn'));
  const segments = (group, label, options, selected) => `<div class="cn-segments" role="group" aria-label="${label}">
      ${options.map(([id, title]) => btn(group + ':' + id, title, '', 'link', `aria-pressed="${id === selected}"`)).join('')}</div>`;

  // The same two lines open, overlap and split to describe the active route.
  // Their length is layout-driven. Only a change in destination sets them in motion.
  function sign(mode) {
    const active = mode === 'ok' || mode === 'exit';
    return `<svg class="cn-sign cn-${mode}" aria-hidden="true" viewBox="0 0 320 62" preserveAspectRatio="none">
      <path class="cn-base" d="M0 31H320"/>
      ${[0, 1, 2, 3, 4, 5, 6].map(k => {
        const end = mode === 'exit' ? 5 + k * 8.4 : (active ? 25 + k * 2 : 8 + k * 7.8);
        return `<path class="cn-thread" style="--i:${k}" opacity="${(1 - k * .13).toFixed(2)}"
          d="M0 ${30 + k * .5} H46 C124 ${30 + k * .5} 116 ${8+k*7.6} 182 ${8+k*7.6} S242 ${end} 290 ${end} H320"/>`;
      }).join('')}
      </svg>`;
  }

  function onboarding() {
    const title = heading('加入网络');
    if (web()) return title + pane('在客户端打开入网包', '浏览器使用系统现有的网络。在设备中添加新成员后，用目标设备的 OwnMesh 客户端导入。',
      state.authenticated ? primary('devices', '打开设备') : primary('login', '登录管理台'), '', sign('idle'));
    if (state.quarantined) return title + quarantine();
    if (pending) return title + resume();
    const desktop = state.platform === 'desktop';
    if (desktop && enrolled) return title + pane('已有组网身份',
      '这台电脑已完成注册。请沿用原有身份，不能通过导入其他配置包更换网络。',
      primary('network','查看网络','network'),line('当前网络','近岸') + line('组网方式',state.systemMesh ? '系统组网' : '应用内组网'));
    const replacing = enrolled;
    const warning = replacing ? '确认后将替换本机现有网络，并退出当前账号。' : '默认只连接你的设备，保留当前上网方式。';
    const digits = hostBundle ? 'F05E 16E4 ED81 C72C 7393 1DF9 59D6 014B' : '8C17 7ED3 2B0A 94DF 7AF4 83C5 D728 A0E2';
    const expand = full || step === 'join';
    const tail = hostBundle ? ' C37D 167E 7AFC B157 BC0D 91E0 2D3C E5A1' : ' 6BC0 2D58 4C16 E5F2 37A9 C450 590E E47C';
    const fingerprint = (digits + (expand ? tail : '')).split(' ').map(block => `<span>${block}</span>`).join(' ');
    const stamp = `<section class="cn-stamp"><span>mesh.tide.example</span>
        <strong>${fingerprint}</strong>
        ${step === 'join' ? link('mismatch', '指纹不一致？') : btn('finger', full ? '收起' : '完整指纹', '', 'link', `aria-expanded="${full}"`)}</section>`;
    if (step === 'mismatch') return title + pane('已停止导入', '指纹不一致时请勿继续。请从管理台重新获取入网包。本机原有设置已保留。', primary('restart','重新选择'), '', sign('warn'));
    if (step === 'locator') return title + pane('核对邀请', '请与管理台对照目标地址和指纹，确认一致后再获取入网包。',
      primary('fetch', '一致，获取入网包') + btn('mismatch','不一致'), stamp, sign('idle'));
    if (step === 'join') return title + pane('加入「近岸」',
      '请对照管理台核对完整指纹。' + (desktop ? hostBundle ? '系统组网要求 Tailscale 尚未绑定账号。接受远控需另启主机程序。' : '应用内组网不改变系统网络，不能接受远控。' : warning),
      primary(replacing ? 'unlock' : 'join', replacing ? '更换网络' : '确认加入') + cancel(),
      stamp, '', details(desktop ? hostBundle ? '受管主机 · 系统组网' : '访问设备 · 应用内组网' : '设备信息',
        line('设备', name()) + line('设备 ID',hostBundle ? 'desk-02' : 'tide-07') + line('管理台','admin.tide.example') + line('来源',entry)));
    if (step === 'unlock') return title + pane('确认替换本机网络', '新的入网包已经核对。解锁并继续后，原有账号和访问权限将从这台设备移除。',
      primary('join', '模拟解锁并替换', 'lock') + cancel(), line('目标', '近岸'));
    if (desktop) return title + pane('选择入网包', '组网方式由签发的入网包决定。选择一个示例，查看核对和加入的过程。',
      link('paste','粘贴示例包'),row('file','应用内组网','files','访问设备') + row('host-file','系统组网','desktop','受管主机'),sign('idle'));
    return title + pane(replacing ? '重新导入' : '从邀请开始',
      replacing ? '核对并确认前，现有连接保持不变。' : '在另一台设备的管理台添加这台设备，然后导入邀请。',
      mobile() ? primary('scan', '扫描示例邀请', 'scan') + btn('file', '导入示例文件','files') + link('paste','粘贴示例包')
               : primary('file','导入示例文件','files') + btn('paste','粘贴示例包','copy') + link('scan','打开示例邀请链接'),
      '<p class="cn-hint">离线演示，仅使用内置样本。</p>', sign('idle'));
  }

  function resume() {
    return pane('已登记，等待配置', '本机身份已保留。继续时会取回最终配置，无需重新使用邀请。',
      primary('resume','继续连接','refresh') + link('network','网络详情'), '', sign('idle'));
  }

  function login() {
    const status = state.connected && !state.authenticated && (step === 'password' || !state.loginKey)
      ? '<div class="cn-state is-up" role="status">已连接<span>近岸</span></div>' : '';
    const title = heading('登录',status,state.authenticated || !!step);
    if (!web() && !enrolled && !pending) return title + pane('尚未加入网络','请使用管理员签发的邀请，先将这台设备加入网络。',
      primary('onboard','导入入网包','link'));
    if (!state.connected) return title + (pending ? resume() : pane(web() ? '管理台暂不可达' : '先连接你的网络',
      web() ? '请先确认系统组网可用。' : '配对和登录信息已保留。重新连接不会开启出口。',
      primary('connect', web() ? '重试连接' : '仅连接组网', 'network') + (web() ? '' : link('onboard','导入入网包')), '', sign('idle')));
    if (state.authenticated) return title + pane('已登录', `${name()} · 近岸`, primary('overview', '返回概览'), row('signout', '退出登录', 'logout'));
    if (step === 'password' || !state.loginKey) return title + pane('使用密码登录',
      state.loginKey ? '使用示例账号和一次性验证码。' : '这台设备没有可用的登录密钥。请先使用密码登录，再到设置重新配对。',
      primary('byPassword','使用演示凭据登录') + (state.loginKey ? btn('back','使用密钥') : ''),
      line('演示账号','近岸 · 管理员','user') + line('示例密码','••••••••','lock') + line('示例验证码','072 814','key'),
      sign('ok'));
    return title + pane('欢迎回来', `${name()} 已连接到「近岸」。`,
      primary('byKey','使用本机密钥登录','key') + link('password','改用密码'),
      '<p class="cn-hint">密钥验证在本机完成，本次使用离线样例。</p>', sign('ok'));
  }

  function network() {
    const { connected, egress, quarantined, systemMesh } = state;
    const title = heading('网络', action('report', '连接报告', 'info'));
    const desktop = state.platform === 'desktop';
    const scope = web() || desktop && systemMesh ? '使用系统组网' : desktop ? '应用内组网' : '仅组网';
    if (step === 'report') return title + report();
    if (quarantined) return title + quarantine();
    if (!web() && !enrolled && !pending) return title + pane('尚未加入网络','请先导入入网包，再使用这台设备连接。',primary('onboard','导入入网包','link'));
    if (step === 'disconnect') return title + pane('断开组网？', '这台设备将暂时无法访问远程电脑。配对信息保留，之后可重新连接。',
      primary('stop','断开组网') + cancel(), '', sign('idle'));
    if (step === 'egress') return title + pane('启用出口？', '除了设备间连接，其他上网流量和 DNS 也会按出口规则分流。关闭后恢复本地网络。',
      primary('enable','确认启用','globe') + cancel(), line('出口','近岸') + line('作用范围','本机'), sign('exit'));
    if (step === 'desk') return title + pane(systemMesh ? '返回应用内组网的电脑' : '演练系统组网',
      '已注册的电脑不能原位切换组网方式。演示将进入另一台已配置的电脑，原来的身份和设置仍保留。',
      primary('environment', '切换演示环境') + cancel(), line('另一台电脑', systemMesh ? '应用内组网' : '已系统组网','desktop'));
    const status = timedOut ? '连接未完成' : !connected ? (pending ? '等待配置' : '未连接') : egress ? '已启用出口' : scope;
    const desc = timedOut ? '管理服务未响应。配置和配对已保留。'
      : !connected ? (pending ? '本机已登记。取回最终配置即可继续，无需重新导入。' : web() ? '请确认系统组网可用，然后重试。' : '使用已保存的配置重新连接。')
      : web() ? '浏览器通过当前系统网络访问管理台。'
      : desktop ? systemMesh ? '系统组网已就绪，可将这台电脑设为被控端。' : '仅在 OwnMesh 内访问设备，其他应用不受影响。'
      : !egressAllowed ? '仍可访问设备。出口需管理员授权。'
      : egress ? '本机流量和 DNS 按出口规则分流。' : '设备间已连通，上网仍走本地网络。';
    const operation = !connected
      ? primary(pending ? 'resume' : 'connect', pending ? '继续连接' : web() ? '重试连接' : desktop ? '重新连接' : '仅连接组网', 'network')
      : web() || desktop && systemMesh ? btn('check', '重新检查','refresh') : btn('disconnect','断开组网');
    const exit = !mobile() || !connected || !state.authenticated ? ''
      : !egressAllowed ? line('出口','未获授权','shield')
      : row(egress ? 'disable' : 'egress', egress ? '关闭出口' : '启用出口','globe', egress ? '恢复本地网络' : '按规则分流');
    const trial = !mobile() || pending || egress ? ''
      : !connected ? row('trial-timeout','演练管理服务未响应','clock','仅组网')
      : state.authenticated ? row('trial-policy',egressAllowed ? '演练出口未获授权' : '演练恢复出口授权','shield') : '';
    const environment = desktop ? details('组网方式', `<p>${systemMesh ? '已接入系统组网。' : '应用内组网只能主动访问其他电脑。用作被控端需要独立的系统组网环境。'}</p>
      ${link('desk',systemMesh ? '返回应用内组网的电脑' : '演练另一台已系统组网的电脑')}`) : '';
    const more = web() ? details('系统网络', '<p>请在操作系统或 OwnMesh 客户端更改组网设置。</p>') :
      details('连接详情', line('组网地址', connected ? '100.90.6.12' : '未分配') +
        line('上网与 DNS', connected && egress ? '出口规则' : '本地网络') +
        (mobile() ? `<p>${system()} 可能暂停长时间没有流量的后台连接。若中断，请手动重连。</p>` : '') +
        (mobile() ? row('onboard', '重新导入入网包','link') : '') + trial);
    return title + `<div class="cn-pair cn-network">
      <div class="cn-lead">
        <div class="cn-state${connected ? ' is-up' : ''}">${connected ? '已连接' : pending ? '配置待取回' : '已断开'}<span>${system()}</span></div>
        <h2>${status}</h2>${sign(timedOut ? 'warn' : connected ? egress ? 'exit' : 'ok' : 'idle')}
        <p role="status">${desc}</p>
        <div class="cn-actions">${operation}${!connected && !web() && !pending && !timedOut ? link('onboard', '导入入网包') : ''}
        ${connected && !state.authenticated ? primary('login','登录') : ''}</div>
      </div>
      <div class="cn-side">${line('网络','近岸','network')}
        ${mobile() ? line('上网', connected && egress ? '近岸出口' : '本地网络', 'globe') : ''}
        ${exit}${more}${environment}
        ${connected && state.authenticated ? row('traffic','流量记录','traffic') : ''}
      </div></div>`;
  }

  function pairing() {
    if (state.quarantined) return quarantine();
    if (!state.authenticated || !state.connected) return pane('需要先登录', '请连接到已信任的网络，用管理账号登录后再配对。',
      primary(state.connected ? 'login' : 'network',state.connected ? '前往登录' : '查看网络'));
    const needAccess = !web() && !state.accessKey, needLogin = !state.loginKey;
    if (!needLogin && !needAccess) return pane('本机已配对', '可在安全中检查密钥或移除不再使用的设备。', primary('trusted','查看可信设备'), '', sign('ok'));
    const partial = !web() && needAccess !== needLogin;
    const keys = line('登录密钥', needLogin ? '待配对' : '仍有效') +
      (web() ? '' : line('远控与文件密钥', needAccess ? '待配对' : '仍有效'));
    if (step === 'pair-confirm') return pane('验证管理员身份',
      '确认后为本机登记待配对的密钥，电脑授权不变。仅使用演示凭据。',
      primary('approve', '模拟验证并配对','check') + btn('pair','取消请求'),
      line('请求设备',name() + ' · ' + system()) + keys + line('验证方式','演示密码与验证码','lock'));
    return pane(partial ? '重新配对本机' : '配对本机', web() ? '本机以后可用密钥登录管理台。' :
      partial ? '重新登录无法补回已撤销的密钥。请核对本机状态，再确认配对。' : '配对后可用密钥登录，并访问获授权的电脑。两把密钥的用途不同。',
      primary('pair-confirm', '继续配对','key') + cancel(),keys);
  }

  function report() {
    const values = [
      ['客户端',system()],['网络',!state.connected ? '未连接' : state.egress ? '已启用出口' : '已连接'],
      ['管理服务',state.quarantined ? '恢复隔离中' : timedOut ? '未响应' : !state.connected ? '未检测' : '可达'],
      ['本机密钥', state.loginKey ? '可用' : '未配对'],
      ['上网与 DNS',state.connected && state.egress ? '出口规则' : '本地网络'],
    ];
    return pane('连接报告', '仅包含本次离线演示的状态。未收集账号、地址和凭据。', link('back','返回'),
      `<pre class="cn-report" tabindex="0">${values.map(([k,v]) => k+'    '+v).join('\n')}</pre>` + btn('select-report','选中报告文字','copy'));
  }

  function settings() {
    const title = heading('设置');
    if (step === 'pair' || step === 'pair-confirm') return title + pairing();
    if (step === 'report') return title + report();
    const prefer = (title, controls) => `<div class="cn-pref"><span>${title}</span>${controls}</div>`;
    const label = state.self.name === '本机' ? system() : name() + ' · ' + system();
    return title + `<div class="cn-pair cn-prefs"><section><h2>${label}</h2>
      ${row('network','网络','network', !state.connected ? '未连接' : state.egress ? '已启用出口' : mobile() ? '仅组网' : '已连接')}
      ${state.quarantined ? row('recover','服务器恢复中','alert','查看状态') : state.authenticated ?
        !state.loginKey || !state.accessKey && !web() ? row('pair','重新配对本机','key') : row('trusted','可信设备','key','已配对')
        : row('login','登录','user')}
      ${mobile() || !web() && !enrolled ? row('onboard','导入入网包','link') : ''}
      ${row('report','连接报告','info','仅本地')}
      ${state.authenticated ? row('signout','退出登录','logout') : ''}
      </section><section><h2>外观</h2>
      ${prefer('主题', segments('theme','主题',[['lines','行间'],['field','焦域']],state.theme))}
      ${prefer('文字', segments('text','文字大小',[['normal','标准'],['large','较大']],state.text))}
      ${prefer('动态效果', segments('motion','动态效果',[['auto','跟随系统'],['reduce','减少']],state.motion))}
      </section></div>`;
  }

  // A fixed offline recording. Samples represent bytes in each interval;
  // all sources and per-device usage are derived from the same values.
  const ranges = [['5 分钟', 30, 10], ['24 小时', 48, 1800], ['7 天', 42, 14400], ['30 天', 60, 43200]];
  const sources = ['全部来源','HY2','SOCKS5'];
  const pad = n => String(n).padStart(2, '0');
  const volume = n => n >= 1024 ? (n / 1024).toFixed(2) + ' GB' : n.toFixed(n > 99 ? 0 : 1) + ' MB';
  function recording() {
    const [,count,sec] = ranges[range];
    const end = Date.UTC(2026, 11, 26, 9);
    const points = Array.from({length:count}, (_,i) => {
      const d = new Date(end - sec * 1000 * (count - 1 - i));
      const clock = `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}` + (!range ? ':' + pad(d.getUTCSeconds()) : '');
      const day = `${pad(d.getUTCMonth()+1)}/${pad(d.getUTCDate())}`;
      const missing = state.trafficMissing && (range === 0 || i >= count-4)
        || (range > 1 && i > count*.37 && i < count*.45);
      const t = (i / count) * 8 + range*.27;
      const pulse = (at,w) => Math.exp(-((t-at)**2)/w);
      const a = (.19 + pulse(1.6,.12)*.7 + pulse(3.1,.37)*.58 + pulse(5.8,.19) + pulse(7.9,.29)*.45) * (1+.19*Math.cos(17*t));
      const b = (.11 + pulse(1,.4)*.26 + pulse(3.7,.4)*.33 + pulse(6.8,.15)*.51) * (1+.2*Math.sin(22*t));
      const down = sec * .48 * (source === 2 ? 0 : a) + sec * .42 * (source === 1 ? 0 : b);
      const up = sec * .21 * (source === 2 ? 0 : b) + sec * .09 * (source === 1 ? 0 : a);
      return {missing, day, clock, label:range ? day+' '+clock : clock, down, up};
    });
    const available = points.filter(p => !p.missing);
    const down = available.reduce((s,v) => s + v.down, 0), up = available.reduce((s,v) => s + v.up, 0);
    return {points, available, down, up, count, max:Math.max(1,...available.map(p => Math.max(p.down,p.up)))};
  }

  function chartView() {
    const {points, count, max} = chart;
    const linePath = key => {
      let path = '', fill = '', start = '';
      points.forEach((p,i) => {
        if (p.missing) return;
        const x = (1000*i/(count-1)).toFixed(2);
        const y = (196 - 180*p[key]/max).toFixed(2);
        if (!i || points[i-1].missing) { start = x; path += 'M'; fill += 'M'; }
        else { path += 'L'; fill += 'L'; }
        path += x+' '+y; fill += x+' '+y;
        if (!points[i+1] || points[i+1].missing) fill += 'V200H'+start+'Z';
      });
      return `<path class="cn-area" fill="url(#cn-${key})" d="${fill}"/><path class="cn-stroke cn-${key}" d="${path}"/>`;
    };
    const xlabels = [0,.25,.5,.75,1].map(n => points[Math.round((count-1)*n)]).map(p => `<span>${range > 1 ? p.day : p.clock}</span>`).join('');
    const gaps = points.map((p,i) => p.missing ?
      `<i class="cn-gap" style="left:${Math.max(0,100*(i-.5)/(count-1))}%;right:${Math.max(0,100*(count-i-1.5)/(count-1))}%"></i>` : '').join('');
    return `<div class="cn-track" role="slider" tabindex="0" aria-label="查看采样" aria-valuemin="1" aria-valuemax="${count}">
      <div class="cn-sample"><div><time></time><span></span><span></span></div></div>
      <div class="cn-plot">
        ${gaps}
        <svg aria-hidden="true" viewBox="0 0 1000 200" preserveAspectRatio="none">
          <defs>${['down','up'].map(k => `<linearGradient id="cn-${k}" x1="0" x2="0" y1="0" y2="1">
            <stop stop-color="var(--cn-${k})" stop-opacity=".26"/><stop offset="1" stop-color="var(--cn-${k})" stop-opacity=".015"/>
          </linearGradient>`).join('')}</defs>
          ${linePath('down')}${linePath('up')}
        </svg>
        <div class="cn-probe"><i></i><i></i></div>
      </div><div class="cn-axis">${xlabels}</div>
    </div>`;
  }

  function inspect(at) {
    const track = root.querySelector('.cn-track');
    if (!track || !chart) return;
    point = Math.max(0, Math.min(at, chart.count - 1));
    const p = chart.points[point];
    const values = [p.label, p.missing ? '缺少采样' : '↓ '+volume(p.down), p.missing ? '' : '↑ '+volume(p.up)];
    Array.from(track.querySelector('.cn-sample div').children).forEach((el,i) => { el.textContent = values[i]; });
    track.setAttribute('aria-valuenow',point+1);
    track.setAttribute('aria-valuetext',values.join('，').replace('↓','下载').replace('↑','上传'));
    track.classList.toggle('is-blank',p.missing);
    track.style.setProperty('--pos',(100*point/(chart.count-1))+'%');
    track.style.setProperty('--dn',(98-90*p.down/chart.max)+'%');
    track.style.setProperty('--up',(98-90*p.up/chart.max)+'%');
  }

  function traffic() {
    const title = heading('流量', action('network','查看网络','network'),false);
    if (!state.authenticated) return title + pane('需要登录', '登录后可查看出口用量与各台设备的记录。', primary('login','前往登录'));
    const {points, available, down, up, count} = chart = recording();
    const shares = {study:4/7,work:2/7,laptop:1/7};
    const records = state.devices.filter(d => d.status !== 'revoked' && shares[d.id]);
    const missing = available.length < count;
    const usage = records.length ? records.map(d => {
      const share = shares[d.id];
      return `<button class="cn-use" data-cn="device:${api.escape(d.id)}">
        <span>${api.escape(d.name)}</span><strong>${volume((down+up)*share)}</strong>${icon('next')}
        <i style="--share:${share*100}%"></i></button>`;
    }).join('') : '<p class="cn-hint">没有可显示的设备记录。</p>';
    if (point < 0) point = count - 1;
    if (!available.length) table = false;
    const tableHtml = table ? `<div class="cn-records"><table class="cn-table">
      <thead><tr><th>时间</th><th>下载</th><th>上传</th></tr></thead>
      <tbody>${points.map((p,i) => `<tr data-cn="sample:${i}" aria-current="${point===i}">
        <td><button tabindex="${point===i ? 0 : -1}" aria-label="在图表中查看 ${p.label}">${p.label}</button></td>
        ${p.missing ? '<td colspan="2">缺少采样</td>' : `<td>${volume(p.down)}</td><td>${volume(p.up)}</td>`}
      </tr>`).join('')}</tbody></table></div>` : '';
    return title + `<div class="cn-tools">
      ${segments('range','时间范围',ranges.map((r,i)=>[i,r[0]]),range)}
      <label>${icon('link')}<select aria-label="流量来源">${sources.map((v,i)=>`<option value="${i}"${i===source?' selected':''}>${v}</option>`).join('')}</select>${icon('down')}</label>
    </div>${!state.connected ? '<p class="cn-alert">连接中断，保留上次读取的记录。</p>' : ''}
    ${!available.length ? pane('暂无采样','当前范围没有收到数据。可以切换到更长的时间范围。',primary('range:1','查看 24 小时'),'',
      sign('idle')) : `<div class="cn-chart-content">
      <div>
        <div class="cn-totals">
          <div><small>${missing ? '已观测用量' : '出口总用量'}</small><strong>${volume(down+up).replace(' ',' <em>')}</em></strong></div>
          <div><small>${icon('download')}下载</small>${volume(down)}</div><div><small>${icon('upload')}上传</small>${volume(up)}</div>
        </div>
        <div class="cn-figure${table ? ' is-table' : ''}">${chartView()}${tableHtml}</div>
        <div class="cn-cover"><span>${missing ? `已采 ${available.length} / ${count} · 缺报未计入` : '统计所有设备的出口用量'}</span>
          ${btn('table',table ? '返回图表' : '数据表格','', 'link', `aria-pressed="${table}"`)}</div>
      </div>
      <section class="cn-breakdown"><h2>各设备用量</h2>${usage}
      <p class="cn-hint">${state.egress ? '本机正在使用出口。' : '本机未开启出口。'}设备间直连流量不计入。</p></section></div>`}`;
  }

  const pages = { onboarding, login, network, traffic, settings };
  const captions = {onboarding:'加入网络',login:'登录',network:'网络',traffic:'流量',settings:'设置'};
  function paint(transition = '', focus = '') {
    grip = null;
    const top = root.scrollTop;
    const restore = focus || document.activeElement?.dataset.cn;
    const content = step === 'signout' ? heading(captions[route]) + pane('退出本机登录？',
      web() ? '本次登录将结束。设备配对会保留。' : '组网连接将断开。设备配对会保留。',
      primary('logout','确认退出','logout') + cancel(), line('设备',name())) : pages[route]();
    root.innerHTML = `<div class="om-page cn-page cn-${route}" data-turn="${transition}">${content}</div>`;
    root.scrollTop = transition === 'enter' ? 0 : transition === 'return' ? savedTop : top;
    if (route === 'traffic' && chart) {
      inspect(point);
      const records = root.querySelector('.cn-records');
      if (records) {
        const row = records.querySelector('[aria-current=true]');
        const head = records.querySelector('thead');
        const extra = Math.max(0, records.clientHeight - head.offsetHeight - row.offsetHeight);
        records.scrollTop = row.offsetTop - head.offsetHeight - row.offsetHeight * Math.floor(extra / (2 * row.offsetHeight));
        if (transition === 'table') row.querySelector('button').focus({preventScroll:true});
      }
      if (transition === 'plot') root.querySelector('.cn-track')?.focus({preventScroll:true});
      if (transition === 'table' || transition === 'plot') return;
    }
    const target = restore ? [...root.querySelectorAll('[data-cn]')].find(el => el.dataset.cn === restore) : null;
    const el = target || (transition && root.querySelector('h1'));
    if (el) el.focus({preventScroll:true});
  }
  function goStep(next) {
    if (!step) {
      savedTop = root.scrollTop;
      previousFocus = document.activeElement?.dataset.cn;
    }
    step = next;
    full = false;
    paint(next ? 'enter' : 'return', next ? '' : previousFocus);
  }
  function signal(kind) {
    quiet = true;
    try { api.changed(kind); } finally { quiet = false; }
  }
  function stop() {
    clearTimeout(timer);
    timer = 0;
    task = '';
  }
  function back() {
    if (route === 'traffic' && table) { act('table'); return true; }
    if (task) {
      stop();
      paint('return');
      return true;
    }
    if (step) {
      goStep(({unlock:'join', 'pair-confirm':'pair'})[step] || '');
      return true;
    }
    return false;
  }

  // A single, abortable sequence. No success state escapes until its last beat.
  function run(id, phases, complete) {
    stop();
    task = id;
    const note = pending ? '本机已登记，可随时取消并继续。' :
      id === 'enable' || id === 'disable' ? '切换完成前，保持当前上网方式。' :
      id === 'connect' && !web() ? '管理服务就绪前，连接尚未完成。' : '';
    const titles = {enable:'正在启用出口', disable:'正在恢复本地上网', approve:'正在配对'};
    const title = phases.length === 1 ? phases[0] : titles[id] || '正在连接';
    root.innerHTML = `<div class="om-page cn-page" data-turn="enter">${heading(captions[route])}
      <div class="cn-pair cn-pending"><div class="cn-lead">
        <h2>${title}</h2>${sign('pending')}${note ? `<p>${note}</p>` : ''}</div>
        <div class="cn-side"><ol ${phases.length===1?'hidden':''} aria-live="polite">${phases.map(phase => `<li>${icon('check')}${phase}</li>`).join('')}</ol>
        <div class="cn-actions">${cancel()}</div></div></div></div>`;
    root.scrollTop = 0;
    root.querySelector('.cn-actions button').focus({preventScroll:true});
    function next(i) {
      if (i === phases.length) { stop(); complete(); return; }
      root.querySelectorAll('li').forEach((el,j) => {
        el.className = i===j ? 'is-now' : i>j ? 'is-done' : '';
        el.setAttribute('aria-current',i===j ? 'step' : 'false');
      });
      root.querySelector('.cn-sign').style.setProperty('--advance',(i+1)/(phases.length+.38));
      timer = setTimeout(() => next(i+1), phases.length === 1 ? 650 : 830);
    }
    next(0);
  }
  function connect(id) {
    const applying = id === 'enable' || id === 'disable';
    const timeout = id === 'trial-timeout';
    if (timeout && (!mobile() || pending || state.connected)) return;
    if (id === 'enable' && (!egressAllowed || !state.connected || !state.authenticated || !mobile())) return;
    timedOut = false;
    if (id === 'join') {
      egressAllowed = true;
      pending = true;
      state.systemMesh = hostBundle;
      state.authenticated = false;
      state.connected = state.egress = state.loginKey = state.accessKey = false;
      step = '';
      signal('network');
    }
    const phases = applying ? ['切换路由','确认网络'] : web() ? ['检查管理台'] :
      pending ? [...(id === 'join' ? ['建立初始连接'] : []),'取回最终配置','应用配置','确认管理服务']
              : ['获取组网配置','启动组网','确认管理服务'];
    run(timeout ? 'connect' : id,phases,() => {
      if (timeout) { timedOut = true; paint('enter'); return; }
      if (pending) enrolled = true;
      pending = false;
      state.connected = true;
      state.egress = id === 'enable' && mobile();
      step = '';
      signal('network');
      if (route === 'onboarding') { api.go('login'); return; }
      paint('return');
      if (route !== 'login') api.notify(state.egress ? '已启用出口' : id === 'disable' ? '已恢复本地上网和 DNS' : '已连接');
    });
  }
  function act(value) {
    const [id, arg] = value.split(':');
    if (id === 'back') { if (!back()) api.back(); return; }
    if (task) return;
    switch (id) {
      case 'theme': api.setTheme(arg); break;
      case 'text': api.setText(arg); break;
      case 'motion': api.setMotion(arg); break;
      case 'overview': case 'devices': case 'traffic': case 'login': case 'network': api.go(id); break;
      case 'device': api.go('devices', {id:arg}); break;
      case 'trusted': api.go('security',{intent:'trusted'}); break;
      case 'recover': api.go('security',{intent:'quarantine'}); break;
      case 'onboard': api.go('onboarding'); break;
      case 'scan': case 'paste': case 'file': case 'host-file':
        hostBundle = id === 'host-file';
        entry = id === 'file' || hostBundle ? '本地文件' : id === 'paste' ? '粘贴内容' : mobile() ? '扫码邀请' : '邀请链接';
        goStep(id === 'scan' ? 'locator' : 'join');
        break;
      case 'finger': full = !full; paint(); break;
      case 'restart': goStep(''); break;
      case 'fetch': run(id, ['核验入网包'], () => goStep('join')); break;
      case 'trial-policy':
        run(id,['刷新组网配置'],() => {
          egressAllowed = !egressAllowed;
          paint('enter');
          if (egressAllowed) api.notify('出口授权已恢复，仍需手动启用');
        });
        break;
      case 'connect': case 'resume': case 'join': case 'enable': case 'disable': case 'trial-timeout': connect(id); break;
      case 'stop':
        state.egress = state.connected = false;
        signal('network');
        goStep('');
        break;
      case 'environment':
        state.systemMesh = !state.systemMesh;
        state.connected = true;
        state.egress = false;
        signal('network');
        goStep('');
        break;
      case 'check': run(id,['检查管理服务'],() => { paint('return'); api.notify('管理服务可达'); }); break;
      case 'byKey': case 'byPassword':
        run(id, [id === 'byKey' ? '验证本机密钥' : '验证演示凭据'], () => {
          state.authenticated = true;
          state.authMethod = id === 'byKey' ? 'key' : 'password';
          signal('auth');
          api.go('overview');
        });
        break;
      case 'logout': state.authenticated = false; signal('auth'); break;
      case 'approve':
        run(id,['确认管理员身份','登记本机密钥'], () => {
          state.loginKey = true;
          if (!web()) state.accessKey = true;
          signal('loginKey');
          signal('accessKey');
          goStep('');
          api.notify(web() ? '可使用本机密钥登录' : '登录和远控密钥均可用');
        });
        break;
      case 'select-report': {
        const selection = window.getSelection(), range = document.createRange();
        range.selectNodeContents(root.querySelector('.cn-report'));
        selection.removeAllRanges();
        selection.addRange(range);
        break;
      }
      case 'range':
        if (range !== Number(arg)) { range = Number(arg); pinned = point = -1; paint('range',value); }
        break;
      case 'sample': point = pinned = Number(arg); table = false; paint('plot'); break;
      case 'table': table = !table; paint(table ? 'table' : 'plot'); break;
      default: goStep(id);
    }
  }

  function seek(event, el) {
    const rect = grip?.rect || el.querySelector('.cn-plot').getBoundingClientRect();
    const t = Math.max(0,Math.min(1,(event.clientX - rect.left) / rect.width));
    el.style.setProperty('--focus', t * 100 + '%');
    const at = Math.round(t * (chart.count-1));
    if (at !== point) inspect(at);
  }
  function mount(el, shared) {
    root = el;
    api = shared;
    state = api.state;
    root.addEventListener('click', e => {
      const b = e.target.closest('[data-cn]');
      if (b && !b.disabled) act(b.dataset.cn);
    });
    root.addEventListener('change',e => {
      if (e.target.matches('.cn-tools select')) {
        source = Number(e.target.value);
        paint('range');
        root.querySelector('select').focus({preventScroll:true});
      }
    });
    root.addEventListener('pointerdown',e => {
      const track = e.target.closest('.cn-track');
      if (!track || !e.isPrimary || e.button !== 0) return;
      grip = {id:e.pointerId, at:point, track, rect:track.querySelector('.cn-plot').getBoundingClientRect()};
      track.setPointerCapture(e.pointerId);
      track.classList.add('is-seeking');
      seek(e,track);
    });
    root.addEventListener('pointermove',e => {
      if (grip?.id === e.pointerId) seek(e,grip.track);
      else if (!grip && !e.buttons && e.pointerType === 'mouse' && e.target.closest('.cn-plot')) seek(e,e.target.closest('.cn-track'));
    });
    root.addEventListener('pointerout',e => {
      const track = e.target.closest('.cn-track');
      if (!grip && pinned >= 0 && e.pointerType === 'mouse' && track && !track.contains(e.relatedTarget)) inspect(pinned);
    });
    function release(e) {
      if (grip?.id !== e.pointerId) return;
      const {track,at} = grip;
      grip = null;
      track.classList.remove('is-seeking');
      if (e.type !== 'pointerup') { inspect(at); return; }
      pinned = point;
      if (!api.reduced()) track.querySelector('.cn-sample div').animate(
        [{opacity:.6,transform:'translateY(2px)'},{opacity:1,transform:'none'}],{duration:210,easing:'ease-out'});
    }
    for (const type of ['pointerup','pointercancel','lostpointercapture']) root.addEventListener(type,release);
    root.addEventListener('keydown',e => {
      const row = e.target.closest('.cn-table tbody tr');
      if (row) {
        const next = {ArrowUp:row.previousElementSibling, ArrowDown:row.nextElementSibling,
          Home:row.parentNode.firstElementChild, End:row.parentNode.lastElementChild}[e.key];
        if (next) { e.preventDefault(); next.querySelector('button').focus(); }
        return;
      }
      if (!e.target.matches('.cn-track')) return;
      const next = {ArrowLeft:point-1,ArrowRight:point+1,Home:0,End:chart.count-1}[e.key];
      if (next !== undefined) { e.preventDefault(); inspect(next); pinned = point; }
    });
  }
  OM.register('connect',{
    mount, back,
    show(next,params = {}) {
      stop();
      grip = null;
      route = next;
      previousFocus = '';
      savedTop = 0;
      step = next === 'settings' && params.intent === 'pair' ? 'pair' : '';
      if (next === 'onboarding' && params.fresh && !web()) {
        timedOut = false;
        egressAllowed = true;
        enrolled = hostBundle = pending = state.loginKey = state.accessKey = state.systemMesh = false;
      }
      paint('enter');
    },
    hide() { stop(); route = ''; grip = null; table = false; },
    sync(key) {
      if (key === 'platform' && !mobile() || state.connected) timedOut = false;
      if (!route || quiet) return;
      if (['theme','text','motion'].includes(key)) {
        root.querySelectorAll('[data-cn^="'+key+':"]').forEach(el =>
          el.setAttribute('aria-pressed',String(el.dataset.cn === key+':'+state[key])));
        return;
      }
      if (['platform','auth','network','loginKey','accessKey','quarantine'].includes(key)) {
        if (task) stop();
        if (key === 'platform' && ['desk','egress','join','locator','unlock','disconnect'].includes(step)) step = '';
        if (key === 'network' && !state.connected && ['egress','disconnect'].includes(step)) step = '';
        paint();
      } else if (route === 'traffic' && ['devices','traffic'].includes(key)) paint();
    }
  });
})();
