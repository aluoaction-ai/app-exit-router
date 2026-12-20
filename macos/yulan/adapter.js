// Installed in the local WKWebView before the shared page starts polling.
function installMacAdapter() {
  const el = id => document.getElementById(id);
  const set = (id, text) => el(id).textContent = text;
  request = async (url, options={}) => {
    const data = await window.webkit.messageHandlers.router.postMessage({
      url, body: options.body ? JSON.parse(options.body) : {}
    });
    return {ok: data.ok !== false, json: async () => data};
  };
  async function action(url) {
    const data = await (await request('/api/'+url)).json();
    if (!data.ok) showToast(data.error);
    lastSig = {};
    document.activeElement?.blur();
    await refresh();
  }
  let intent=null,requestFailure='';
  const toggle=el('btnToggle');
  const monitorText='Clash 后台 TUN · 稳定器仅监控';
  const recoveryText='原网络尚未恢复，请点击「恢复原网络」';
  function renderToggle(d){
    const error=d.recovery?(d.start_error||recoveryText):requestFailure||d.start_error;
    const progress=intent==='off'||(d.recovery&&d.busy)?'正在恢复网络…':d.busy?'正在接管…':intent||d.starting?'正在启动…':'';
    toggle.disabled=!!progress;
    closeTun.hidden=!d.clash_tun||!!d.recovery||!!d.active;
    closeTun.disabled=!!progress||!!d.scanning;
    closeTun.textContent=progress||'关闭 TUN 并接管';
    tunLabel.textContent=d.recovery?'待恢复':d.clash_tun?'Clash TUN 已开启':
      d.owned&&!d.starting?'TUN 已关闭':d.tun_known?'Clash TUN 已关闭':'';

    toggle.setAttribute('aria-busy',String(!!progress));
    toggle.className=d.active?'btn btn-warn':'btn btn-success';
    toggle.title=d.active?'关闭代理并恢复原网络':'使用已保存的固定节点。接管时将自动断开已识别的 VPN。';
    toggle.textContent=progress||(d.recovery?'恢复原网络':d.active?'关闭代理':'接管代理');
    if(d.recovery)toggle.title=recoveryText;
    set('statusText',progress||(d.recovery?'入口已阻断':d.clash_tun&&!d.owned?monitorText:error||d.external_alert||d.reason));
    el('statusDot').className='status-dot'+(progress?' paused':error||d.external_alert?' err':d.active&&!d.paused||d.guarded?'':' paused');
    if(error||d.external_alert){
      el('healthAlert').className='health-alert warn show';
      set('healthAlertText',d.recovery?error:[error,d.external_alert].filter(Boolean).join(' · '));
    }
  }
  toggleProxy=async(mode='system')=>{
    const d=latestStatus;
    if(!d||intent||d.busy||d.starting)return;
    const enable=!d.active&&!d.recovery;
    intent=enable?'on':'off';requestFailure='';renderToggle(d);
    try{
      const result=await (await request('/api/toggle',{body:JSON.stringify({enable:enable?'1':'0',mode})})).json();
      if(!result.ok)requestFailure=result.error||'操作失败';
    }catch{requestFailure='无法连接本地守护服务';}
    finally{try{await refresh();}finally{intent=null;renderToggle(latestStatus||d);}}
  };
  probeNow = () => action('probe');

  buildTargetOptionsHtml = value => (latestStatus?.route_lines || []).map(
    line => `<option value="${esc(line.id)}" ${line.id===value?'selected':''}>${esc(line.name)}</option>`
  ).join('');
  const style=document.createElement('style');
  style.textContent=`
    @media (min-width:950px) { .routes-grid {grid-template-columns:repeat(3,minmax(0,1fr))} }
    @media (min-width:621px) and (max-width:949px) { .routes-grid {grid-template-columns:repeat(2,minmax(0,1fr))} }
    .route-card button, #healthAlert button {display:none!important}
    .rc-name {white-space:normal; overflow:visible; line-height:1.3}
    .rc-apps { white-space:nowrap; text-overflow:ellipsis; overflow:hidden }
    .rc-controls .card-node-sel {width:100%}
    .route-card .inline-field-label {color:var(--text-2);font-size:12px}
    .route-card .mac-select {width:100%;min-width:0}
    .route-card .mac-select:enabled {cursor:pointer}
    .route-card .mac-select:focus {outline:2px solid var(--blue)}
    .mac-mark {color:var(--blue);font-weight:600}
    .mac-report {font-size:12px;color:var(--text-2);overflow-wrap:anywhere;white-space:pre-line}
    .mac-report:empty,.mac-tun-bar [hidden]{display:none!important}
    .mac-tun-bar,.mac-actions {display:flex;align-items:center;gap:8px;flex-wrap:wrap}
    .mac-tun-bar {font-size:12px;color:var(--text-2)}
    .mac-actions[hidden] {display:none!important}
    .route-card {container-type:inline-size}
    .mac-node-tools {
      display:flex;flex:none;align-items:stretch;height:32px;overflow:hidden;
      background:var(--surface);border:1px solid var(--border-strong);
      border-radius:8.5px;box-shadow:var(--shadow-btn)
    }
    .mac-node-tools .btn {
      display:inline-flex!important;height:100%;padding:0 8px;gap:4px;
      font-size:12px;border:0;border-radius:0;box-shadow:none;background:transparent;
      color:var(--text);transition:background-color .14s ease
    }
    .mac-node-tools .btn+.btn {border-left:1px solid var(--border)}
    .mac-node-tools .btn:enabled:hover {color:var(--blue-text);background:var(--blue-tint)}
    .mac-node-tools .btn:enabled:active {background:var(--blue-tint-hover);transform:none}
    .mac-node-tools .btn:focus-visible {outline:2px solid var(--blue);outline-offset:-2px}
    @container (max-width:330px) {
      .rc-top {min-height:58px}
      .rc-top-right {flex-direction:column;align-items:stretch;gap:4px}
      .rc-top-right .latency-pill {justify-content:center}
      .mac-node-tools .btn {padding:0 6px}
      .mac-node-tools .btn svg {display:none}
    }
    .mac-actions button:not([hidden]) {display:inline-flex!important}
    .mac-actions .mac-reset {margin-left:auto;color:var(--text-2)}
    .inline-field-label .mac-reset:not([hidden]) {
      display:inline-flex!important;margin-left:auto;height:18px;padding:0 1px;
      background:transparent;border:0;box-shadow:none;color:var(--text-2);font-weight:500
    }
    .route-card .mac-reset:enabled:hover {color:var(--blue)}
    .route-card .country-row .flag svg {display:block}
    .route-card .country-row .flag:empty {display:none}
  `;
  document.head.append(style);
  renderHealthAlert=d=>{
    el('healthAlert').className=d.valid?'health-alert':'health-alert warn show';
    set('healthAlertText','独立预设节点缺失或身份变化，请重新核对绑定。现网未切换。');
  };
  el('updateModal').querySelector('h2 span').textContent='GitHub 更新 · macOS arm64';
  el('shareRepoBox').style.display='none';
  openUpdateModal=async()=>{
    el('updateModal').classList.add('open');
    set('updateBody','正在通过固定通道核对 Mac 正式版…');
    const data=await (await request('/api/update/check')).json();
    if(!data.ok){set('updateBody',data.error);return;}
    const box=el('updateBody');
    box.style.whiteSpace='pre-line';
    set('updateBody','已安装　v'+latestStatus.version+'\nGitHub　macOS arm64 v'+data.tag+'\n\n'+(data.available?
      '有可用更新。自动核对 SHA-256、独立发布签名及应用标识。':
      data.signed?'当前版本已是最新。':'该版本没有独立 Mac 发布签名，保留当前版本。'));
    if(!data.available)return;
    const button=document.createElement('button');
    button.className='btn btn-primary';
    button.style.cssText='display:flex;margin-top:16px';
    button.textContent='下载并安装 Mac 版';
    button.onclick=async()=>{
      set('updateBody','正在验证安装包，当前监控将继续运行…');
      const res=await (await request('/api/update/install')).json();
      set('updateBody',res.cancelled?'已取消更新':res.ok?'已并行安装。启用登录守护时下次登录使用新版。':res.error);
    };
    box.append(button);
  };
  const bar = document.querySelector('.parent-top-line');
  const mode=bar.querySelector('.layer-pill');
  bar.lastElementChild.replaceChildren();
  function button(label,callback) {
    const b=document.createElement('button');
    b.className='btn btn-sm';b.textContent=label;b.onclick=callback;
    return b;
  }
  const scan=button('刷新通道与订阅',()=>action('channels/refresh'));
  const japan=button('三组改用当前日本节点并接管',()=>{chosenSlot.clear();toggleProxy('japan');});
  japan.title='替换三组固定节点与基准，使用当前 ChatGPT 线路。接管将断开 Clash TUN。';
  japan.style.display='none';
  const useCurrent=button('沿用当前三组',()=>action('use-current'));
  bar.lastElementChild.append(scan,japan,useCurrent,button('多设备出口',()=>action('peer')),button('重设独立出口锁',()=>action('unlock')));
  let promoting=false;
  const promote=button('设为主通道',async()=>{
    if(promote.disabled||promoting||el('quickSubSel2').value!==latestStatus.source_ids[1]&&latestStatus.source_ids[1])return;
    promoting=promote.disabled=true;
    try{
      const result=await (await request('/api/channels/promote')).json();
      if(result.ok){chosenSlot.clear();lastSig={};}
      showToast(result.ok?'已将备用订阅设为主通道，关闭双通道后保留此订阅。':result.error||'未能调整主备通道');
    }catch{showToast('未收到本机响应，请核对主备通道');}
    finally{promoting=false;await refresh();}
  });
  promote.classList.add('mac-promote');
  promote.disabled=true;
  const slots=[1,2].map(slot=>{
    const row=el('channelRow'+slot),box=row.querySelector('.parent-pickers');
    const vendor=el('quickChannelSel'+(slot===1?'':'2')),sub=el('quickSubSel'+(slot===1?'':'2'));
    vendor.onchange=()=>populate(latestStatus,vendor.value,'');
    sub.onchange=()=>{apply.disabled=!sub.value; if(slot===2)promote.disabled=sub.value!==latestStatus.source_ids[1]||!sub.value||locked(latestStatus);};
    const label=document.createElement('span'),count=document.createElement('span');
    for(const n of [label,count])n.className='parent-step-label';
    const apply=button('载入订阅',()=>action('channels/switch?'+new URLSearchParams({slot,id:sub.value})));
    const reload=button('刷新',()=>action('sources/refresh?slot='+slot));
    const online=button('HTTPS 导入',()=>action('online?slot='+slot));
    const file=button('导入文件',()=>action('import?slot='+slot));
    box.replaceChildren(label,vendor,'→',sub,apply,count,file,online,reload);
    if(slot===2)count.after(promote);
    box.style.flexWrap='wrap';
    sub.style.maxWidth='330px';
    function populate(d,v,id){
      const entries=d.subscriptions.filter(x=>x.vendor===v&&(!d.dual||x.id!==d.source_ids[2-slot]));
      sub.replaceChildren(...entries.map(x=>new Option(x.title+(x.active?' · 使用中':'')+' · '+x.count+' 节点',x.id)));
      if(!entries.length)sub.add(new Option('请选择可用订阅',''));
      if(entries.some(x=>x.id===id))sub.value=id;
      apply.disabled=!sub.value||d.active;
    }
    let signature='';
    return d=>{
      row.style.display=slot===1||d.dual?'':'none';
      if(slot===2&&!d.dual){promote.disabled=true;signature='';return;}
      const id=d.source_ids[slot-1], item=d.subscriptions.find(x=>x.id===id);
      label.textContent=slot===1?'主通道 1':'备用通道 2';
      if(slot===2){
        promote.disabled=promoting||d.scanning||locked(d)||!d.sources_loaded[1];
        promote.title=!d.sources_loaded[1]?'请先载入备用订阅':'交换主备通道，关闭双通道后只保留主订阅。';
      }
      count.textContent=d.source_issues[slot-1]||(!d.sources_loaded[slot-1]?'尚未选择':(item?.title||(d.online[slot-1]?'HTTPS':'本地文件'))+' · 已载入 '+d.counts[slot-1]+' 节点');
      if(slot===2&&d.active)count.textContent+=' · 调整主备不换当前节点';
      const next=JSON.stringify([d.subscriptions,id,d.active,d.scanning,d.sources_loaded[slot-1],d.dual,d.source_ids]);
      if(next!==signature){
        signature=next;
        const choices=Array.from(new Set(d.subscriptions.filter(x=>!d.dual||x.id!==d.source_ids[2-slot]).map(x=>x.vendor)));
        vendor.replaceChildren(...choices.map(v=>new Option(v,v)));
        if(!choices.length)vendor.add(new Option(d.scanning?'正在发现…':'未发现本地订阅',''));
        if(item)vendor.value=item.vendor;
        populate(d,vendor.value,id);
      }
      vendor.disabled=sub.disabled=file.disabled=online.disabled=d.active||d.scanning;
      reload.disabled=d.active||!d.sources_loaded[slot-1]||d.scanning;
      apply.disabled=d.active||d.scanning||!sub.value||sub.value===id;
      if(slot===2&&id&&sub.value!==id){promote.disabled=true;promote.title='请先载入所选订阅';}
    };
  });
  // Preserve the native WebKit pop-up and its options across background polls.
  const createCards=renderRouteCards;
  renderRouteCards=()=>{if(!el('routesGrid').querySelector('.route-card .card-country-sel'))createCards();};
  let saving=null;
  const locked=d=>!!(saving||intent||d.hot_busy||d.busy||d.starting);
  async function saveLine(id,path,body,message){
    const d=latestStatus,line=d?.route_lines.find(l=>l.id===id);
    const allowed=path==='clear-stall'?d?.active&&line?.can_clear:
      path==='tun'?line?.can_tun:
      body.action==='set_bypass'?d?.active&&!d.clash_tun:
      !d?.active||(path==='select'?line?.can_switch:line?.can_country);
    if(!line||locked(d)||!allowed)return;
    saving=id;
    document.querySelectorAll('.route-card select, .route-card button').forEach(m=>m.disabled=true);
    if(d.active&&path==='select')showToast('正在核验 IPv4，请在本机确认新出口。');
    try{
      const data=await (await request('/api/'+path,{body:JSON.stringify(body)})).json();
      showToast(data.ok?message:(data.error||'操作失败，请核对当前线路'));
    }catch{showToast('未收到本机响应，请核对当前线路');}
    finally{
      if(d.active&&path==='select')chosenSlot.delete(JSON.stringify([id,line.country,d.source_ids]));
      saving=null;
      await refresh();
    }
  }
  changeLineCountry=(id,name,country)=>saveLine(id,'route-lines',{action:'update',id,country},
    latestStatus.active?'已更新国家选择，当前出口保持不变。':'已锁定地区，请选择同国固定节点。现网未切换。');
  selectNode=(group,node)=>saveLine(group,'select',{group,node},latestStatus.active?
    '已提交切换。 IPv4 核验并在本机确认后生效，失败保留原节点。':'已保存固定节点。打开代理后使用，现网未切换。');
  function updateMenu(menu,items,value,disabled){
    const sig=JSON.stringify(items);
    if(document.activeElement===menu && !disabled && menu.value===value && menu.dataset.options!==sig)return;
    if(menu.dataset.options!==sig){
      menu.replaceChildren(...items.map(([title,key,off])=>{
        const option=new Option(title,key);option.disabled=!!off;return option;
      }));
      menu.dataset.options=sig;
    }
    if(menu.value!==value)menu.value=value;
    if(menu.disabled!==disabled)menu.disabled=disabled;
    menu.title=menu.selectedOptions[0]?.textContent||'';
  }
  function fieldLabel(field,text,mark){
    const label=field.querySelector('.inline-field-label');
    let tag=label.querySelector('.mac-mark');
    if(!tag){
      tag=document.createElement('span');tag.className='mac-mark';
      label.replaceChildren(text,tag);
    }else if(label.firstChild.nodeValue!==text)label.firstChild.nodeValue=text;
    tag.textContent=mark;
  }
  const title = el('routeSummary').parentElement;
  title.querySelector('h2').textContent='出口线路';
  const tunBar=title.nextElementSibling;
  const tunLabel=document.createElement('span');
  const closeTun=button('关闭 TUN 并接管',()=>{
    const d=latestStatus;
    if(!d?.clash_tun||d.active||d.recovery||closeTun.disabled)return;
    toggleProxy('system');
  });
  closeTun.id='macCloseTun';
  closeTun.className='btn btn-primary btn-sm';
  closeTun.title='先验证三组已保存线路，再关闭 Clash TUN。失败保留原网络。';
  tunBar.className='mac-tun-bar';
  tunBar.replaceChildren(tunLabel,closeTun);
  const directTab=el('seg-whitelist');
  directTab.addEventListener('click',()=>{
    if(latestStatus&&!latestStatus.app_scan&&!latestStatus.active)action('domestic/scan');
  });
  directTab.querySelector('span').textContent='大陆应用直连';
  const scanApps=button('重新扫描应用',()=>action('domestic/scan'));
  const localPanel=el('pane-whitelist'),localGrid=document.createElement('div');
  localGrid.id='domesticList';
  localGrid.style.cssText='display:grid;grid-template-columns:repeat(auto-fit,minmax(245px,1fr));gap:8px;margin-top:14px';
  const help=document.createElement('p');
  help.className='sec-hint';
  help.textContent='勾选的应用在稳定器独立运行时使用本地公网 IP。简体中文应用仅作为候选，按签名识别。手动分流规则优先。';
  const search=document.createElement('input');search.type='search';search.placeholder='按应用名称或标识筛选';search.className='mac-input';
  search.style.cssText='width:250px;margin-right:12px';
  const countLabel=document.createElement('span');countLabel.className='sec-hint';countLabel.style.marginLeft='12px';
  localPanel.replaceChildren(help,search,scanApps,countLabel,localGrid);
  let localSignature='';
  search.oninput=()=>renderWhitelist();
  renderWhitelist=()=>{
    const d=latestStatus;
    if(!d?.local_apps)return;
    const query=search.value.toLowerCase().trim();
    const next=JSON.stringify([d.local_apps,d.app_scan,d.active,query]);
    if(next===localSignature)return;
    localSignature=next;
    scanApps.disabled=d.app_scan||d.active;
    set('cntWhitelist',d.local_apps.filter(a=>a.enabled&&a.present).length);
    countLabel.textContent=d.app_scan?'正在扫描…':'已发现 '+d.local_apps.filter(a=>a.present).length+' 款 · 仅勾选项直连';
    localGrid.replaceChildren();
    for(const app of d.local_apps){
      if(!(app.name+' '+app.id).toLowerCase().includes(query))continue;
      const label=document.createElement('label');label.style.cssText='display:flex;align-items:center;gap:10px;border:1px solid var(--border);padding:10px;border-radius:10px;min-width:0';
      const box=document.createElement('input');box.type='checkbox';box.checked=app.enabled;box.disabled=d.active||d.app_scan;
      box.style.accentColor='var(--blue)';
      const title=document.createElement('span');title.style.cssText='display:grid;gap:3px;min-width:0;font-size:13px;overflow-wrap:anywhere';
      title.textContent=app.name+' · '+(!app.present?'未检测到':app.enabled?'已选直连':app.preset?'跟随分流':'简体中文候选');
      const id=document.createElement('small');id.textContent=app.id;id.style.color='var(--text-3)';title.append(id);
      box.onchange=async()=>{
        box.disabled=true;
        try{
          const data=await (await request('/api/domestic/set',{body:JSON.stringify({id:app.id,enabled:box.checked?'1':'0'})})).json();
          if(!data.ok)showToast(data.error);
        }finally{localSignature='';await refresh();}
      };
      label.append(box,title);localGrid.append(label);
    }
    if(!localGrid.childElementCount)localGrid.textContent='没有匹配的应用';
  };
  for (const id of ['cnGameDirectBanner']) el(id).style.setProperty('display','none','important');
  document.querySelectorAll('#settingsModal .setting-row, #settingsModal button[onclick="restartCore()"]').forEach(n=>n.hidden=true);
  document.querySelectorAll('#settingsModal .setting-row').forEach(n=>n.style.display='none');
  const dual=el('chkDualVpn').closest('.setting-row');
  dual.hidden=false;dual.style.display='flex';
  dual.querySelector('.setting-name').textContent='启用双通道';
  dual.querySelector('.setting-desc').textContent='开启后可手选主、备用通道，不自动换线。关闭后仅保留主订阅。如有线路绑定备用通道，系统会先请你确认是否清除这些绑定。';
  const login=el('chkAutoStart').closest('.setting-row');
  login.hidden=false;login.style.display='flex';
  login.querySelector('.setting-name').textContent='登录自启与后台守护';
  login.querySelector('.setting-desc').textContent='下次登录生效。异常退出后由 macOS 重新启动稳定器。主动退出后不会自动重开。';
  const save=saveSetting;
  saveSetting=async(key,value)=>{
    if(key==='dual_vpn_channels'){
      const d=await (await request('/api/settings/set?dual_vpn_channels='+(value?'1':'0'))).json();
      if(d.ok)chosenSlot.clear();
      showToast(d.ok?(value?'已开启双通道':'已关闭双通道，保留主订阅。'):d.error);
      lastSig={};await refresh();return;
    }
    if(key!=='auto_start')return save(key,value);
    const d=await (await request('/api/settings/set?auto_start='+(value?'1':'0'))).json();
    showToast(d.ok?'登录设置已保存，下次登录生效':d.error);
    await refresh();
  };
  const note=document.createElement('div');
  note.className='setting-desc';
  note.textContent='关闭窗口后驻留菜单栏。Clash 内核退出时立即告警，无法拦截绕过 TUN 的连接。手动退出稳定器后，本次登录的监控结束。';
  el('repoFooter').parentElement.before(note);
  const localButton=button('仅开启本地入口',()=>{closeModal('settingsModal');toggleProxy('local');});
  el('repoFooter').parentElement.before(localButton);
  toggle.disabled=true;
  el('btnProbe').textContent='核验出口';
  el('btnProbe').title='经已选通道验证 IPv4 地址和 ASN';
  el('kpiSource').parentElement.removeAttribute('onclick');
  el('kpiSource').parentElement.removeAttribute('title');
  el('kpiSource').parentElement.classList.remove('clickable');
  document.querySelectorAll('.metric-k').forEach((n,i)=>n.lastChild.textContent=['本地 TCP 入口','节点来源','出口锁','入口连接'][i]);
  el('connFilter').placeholder='筛选应用、服务类别或路由状态';
  document.querySelectorAll('#pane-conns th').forEach((n,i)=>n.textContent=['应用归属','服务类别与协议','实际策略链'][i]);
  const audit=document.createElement('button');
  audit.className='btn btn-sm';
  audit.style.cssText='margin-top:12px;max-width:100%;white-space:normal;height:auto;text-align:left';
  audit.onclick=()=>{switchTab('conns');el('bottomRulePanel').scrollIntoView({block:'nearest'});};
  el('channelRow2').after(audit);
  const monitor=document.createElement('div');
  monitor.className='parent-pickers';
  const baseline=document.createElement('button'),periodic=document.createElement('button');
  for(const button of [baseline,periodic])button.className='btn btn-sm';
  baseline.onclick=()=>action('external/confirm');
  periodic.onclick=()=>action('external/periodic');
  const detail=document.createElement('span');
  detail.className='sec-hint';
  const reveal=document.createElement('button');
  reveal.className='btn btn-sm';
  let showIP=false;
  reveal.onclick=()=>{showIP=!showIP;refresh();};
  const resident=document.createElement('button');
  resident.className='btn btn-sm';
  resident.onclick=()=>openSettingsModal();
  const recoverLegacy=button('恢复 Clash 兜底线路…',()=>action('external/recover?index=3'));
  monitor.append(baseline,periodic,reveal,resident,detail,recoverLegacy);
  audit.after(monitor);
  monitor.style.marginTop='10px';
  const chosenSlot=new Map();
  useCurrent.addEventListener('click',()=>chosenSlot.clear());
  const render=refresh;
  refresh=async () => {
    await render();
    const d=latestStatus;
    if (!d || el('statusText').textContent==='本地守护服务连接中断'){toggle.disabled=true;return;}
    slots.forEach(renderSlot=>renderSlot(d));
    scan.disabled=d.scanning||d.active;
    japan.style.display=d.japan_available&&!d.active?'':'none';
    japan.disabled=d.busy||d.starting||d.scanning||!!intent;
    useCurrent.style.display=d.clash_tun&&d.route_lines.every(l=>l.current_node)?"":"none";
    useCurrent.disabled=!d.armed||d.sampling||!d.observed_at||!!d.external_alert||!d.route_lines.every(l=>l.current_node);
    useCurrent.title='将当前已核验出口保存为独立入口的三组预设，不更改现网';
    mode.textContent=(d.dual?'双通道':'单通道')+' · '+(d.scanning?'正在识别订阅':d.subscriptions.length+' 份本地订阅');
    const total=d.counts[0]+(d.dual?d.counts[1]:0);
    const summary=d.countries.filter(c=>c.count).length+' 个地区 · '+total+' 个可选节点';
    audit.textContent=d.clash+'　查看连接 ›';
    renderToggle(d);
    localButton.disabled=d.active||d.recovery||d.starting||d.busy;
    set('connSummary','只读采样 · 不显示目标地址或节点名');
    set('kpiSysProxy',d.recovery?'等待恢复':d.owned?'已接管系统代理':'本程序未接管系统网络');
    el('kpiSysProxy').className='metric-sub '+(d.owned&&!d.paused?'signal-ok':'signal-warn');
    const main=d.subscriptions.find(s=>s.id===d.source_ids[0]);
    set('kpiSource',main?main.vendor+' · '+main.title:total?'订阅已就绪':'等待导入');
    set('kpiCountryCount',summary);
    set('kpiHijack',!d.valid?'身份待核实':!d.active?'独立入口已关闭':d.paused?'入口已暂停':'比对通过');
    set('kpiLastHijack','异常停用全部入口连接');
    set('kpiConns',d.connections+' 条');
    set('kpiUptime','不记录目标地址');
    const pins=d.route_lines.filter(l=>l.preset&&!l.missing).length;
    set('routeSummary',d.starting?'接管中':d.active&&d.paused?'入口已暂停':!d.active?pins+'/3 组已保存':d.owned?'稳定器接管中':'本地入口已开启');
    el('routeSummary').className='layer-pill '+(d.active&&!d.paused?'green':'warn');
    if(d.clash_tun)el('kpiHijack').className='metric-v '+(d.external_alert?'signal-warn':'');
    set('probeHint',d.clash_tun?'Clash 接管中':d.owned?'稳定器接管中':'');
    if(d.clash_tun) {
      set('kpiPort','127.0.0.1:'+d.observed_port);
      set('kpiSysProxy',d.owned?'已接管系统代理':monitorText);
      el('kpiSysProxy').className='metric-sub '+(d.guarded?'signal-ok':'signal-warn');
      set('kpiSource','Clash Verge Rev');
      set('kpiCountryCount',summary);
      set('kpiHijack',d.guarded?'手动固定':'待核查');
      set('kpiLastHijack','只读监控 · 未锁定公网地址');
      set('kpiConns',d.conns.length+' 条');
      set('kpiUptime','受关注的 Clash 连接');
      set('routeSummary','Clash 接管中');
      document.querySelectorAll('.metric-k').forEach((n,i)=>n.lastChild.textContent=['当前代理入口','网络接管者','出口策略','实时连接'][i]);
    } else {
      document.querySelectorAll('.metric-k').forEach((n,i)=>n.lastChild.textContent=['本地 TCP 入口','节点来源','出口锁','入口连接'][i]);
    }
    recoverLegacy.style.display=d.denied.includes(3)?'':'none';
    recoverLegacy.disabled=!d.armed||d.sampling;
    monitor.style.display=d.guarded||d.periodic||d.active||d.denied.includes(3)?'flex':'none';
    baseline.hidden=periodic.hidden=!d.clash_tun;
    baseline.style.display=d.clash_tun&&!d.bound?'':'none';periodic.style.display=d.clash_tun?'':'none';
    if(d.owned||d.active&&!d.clash_tun) audit.textContent='稳定器 · TCP 代理';
    resident.textContent=(d.supervised?'后台守护中':d.settings.auto_start?'已设自启':'自启未开启')+' · '+(d.watching?'内核在线':'内核待确认');
    resident.title='守护只负责重启稳定器，Clash 退出时存在直连风险。点击查看登录设置。';
    reveal.textContent=showIP?'隐藏地址':'查看地址';
    detail.textContent=d.periodic?(d.sampling?'正在核验 IPv4 出口':('已完成 '+d.rounds+' 轮 · '+(d.next_check>0?d.next_check+' 秒后复查':'等待网络就绪'))):'定期核验已暂停';
    if(!d.clash_tun)detail.textContent=d.active?'每 30 秒复查':'';
    baseline.textContent=d.bound?'重新确认出口基准':'确认出口基准';
    baseline.disabled=!d.observed_at||d.sampling;
    periodic.textContent=d.periodic?'停止周期核验':'启用 5 分钟核验';
    periodic.disabled=!d.bound && !d.periodic;
    el('btnProbe').disabled=d.sampling||(d.paused&&!d.guarded);
    el('btnProbe').title=d.clash_tun?'每组使用独立测试进程通过 Clash 向 IPinfo 查询 IPv4。核对对应组的实际策略链。':'经已选通道验证 IPv4 地址和 ASN';
    set('btnProbe',d.sampling?'核验中…':'核验出口');
    if(d.clash_tun){
      set('kpiLastHijack',d.armed?'变更复核后阻断异常组':d.bound?'已记录基准 · 仅告警':'未绑定公网地址');
      set('kpiHijack',d.denied.length?d.denied.length+' 组异常':d.external_alert?'请核查':d.armed?(d.periodic?'定期核验':'定期核验暂停'):'手动固定');
      const diff=d.route_lines.filter(l=>l.actual_country&&l.country&&l.country!==l.actual_country).length;
      el('routeSummary').className='layer-pill '+(d.external_alert?'bad':'warn');
      set('routeSummary',diff?diff+' 组未按预设联网':'Clash 接管中');
    }
    if(d.recovery){
      set('kpiSysProxy','原网络尚未恢复');
      set('kpiHijack','等待恢复');
      set('routeSummary','原网络尚未恢复');

    }
    document.querySelectorAll('#rulesBody .row-actions').forEach((actions,i)=>{
      const del=actions.querySelector('[onclick^="delAppRule"]');
      if (del && d.app_rules[i]?.note==='内置') del.style.display='none';
    });
    document.querySelectorAll('.route-card').forEach((card,i)=>{
      const line=d.route_lines[i];
      if (!line) return;
      card.querySelector('.rc-apps').textContent=['OpenAI','Google AI','默认出口'][i];
      const fields=card.querySelectorAll('.inline-field');
      if(fields.length!==2)return;
      const country=card.querySelector('.card-country-sel'),sel=card.querySelector('.card-node-sel');
      if(saving===line.id)return;
      const busy=locked(d);
      const canSwitch=!busy&&(!d.active||line.can_switch)&&!line.bypass_direct;
      const pending=d.active&&line.pending_country;
      const independent=d.active&&d.owned&&!d.clash_tun;
      const direct=independent&&line.bypass_direct;
      const bypass=card.querySelector('.rc-top-right button');
      if(bypass){
        bypass.style.cssText='';
        bypass.style.setProperty('display',independent?'inline-flex':'none','important');
        bypass.className='btn btn-xs'+(direct?' btn-primary':'');
        bypass.disabled=busy||!independent||!line.can_switch;
        bypass.textContent=direct?'接上代理':'断开代理';
        bypass.title=direct?'恢复本组固定节点':'仅本组改走本机原网络，可能暴露真实出口 IP';
        bypass.onclick=()=>saveLine(line.id,'route-lines',{
          action:'set_bypass',id:line.id,bypass_direct:direct?'0':'1'
        },'已提交本组代理变更，请核对线路状态。');
      }
      card.querySelector('.bypass-banner')?.remove();
      let tun=card.querySelector('.mac-actions');
      if(!tun){
        tun=document.createElement('div');tun.className='mac-actions';
        const control=button('',null);
        control.setAttribute('role','switch');
        control.setAttribute('aria-label',line.name+' TUN');
        tun.append(control);
        fields[1].after(tun);
      }
      const control=tun.querySelector('[role="switch"]');
      control.hidden=!line.tun_scoped||!d.clash_tun||d.active;
      control.disabled=busy||!line.can_tun;
      control.setAttribute('aria-checked',String(!!line.tun_enabled));
      control.textContent=line.tun_enabled?'阻断本组 TUN':'恢复本组 TUN';
      control.title=line.tun_hint||'';
      control.onclick=()=>saveLine(line.id,'tun',{id:line.id,enable:line.tun_enabled?'0':'1'},'已更新本组 TUN');
      const clear=card.querySelector('.rc-controls button:not(.mac-country-test)');
      if(clear){
        clear.style.setProperty('display',d.active?'inline-flex':'none','important');
        clear.disabled=busy||!d.active||!line.can_clear;
        clear.title='仅断开本组旧连接，不切换节点';
        clear.setAttribute('aria-label',line.name+'清卡顿');
        clear.onclick=()=>saveLine(line.id,'clear-stall',{id:line.id},'已清理本组旧连接，节点不变。');
      }
      const key=JSON.stringify([line.id,line.country,d.source_ids]);
      const row=country.parentElement;
      let flag=row.querySelector('.flag');
      if(!flag){
        flag=document.createElement('span');flag.className='flag';row.replaceChildren(flag,country);
        country.setAttribute('aria-label',line.name+'锁定出口国家');
        country.onchange=()=>changeLineCountry(line.id,line.name,country.value);
        sel.onchange=()=>selectNode(line.id,sel.value);
      }
      if(flag.dataset.code!==line.country){
        flag.innerHTML=line.country?flagSvg(line.country):'';
        flag.dataset.code=line.country;
      }
      fieldLabel(fields[0],d.clash_tun?'① 预设国家':'① 锁定国家',pending?'待选节点':'');
      country.title=line.can_country?'选择国家':'退出本组应用后可更换国家';
      updateMenu(country,[['选择国家或地区','',true],...d.countries.map(c=>[c.name+' ('+c.code+') · '+c.count+' 节点',c.code,!c.count])],
        line.country,busy||line.bypass_direct||((d.active||line.country)&&!line.can_country)||!d.countries.some(c=>c.count));
      let slotBox=card.querySelector('.channel-lock'),slot='';
      if(d.dual){
        if(!slotBox){
          slotBox=document.createElement('div');slotBox.className='channel-lock inline-channel';
          const label=document.createElement('div');label.className='inline-field-label';
          const menu=document.createElement('select');menu.className='mac-select';
          menu.setAttribute('aria-label',line.name+'通道');
          slotBox.append(label,menu);fields[1].before(slotBox);
        }
        const menu=slotBox.querySelector('select');
        menu.onchange=()=>{chosenSlot.set(key,menu.value);refresh();};
        const preferred=chosenSlot.get(key)||(line.node||'').split(' · ')[0];
        slot=['1','2'].find(x=>x===preferred&&line.options.some(n=>n.startsWith(x+' · ')))||'';
        const items=['1','2'].map(num=>{
          const count=line.options.filter(n=>n.startsWith(num+' · ')).length;
          const src=d.subscriptions.find(x=>x.id===d.source_ids[Number(num)-1]);
          return [(num==='1'?'主通道 1':'备用通道 2')+' · '+(src?.title||'订阅')+' · '+count+' 节点',num,!count];
        });
        updateMenu(menu,[[line.country?'请选择通道':'请先选择国家','',true],...items],slot,!line.country||!canSwitch);
        fieldLabel(slotBox,'② 选择通道',slot?'通道 '+slot:'');
      }else{slotBox?.remove();chosenSlot.clear();}
      const options=line.options.filter(n=>!d.dual||n.startsWith(slot+' · '));
      const hint=!line.country?'请先在上方选择国家':d.dual&&!slot?'请先选择通道':line.missing?'原节点已变化，请重新确认':options.length?'请选择固定节点':'该地区暂无节点';
      const selected=options.includes(line.node)?line.node:'';
      let test=card.querySelector('.mac-country-test');
      if(!test){
        test=button('',null);test.classList.add('mac-country-test');
        const tools=document.createElement('div');
        tools.className='mac-node-tools';
        tools.setAttribute('role','group');
        tools.setAttribute('aria-label',line.name+'节点工具');
        test.innerHTML='<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="var(--blue)" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12h5l3-9 4 18 3-9h5"/></svg><span></span>';
        test.setAttribute('aria-label',line.name+'测试同国节点');
        sel.after(tools);
        tools.append(test);
        if(clear)tools.append(clear);
      }
      test.disabled=!!(busy||d.testing_country||!options.length||d.recovery);
      test.querySelector('span').textContent=d.testing_country?'检测中':'测同国';
      test.title='通过所选通道逐个核验 IPv4。耗时包含 HTTPS 请求，结果保留 5 分钟。不会切换固定节点。';
      test.onclick=()=>action('test-country?'+new URLSearchParams({id:line.id,slot:d.dual?slot:1}));
      const tested=n=>d.trial_results?.[n]?' · '+d.trial_results[n].replace('两次一致 · ',''):'';
      updateMenu(sel,[[hint,'',true],...options.map(n=>[(n===selected?'✓ ':'')+n.slice(4)+tested(n),n])],
        selected,!canSwitch||!options.length);
      fieldLabel(fields[1],(d.dual?'③':'②')+' 同国固定节点',selected?'':options.length+' 个可选');
      let report=card.querySelector('.mac-report');
      if(!report){
        report=document.createElement('div');report.className='mac-report';
        card.append(report);
      }
      const blocked=d.denied.includes(i);
      const live=d.clash_tun&&!d.owned;
      const region=code=>d.countries.find(c=>c.code===code)?.name||({JP:'日本',HK:'香港'}[code])||code;
      const actual=live?line.actual_country:line.measured_country;
      const mismatch=!!(actual&&line.country&&actual!==line.country&&!pending);
      const verified=live?d.guarded&&d.guard_groups[i]&&line.clash_sample!=='未核验'&&line.clash_expected===line.clash_sample:
        d.active&&!d.paused&&line.ok;
      const badge=card.querySelector('.latency-pill');
      const source=live?'Clash':'当前';
      badge.textContent=blocked?'已阻断':direct?'手动直连':d.recovery?'待恢复':d.starting?'接管中':
        !live&&!d.active?line.missing?'待重选':line.preset?'已保存':'待配置':
        !live&&d.paused?'已暂停':actual?source+' · '+region(actual):'待核验';
      const good=verified&&actual&&!mismatch&&!direct&&!blocked&&!d.starting&&!d.recovery;
      badge.className='latency-pill'+(blocked?' bad':good?'':' slow');
      card.className='route-card'+(blocked?' state-bad':good?'':' state-idle');
      badge.title=blocked?'已阻断':direct?'正在使用本机原网络':mismatch?'实际出口与预设国家不同':
        good?'IPv4 与当前网络基准一致':'待核实';
      report.textContent=showIP&&!direct?(
        live?'Clash · '+line.clash_sample+'\n基准 · '+line.clash_expected:
        (d.active?'实测 · '+line.actual+'\n':'')+'基准 · '+line.expected):'';
      let reset=card.querySelector('.mac-reset');
      if(!reset){reset=button('',null);reset.classList.add('mac-reset');}
      const resetRow=blocked||!control.hidden?tun:fields[1].querySelector('.inline-field-label');
      if(reset.parentElement!==resetRow)resetRow.append(reset);
      reset.hidden=!!d.active||(!blocked&&!line.preset&&!line.country);
      tun.hidden=control.hidden&&(reset.hidden||resetRow!==tun);
      reset.textContent=blocked?'恢复固定节点':'清除预设';
      reset.disabled=busy||(blocked&&(!d.armed||d.sampling));
      reset.onclick=()=>action(blocked?'external/recover?index='+i:'clear-pin?group='+encodeURIComponent(line.id));
    });
  };
}
