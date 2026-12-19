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
  toggleProxy = () => action('toggle');
  probeNow = () => action('probe');
  selectNode = (group,node) => action('select?'+new URLSearchParams({group,node}));
  buildTargetOptionsHtml = value => (latestStatus?.route_lines || []).map(
    line => `<option value="${esc(line.id)}" ${line.id===value?'selected':''}>${esc(line.name)}</option>`
  ).join('');
  const style=document.createElement('style');
  style.textContent=`
    @media (min-width:1200px) { .routes-grid {grid-template-columns:repeat(4,minmax(0,1fr))} }
    @media (min-width:621px) and (max-width:1199px) { .routes-grid {grid-template-columns:repeat(2,minmax(0,1fr))} }
    .route-card button, #healthAlert button {display:none!important}
    .rc-name {white-space:normal; overflow:visible; line-height:1.3}
    .rc-apps { white-space:nowrap; text-overflow:ellipsis; overflow:hidden }
    .rc-controls .card-node-sel {width:100%}
    .route-card .inline-field:first-of-type {font-variant-numeric:tabular-nums}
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
  const useCurrent=button('沿用当前四组',()=>action('use-current'));
  bar.lastElementChild.append(scan,useCurrent,button('多设备出口',()=>action('peer')),button('重设独立出口锁',()=>action('unlock')));
  const slots=[1,2].map(slot=>{
    const row=el('channelRow'+slot),box=row.querySelector('.parent-pickers');
    const vendor=el('quickChannelSel'+(slot===1?'':'2')),sub=el('quickSubSel'+(slot===1?'':'2'));
    vendor.onchange=()=>populate(latestStatus,vendor.value,'');
    sub.onchange=()=>apply.disabled=!sub.value;
    const label=document.createElement('span'),count=document.createElement('span');
    for(const n of [label,count])n.className='parent-step-label';
    const apply=button('载入订阅',()=>action('channels/switch?'+new URLSearchParams({slot,id:sub.value})));
    const reload=button('刷新',()=>action('sources/refresh?slot='+slot));
    const online=button('HTTPS 导入',()=>action('online?slot='+slot));
    const file=button('导入文件',()=>action('import?slot='+slot));
    box.replaceChildren(label,vendor,'→',sub,apply,count,file,online,reload);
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
      if(slot===2&&!d.dual){signature='';return;}
      const id=d.source_ids[slot-1], item=d.subscriptions.find(x=>x.id===id);
      label.textContent=d.dual?'VPN 通道 '+slot:'VPN 通道';
      count.textContent=d.source_issues[slot-1]||(!d.sources_loaded[slot-1]?'尚未选择':(item?.title||(d.online[slot-1]?'HTTPS':'本地文件'))+' · 已载入 '+d.counts[slot-1]+' 节点');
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
    };
  });
  changeLineCountry=async(id,name,country,control)=>{
    if(!country)return;
    control.blur();
    const result=await (await request('/api/route-lines',{body:JSON.stringify({action:'update',id,country})})).json();
    showToast(result.ok?'已锁定地区，请选择同地区固定节点。当前连接保持不变。':result.error);
    lastSig={};await refresh();
  };
  buildActiveCountryOptionsHtml=cc=>'<option disabled value="" '+(!cc?'selected':'')+'>先锁定国家或地区</option>'+
    (latestStatus?.countries||[]).map(c=>'<option value="'+esc(c.code)+'" '+(c.code===cc?'selected ':'')+(c.count?'':'disabled')+'>'+esc(c.name)+' · '+c.count+' 节点</option>').join('');
  const title = el('routeSummary').parentElement;
  title.querySelector('h2').textContent='出口线路 · 固定节点与双栈验证';
  title.nextElementSibling.textContent='仅本地 TCP · 无系统级阻断 · 不接管 TUN';
  title.nextElementSibling.className='sec-hint';
  for (const id of ['seg-whitelist','cnGameDirectBanner']) el(id).style.setProperty('display','none','important');
  document.querySelectorAll('#settingsModal .setting-row, #settingsModal button[onclick="restartCore()"]').forEach(n=>n.hidden=true);
  document.querySelectorAll('#settingsModal .setting-row').forEach(n=>n.style.display='none');
  const dual=el('chkDualVpn').closest('.setting-row');
  dual.hidden=false;dual.style.display='flex';
  dual.querySelector('.setting-name').textContent='启用双通道';
  dual.querySelector('.setting-desc').textContent='默认只使用主通道。开启后可载入第二份订阅，手动选择同地区节点，不会自动换线。';
  const login=el('chkAutoStart').closest('.setting-row');
  login.hidden=false;login.style.display='flex';
  login.querySelector('.setting-name').textContent='登录自启与后台守护';
  login.querySelector('.setting-desc').textContent='下次登录生效。异常退出后由 macOS 重新启动稳定器。主动退出后不会自动重开。';
  const save=saveSetting;
  saveSetting=async(key,value)=>{
    if(key==='dual_vpn_channels'){
      const d=await (await request('/api/settings/set?dual_vpn_channels='+(value?'1':'0'))).json();
      showToast(d.ok?(value?'已开启双通道':'已恢复单通道'):d.error);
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
  el('btnToggle').title='仅控制本地入口';
  el('btnProbe').textContent='核验出口';
  el('btnProbe').title='经已选通道验证双栈地址和 ASN';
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
  monitor.append(baseline,periodic,reveal,resident,detail);
  audit.after(monitor);
  monitor.style.marginTop='10px';
  const chosenSlot=new Map();
  const render=refresh;
  refresh=async () => {
    await render();
    const d=latestStatus;
    if (!d || el('statusText').textContent.includes('中断')) return;
    slots.forEach(renderSlot=>renderSlot(d));
    scan.disabled=d.scanning||d.active;
    useCurrent.style.display=d.clash_tun?"":"none";
    useCurrent.disabled=!d.armed||d.sampling||!d.observed_at||!!d.external_alert||!d.route_lines.every(l=>l.current_node);
    useCurrent.title='将当前已核验出口保存为独立入口的四组预设，不更改现网';
    mode.textContent=(d.dual?'双通道':'单通道')+' · '+(d.scanning?'正在识别订阅':d.subscriptions.length+' 份本地订阅');
    const total=d.counts[0]+(d.dual?d.counts[1]:0);
    const summary=d.countries.filter(c=>c.count).length+' 个地区 · '+total+' 个可选节点';
    audit.textContent=d.clash+'　查看连接 ›';
    set('statusText',d.external_alert||d.reason);
    if(d.external_alert) el('statusDot').className='status-dot err';
    else if(d.guarded) el('statusDot').className='status-dot';
    set('connSummary','只读采样 · 不显示目标地址或节点名');
    el('btnToggle').disabled=d.clash_tun && !d.active;
    el('btnToggle').title=d.clash_tun?'已有 Clash TUN，禁止重复接管':'仅控制本地入口';
    set('btnToggle',d.active?'停止入口':d.clash_tun?'Clash 接管中':'验证并启动');
    if(d.clash_tun)el('btnToggle').className=d.guarded?'btn btn-success':'btn btn-warn';
    set('kpiSysProxy','本程序未接管系统网络');
    set('kpiSource',total ? '订阅已就绪' : '等待导入');
    set('kpiCountryCount',summary);
    set('kpiHijack',!d.valid?'身份待核实':d.paused?'未放行':'比对通过');
    set('kpiLastHijack','异常停用全部入口连接');
    set('kpiConns',d.connections+' 条');
    set('kpiUptime','不记录目标地址');
    set('routeSummary',d.paused?'入口未放行':'仅显式代理');
    if(d.clash_tun)el('kpiHijack').className='metric-v '+(d.external_alert?'signal-warn':'');
    set('probeHint',d.clash_tun?'进程编辑仅作用于独立模式 · 不写入 Clash':'独立模式 · 每 3 秒同步界面');
    if(d.clash_tun) {
      set('kpiPort','127.0.0.1:'+d.observed_port);
      set('kpiSysProxy','Clash Verge · TUN 接管');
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
    monitor.style.display=d.guarded||d.periodic?'flex':'none';
    resident.textContent=(d.supervised?'后台守护中':d.settings.auto_start?'已设自启':'自启未开启')+' · '+(d.watching?'内核在线':'内核待确认');
    resident.title='守护只负责重启稳定器，Clash 退出时存在直连风险。点击查看登录设置。';
    reveal.textContent=showIP?'隐藏地址':'查看地址';
    detail.textContent=d.periodic?(d.sampling?'正在核验双栈出口':('已完成 '+d.rounds+' 轮 · '+(d.next_check>0?d.next_check+' 秒后复查':'等待网络就绪'))):'定期核验已暂停';
    baseline.textContent=d.bound?'重新确认出口基准':'确认出口基准';
    baseline.disabled=!d.observed_at||d.sampling;
    periodic.textContent=d.periodic?'停止周期核验':'启用 5 分钟核验';
    periodic.disabled=!d.bound && !d.periodic;
    el('btnProbe').disabled=d.sampling||(d.paused&&!d.guarded);
    el('btnProbe').title=d.clash_tun?'每组使用独立测试进程通过 Clash 向 IPinfo 查询 IPv4 与 IPv6。核对对应组的实际策略链。':'经已选通道验证双栈地址和 ASN';
    set('btnProbe',d.sampling?'核验中…':'核验出口');
    if(d.clash_tun){
      set('kpiLastHijack',d.armed?'变更复核后阻断异常组':d.bound?'已记录基准 · 仅告警':'未绑定公网地址');
      set('kpiHijack',d.denied.length?d.denied.length+' 组异常':d.external_alert?'请核查':d.armed?(d.periodic?'定期核验':'定期核验暂停'):'手动固定');
      el('routeSummary').className='layer-pill '+(d.external_alert?'bad':d.guarded?'green':'warn');
      set('routeSummary',d.observed_at?'最近核验 '+d.observed_at:'Clash 接管中');
      title.nextElementSibling.textContent='现网由 Clash 控制 · 下方选择仅保存独立入口预设';
    }else title.nextElementSibling.textContent='仅本地 TCP · 无系统级阻断 · 不接管 TUN';
    if(d.external_alert){
      el('healthAlert').className='health-alert warn show';
      set('healthAlertText',d.external_alert);
    }
    document.querySelectorAll('#rulesBody .row-actions').forEach((actions,i)=>{
      const del=actions.querySelector('[onclick^="delAppRule"]');
      if (del && d.app_rules[i]?.note==='内置') del.style.display='none';
    });
    document.querySelectorAll('.route-card').forEach((card,i)=>{
      const line=d.route_lines[i];
      if (!line) return;
      card.querySelector('.rc-apps').textContent=['OpenAI','Google AI','浏览器与辅助进程','其余已识别进程'][i];
      const fields=card.querySelectorAll('.inline-field');
      if(fields.length!==2)return;
      const country=card.querySelector('.card-country-sel'),sel=card.querySelector('.card-node-sel');
      fields[0].querySelector('.inline-field-label').textContent='1　锁定国家或地区';
      fields[1].querySelector('.inline-field-label').textContent=d.dual?'3　同地区固定节点':'2　同地区固定节点';
      const key=line.id+'/'+line.country;
      let slotBox=card.querySelector('.channel-lock');
      if(d.dual){
        if(!slotBox){
          slotBox=document.createElement('div');slotBox.className='channel-lock';
          const label=document.createElement('div');label.className='inline-field-label';label.textContent='2　选择通道';
          const slot=document.createElement('select');slot.className='mac-select';slot.style.width='100%';
          slot.setAttribute('aria-label',line.name+'通道');
          slotBox.append(label,slot);fields[1].before(slotBox);
          slot.onchange=()=>{chosenSlot.set(key,slot.value);slot.blur();refresh();};
        }
        const select=slotBox.querySelector('select');
        const preferred=chosenSlot.get(key)||line.node.split(' · ')[0]||'';
        const value=['1','2'].find(x=>x===preferred&&line.options.some(n=>n.startsWith(x+' · ')))||'';
        if(document.activeElement!==select){
          select.replaceChildren(new Option(line.country?'请选择通道':'请先锁定地区',''));
          for(const num of ['1','2']){
            const count=line.options.filter(n=>n.startsWith(num+' · ')).length;
            const src=d.subscriptions.find(x=>x.id===d.source_ids[Number(num)-1]);
            const opt=new Option('通道 '+num+' · '+(src?.title||'订阅')+' · '+count+' 节点',num);
            opt.disabled=!count;select.add(opt);
          }
          select.value=value;
        }
        select.disabled=!line.country||d.active;
        for(const opt of Array.from(sel.options)){
          if(opt.value)opt.hidden=opt.disabled=!value||!opt.value.startsWith(value+' · ');
        }
        sel.dataset.slot=value;
      }else{
        slotBox?.remove();chosenSlot.clear();
        for(const opt of Array.from(sel.options))if(opt.value)opt.hidden=opt.disabled=false;
      }
      country.disabled=d.active||!d.countries.some(c=>c.count);
      if(!sel.querySelector('[data-empty]')){
        const hint=new Option(!line.country?'请先选择地区':line.missing?'原节点已变化，请重新确认':line.options.length?'请选择固定节点':'该地区暂无节点','');
        hint.disabled=true;hint.dataset.empty='1';sel.add(hint,0);
      }
      const waits=d.dual&&!sel.dataset.slot;
      const hint=sel.querySelector('[data-empty]');
      hint.textContent=!line.country?'请先锁定地区':waits?'请先选择通道':line.missing?'原节点已变化，请重新确认':line.options.length?'请选择固定节点':'该地区暂无节点';
      if(document.activeElement!==sel)sel.value=d.dual&&!line.node.startsWith(sel.dataset.slot+' · ')?'':line.node;
      sel.disabled=d.active||!line.options.length||waits;
      let report=card.querySelector('.mac-report');
      if(!report){
        report=document.createElement('div');report.className='mac-report';
        report.style.cssText='line-height:1.65;font-size:12px;white-space:pre-line;overflow-wrap:anywhere;color:var(--text-2)';
        card.append(report);
      }
      const blocked=d.denied.includes(i);
      const checked=line.clash_sample!=='未核验' && line.clash_expected===line.clash_sample;
      const pretty=value=>showIP?value:value.split('\n').map((v,j)=>v.includes(' · ')?('IPv'+(j?6:4)+' · '+v.split(' · ').slice(1).join(' · ')):v).join('\n');
      const badge=card.querySelector('.latency-pill');
      const live=d.clash_tun;
      const match=live?checked&&d.guarded&&!blocked:line.ok;
      badge.textContent=live?(blocked?'已阻断':!d.guard_groups[i]?'待核查':match?'双栈一致':line.clash_sample==='未核验'?'待核验':d.bound?'请核查':'待确认'):line.missing?'待重选':!line.preset?'待配置':line.ok?'已核验':'待启动';
      badge.className='latency-pill'+(blocked?' bad':match?'':' slow');
      card.className='route-card'+(blocked?' state-bad':match?'':' state-idle');
      const state=live?'当前出口 · '+(line.actual_country||'待核验')+'　'+(d.guard_counts[i]||0)+' 条连接\n'+
        (blocked?'异常组已隔离':line.current_node?'现网节点 · '+line.current_node:'现网节点不在当前候选中')+
        '\n实测 · '+pretty(line.clash_sample)+(showIP?'\n基准 · '+pretty(line.clash_expected):''):
        '预期 · '+pretty(line.expected)+'\n实测 · '+pretty(line.actual);
      report.textContent=state+(line.missing?'\n原预设缺失或身份变化，需手动确认':'');
      if(blocked||line.preset||line.country!==line.actual_country&&line.country){
        const b=button(blocked?'恢复原固定节点…':'清除预设',()=>action(blocked?'external/recover?index='+i:'clear-pin?group='+encodeURIComponent(line.id)));
        b.style.setProperty('display','flex','important');
        b.disabled=d.active||(blocked&&(!d.armed||d.sampling));
        report.append(b);
      }
    });
  };
}
