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
    set('healthAlertText','节点未加载或身份发生变化。请重新导入并核对绑定，入口保持关闭。');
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
  bar.querySelector('.layer-pill').textContent='本地文件与 HTTPS · 双通道';
  bar.lastElementChild.replaceChildren();
  for (const [label, url] of [['导入通道 1','import?slot=1'],['导入通道 2','import?slot=2'],['多设备出口','peer'],['重设出口锁','unlock']]) {
    const button=document.createElement('button');
    button.className='btn btn-sm';button.textContent=label;
    button.onclick=()=>action(url);bar.lastElementChild.append(button);
  }
  const slots=[1,2].map(slot=>{
    const box=document.createElement('div');
    box.className='parent-pickers';
    const label=document.createElement('span');label.className='parent-step-label';
    box.append(label);
    for(const [text,url] of [['发现本地订阅','discover'],['在线导入','online'],['刷新','sources/refresh']]){
      const b=document.createElement('button');b.className='btn btn-sm';b.textContent=text;
      b.onclick=()=>action(url+'?slot='+slot);box.append(b);
    }
    return box;
  });
  el('channelRow1').replaceChildren(...slots);
  el('channelRow1').className='parent-row';
  el('channelRow1').style.paddingTop='10px';
  const title = el('routeSummary').parentElement;
  title.querySelector('h2').textContent='出口线路 · 固定节点与双栈验证';
  title.nextElementSibling.textContent='仅本地 TCP · 无系统级阻断 · 不接管 TUN';
  title.nextElementSibling.className='sec-hint';
  for (const id of ['seg-whitelist','cnGameDirectBanner']) el(id).style.setProperty('display','none','important');
  document.querySelectorAll('#settingsModal .setting-row, #settingsModal button[onclick="restartCore()"]').forEach(n=>n.hidden=true);
  document.querySelectorAll('#settingsModal .setting-row').forEach(n=>n.style.display='none');
  const login=el('chkAutoStart').closest('.setting-row');
  login.hidden=false;login.style.display='flex';
  login.querySelector('.setting-name').textContent='登录自启与后台守护';
  login.querySelector('.setting-desc').textContent='下次登录生效。异常退出后由 macOS 重新启动稳定器。主动退出后不会自动重开。';
  const save=saveSetting;
  saveSetting=async(key,value)=>{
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
  el('channelRow1').after(audit);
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
  const render=refresh;
  refresh=async () => {
    await render();
    const d=latestStatus;
    if (!d || el('statusText').textContent.includes('中断')) return;
    slots.forEach((box,i)=>{
      box.firstElementChild.textContent='通道 '+(i+1)+(d.online[i]?' · HTTPS':'')+' · '+d.counts[i]+' 个节点';
      box.lastElementChild.disabled=!d.sources_loaded[i] || d.active;
    });
    audit.textContent=d.clash+'　查看连接 ›';
    set('statusText',d.external_alert||d.reason);
    if(d.external_alert) el('statusDot').className='status-dot err';
    else if(d.guarded) el('statusDot').className='status-dot';
    set('connSummary','只读采样 · 不显示目标地址或节点名');
    el('btnToggle').disabled=d.clash_tun && !d.active;
    el('btnToggle').title=d.clash_tun?'已有 Clash TUN，禁止重复接管':'仅控制本地入口';
    set('btnToggle',d.active?'停止入口':d.clash_tun?'Clash 接管中':'验证并启动');
    set('kpiSysProxy','本程序未接管系统网络');
    set('kpiSource',d.counts.reduce((a,b)=>a+b) ? '本地导入' : '等待导入');
    set('kpiCountryCount',`通道 1 · ${d.counts[0]} 节点　通道 2 · ${d.counts[1]} 节点`);
    set('kpiHijack',!d.valid?'身份待核实':d.paused?'未放行':'比对通过');
    set('kpiLastHijack','异常停用全部入口连接');
    set('kpiConns',d.connections+' 条');
    set('kpiUptime','不记录目标地址');
    set('routeSummary',d.paused?'入口未放行':'仅显式代理');
    set('probeHint',d.clash_tun?'进程编辑仅作用于独立模式 · 不写入 Clash':'独立模式 · 每 3 秒同步界面');
    if(d.clash_tun) {
      set('kpiPort','127.0.0.1:'+d.observed_port);
      set('kpiSysProxy','Clash Verge · TUN 接管');
      set('kpiSource','Clash Verge Rev');
      set('kpiCountryCount','下方导入源仅供独立模式');
      set('kpiHijack',d.guarded?'手动固定':'待核查');
      set('kpiLastHijack','只读监控 · 未锁定公网地址');
      set('kpiConns',d.conns.length+' 条');
      set('kpiUptime','受关注的 Clash 连接');
      set('routeSummary','Clash 只读监控');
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
      set('routeSummary',d.observed_at?'最近核验 '+d.observed_at:'Clash 只读监控');
      title.nextElementSibling.textContent=d.armed?'仅限 Clash 分组 · 系统旁路仍有风险':'进程探针 · 未启用阻断';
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
      if (fields.length!==2) return;
      fields[0].style.whiteSpace='pre-line';
      fields[0].style.fontSize='12px';
      fields[0].style.overflowWrap='anywhere';
      fields[0].textContent='预期 · '+line.expected+'\n最近实测 · '+line.actual;
      fields[1].querySelector('.inline-field-label').textContent='固定节点 · 需手动确认';
      const sel=card.querySelector('select.card-node-sel');
      if (line.node!=='REJECT' && !line.options.includes(line.node)) {
        if (!sel.querySelector('[data-missing]')) {
          const missing=new Option('缺失 · '+line.node,line.node);
          missing.disabled=true;missing.dataset.missing='1';sel.add(missing);
        }
      }
      if (document.activeElement!==sel) sel.value=line.node==='REJECT'?'拒绝连接':line.node;
      fields[1].hidden=false;
      fields[1].style.display='';
      card.querySelector('.restore-group')?.remove();
      if (d.clash_tun) {
        const blocked=d.denied.includes(i);
        const checked=line.clash_sample!=='未核验' && line.clash_expected===line.clash_sample;
        const pretty=value=>showIP?value:value.split('\n').map((v,j)=>v.includes(' · ')?('IPv'+(j?6:4)+' · '+v.split(' · ').slice(1).join(' · ')):v).join('\n');
        fields[0].textContent='实时连接 · '+(d.guard_counts[i]||0)+' 条\n实测\n'+pretty(line.clash_sample)+'\n基准\n'+pretty(line.clash_expected);
        fields[0].style.lineHeight='1.65';
        fields[1].style.display='none';
        const badge=card.querySelector('.latency-pill');
        badge.textContent=blocked?'待恢复':!d.guard_groups[i]?'待核查':checked?'双栈一致':line.clash_sample==='未核验'?'待核验':d.bound?'有差异':'待确认';
        badge.className='latency-pill'+(blocked?' bad':checked?'':' slow');
        card.className='route-card'+(blocked?' state-bad':checked?'':' state-idle');
        if(blocked){
          const restore=document.createElement('button');
          restore.className='btn btn-sm restore-group';
          restore.style.setProperty('display','inline-flex','important');
          restore.disabled=!d.armed || d.sampling;
          restore.textContent='恢复原固定节点…';
          restore.onclick=()=>action('external/recover?index='+i);
          card.append(restore);
        }
        return;
      }
      sel.disabled=d.active;
      card.querySelector('.latency-pill').textContent=d.clash_tun?(d.guard_groups[i]?'手动固定':'待核查'):line.node==='REJECT'?'拒绝连接':line.ok?'已核验':'未放行';
    });
  };
}
