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
    const ctrl=d.controller||{kind:'unknown',label:'待核实',port:0,detail:'',external_conflict:false};
    const conflict=!!ctrl.external_conflict||(!!d.clash_tun&&!d.owned);
    toggle.disabled=!!progress;
    // Never offer to turn off a third-party VPN's TUN.
    closeTun.hidden=true;
    closeTun.disabled=true;
    exclusiveBtn.hidden=d.operating_mode==='port'||!!d.active||!!d.recovery||d.build_mode==='candidate';
    exclusiveBtn.disabled=!!progress||!!d.scanning;
    tunLabel.textContent=d.recovery?'待恢复':
      ctrl.kind==='conflict'?ctrl.label:
      conflict?((d.clash_tun&&!d.owned?'Clash TUN 接管':ctrl.label)+' · 可仅开启本地入口，订阅模式也可确认后独占接管'):
      d.operating_mode==='port'?'上游端口模式 · 不改第三方 VPN':
      d.owned&&!d.starting?'稳定器已接管系统代理':'';
    localOnlyBtn.hidden=!conflict||!!d.active||!!d.recovery;
    localOnlyBtn.disabled=!!progress||!!d.scanning;

    toggle.setAttribute('aria-busy',String(!!progress));
    toggle.className=d.active?'btn btn-warn':'btn btn-success';
    toggle.title=d.active?'停止稳定器代理并恢复原网络设置':'不会改动第三方 VPN 的订阅、规则或 TUN';
    toggle.textContent=progress||(d.recovery?'恢复原网络':d.active?'关闭代理':'接管代理');
    if(d.recovery)toggle.title=recoveryText;
    const mainStatus=d.ownership_lost?'系统代理已改变 · 固定出口未确认':d.awaiting_proof?'正在复核原固定出口':progress||(d.recovery?'入口已阻断':
      d.auto_reconnect_pending?(d.auto_reconnect_reason||'正在自动重连原固定线路…'):
      d.all_inactive?'警告 · 全部已启用组已阻断或租约过期':
      (d.blocked_groups?.length||d.expired_groups?.length)?('警告 · '+((d.blocked_groups?.length||0)+(d.expired_groups?.length||0))+' 组已阻断或过期，其余保持运行'):
      d.clash_tun&&!d.owned?monitorText:
      error||d.external_alert||ctrl.label||'待核实');
    set('statusText',mainStatus);
    el('statusDot').className='status-dot'+(progress?' paused':error||d.external_alert||ctrl.kind==='conflict'||d.all_inactive||d.blocked_groups?.length||d.expired_groups?.length?' err':d.active&&!d.paused?'':' paused');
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
    .route-card .rc-controls {display:flex;flex-direction:column;align-items:stretch;gap:7px;margin-top:2px}
    .route-card .rc-controls .card-node-sel {width:100%;flex:none}
    .route-card .inline-field-label {color:var(--text-2);font-size:12px}
    .route-card .mac-select {width:100%;min-width:0}
    .route-card .mac-select:enabled {cursor:pointer}
    .route-card .mac-select:focus {outline:2px solid var(--blue)}
    .mac-mark {color:var(--blue);font-weight:600}
    .parent-channel-card {padding:11px 15px;gap:9px}
    .parent-channel-card [hidden] {display:none!important}
    .parent-channel-card .secondary-row {margin-top:0;padding-top:8px}
    .parent-channel-card .parent-pickers {gap:7px}
    .parent-channel-card .quick-live {display:grid;grid-template-columns:86px minmax(100px,1fr) 14px minmax(132px,1.4fr) minmax(116px,1fr) minmax(130px,1.35fr) 82px;width:100%;align-items:center}
    .quick-live .mac-select,.quick-live .mac-select.ch-sel,.quick-live .mac-select.sub-sel {width:100%!important;min-width:0!important;max-width:none!important;overflow:hidden;text-overflow:ellipsis}
    .quick-live .parent-step-label {text-align:center}
    .quick-live .btn {justify-content:center;width:100%}
    .mac-tools {display:flex;gap:8px;align-items:center;flex-wrap:wrap}
    .mac-tools .btn {margin:0!important}
    .mac-tools .mac-mode-bar {margin:0}
    .mac-tools .setting-desc {flex-basis:100%;margin:0!important}
    .mac-tools .parent-pickers {flex:0 1 auto;min-width:0;margin:0!important}
    .mac-slot-extra {display:flex;gap:7px;align-items:center;flex-wrap:wrap;flex-basis:100%}
    .mac-slot-extra .parent-step-label {max-width:100%;white-space:normal}
    @media(max-width:900px){.parent-channel-card .quick-live{grid-template-columns:80px 1fr 12px 1.2fr}.quick-live .quick-group{grid-column:1 / 3}.quick-live .quick-node{grid-column:3 / 5}.quick-live .btn{grid-column:1 / -1}}
    .parent-top-line .btn[hidden], .mac-node-tools[hidden], #macCloseTun[hidden], #macLocalOnlyBtn[hidden] {display:none!important}
    .mac-inline-note {font-size:11.5px;line-height:1.45;color:var(--orange-text,#b45309);margin-top:4px;overflow-wrap:anywhere}
    .mac-inline-note.bad {color:var(--red-text,#dc2626)}
    .mac-inline-note:empty {display:none}
    .mac-dom-bar {display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:10px}
    .mac-dom-actions {display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin-top:8px;padding:8px 10px;border-radius:10px;background:var(--surface-subtle);border:1px solid var(--divider)}
    .mac-dom-actions .btn[hidden] {display:none!important}
    .mac-dom-grid {display:grid;grid-template-columns:repeat(auto-fit,minmax(245px,1fr));gap:8px;margin-top:12px}
    .mac-dom-item {
      display:flex;align-items:center;gap:10px;border:1px solid var(--border);padding:9px 11px;
      border-radius:10px;min-width:0;background:var(--surface);cursor:pointer;user-select:none;
      transition:border-color .14s ease,background-color .14s ease,box-shadow .14s ease
    }
    .mac-dom-item:hover {background:var(--surface-hover);border-color:var(--border-strong)}
    .mac-dom-item.checked {border-color:var(--blue-border);background:var(--blue-tint)}
    .mac-dom-item.draft-changed {border-color:var(--blue);box-shadow:0 0 0 2px var(--blue-tint)}
    .mac-dom-item input[type=checkbox] {width:15px;height:15px;flex-shrink:0;accent-color:var(--blue);cursor:pointer}
    .mac-dom-meta {display:grid;gap:2px;min-width:0;flex:1}
    .mac-dom-top {display:flex;align-items:center;gap:6px;min-width:0}
    .mac-dom-name {font-size:12.8px;font-weight:600;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .mac-dom-tag {font-size:10.3px;font-weight:600;padding:1px 6px;border-radius:999px;flex-shrink:0;background:var(--surface-subtle);color:var(--text-3);border:1px solid var(--divider)}
    .mac-dom-tag.on {background:var(--green-tint);color:var(--green-text);border-color:var(--green-border)}
    .mac-dom-tag.draft {background:var(--blue-tint);color:var(--blue-text);border-color:var(--blue-border)}
    .mac-dom-id {font-size:11px;color:var(--text-3);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
    .mac-mode-bar {display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin:10px 0 6px}
    .mac-upstream-panel {display:grid;gap:8px;margin-top:10px;padding:10px 12px;border:1px solid var(--border);border-radius:10px;background:var(--surface-2,var(--surface))}
    .mac-upstream-panel[hidden] {display:none!important}
    .mac-upstream-list {display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:8px}
    .mac-upstream-item {border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:12px;display:grid;gap:4px;background:var(--surface)}
    .mac-upstream-item.usable {cursor:pointer}
    .mac-upstream-item.selected {border-color:var(--blue);background:var(--blue-tint)}
    .mac-upstream-item.disabled {opacity:.72}
    .mac-upstream-item small {color:var(--text-3);font-size:11px;overflow-wrap:anywhere}
    .mac-up-tags {display:flex;flex-wrap:wrap;gap:4px;align-items:center}
    .mac-up-tag {display:inline-flex;align-items:center;white-space:nowrap;font-size:10.5px;padding:1px 6px;border-radius:999px;border:1px solid var(--border);background:var(--surface-2,var(--surface));color:var(--text-2)}
    .mac-up-tag.blue {color:var(--blue-text,var(--blue));border-color:var(--blue);background:var(--blue-tint)}
    .mac-audit-btn[hidden], .mac-legacy-bar[hidden], .mac-pending-update[hidden], .mac-reconnect-bar[hidden] {display:none!important}
    .mac-legacy-bar, .mac-pending-update, .mac-reconnect-bar {display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:8px 0;padding:8px 12px;border-radius:9px;font-size:12px;border:1px solid var(--border)}
    .mac-legacy-bar {border-color:var(--amber,#d97706);background:rgba(217,119,6,.08);color:var(--amber-text,#b45309)}
    .mac-pending-update {border-color:var(--blue);background:var(--blue-tint);color:var(--text)}
    .mac-reconnect-bar {border-color:var(--amber,#d97706);background:rgba(217,119,6,.08);color:var(--amber-text,#b45309)}
    .mac-reconnect-bar.err {border-color:var(--red,#dc2626);background:rgba(220,38,38,.09);color:var(--red,#dc2626)}
    .mac-sub-list {display:grid;gap:10px;margin-top:8px}
    .mac-sub-card {border:1px solid var(--border);border-radius:10px;padding:11px 13px;background:var(--surface);display:grid;gap:6px}
    .mac-sub-card.primary {border-color:var(--blue);box-shadow:0 0 0 2px var(--blue-tint)}
    .mac-sub-top {display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
    .mac-sub-actions {display:flex;align-items:center;gap:6px;flex-wrap:wrap}
    .mac-setting-box {display:grid;gap:8px;padding:12px 0;border-bottom:1px solid var(--divider)}
    .mac-setting-meta {font-size:11.6px;color:var(--text-3);line-height:1.5}
    .mac-update-card {display:grid;gap:10px;font-size:13px;line-height:1.55}
    .mac-update-kv {display:grid;grid-template-columns:110px 1fr;gap:4px 10px;font-size:12.5px}
    .mac-update-kv dt {color:var(--text-3);margin:0}
    .mac-update-kv dd {margin:0;color:var(--text);overflow-wrap:anywhere}
    .mac-update-err {padding:9px 11px;border-radius:8px;border:1px solid var(--red,#dc2626);background:rgba(220,38,38,.08);color:var(--red,#dc2626);font-size:12.5px;overflow-wrap:anywhere}
    .mac-pending-bar.err {border-color:var(--red,#dc2626);background:rgba(220,38,38,.10);color:var(--red,#dc2626)}
    .mac-update-ok {padding:9px 11px;border-radius:8px;border:1px solid var(--green,#16a34a);background:rgba(22,163,74,.08);color:var(--green,#15803d);font-size:12.5px;overflow-wrap:anywhere}
    .mac-update-actions {display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:4px}
    .mac-update-actions .btn[hidden] {display:none!important}
    .mac-update-note {font-size:11.5px;color:var(--text-3);line-height:1.5}
    .mac-upstream-actions {display:flex;align-items:center;gap:8px;flex-wrap:wrap}
    .mac-report {font-size:12px;color:var(--text-2);overflow-wrap:anywhere;white-space:pre-line}
    .mac-report:empty,.mac-tun-bar [hidden]{display:none!important}
    .mac-tun-bar,.mac-actions {display:flex;align-items:center;gap:8px;flex-wrap:wrap}
    .mac-tun-bar {font-size:12px;color:var(--text-2)}
    .mac-actions[hidden] {display:none!important}
    .route-card {container-type:inline-size}
    .mac-node-tools {
      display:grid;grid-auto-flow:column;grid-auto-columns:minmax(0,1fr);
      align-items:stretch;width:100%;height:32px;overflow:hidden;
      background:var(--surface-subtle);border:1px solid var(--border-strong);
      border-radius:9px;box-shadow:var(--shadow-btn)
    }
    .mac-node-tools .btn {
      display:inline-flex!important;align-items:center;justify-content:center;
      width:100%;min-width:0;height:100%;padding:0 6px;gap:4px;
      font-size:11.8px;font-weight:580;border:0;border-radius:0;box-shadow:none;background:transparent;
      color:var(--text);transition:background-color .14s ease,color .14s ease
    }
    .mac-node-tools .btn[hidden] {display:none!important}
    .mac-node-tools .btn:not([hidden]) ~ .btn:not([hidden]) {border-left:1px solid var(--border)}
    .mac-node-tools .btn svg {width:13px;height:13px;flex-shrink:0}
    .mac-node-tools .btn:enabled:hover {color:var(--blue-text);background:var(--blue-tint)}
    .mac-node-tools .btn:enabled:active {background:var(--blue-tint-hover);transform:none}
    .mac-node-tools .btn:focus-visible {outline:2px solid var(--blue);outline-offset:-2px}
    .mac-node-tools .btn:disabled {opacity:.42;color:var(--text-3)}
    @container (max-width:330px) {
      .rc-top {min-height:58px}
      .rc-top-right {flex-direction:column;align-items:stretch;gap:4px}
      .rc-top-right .latency-pill {justify-content:center}
      .mac-node-tools .btn {padding:0 5px;font-size:11.5px}
    }
    @container (max-width:255px) {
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
  let lastOfferedUpdate=null;
  let updateBusy=false;
  let updateClientSeq=0;
  function renderUpdateBox(state){
    const box=el('updateBody');
    box.style.whiteSpace='normal';
    const card=document.createElement('div');
    card.className='mac-update-card';
    const curVer=latestStatus?.version||'—';
    const isPreview=curVer.includes('-preview.');
    const pending=state.pendingUpdate!==undefined?state.pendingUpdate:(latestStatus?.pending_update||null);
    const isCorrupt=state.phase==='corrupt'||!!state.pendingCorrupt||!!latestStatus?.pending_corrupt;
    const dl=document.createElement('dl');
    dl.className='mac-update-kv';
    const rows=[
      ['当前版本','v'+curVer+(isPreview?'（预览版 · 可升正式版）':'（正式版）')],
      ['核实代理',state.proxyLabel?(state.proxyLabel+(state.proxyScheme?' · '+state.proxyScheme:'')):(latestStatus?.update_proxy_hint||'未确认可用本机代理')],
      ['发布隔离','仅检查 macos-v*（与 Windows 发布完全隔离）'],
    ];
    const lastTs=latestStatus?.settings?.last_update_check_at||0;
    if(lastTs>0){
      rows.push(['上次检查',new Date(lastTs*1000).toLocaleString('zh-CN',{hour12:false})+' · '+(latestStatus?.settings?.last_update_check_result||'')]);
    }
    if(latestStatus?.settings?.skipped_update_version){
      rows.push(['已跳过版本','v'+latestStatus.settings.skipped_update_version]);
    }
    if(state.tag){
      rows.push(['GitHub 最新','macOS arm64 v'+state.tag+(state.prerelease?'（预览）':'（正式）')]);
      rows.push(['签名状态',state.signed?'Ed25519 + SHA-256 已就绪':'缺少独立 Mac 发布签名']);
    }
    for(const [k,v] of rows){
      const dt=document.createElement('dt');dt.textContent=k;
      const dd=document.createElement('dd');dd.textContent=v;
      dl.append(dt,dd);
    }
    card.append(dl);
    if(isCorrupt){
      const cBanner=document.createElement('div');
      cBanner.className='mac-update-err';
      cBanner.textContent='更新事务记录已损坏（'+(state.pendingCorruptMsg||latestStatus?.pending_corrupt_msg||'格式异常')+'），已阻止叠加安装。可点击下方按钮备份并清理记录。';
      card.append(cBanner);
    }else if(pending){
      const pBanner=document.createElement('div');
      if(pending.phase==='rollbackFailed'){
        pBanner.className='mac-update-err';
        pBanner.textContent='回滚未完成（v'+pending.version+'）。'+(pending.last_error||'请保留现有可运行应用并手动核查登录守护配置。');
      }else if(['preparing','registering','rollingBack'].includes(pending.phase)){
        pBanner.className='mac-update-err';
        pBanner.textContent='检测到上次更新中断（'+pending.phase+' · v'+pending.version+'）。请点击下方「恢复/清理未完成更新」或重新检查。';

      }else{
        pBanner.className='mac-update-ok';
        pBanner.textContent='已并行安装 v'+pending.version+'（待切换，旧版 v'+(pending.previous_version||curVer)+' 完整保留）。请在手动恢复原网络、确认可用后重启切换。';
      }
      card.append(pBanner);
    }
    if(state.phase==='checking'){
      const p=document.createElement('div');p.textContent='正在通过已锁定的代理通道核对 macOS 发布列表（不会回退直连或切换 VPN）…';
      card.append(p);
    }else if(['installing','downloading','verifying','preparing','registering'].includes(state.phase)&&!pending){
      const p=document.createElement('div');p.textContent='正在校验并下载安装包（保持同一个代理线路与协议），当前代理与监控继续运行…';
      card.append(p);
    }else if(state.phase==='error'){
      const err=document.createElement('div');err.className='mac-update-err';
      err.textContent=state.error||'更新失败，现有版本继续运行（未回退直连）';
      card.append(err);
    }else if(state.phase==='installed'||state.phase==='rollbackFailed'||state.phase==='corrupt'){
      // Banner above fully describes the transaction state.
    }else if(state.phase==='idle'){
      const msg=document.createElement('div');msg.textContent='待检查更新，当前版本继续运行。';
      card.append(msg);
    }else if(state.phase==='checked'){
      const msg=document.createElement('div');
      msg.className=state.available?'mac-update-ok':'';
      msg.textContent=state.available
        ?'发现可用更新，可并行下载安装并保留旧版。安装前会再次核验代理线路未变、SHA-256 与 Ed25519 签名。'
        :(state.signed?'当前版本已是最新或无需升级。':'该版本缺少独立 Mac 发布签名，已保留当前版本。');
      card.append(msg);
    }else if(state.phase==='cancelled'){
      const msg=document.createElement('div');msg.textContent='已取消本次操作，当前版本继续运行。';
      card.append(msg);
    }
    const actions=document.createElement('div');actions.className='mac-update-actions';
    if(state.phase!=='checking'&&state.phase!=='installing'&&state.phase!=='downloading'){
      const retryCheck=button('重试检查',()=>runUpdateCheck());
      retryCheck.id='updateRetryBtn';
      actions.append(retryCheck);
    }
    const canInstallNow=!pending&&!isCorrupt&&((state.phase==='checked'&&state.available)||(state.phase==='error'&&lastOfferedUpdate&&!state.needsRecheck));
    if(canInstallNow){
      const installBtn=button(state.phase==='error'?'重试下载':'下载并安装 Mac 版',()=>runUpdateInstall());
      installBtn.id='updateInstallBtn';
      installBtn.className='btn btn-primary btn-sm';
      actions.append(installBtn);
      if(state.tag){
        const skipBtn=button('跳过此版本',async()=>{
          const r=await (await request('/api/update/skip',{body:JSON.stringify({version:state.tag})})).json();
          showToast(r.ok?'已跳过 v'+state.tag:(r.error||'操作失败'));
          await refresh();
          renderUpdateBox({phase:'idle',pendingUpdate:null});
        });
        skipBtn.id='updateSkipBtn';
        actions.append(skipBtn);
      }
    }
    if(!pending&&!isCorrupt&&latestStatus?.update_downloaded_version&&state.phase!=='downloading'&&state.phase!=='installing'){
      const cachedBtn=button('安装已下载缓存 v'+latestStatus.update_downloaded_version,async()=>{
        const r=await (await request('/api/update/install-cached')).json();
        if(!r.ok){showToast(r.error||'安装失败');return;}
        showToast('已并行安装 v'+r.version+'，下次重启自动切换');
        await refresh();
        renderUpdateBox({phase:'installed',tag:r.version,signed:true,available:false,pendingUpdate:r.pending_update});
      });
      cachedBtn.className='btn btn-primary btn-sm';
      actions.append(cachedBtn);
    }
    if(pending&&['switchPending','staged'].includes(pending.phase)&&state.phase!=='downloading'&&state.phase!=='installing'){
      const restartBtn=button('立即更新并重启',async()=>{
        const r=await (await request('/api/update/restart-now')).json();
        if(!r.ok)showToast(r.error||'无法立即重启');
        else showToast('正在切换到 v'+r.version+'…');
      });
      restartBtn.id='updateRestartNowBtn';
      restartBtn.className='btn btn-primary btn-sm';
      restartBtn.disabled=!!(latestStatus?.active||latestStatus?.recovery||latestStatus?.starting||latestStatus?.busy);
      if(restartBtn.disabled)restartBtn.title='先手动恢复原网络并确认可用';
      actions.append(restartBtn);
    }
    if((pending||isCorrupt)&&state.phase!=='downloading'&&state.phase!=='installing'){
      const undoLabel=isCorrupt?'清理损坏记录':(['preparing','registering','rollingBack','rollbackFailed'].includes(pending?.phase)?'恢复/清理未完成更新':'撤销待切换');
      const undoBtn=button(undoLabel,async()=>{
        if(updateBusy)return;
        updateBusy=true;
        const seq=++updateClientSeq;
        try{
          const r=await (await request('/api/update/rollback')).json();
          if(seq!==updateClientSeq)return;
          if(r.cancelled){showToast('已取消操作，保留当前状态');return;}
          if(!r.ok){showToast(r.error||'恢复失败');renderUpdateBox({...state,phase:'error',error:r.error||'恢复失败',pendingUpdate:pending,pendingCorrupt:isCorrupt});return;}
          showToast(isCorrupt?'已清理损坏记录':'已撤销待切换更新，保留当前版本');
          lastOfferedUpdate=null;
          await refresh();
          renderUpdateBox({phase:'idle',available:false,signed:false,pendingUpdate:null,pendingCorrupt:false});
        }catch{
          if(seq===updateClientSeq)renderUpdateBox({...state,phase:'error',error:'无法连接本地守护服务，撤销未确认',pendingUpdate:pending,pendingCorrupt:isCorrupt});
        }finally{
          if(seq===updateClientSeq)updateBusy=false;
        }
      });
      undoBtn.id='updateRollbackBtn';
      actions.append(undoBtn);
    }
    card.append(actions);
    const note=document.createElement('div');note.className='mac-update-note';
    note.textContent='安全约束：检查、分页、下载签名、下载 ZIP 及重定向均锁定同一次确认的代理端口、线路与协议（HTTP 或 SOCKS5H），严禁直连回退与自动更换 VPN。';
    card.append(note);
    box.replaceChildren(card);
  }
  async function runUpdateCheck(){
    if(updateBusy)return;
    updateBusy=true;
    const seq=++updateClientSeq;
    lastOfferedUpdate=null;
    renderUpdateBox({phase:'checking'});
    try{
      const data=await (await request('/api/update/check')).json();
      if(seq!==updateClientSeq)return;
      if(!data.ok){
        lastOfferedUpdate=null;
        renderUpdateBox({phase:'error',error:data.error,needsRecheck:true,proxyLabel:data.proxy_label,proxyScheme:data.proxy_scheme,pendingUpdate:data.pending_update});
        return;
      }
      lastOfferedUpdate=data.available?data:null;
      renderUpdateBox({
        phase:data.pending_update?.phase==='rollbackFailed'?'rollbackFailed':'checked',
        tag:data.tag||data.version,signed:!!data.signed,available:!!data.available,
        prerelease:!!data.prerelease,proxyLabel:data.proxy_label,proxyScheme:data.proxy_scheme,
        pendingUpdate:data.pending_update
      });
    }catch{
      if(seq!==updateClientSeq)return;
      lastOfferedUpdate=null;
      renderUpdateBox({phase:'error',needsRecheck:true,error:'无法连接本地守护服务'});
    }finally{
      if(seq===updateClientSeq)updateBusy=false;
    }
  }
  async function runUpdateInstall(){
    if(updateBusy||!lastOfferedUpdate)return;
    updateBusy=true;
    const seq=++updateClientSeq;
    const offeredSnap=lastOfferedUpdate;
    renderUpdateBox({phase:'installing',tag:offeredSnap.tag||offeredSnap.version,signed:offeredSnap.signed,proxyLabel:offeredSnap.proxy_label,proxyScheme:offeredSnap.proxy_scheme});
    try{
      const res=await (await request('/api/update/install')).json();
      if(seq!==updateClientSeq)return;
      if(res.cancelled){
        renderUpdateBox({phase:'cancelled',tag:offeredSnap.tag,signed:offeredSnap.signed,available:true,proxyLabel:offeredSnap.proxy_label,proxyScheme:offeredSnap.proxy_scheme});
        return;
      }
      if(!res.ok){
        if(res.needs_recheck)lastOfferedUpdate=null;
        renderUpdateBox({phase:'error',error:res.error,needsRecheck:!!res.needs_recheck,proxyLabel:res.proxy_label||offeredSnap.proxy_label,proxyScheme:res.proxy_scheme||offeredSnap.proxy_scheme});
        return;
      }
      lastOfferedUpdate=null;
      await refresh();
      renderUpdateBox({phase:'installed',tag:res.version,signed:true,available:false,proxyLabel:res.proxy_label,proxyScheme:res.proxy_scheme,pendingUpdate:res.pending_update});
    }catch{
      if(seq!==updateClientSeq)return;
      lastOfferedUpdate=null;
      renderUpdateBox({phase:'error',needsRecheck:true,error:'下载期间未收到本地守护响应，请重试检查'});
    }finally{
      if(seq===updateClientSeq)updateBusy=false;
    }
  }
  openUpdateModal=async()=>{
    el('updateModal').classList.add('open');
    try{
      const st=await (await request('/api/update/status')).json();
      if(st.ok&&st.downloading){
        renderUpdateBox({phase:st.phase==='checking'?'checking':'downloading',tag:st.offer_version,proxyLabel:st.proxy_label,proxyScheme:st.proxy_scheme,pendingUpdate:st.pending_update});
        return;
      }
      if(st.ok&&st.pending_corrupt){
        renderUpdateBox({phase:'corrupt',pendingCorrupt:true,pendingCorruptMsg:st.pending_corrupt_msg,proxyLabel:st.proxy_label,proxyScheme:st.proxy_scheme});
        return;
      }
      if(st.ok&&st.pending_update){
        renderUpdateBox({phase:['rollbackFailed','preparing','registering','rollingBack'].includes(st.phase)?st.phase:'installed',pendingUpdate:st.pending_update,proxyLabel:st.proxy_label,proxyScheme:st.proxy_scheme});
        return;
      }
    }catch{}
    await runUpdateCheck();
  };
  const bar = document.querySelector('.parent-top-line');
  const mode=bar.querySelector('.layer-pill');
  bar.lastElementChild.replaceChildren();
  function button(label,callback) {
    const b=document.createElement('button');
    b.className='btn btn-sm';b.textContent=label;b.onclick=callback;
    return b;
  }
  const scan=button('扫描本机 VPN',()=>action('channels/refresh'));
  const manageSubsBtn=button('管理已有订阅',()=>openSourceModal());
  manageSubsBtn.id='macManageSubsBtn';
  manageSubsBtn.className='btn btn-tinted btn-sm';
  const japan=button('三组改用当前日本节点并接管',()=>{chosenSlot.clear();toggleProxy('japan');});
  japan.title='已禁用自动断开第三方 VPN，仅保留历史兼容';
  japan.style.display='none';
  const useCurrent=button('沿用当前三组',()=>action('use-current'));
  bar.lastElementChild.append(scan,manageSubsBtn,useCurrent,button('多设备出口',()=>action('peer')),button('重设独立出口锁',()=>action('unlock')));
  // Multi-subscription library modal (separates saved subscription library from active Channel 1/2 slots).
  function renderMultiSubModal(){
    const d=latestStatus;
    const modal=el('sourceModal');
    const detailPane=el('mdDetailPane');
    const md=modal.querySelector('.master-detail');
    if(md)md.style.gridTemplateColumns='1fr';
    const side=modal.querySelector('.md-sidebar');
    if(side)side.style.display='none';
    const footer=modal.querySelector('.md-footer');
    if(footer)footer.firstElementChild.textContent='多份订阅长期独立保存，两条运行通道与订阅库分开管理。HTTPS 订阅地址由 macOS 钥匙串加密保存，不改动第三方 VPN 原配置。';
    const headBtns=modal.querySelector('.modal-head > div');
    if(headBtns){
      headBtns.replaceChildren(
        button('导入本地 YAML/JSON',async()=>{const r=await (await request('/api/subscriptions/save-local')).json(); if(r.ok&&!r.cancelled){showToast('已保存本地订阅');await refresh();renderMultiSubModal();}else if(!r.ok)showToast(r.error);}),
        button('添加 HTTPS 订阅（钥匙串）',async()=>{const r=await (await request('/api/online')).json(); if(r.ok){showToast('已安全保存在线订阅');await refresh();renderMultiSubModal();}else showToast(r.error);}),
        button('重新扫描本机 VPN',async()=>{await action('channels/refresh');renderMultiSubModal();}),
        button('关闭',()=>closeModal('sourceModal'))
      );
    }
    if(!d){detailPane.textContent='正在加载订阅库…';return;}
    const list=d.subscriptions||[];
    const wrap=document.createElement('div');wrap.className='mac-sub-list';
    if(!list.length){
      const empty=document.createElement('div');empty.className='empty-state';
      empty.textContent='未发现可用订阅。请扫描本机 VPN，或选择「跟随 VPN 端口」使用已有客户端。';
      wrap.append(empty);
    }
    for(const item of list){
      const isMain=d.source_ids[0]===item.id, isSec=d.dual&&d.source_ids[1]===item.id;
      const card=document.createElement('div');
      card.className='mac-sub-card'+(isMain?' primary':'');
      const top=document.createElement('div');top.className='mac-sub-top';
      const titleWrap=document.createElement('div');
      const strong=document.createElement('strong');strong.textContent=item.title;
      const tags=document.createElement('div');tags.className='mac-up-tags';tags.style.marginTop='4px';
      const addTag=(txt,blue)=>{const t=document.createElement('span');t.className='mac-up-tag'+(blue?' blue':'');t.textContent=txt;tags.append(t);};
      addTag(item.vendor,false);
      if(item.kind==='https_online')addTag('钥匙串加密保存',true);
      else if(item.saved_vault)addTag('已保存（重启恢复）',false);
      else addTag('本机只读发现',false);
      if(isMain)addTag('主通道 1',true);
      if(isSec)addTag('备用通道 2',true);
      if(item.active)addTag('默认主订阅',false);
      addTag(item.count+' 节点',false);
      titleWrap.append(strong,tags);
      const act=document.createElement('div');act.className='mac-sub-actions';
      const dis=!!d.active||!!d.starting;
      const slot0Pinned=!!(d.active&&d.slot_pinned&&d.slot_pinned[0]);
      const slot1Pinned=!!(d.active&&d.slot_pinned&&d.slot_pinned[1]);
      const use1=button('主通道 1',async()=>{const r=await (await request('/api/channels/switch?'+new URLSearchParams({slot:'1',id:item.id}))).json();showToast(r.ok?'已切换主通道 1':r.error);await refresh();renderMultiSubModal();});
      use1.disabled=!!d.starting||!!d.scanning||slot0Pinned||isMain;
      act.append(use1);
      if(d.dual){
        const use2=button('备用通道 2',async()=>{const r=await (await request('/api/channels/switch?'+new URLSearchParams({slot:'2',id:item.id}))).json();showToast(r.ok?'已切换备用通道 2':r.error);await refresh();renderMultiSubModal();});
        use2.disabled=!!d.starting||!!d.scanning||slot1Pinned||isSec||isMain;
        act.append(use2);
      }
      const setDef=button('设为默认主订阅',async()=>{const r=await (await request('/api/subscriptions/set-primary',{body:JSON.stringify({id:item.id})})).json();showToast(r.ok?'已设为默认主订阅':r.error);await refresh();renderMultiSubModal();});
      setDef.disabled=dis||item.active;
      act.append(setDef);
      if(item.saved_vault){
        const ref=button('刷新',async()=>{const r=await (await request('/api/sources/refresh',{body:JSON.stringify({id:item.id})})).json();showToast(r.ok?'刷新完成（固定节点未变更）':r.error);await refresh();renderMultiSubModal();});
        ref.disabled=dis;
        const ren=button('重命名',async()=>{
          const nextName=prompt('输入新订阅名称',item.title);
          if(!nextName||!nextName.trim())return;
          const r=await (await request('/api/subscriptions/rename',{body:JSON.stringify({id:item.id,title:nextName.trim()})})).json();
          showToast(r.ok?'已重命名':r.error);await refresh();renderMultiSubModal();
        });
        ren.disabled=dis;
        const del=button('删除',async()=>{
          if(!confirm('从订阅库移除「'+item.title+'」？（不会删除第三方 VPN 的原配置文件）'))return;
          const r=await (await request('/api/subscriptions/delete',{body:JSON.stringify({id:item.id})})).json();
          showToast(r.ok?'已从订阅库移除':r.error);await refresh();renderMultiSubModal();
        });
        del.disabled=dis;
        act.append(ref,ren,del);
      }
      top.append(titleWrap,act);
      card.append(top);
      const metaLine=[item.masked_hint,item.quota_text,item.expire_text].filter(Boolean).join(' · ');
      if(metaLine){const sm=document.createElement('small');sm.style.color='var(--text-3)';sm.textContent=metaLine;card.append(sm);}
      if(item.last_refresh_error){
        const err=document.createElement('div');err.className='mac-inline-note bad';
        err.textContent='上次刷新失败：'+item.last_refresh_error+'（已保留上一份有效配置）';
        card.append(err);
      }
      wrap.append(card);
    }
    detailPane.replaceChildren(wrap);
  }
  openSourceModal=()=>{el('sourceModal').classList.add('open');renderMultiSubModal();};
  const modeBar=document.createElement('div');modeBar.className='mac-mode-bar';
  const modeLabel=document.createElement('span');modeLabel.className='parent-step-label';modeLabel.textContent='工作模式';
  const modePortBtn=button('跟随 VPN 端口',()=>switchOperatingMode('port'));
  const modeSubBtn=button('使用已有 VPN 订阅（分组选国）',()=>switchOperatingMode('subscription'));
  modeBar.append(modeLabel,modeSubBtn,modePortBtn);
  const vpnHint=document.createElement('div');
  vpnHint.className='setting-desc';
  vpnHint.style.cssText='margin:4px 0 10px;line-height:1.5';
  const more=button('更多 ▾',()=>{
    tools.hidden=!tools.hidden;
    more.textContent=tools.hidden?'更多 ▾':'收起 ▴';
    more.setAttribute('aria-expanded',String(!tools.hidden));
  });
  const tools=document.createElement('div');tools.className='mac-tools';tools.hidden=true;
  more.setAttribute('aria-expanded','false');
  const actions=bar.lastElementChild;
  tools.append(modeBar,vpnHint,...Array.from(actions.children).slice(3));
  actions.append(more);
  el('channelRow2').after(tools);
  async function switchOperatingMode(target){
    const d=latestStatus;
    if(!d||d.active||d.starting||d.operating_mode===target)return;
    const res=await (await request('/api/mode/set',{body:JSON.stringify({mode:target})})).json();
    showToast(res.ok?(target==='port'?'已切换至上游端口模式，不会改动第三方 VPN':'已切换至已有 VPN 订阅模式'):(res.error||'切换模式失败'));
    lastSig={};await refresh();
  }
  const upstreamPanel=document.createElement('div');upstreamPanel.className='mac-upstream-panel';upstreamPanel.hidden=true;
  const upHead=document.createElement('div');upHead.className='mac-upstream-actions';
  const upScanBtn=button('刷新端口发现',()=>action('upstreams/scan'));
  const upPortInp=document.createElement('input');upPortInp.type='number';upPortInp.min='1024';upPortInp.max='65535';
  upPortInp.placeholder='手动端口（如 7890）';upPortInp.className='mac-input';upPortInp.style.width='165px';
  const upNameInp=document.createElement('input');upNameInp.type='text';upNameInp.placeholder='备注名（可选）';
  upNameInp.className='mac-input';upNameInp.style.width='150px';
  const upAddBtn=button('添加本机端口',async()=>{
    const res=await (await request('/api/upstreams/add',{body:JSON.stringify({port:upPortInp.value,label:upNameInp.value})})).json();
    if(!res.ok){showToast(res.error||'添加失败');return;}
    upPortInp.value='';upNameInp.value='';showToast('已添加并核验本机端口');await refresh();
  });
  const upHint=document.createElement('div');upHint.className='sec-hint';
  const upList=document.createElement('div');upList.className='mac-upstream-list';
  upHead.append(upScanBtn,upPortInp,upNameInp,upAddBtn);
  upstreamPanel.append(upHead,upHint,upList);
  bar.after(upstreamPanel);
  let upSig='';
  function renderUpstreams(d){
    const isPort=d.operating_mode==='port';
    vpnHint.textContent=isPort?'使用已运行的 VPN 端口。共用一个端口时，出口跟随该 VPN 的规则。':'使用你在其他 VPN 已有的订阅，无需另购套餐。选国家和节点后确认，仅对应分组重连。';
    modePortBtn.className='btn btn-sm'+(isPort?' btn-primary':'');
    modeSubBtn.className='btn btn-sm'+(!isPort?' btn-primary':'');
    modePortBtn.disabled=modeSubBtn.disabled=!!(d.active||d.starting);
    upstreamPanel.hidden=!isPort;
    el('channelRow1').hidden=isPort;
    el('channelRow2').hidden=isPort||!d.dual;
    if(isPort&&tools.hidden&&tools.dataset.port!=='yes'){tools.hidden=false;more.textContent='收起 ▴';more.setAttribute('aria-expanded','true');}
    tools.dataset.port=isPort?'yes':'no';
    if(!isPort)return;
    upScanBtn.disabled=!!(d.scanning_upstreams||d.active);
    upAddBtn.disabled=!!d.active;
    upHint.textContent=d.shared_upstream_warning||'点击可用端口作为默认上游；多端口时可在下方每张卡片中单独绑定。';
    const items=d.upstreams||[];
    const next=JSON.stringify([items,d.primary_upstream_port,d.active]);
    if(next===upSig)return;
    upSig=next;
    upList.replaceChildren();
    if(!items.length){
      upList.textContent='未发现兼容的本机代理端口，可先启动 VPN 客户端或手动添加端口。';
      return;
    }
    for(const item of items){
      const card=document.createElement('div');
      const selected=item.usable&&item.port===d.primary_upstream_port;
      card.className='mac-upstream-item'+(item.usable?' usable':' disabled')+(selected?' selected':'');
      const top=document.createElement('strong');
      top.textContent=item.label;
      const cap=document.createElement('span');
      cap.textContent=item.capability_text;
      const tagRow=document.createElement('div');
      tagRow.className='mac-up-tags';
      if(selected){const t=document.createElement('span');t.className='mac-up-tag blue';t.textContent='默认上游';tagRow.append(t);}
      if(item.system_proxy_target){const t=document.createElement('span');t.className='mac-up-tag';t.textContent='系统代理';tagRow.append(t);}
      const meta=document.createElement('small');
      meta.textContent=item.note||(item.owner_name?'进程: '+item.owner_name:'');
      card.append(top,cap);
      if(tagRow.childElementCount)card.append(tagRow);
      card.append(meta);
      if(item.usable&&!d.active){
        card.onclick=async()=>{
          const res=await (await request('/api/upstreams/bind',{body:JSON.stringify({port:String(item.port)})})).json();
          if(!res.ok)showToast(res.error);else showToast('已设为默认上游 127.0.0.1:'+item.port);
          upSig='';await refresh();
        };
      }
      if(item.manual&&!d.active){
        const rm=button('移除',async ev=>{
          ev.stopPropagation();
          const res=await (await request('/api/upstreams/remove',{body:JSON.stringify({port:String(item.port)})})).json();
          if(!res.ok)showToast(res.error);upSig='';await refresh();
        });
        rm.classList.add('btn-xs');rm.style.justifySelf='start';rm.style.marginTop='4px';
        card.append(rm);
      }
      upList.append(card);
    }
  }
  let promoting=false;
  const promote=button('交换主备顺序',async()=>{
    if(promote.disabled||promoting||el('quickSubSel2').value!==latestStatus.source_ids[1]&&latestStatus.source_ids[1])return;
    promoting=promote.disabled=true;
    try{
      const result=await (await request('/api/channels/promote')).json();
      if(result.ok){chosenSlot.clear();lastSig={};}
      showToast(result.ok?'已交换顺序，出口未变。换线请在对应应用组选择通道和节点。':result.error||'未能调整主备通道');
    }catch{showToast('未收到本机响应，请核对主备通道');}
    finally{promoting=false;await refresh();}
  });
  promote.classList.add('mac-promote');
  promote.disabled=true;
  actions.insertBefore(promote,more);
  const slots=[1,2].map(slot=>{
    const row=el('channelRow'+slot),box=row.querySelector('.parent-pickers');
    const vendor=el('quickChannelSel'+(slot===1?'':'2')),sub=el('quickSubSel'+(slot===1?'':'2'));
    const label=document.createElement('span'),count=document.createElement('span');
    for(const n of [label,count])n.className='parent-step-label';
    let autoSwitching=false;
    let signature='';
    const doSwitch=async targetID=>{
      if(!targetID||autoSwitching||!latestStatus)return;
      const curID=latestStatus.source_ids[slot-1];
      if(targetID===curID)return;
      if(latestStatus.active||latestStatus.scanning||latestStatus.starting)return;
      autoSwitching=true;
      vendor.disabled=sub.disabled=apply.disabled=true;
      try{
        const data=await (await request('/api/channels/switch?'+new URLSearchParams({slot,id:targetID}))).json();
        if(!data.ok){
          showToast(data.error||'切换订阅失败');
          signature='';
        }else{
          const item=latestStatus.subscriptions?.find(x=>x.id===targetID);
          showToast('已切换'+(slot===1?'主通道 1':'备用通道 2')+(item?'：'+item.title:''));
          signature='';
          lastSig={};
        }
      }catch{
        showToast('切换订阅失败，请重试');
        signature='';
      }finally{
        autoSwitching=false;
        document.activeElement?.blur();
        await refresh();
      }
    };
    const apply=button('载入订阅',()=>doSwitch(sub.value));
    const reload=button('刷新',()=>action('sources/refresh?slot='+slot));
    const online=button('HTTPS 导入',()=>action('online?slot='+slot));
    const file=button('导入文件',()=>action('import?slot='+slot));
    const target=document.createElement('select'),node=document.createElement('select');
    target.className='mac-select quick-group';node.className='mac-select quick-node';
    target.setAttribute('aria-label','通道 '+slot+' 的目标应用组');
    node.setAttribute('aria-label','通道 '+slot+' 的同国节点');
    const arrow=document.createElement('span');arrow.className='cascade-arrow';arrow.textContent='→';
    const extra=document.createElement('div');extra.className='mac-slot-extra';tools.append(extra);
    const applyLive=button('立即应用',async()=>{
      const d=latestStatus,l=d.route_lines.find(x=>x.id===target.value);
      if(!d.active||!l||!l.can_switch||!node.value||locked(d)||applyLive.disabled)return;
      const body={slot:String(slot),source:sub.value,group:l.id,name:node.value};
      saving=l.id;applyLive.disabled=true;
      try{
        const r=await(await request('/api/channels/apply',{body:JSON.stringify(body)})).json();
        if(r.ok){
          chosenSlot.delete(JSON.stringify([l.id,l.country,d.source_ids]));
          showToast('正在核验'+l.name+'的新出口，确认后仅本组重连');
          signature='';
        }else showToast(r.error||'未切换，原节点保留');
      }catch{showToast('未收到本机响应，请核对线路');}
      finally{saving=null;await refresh();}
    });
    applyLive.className='btn btn-primary btn-sm quick-apply';
    function updateLive(d,reset=false){
      const old=target.dataset.touched?target.value:'';
      const allowed=d.route_lines.filter(x=>x.can_switch);
      const selected=allowed.find(x=>x.id===old)||allowed.find(x=>x.node.startsWith(slot+' · '))||allowed[0];
      const busy=locked(d)||d.scanning||autoSwitching;
      updateMenu(target,d.route_lines.map((x,i)=>[['ChatGPT / Codex','Gemini / Antigravity','浏览器'][i],x.id,!x.can_switch]),selected?.id||'',busy||!selected);
      const item=d.subscriptions.find(s=>s.id===sub.value);
      const options=(item?.node_names||[]).filter(n=>n.country===selected?.country);
      const active=d.source_ids.indexOf(sub.value)+1;
      const bound=active&&selected?.node.startsWith(active+' · ')?selected.node.slice(4):'';
      const current=options.some(n=>n.name===bound)?bound:'';
      const currentKey=JSON.stringify([sub.value,selected?.id,selected?.country,selected?.node]);
      const next=!reset&&node.dataset.key===currentKey&&options.some(n=>n.name===node.value)?node.value:(current||'');
      node.dataset.key=currentKey;
      const hint=!selected?'暂无可切换组':!options.length?'该地区无节点':'选择同国节点';
      updateMenu(node,[[hint,'',true],...options.map(n=>[(n.name===current?'✓ ':'')+n.name,n.name])],next,busy||!options.length);
      node.title=node.value||hint;
      applyLive.disabled=busy||!selected||!node.value||node.value===current||!!item?.quota_exhausted;
      applyLive.title=item?.quota_exhausted?'订阅流量已用尽或已到期':node.value===current?'已在使用此节点':'核验后仅切换选中的应用组';
    }
    target.onchange=()=>{target.dataset.touched='1';updateLive(latestStatus,true);};
    node.onchange=()=>updateLive(latestStatus);
    vendor.onchange=()=>{
      populate(latestStatus,vendor.value,'');
      if(latestStatus.active){updateLive(latestStatus,true);return;}
      const curID=latestStatus?.source_ids?.[slot-1]||'';
      if(sub.value&&sub.value!==curID)doSwitch(sub.value);
    };
    sub.onchange=()=>{
      if(latestStatus.active){updateLive(latestStatus,true);return;}
      apply.disabled=!sub.value;
      if(slot===2)promote.disabled=sub.value!==latestStatus.source_ids[1]||!sub.value||locked(latestStatus);
      const curID=latestStatus?.source_ids?.[slot-1]||'';
      if(sub.value&&sub.value!==curID)doSwitch(sub.value);
    };
    box.replaceChildren(label,vendor,arrow,sub,target,node,applyLive,apply);
    extra.append(count,file,online,reload);
    box.style.flexWrap='wrap';
    sub.style.maxWidth='330px';
    function populate(d,v,id){
      const entries=(d?.subscriptions||[]).filter(x=>x.vendor===v&&(d.active||!d.dual||x.id!==d.source_ids[2-slot]));
      sub.replaceChildren(...entries.map(x=>new Option(
        x.title+(x.quota_exhausted?' · 已耗尽/过期':'')+(x.active?' · 原客户端当前':'')+' · '+x.count+' 节点',x.id)));
      if(!entries.length)sub.add(new Option('请选择可用订阅',''));
      if(entries.some(x=>x.id===id))sub.value=id;
      const sp=!!(d?.active&&d?.slot_pinned&&d?.slot_pinned[slot-1]);
      apply.disabled=!sub.value||sp||!!d?.scanning||!!d?.starting;
      apply.hidden=!sub.value||sub.value===id;
    }
    return d=>{
      extra.hidden=d.operating_mode==='port'||(slot===2&&!d.dual);
      if(slot===2)promote.hidden=extra.hidden;
      if(d.operating_mode==='port'){row.style.display='none';return;}
      box.classList.toggle('quick-live',!!d.active);
      target.hidden=node.hidden=applyLive.hidden=!d.active;
      row.style.display=slot===1||d.dual?'':'none';
      if(slot===2&&!d.dual){promote.disabled=true;signature='';return;}
      const id=d.source_ids[slot-1], item=d.subscriptions.find(x=>x.id===id);
      const slotPinned=!!(d.active&&d.slot_pinned&&d.slot_pinned[slot-1]);
      label.textContent=slot===1?'主通道 1':'备用通道 2';
      if(slot===2){
        promote.disabled=promoting||d.scanning||locked(d)||!d.sources_loaded[1];
        promote.title=!d.sources_loaded[1]?'请先载入备用订阅':'仅调整订阅顺序，不切换应用出口。';
      }
      const qMeta=[item?.quota_text,item?.expire_text].filter(Boolean).join(' · ');
      const ownershipTag=d.active&&d.owned?(slotPinned?'使用中':'已就绪（未占用）'):(item?'已载入，未接管':'');
      count.textContent=d.source_issues[slot-1]||(!d.sources_loaded[slot-1]?'尚未选择':
        (item?.title||(d.online[slot-1]?'HTTPS':'本地文件'))+' · '+ownershipTag+' · '+d.counts[slot-1]+' 节点'+(qMeta?' · '+qMeta:''));
      count.textContent=label.textContent+' · '+count.textContent;
      const next=JSON.stringify([d.subscriptions.map(s=>[s.id,s.vendor,s.title,s.count,s.active,s.quota_exhausted]),id,d.active,d.scanning,d.sources_loaded[slot-1],d.dual,d.source_ids,slotPinned]);
      if(next!==signature&&!autoSwitching&&document.activeElement!==vendor&&document.activeElement!==sub){
        signature=next;
        const choices=Array.from(new Set(d.subscriptions.filter(x=>d.active||!d.dual||x.id!==d.source_ids[2-slot]).map(x=>x.vendor)));
        vendor.replaceChildren(...choices.map(v=>new Option(v,v)));
        if(!choices.length)vendor.add(new Option(d.scanning?'正在发现…':'未发现本地订阅',''));
        if(item)vendor.value=item.vendor;
        populate(d,vendor.value,id);
      }
      vendor.disabled=sub.disabled=d.scanning||autoSwitching||locked(d);
      if(d.active)updateLive(d);
      file.disabled=online.disabled=d.active||d.scanning;
      reload.disabled=d.active||!d.sources_loaded[slot-1]||d.scanning;
      apply.hidden=!!d.active||!sub.value||sub.value===id;
      apply.disabled=d.scanning||slotPinned||autoSwitching||!!d.starting||!sub.value||sub.value===id;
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
      path==='tun'?false:
      path==='draft/cancel'?true:
      path==='group/recover'?!!(d?.active&&(line?.blocked_group||line?.lease_expired)&&line?.group_state!=='recovering'):
      path==='upstreams/bind'?!d?.active:
      body.action==='set_bypass'?d?.active&&!d.clash_tun:
      !d?.active||(path==='select'?line?.can_switch:line?.can_country);
    if(!line||locked(d)||!allowed)return;
    saving=id;
    document.querySelectorAll('.route-card select, .route-card button').forEach(m=>m.disabled=true);
    if(d.active&&path==='select')showToast('正在快速核验新节点 IPv4…');
    try{
      const data=await (await request('/api/'+path,{body:JSON.stringify(body)})).json();
      const okMsg=typeof message==='function'?message(data):message;
      showToast(data.ok?okMsg:(data.error||'操作失败，请核对当前线路'));
    }catch{showToast('未收到本机响应，请核对当前线路');}
    finally{
      // Keep the selected subscription visible until the asynchronous switch finishes.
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
  const closeTun=button('关闭 TUN 并接管',()=>{});
  closeTun.id='macCloseTun';
  closeTun.hidden=true;
  const localOnlyBtn=button('仅开启本地入口（不改系统代理）',()=>toggleProxy('local'));
  localOnlyBtn.id='macLocalOnlyBtn';
  localOnlyBtn.className='btn btn-sm';
  localOnlyBtn.hidden=true;
  tunBar.className='mac-tun-bar';
  const exclusiveBtn=button('停止其他代理并接管',()=>toggleProxy('exclusive'));
  exclusiveBtn.id='macExclusive';
  exclusiveBtn.className='btn btn-sm';
  exclusiveBtn.title='先核验固定节点，再经确认停止 Clash Verge 和阡陌星云后台服务';
  tunBar.replaceChildren(tunLabel,exclusiveBtn,localOnlyBtn,closeTun);
  const directTab=el('seg-whitelist');
  directTab.addEventListener('click',()=>{
    if(latestStatus&&!latestStatus.app_scan&&(!latestStatus.active||!(latestStatus.local_apps||[]).length))action('domestic/scan');
  });
  directTab.querySelector('span').textContent='大陆应用直连';
  const scanApps=button('重新扫描应用',()=>action('domestic/scan'));
  const localPanel=el('pane-whitelist'),localGrid=document.createElement('div');
  localGrid.id='domesticList';
  localGrid.className='mac-dom-grid';
  const help=document.createElement('p');
  help.className='sec-hint';
  help.textContent='勾选的应用在稳定器独立运行时使用本地公网 IP。支持全选、反选、Shift 连续多选及批量修改；代理运行时修改对新连接立即生效，手动分流规则优先。';
  const search=document.createElement('input');search.type='search';search.placeholder='按应用名称或标识筛选';search.className='mac-input';
  search.style.cssText='width:240px;flex:0 1 240px';
  const countLabel=document.createElement('span');countLabel.className='sec-hint';
  const domTopBar=document.createElement('div');domTopBar.className='mac-dom-bar';
  domTopBar.append(search,scanApps,countLabel);
  let domBatchMode=false;
  let domDraft=new Map();
  let domLastIdx=-1;
  let domBusy=false;
  function visibleDomesticApps(){
    const list=latestStatus?.local_apps||[];
    const q=search.value.toLowerCase().trim();
    return list.filter(a=>(a.name+' '+a.id).toLowerCase().includes(q));
  }
  function domDiff(){
    const list=latestStatus?.local_apps||[];
    const enable=[],disable=[];
    for(const a of list){
      const cur=domDraft.has(a.id)?domDraft.get(a.id):a.enabled;
      if(cur&&!a.enabled)enable.push(a.id);
      else if(!cur&&a.enabled)disable.push(a.id);
    }
    return {enable,disable,total:enable.length+disable.length};
  }
  async function commitDomesticBatch(payload,okText){
    if(domBusy)return;
    domBusy=true;localSignature='';renderWhitelist();
    try{
      const data=await (await request('/api/domestic/batch',{body:JSON.stringify(payload)})).json();
      if(!data.ok){showToast(data.error||'批量修改失败');return false;}
      if(data.cancelled){showToast('已取消批量修改');return false;}
      const liveNote=latestStatus?.active?'（新连接立即生效）':'';
      showToast((typeof okText==='function'?okText(data):okText)+liveNote);
      return true;
    }catch{showToast('未收到本机响应');return false;}
    finally{domBusy=false;localSignature='';await refresh();}
  }
  const domSelectAllBtn=button('全选当前',async()=>{
    const vis=visibleDomesticApps();
    if(!vis.length)return;
    if(domBatchMode){vis.forEach(a=>domDraft.set(a.id,true));localSignature='';renderWhitelist();return;}
    await commitDomesticBatch({ids:vis.map(a=>a.id).join(','),enabled:'1'},d=>'已全选 '+vis.length+' 款应用直连');
  });
  domSelectAllBtn.id='macDomSelectAll';
  const domClearAllBtn=button('全不选',async()=>{
    const vis=visibleDomesticApps();
    if(!vis.length)return;
    if(domBatchMode){vis.forEach(a=>domDraft.set(a.id,false));localSignature='';renderWhitelist();return;}
    await commitDomesticBatch({ids:vis.map(a=>a.id).join(','),enabled:'0'},()=>'已取消当前 '+vis.length+' 款应用直连');
  });
  domClearAllBtn.id='macDomClearAll';
  const domInvertBtn=button('反选',async()=>{
    const vis=visibleDomesticApps();
    if(!vis.length)return;
    if(domBatchMode){
      vis.forEach(a=>domDraft.set(a.id,!(domDraft.has(a.id)?domDraft.get(a.id):a.enabled)));
      localSignature='';renderWhitelist();return;
    }
    const enable=vis.filter(a=>!a.enabled).map(a=>a.id);
    const disable=vis.filter(a=>a.enabled).map(a=>a.id);
    await commitDomesticBatch({enable_ids:enable.join(','),disable_ids:disable.join(',')},d=>'已反选更新 '+(d.updated??vis.length)+' 款应用');
  });
  domInvertBtn.id='macDomInvert';
  const domPresetsBtn=button('仅选预设',async()=>{
    const list=latestStatus?.local_apps||[];
    if(domBatchMode){list.forEach(a=>domDraft.set(a.id,!!a.preset));localSignature='';renderWhitelist();return;}
    await commitDomesticBatch({mode:'presets'},()=>'已恢复仅预设大陆应用直连');
  });
  domPresetsBtn.id='macDomPresets';
  const domBatchToggle=button('批量多选',()=>{
    const list=latestStatus?.local_apps||[];
    if(!domBatchMode){
      domBatchMode=true;
      domDraft=new Map(list.map(a=>[a.id,!!a.enabled]));
      domLastIdx=-1;
    }else{
      domBatchMode=false;domDraft.clear();domLastIdx=-1;
    }
    localSignature='';renderWhitelist();
  });
  domBatchToggle.id='macDomBatchToggle';
  const domBatchSave=button('保存修改',async()=>{
    const diff=domDiff();
    if(!diff.total){domBatchMode=false;domDraft.clear();localSignature='';renderWhitelist();return;}
    const ok=await commitDomesticBatch(
      {enable_ids:diff.enable.join(','),disable_ids:diff.disable.join(',')},
      d=>'已批量保存 '+(d.updated??diff.total)+' 款应用修改'
    );
    if(ok){domBatchMode=false;domDraft.clear();domLastIdx=-1;localSignature='';renderWhitelist();}
  });
  domBatchSave.id='macDomBatchSave';
  domBatchSave.className='btn btn-primary btn-sm';
  domBatchSave.hidden=true;
  const domBatchCancel=button('取消',()=>{
    domBatchMode=false;domDraft.clear();domLastIdx=-1;localSignature='';renderWhitelist();
  });
  domBatchCancel.id='macDomBatchCancel';
  domBatchCancel.hidden=true;
  const domActionBar=document.createElement('div');domActionBar.className='mac-dom-actions';
  domActionBar.append(domSelectAllBtn,domClearAllBtn,domInvertBtn,domPresetsBtn,domBatchToggle,domBatchSave,domBatchCancel);
  localPanel.replaceChildren(help,domTopBar,domActionBar,localGrid);
  let localSignature='';
  search.oninput=()=>{domLastIdx=-1;renderWhitelist();};
  renderWhitelist=()=>{
    const d=latestStatus;
    if(!d?.local_apps)return;
    const query=search.value.toLowerCase().trim();
    const draftSnap=domBatchMode?Array.from(domDraft.entries()):[];
    const next=JSON.stringify([d.local_apps,d.app_scan,d.active,query,domBatchMode,draftSnap,domBusy]);
    if(next===localSignature)return;
    localSignature=next;
    const vis=visibleDomesticApps();
    const disabled=!!d.app_scan||domBusy;
    scanApps.disabled=disabled;
    domSelectAllBtn.disabled=disabled||!vis.length;
    domClearAllBtn.disabled=disabled||!vis.length;
    domInvertBtn.disabled=disabled||!vis.length;
    domPresetsBtn.disabled=disabled||!d.local_apps.length;
    domBatchToggle.disabled=disabled||!d.local_apps.length;
    domBatchToggle.className='btn btn-sm'+(domBatchMode?' btn-tinted':'');
    domBatchToggle.textContent=domBatchMode?'退出批量模式':'批量多选';
    const diff=domBatchMode?domDiff():{total:0};
    domBatchSave.hidden=!domBatchMode;
    domBatchCancel.hidden=!domBatchMode;
    domBatchSave.disabled=disabled||diff.total===0;
    domBatchSave.textContent=diff.total>0?('保存修改 ('+diff.total+')'):'无改动';
    const selectedPresent=d.local_apps.filter(a=>a.enabled&&a.present).length;
    const selectedTotal=d.local_apps.filter(a=>domBatchMode?(domDraft.has(a.id)?domDraft.get(a.id):a.enabled):a.enabled).length;
    set('cntWhitelist',selectedPresent);
    countLabel.textContent=d.app_scan?'正在扫描…':
      '已发现 '+d.local_apps.filter(a=>a.present).length+' 款 · 已选 '+selectedTotal+' 款'+(domBatchMode?'（批量编辑中，点保存生效）':(d.active?' · 修改即时生效':' · 仅勾选项直连'));
    localGrid.replaceChildren();
    vis.forEach((app,idx)=>{
      const checked=domBatchMode?(domDraft.has(app.id)?domDraft.get(app.id):app.enabled):app.enabled;
      const changed=domBatchMode&&checked!==app.enabled;
      const label=document.createElement('label');
      label.className='mac-dom-item'+(checked?' checked':'')+(changed?' draft-changed':'');
      const box=document.createElement('input');
      box.type='checkbox';box.checked=checked;box.disabled=disabled;
      const meta=document.createElement('span');meta.className='mac-dom-meta';
      const topRow=document.createElement('span');topRow.className='mac-dom-top';
      const nameEl=document.createElement('span');nameEl.className='mac-dom-name';nameEl.textContent=app.name;
      const tag=document.createElement('span');
      tag.className='mac-dom-tag'+(changed?' draft':checked?' on':'');
      tag.textContent=changed?(checked?'待开启':'待关闭'):(!app.present?'未检测到':checked?'直连':app.preset?'预设':'候选');
      topRow.append(nameEl,tag);
      const idEl=document.createElement('small');idEl.className='mac-dom-id';idEl.textContent=app.id;
      meta.append(topRow,idEl);
      let shiftHeld=false;
      box.addEventListener('click',ev=>{shiftHeld=ev.shiftKey;});
      box.onchange=async()=>{
        const targetVal=box.checked;
        if(domBatchMode){
          if(shiftHeld&&domLastIdx>=0&&domLastIdx<vis.length){
            const lo=Math.min(domLastIdx,idx),hi=Math.max(domLastIdx,idx);
            for(let k=lo;k<=hi;k++)domDraft.set(vis[k].id,targetVal);
          }else{
            domDraft.set(app.id,targetVal);
          }
          domLastIdx=idx;
          localSignature='';renderWhitelist();
          return;
        }
        if(shiftHeld&&domLastIdx>=0&&domLastIdx<vis.length&&domLastIdx!==idx){
          const lo=Math.min(domLastIdx,idx),hi=Math.max(domLastIdx,idx);
          const range=vis.slice(lo,hi+1);
          domLastIdx=idx;
          await commitDomesticBatch(
            {ids:range.map(a=>a.id).join(','),enabled:targetVal?'1':'0'},
            ()=>(targetVal?'已连选开启 ':'已连选取消 ')+range.length+' 款应用直连'
          );
          return;
        }
        domLastIdx=idx;
        box.disabled=true;
        try{
          const data=await (await request('/api/domestic/set',{body:JSON.stringify({id:app.id,enabled:targetVal?'1':'0'})})).json();
          if(!data.ok)showToast(data.error);
        }finally{localSignature='';await refresh();}
      };
      label.append(box,meta);localGrid.append(label);
    });
    if(!localGrid.childElementCount){
      const empty=document.createElement('div');empty.className='empty-state';empty.textContent='没有匹配的应用';
      localGrid.append(empty);
    }
  };
  for (const id of ['cnGameDirectBanner']) el(id).style.setProperty('display','none','important');
  document.querySelectorAll('#settingsModal .setting-row').forEach(n=>{n.hidden=true;n.style.display='none';});
  document.querySelectorAll('#settingsModal button[onclick="restartCore()"]').forEach(n=>{n.hidden=true;n.style.setProperty('display','none','important');});
  document.querySelectorAll('#settingsModal .setting-desc').forEach(n=>{
    if(n.textContent.includes('同步 Windows 标题栏'))n.textContent='提供浅色 / 深色两种主题，自动适配 macOS 窗口外观。';
  });
  const dual=el('chkDualVpn').closest('.setting-row');
  dual.hidden=false;dual.style.display='flex';
  dual.querySelector('.setting-name').textContent='启用双通道';
  dual.querySelector('.setting-desc').textContent='不会自动跨套餐。仅在线路不通时尝试本套餐同国节点。关闭后仅保留主订阅。如有线路绑定备用通道，系统会先请你确认是否清除这些绑定。';
  const login=el('chkAutoStart').closest('.setting-row');
  login.hidden=false;login.style.display='flex';
  login.querySelector('.setting-name').textContent='登录自启与后台守护';
  login.querySelector('.setting-desc').textContent='关闭窗口自动最小化到菜单栏后台运行；开启自启后登录 macOS 自动启动，异常退出自动恢复。';
  // GitHub Auto-Update & Mihomo Core settings section inside Settings Modal
  const updSection=document.createElement('div');updSection.className='mac-setting-box';updSection.id='macAutoUpdateSettings';
  const updTop=document.createElement('div');updTop.className='mode-row';
  const updTitleBox=document.createElement('div');
  updTitleBox.innerHTML='<div class="setting-name">GitHub 自动更新（macOS 正式版）</div><div class="setting-desc">启动 60 秒后检查，此后每 6 小时自动检查；仅通过已核验代理，绝不中断当前线路。</div>';
  const updSwitch=document.createElement('label');updSwitch.className='mac-switch';
  const chkAutoUpd=document.createElement('input');chkAutoUpd.type='checkbox';chkAutoUpd.id='chkAutoUpdate';
  const updSlider=document.createElement('span');updSlider.className='mac-slider';
  updSwitch.append(chkAutoUpd,updSlider);
  updTop.append(updTitleBox,updSwitch);
  const updModeRow=document.createElement('div');updModeRow.className='mode-row';
  const updModeLbl=document.createElement('span');updModeLbl.className='setting-desc';updModeLbl.textContent='更新方式';
  const updModeSel=document.createElement('select');updModeSel.className='mac-select';updModeSel.id='selAutoUpdateMode';updModeSel.style.maxWidth='270px';
  updModeSel.add(new Option('自动下载并安装（下次重启自动切换）','auto_install'));
  updModeSel.add(new Option('自动下载，手动安装','auto_download'));
  updModeSel.add(new Option('仅通知','notify_only'));
  updModeRow.append(updModeLbl,updModeSel);
  const updMeta=document.createElement('div');updMeta.className='mac-setting-meta';updMeta.id='macAutoUpdateMeta';
  const updBtns=document.createElement('div');updBtns.className='mac-update-actions';
  const updNowBtn=button('立即检查更新',()=>{closeModal('settingsModal');openUpdateModal();});
  const updClearSkipBtn=button('清除跳过版本',async()=>{
    const r=await (await request('/api/update/clear-skip')).json();
    showToast(r.ok?'已清除跳过的版本':'操作失败');await refresh();
  });
  updClearSkipBtn.id='macClearSkipBtn';updClearSkipBtn.hidden=true;
  updBtns.append(updNowBtn,updClearSkipBtn);
  updSection.append(updTop,updModeRow,updMeta,updBtns);
  chkAutoUpd.onchange=async()=>{
    const r=await (await request('/api/settings/set?auto_update_enabled='+(chkAutoUpd.checked?'1':'0'))).json();
    showToast(r.ok?(chkAutoUpd.checked?'已开启自动检查更新':'已关闭自动检查更新'):(r.error||'保存失败'));
    await refresh();
  };
  updModeSel.onchange=async()=>{
    const r=await (await request('/api/settings/set',{body:JSON.stringify({auto_update_mode:updModeSel.value})})).json();
    showToast(r.ok?'已保存自动更新策略':(r.error||'保存失败'));
    await refresh();
  };
  const coreSection=document.createElement('div');coreSection.className='mac-setting-box';coreSection.id='macCoreSettings';
  const coreRow=document.createElement('div');coreRow.className='mode-row';
  const coreLbl=document.createElement('div');
  coreLbl.innerHTML='<div class="setting-name">独立代理内核（Mihomo arm64）</div><div class="setting-desc" id="macCoreSummary">正在核验内核状态…</div>';
  const chooseCoreBtn=button('选择可信内核…',async()=>{
    const r=await (await request('/api/settings/set?choose_core=1')).json();
    if(r.ok&&!r.cancelled){showToast('已核验并保存可信内核路径');await refresh();}
    else if(!r.ok)showToast(r.error||'内核校验未通过');
  });
  coreRow.append(coreLbl,chooseCoreBtn);
  coreSection.append(coreRow);
  const prioritySection=document.createElement('div');prioritySection.className='mac-setting-box';prioritySection.id='macPrioritySettings';
  const bootTakeoverRow=document.createElement('div');bootTakeoverRow.className='mode-row';
  const bootTakeoverLbl=document.createElement('div');
  bootTakeoverLbl.innerHTML='<div class="setting-name">开机 / 守护启动后自动接管</div><div class="setting-desc">登录自启进入后台后自动清理残留收据并接管固定线路，无需手动再点开启。</div>';
  const bootSw=document.createElement('label');bootSw.className='mac-switch';
  const chkAutoTakeover=document.createElement('input');chkAutoTakeover.type='checkbox';chkAutoTakeover.id='chkAutoTakeover';
  const bootSl=document.createElement('span');bootSl.className='mac-slider';
  bootSw.append(chkAutoTakeover,bootSl);
  bootTakeoverRow.append(bootTakeoverLbl,bootSw);
  const hijackRow=document.createElement('div');hijackRow.className='mode-row';
  const hijackLbl=document.createElement('div');
  hijackLbl.innerHTML='<div class="setting-name">防抢网最高优先级（自动夺回）</div><div class="setting-desc">系统代理改变时立即告警，尝试恢复本机代理并逐组复核固定出口，不关闭其他 VPN。</div>';
  const hijackSw=document.createElement('label');hijackSw.className='mac-switch';
  const chkAntiHijack=document.createElement('input');chkAntiHijack.type='checkbox';chkAntiHijack.id='chkAntiHijack';
  const hijackSl=document.createElement('span');hijackSl.className='mac-slider';
  hijackSw.append(chkAntiHijack,hijackSl);
  hijackRow.append(hijackLbl,hijackSw);
  prioritySection.append(bootTakeoverRow,hijackRow);
  chkAutoTakeover.onchange=async()=>{
    const r=await (await request('/api/settings/set?auto_takeover_on_launch='+(chkAutoTakeover.checked?'1':'0'))).json();
    showToast(r.ok?(chkAutoTakeover.checked?'已开启开机自动接管':'已关闭开机自动接管'):(r.error||'保存失败'));
    await refresh();
  };
  chkAntiHijack.onchange=async()=>{
    const r=await (await request('/api/settings/set?anti_hijack_enabled='+(chkAntiHijack.checked?'1':'0'))).json();
    showToast(r.ok?(chkAntiHijack.checked?'已开启防抢网自动夺回':'已关闭防抢网自动夺回'):(r.error||'保存失败'));
    await refresh();
  };
  login.after(prioritySection,updSection,coreSection);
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
    showToast(d.ok?'登录守护已同步生效':d.error);
    await refresh();
  };
  const note=document.createElement('div');
  note.className='setting-desc';
  note.textContent='保护范围：保护经系统代理或本地入口接入的 TCP 固定线路；不改动第三方 VPN 配置或 TUN 开关。';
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
  audit.className='btn btn-sm mac-audit-btn';
  audit.style.cssText='margin-top:12px;max-width:100%;white-space:normal;height:auto;text-align:left';
  audit.onclick=()=>{switchTab('conns');el('bottomRulePanel').scrollIntoView({block:'nearest'});};
  el('channelRow2').after(audit);
  const reconnectBar=document.createElement('div');reconnectBar.className='mac-reconnect-bar';reconnectBar.hidden=true;
  const reconnectText=document.createElement('span');
  const reconnectRetryBtn=button('立即重试原线路',async()=>{
    const r=await (await request('/api/reconnect/retry')).json();
    showToast(r.ok?'已触发原固定线路重试':(r.error||'重试未启动'));
    await refresh();
  });
  reconnectRetryBtn.id='macReconnectRetryBtn';
  reconnectRetryBtn.className='btn btn-primary btn-sm';
  reconnectBar.append(reconnectText,reconnectRetryBtn);
  const legacyBar=document.createElement('div');legacyBar.className='mac-legacy-bar';legacyBar.hidden=true;
  const legacyText=document.createElement('span');legacyText.textContent='检测到旧版接管收据（handoff.json），已阻止自动修改第三方 VPN。';
  const legacyBtn=button('历史收据恢复…',()=>action('legacy/restore'));
  legacyBar.append(legacyText,legacyBtn);
  const pendingBar=document.createElement('div');pendingBar.className='mac-pending-update';pendingBar.hidden=true;
  const pendingText=document.createElement('span');
  const pendingRestart=button('立即更新并重启',async()=>{
    const r=await (await request('/api/update/restart-now')).json();
    if(!r.ok)showToast(r.error||'无法重启切换');
    else showToast('正在切换到新版 v'+r.version+'…');
  });
  pendingRestart.className='btn btn-primary btn-sm';
  pendingRestart.hidden=true;
  const pendingUndo=button('撤销待切换',()=>action('update/rollback'));
  pendingBar.append(pendingText,pendingRestart,pendingUndo);
  tools.before(reconnectBar,legacyBar,pendingBar);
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
  tools.append(audit,monitor);
  monitor.style.marginTop='10px';
  const chosenSlot=new Map();
  useCurrent.addEventListener('click',()=>chosenSlot.clear());
  const render=refresh;
  refresh=async () => {
    await render();
    const d=latestStatus;
    if (!d || el('statusText').textContent==='本地守护服务连接中断'){toggle.disabled=true;return;}
    slots.forEach(renderSlot=>renderSlot(d));
    renderUpstreams(d);
    const isPort=d.operating_mode==='port';
    const ctrl=d.controller||{kind:'unknown',label:'待核实',port:0,detail:'',external_conflict:false};
    scan.disabled=d.scanning||locked(d);
    scan.hidden=isPort;
    japan.style.display='none';
    useCurrent.style.display=!isPort&&d.clash_tun&&d.route_lines.every(l=>l.current_node)?"":"none";
    useCurrent.disabled=!d.armed||d.sampling||!d.observed_at||!!d.external_alert||!d.route_lines.every(l=>l.current_node);
    useCurrent.title='将当前已核验出口保存为独立入口的三组预设，不更改现网';
    mode.textContent=isPort?'上游端口模式 · 只借端口不改第三方':
      ((d.dual?'双通道':'单通道')+' · '+(d.scanning?'正在识别订阅':d.subscriptions.length+' 份本地订阅'));
    const total=d.counts[0]+(d.dual?d.counts[1]:0);
    const summary=isPort?((d.upstreams||[]).filter(u=>u.usable).length+' 个可用本机端口'):
      (d.countries.filter(c=>c.count).length+' 个地区 · '+total+' 个可选节点');
    audit.textContent=d.clash+'　查看连接 ›';
    audit.hidden=isPort&&d.clash.includes('无可用快照');
    // Reconnect progress / failure banner with one-click retry
    if(d.auto_reconnect_pending||d.auto_reconnect_exhausted){
      reconnectBar.hidden=false;
      reconnectBar.className='mac-reconnect-bar'+(d.auto_reconnect_exhausted?' err':'');
      reconnectText.textContent=d.auto_reconnect_reason||(d.auto_reconnect_exhausted?'原固定线路自动重连已失败，请点击重试':'正在自动重连原固定线路…');
      reconnectRetryBtn.hidden=!d.auto_reconnect_can_retry;
    }else{
      reconnectBar.hidden=true;
    }
    // Sync Settings modal auto-update & core diagnostics
    if(d.settings){
      chkAutoTakeover.checked=d.settings.auto_takeover_on_launch!==false;
      chkAntiHijack.checked=d.settings.anti_hijack_enabled!==false;
      chkAutoUpd.checked=d.settings.auto_update_enabled!==false;
      if(d.settings.auto_update_mode)updModeSel.value=d.settings.auto_update_mode;
      const lastStr=d.settings.last_update_check_at>0?new Date(d.settings.last_update_check_at*1000).toLocaleString('zh-CN',{hour12:false}):'尚未检查';
      const skipStr=d.settings.skipped_update_version?(' · 已跳过 v'+d.settings.skipped_update_version):'';
      updMeta.textContent='上次检查：'+lastStr+' · 结果：'+(d.settings.last_update_check_result||'等待首次自动检查')+skipStr;
      updClearSkipBtn.hidden=!d.settings.skipped_update_version;
    }
    if(d.core_info){
      set('macCoreSummary',d.core_info.summary||'未知内核状态');
      chooseCoreBtn.disabled=!!d.active||!!d.starting;
    }
    const updDot=el('updDot');
    if(updDot){
      const hasUpdNotice=!!(d.pending_update||d.update_downloaded_version||d.update_phase==='available'||d.update_notification);
      updDot.style.display=hasUpdNotice?'inline-block':'none';
    }
    legacyBar.hidden=!d.legacy_receipt;
    if(d.pending_corrupt){
      pendingBar.hidden=false;
      pendingBar.className='mac-pending-update err';
      pendingText.textContent='更新事务记录损坏，已阻止叠加安装。请打开更新窗口清理或恢复。';
      pendingRestart.hidden=true;
      pendingUndo.textContent='清理损坏记录';
    }else if(d.pending_update){
      pendingBar.hidden=false;
      if(d.pending_update.phase==='rollbackFailed'||['preparing','registering','rollingBack'].includes(d.pending_update.phase)){
        pendingBar.className='mac-pending-update err';
        pendingText.textContent='更新事务未完成/回滚未完成（v'+d.pending_update.version+'），请打开更新窗口恢复或核查。';
        pendingRestart.hidden=true;
        pendingUndo.textContent='恢复/清理';
      }else{
        pendingBar.className='mac-pending-update';
        pendingText.textContent='新版 v'+d.pending_update.version+' 已并行安装完成（旧版完整保留），下次重启自动切换。';
        pendingRestart.hidden=false;
        pendingRestart.disabled=!!(d.active||d.recovery||d.starting||d.busy);
        if(pendingRestart.disabled)pendingText.textContent+=' 请先手动恢复原网络。';
        pendingUndo.textContent='撤销待切换';
      }
    }else if(d.update_notification){
      pendingBar.hidden=false;
      pendingBar.className='mac-pending-update';
      pendingText.textContent=d.update_notification;
      pendingRestart.hidden=true;
      pendingUndo.textContent='打开更新';
      pendingUndo.onclick=()=>openUpdateModal();
    }else{
      pendingBar.hidden=true;
    }
    if(d.pending_update||d.pending_corrupt){
      pendingUndo.onclick=()=>action('update/rollback');
    }
    renderToggle(d);
    localButton.disabled=d.active||d.recovery||d.starting||d.busy;
    set('connSummary','只读采样 · 不显示目标地址或节点名');
    set('kpiPort',ctrl.port?'127.0.0.1:'+ctrl.port:(d.active?d.proxy_addr:'未接管'));
    set('kpiSysProxy',ctrl.label);
    el('kpiSysProxy').className='metric-sub '+(d.owned&&!d.paused?'signal-ok':ctrl.external_conflict?'signal-warn':'');
    const main=d.subscriptions.find(s=>s.id===d.source_ids[0]);
    if(isPort){
      const pu=(d.upstreams||[]).find(u=>u.port===d.primary_upstream_port);
      set('kpiSource',pu?pu.vendor+' · :'+pu.port:'未选择上游端口');
      set('kpiCountryCount',summary);
    }else{
      set('kpiSource',main?(main.vendor+' · '+main.title+(d.active&&d.owned?'（使用中）':'（已载入，未接管）')):total?'订阅已就绪':'等待导入');
      set('kpiCountryCount',summary);
    }
    const blockedCount=(d.blocked_groups||[]).length;
    const expiredCount=(d.expired_groups||[]).length;
    set('kpiHijack',d.ownership_lost?'接管中断':d.awaiting_proof?'等待出口复核':d.all_inactive?'全部已阻断/过期':(blockedCount||expiredCount)?(blockedCount+expiredCount)+' 组异常':
      isPort?(d.active?'跟随上游 · IPv4 复核':'上游端口待启动'):
      !d.valid?'身份待核实':!d.active?'独立入口已关闭':d.paused?'入口已暂停':'比对通过');
    set('kpiLastHijack',d.all_inactive?'等待人工复核恢复':(blockedCount||expiredCount)?'其余正常组保持运行':'仅保护接入的 TCP · 非系统级零泄漏');
    set('kpiConns',d.connections+' 条');
    set('kpiUptime',d.audit_events?.length?('已记录 '+d.audit_events.length+' 条脱敏事件'):'不记录目标地址');
    const pins=d.route_lines.filter(l=>l.preset&&!l.missing).length;
    set('routeSummary',d.ownership_lost?'接管中断':d.awaiting_proof?'复核中':d.starting?'接管中':d.all_inactive?'全部已阻断':(blockedCount||expiredCount)?(blockedCount+expiredCount)+' 组异常':d.active&&d.paused?'入口已暂停':
      !d.active?(isPort?'上游端口模式':pins+'/3 组已保存'):
      d.owned?(isPort?'上游端口接管中':'稳定器接管中'):'仅本地入口已开启');
    el('routeSummary').className='layer-pill '+(d.all_inactive||blockedCount||expiredCount?'bad':d.active&&!d.paused?'green':'warn');
    if(d.clash_tun)el('kpiHijack').className='metric-v '+(d.external_alert?'signal-warn':'');
    set('probeHint',ctrl.label);
    document.querySelectorAll('.metric-k').forEach((n,i)=>n.lastChild.textContent=['当前网络控制者',isPort?'默认上游端口':'已载入订阅（与控制者分离）','出口策略与保护范围','入口连接'][i]);
    if(d.clash_tun && !d.active) {
      set('kpiLastHijack','只读监控 · 不会改动 Clash 策略');
      set('kpiConns',d.conns.length+' 条');
      set('kpiUptime','受关注的 Clash 连接');
    }
    recoverLegacy.style.display='none';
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
    periodic.textContent=d.periodic?'停止周期核验':'启用 30 秒核验';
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
      const cardName=card.querySelector('.rc-name');
      if(cardName)cardName.textContent=['ChatGPT / Codex','Gemini / Antigravity','浏览器'][i];
      card.querySelector('.rc-apps').textContent=i===0?'OpenAI · 独立分组':i===1?'Google AI · 独立分组':'默认出口 · 含未单列应用';
      const fields=card.querySelectorAll('.inline-field');
      if(fields.length!==2)return;
      const country=card.querySelector('.card-country-sel'),sel=card.querySelector('.card-node-sel');
      if(saving===line.id)return;
      const busy=locked(d);
      const isBlockedGroup=!!line.blocked_group;
      const canSwitch=!busy&&!isBlockedGroup&&(!d.active||line.can_switch)&&!line.bypass_direct;
      const pending=!!line.pending_country;
      const independent=d.active&&d.owned&&!d.clash_tun;
      const direct=independent&&line.bypass_direct;
      const bypass=card.querySelector('.rc-top-right button');
      if(bypass){
        bypass.style.cssText='';
        bypass.style.setProperty('display',independent?'inline-flex':'none','important');
        bypass.className='btn btn-xs'+(direct?' btn-primary':'');
        bypass.disabled=busy||!independent||isBlockedGroup;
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
      control.hidden=true;
      control.disabled=true;
      const clear=card.querySelector('.rc-controls button:not(.mac-country-test)');
      if(clear){
        clear.classList.add('mac-clear-stall');
        clear.style.removeProperty('display');
        clear.hidden=!d.active;
        clear.disabled=busy||!d.active||!line.can_clear;
        clear.title='仅断开本组旧连接，不切换节点';
        clear.setAttribute('aria-label',line.name+'清卡顿');
        clear.onclick=()=>saveLine(line.id,'clear-stall',{id:line.id},'已清理本组旧连接，节点不变。');
      }
      let inlineNote=card.querySelector('.mac-inline-note');
      if(!inlineNote){
        inlineNote=document.createElement('div');inlineNote.className='mac-inline-note';
        tun.after(inlineNote);
      }
      if(isBlockedGroup){
        inlineNote.style.color='';
        inlineNote.className='mac-inline-note bad';
        inlineNote.textContent=line.blocked_reason||'本组已阻断（其余正常组继续运行）';
      }else if(line.switch_target||line.switch_error){
        inlineNote.style.color='';
        inlineNote.className='mac-inline-note'+(line.switch_error?' bad':'');
        inlineNote.textContent=line.switch_target?'正在核验 '+line.switch_target+'，原出口未变':line.switch_error;
      }else if(line.probe_warning){
        inlineNote.style.color='';
        inlineNote.className='mac-inline-note';
        inlineNote.textContent=line.probe_warning;
      }else if(pending){
        inlineNote.style.color='';
        inlineNote.className='mac-inline-note';
        inlineNote.textContent='选择新节点后生效，应用无需退出，原线路暂时保留';
      }else if(isPort){
        inlineNote.style.color='';
        inlineNote.className='mac-inline-note';
        inlineNote.textContent=line.upstream_port?
          (line.port_independent?'独立端口 · 仍跟随该端口上游节点':'共享端口 · 跟随上游策略（无法单独锁国）'):
          '未绑定可用上游端口';
      }else if(d.active&&!d.paused&&line.ok&&line.last_verified_ts>0){
        const ageSec=Math.max(0,Math.floor(Date.now()/1000)-line.last_verified_ts);
        inlineNote.className='mac-inline-note';
        inlineNote.style.color='var(--text-3)';
        inlineNote.textContent='上次核验 '+ageSec+' 秒前 · 仅本组独立续租';
      }else{
        inlineNote.style.color='';
        inlineNote.textContent='';
      }
      const key=JSON.stringify([line.id,line.country,d.source_ids]);
      const row=country.parentElement;
      let flag=row.querySelector('.flag');
      if(!flag){
        flag=document.createElement('span');flag.className='flag';row.replaceChildren(flag,country);
        country.setAttribute('aria-label',line.name+'锁定出口国家');
        country.onchange=()=>changeLineCountry(line.id,line.name,country.value);
        sel.onchange=()=>latestStatus?.operating_mode==='port'?
          saveLine(line.id,'upstreams/bind',{group:line.id,port:sel.value||'0'},'已更新本组上游端口绑定'):
          selectNode(line.id,sel.value);
      }
      if(flag.dataset.code!==(isPort?'':line.country)){
        flag.innerHTML=(!isPort&&line.country)?flagSvg(line.country):'';
        flag.dataset.code=isPort?'':line.country;
      }
      if(isPort){
        fieldLabel(fields[0],'① 上游模式',line.port_independent?'独立端口':'跟随上游');
        updateMenu(country,[['跟随上游（不单独锁国）','',false]],'',true);
      }else{
        fieldLabel(fields[0],d.active?'① 锁定国家':'① 预设国家',pending?'草稿待选':'');
        updateMenu(country,[['选择国家或地区','',true],...d.countries.map(c=>[c.name+' ('+c.code+') · '+c.count+' 节点',c.code,!c.count])],
          line.country,busy||line.bypass_direct||isBlockedGroup||!line.can_country||!d.countries.some(c=>c.count));
        country.title=line.can_country?'应用无需退出，选好节点并确认后仅本组重连':'请等待线路就绪';
      }
      let slotBox=card.querySelector('.channel-lock'),slot='';
      if(!isPort&&d.dual){
        if(!slotBox){
          slotBox=document.createElement('div');slotBox.className='channel-lock inline-channel';
          const label=document.createElement('div');label.className='inline-field-label';
          const menu=document.createElement('select');menu.className='mac-select';
          menu.setAttribute('aria-label',line.name+'通道');
          slotBox.append(label,menu);fields[1].before(slotBox);
        }
        const menu=slotBox.querySelector('select');
        menu.onchange=()=>{chosenSlot.set(key,menu.value);refresh();};
        const activeSlot=(line.node||'').split(' · ')[0];
        if(!line.switch_target&&chosenSlot.get(key)===activeSlot)chosenSlot.delete(key);
        const preferred=(line.switch_target||'').split(' · ')[0]||chosenSlot.get(key)||activeSlot;
        slot=['1','2'].find(x=>x===preferred&&line.options.some(n=>n.startsWith(x+' · ')))||'';
        const items=['1','2'].map(num=>{
          const count=line.options.filter(n=>n.startsWith(num+' · ')).length;
          const src=d.subscriptions.find(x=>x.id===d.source_ids[Number(num)-1]);
          const srcLabel=src?(src.vendor&&src.title&&src.vendor!==src.title?src.vendor+' / '+src.title:src.title):'订阅';
          return [(num==='1'?'主通道 1':'备用通道 2')+' · '+srcLabel+' · '+count+' 节点',num,!count];
        });
        updateMenu(menu,[[line.country?'请选择通道':'请先选择国家','',true],...items],slot,!line.country||!canSwitch);
        fieldLabel(slotBox,'② 选择通道',d.active&&activeSlot?(line.lease_expired?'已选 ':'当前 ')+activeSlot:slot?'通道 '+slot:'');
      }else{slotBox?.remove();chosenSlot.clear();}
      const options=isPort?[]:line.options.filter(n=>!d.dual||n.startsWith(slot+' · '));
      const hint=!line.country?'请先在上方选择国家':d.dual&&!slot?'请先选择通道':line.missing?'原节点已变化，请重新确认':options.length?'请选择固定节点':'该地区暂无节点';
      const selected=options.includes(line.switch_target)?line.switch_target:options.includes(line.node)?line.node:'';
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
      test.disabled=!!(isPort||isBlockedGroup||busy||d.testing_country||!options.length||d.recovery);
      test.hidden=isPort;
      const toolsGroup=card.querySelector('.mac-node-tools');
      if(toolsGroup)toolsGroup.hidden=isPort&&!d.active;
      test.querySelector('span').textContent=d.testing_country?'检测中':'测同国';
      test.title='通过所选通道逐个核验 IPv4。耗时包含 HTTPS 请求，结果保留 5 分钟。不会切换固定节点。';
      test.onclick=()=>action('test-country?'+new URLSearchParams({id:line.id,slot:d.dual?slot:1}));
      if(isPort){
        const usablePorts=(d.upstreams||[]).filter(u=>u.usable);
        const portItems=[['使用默认上游端口','0',false],...usablePorts.map(u=>[u.label+' · '+u.capability.toUpperCase(),String(u.port),false])];
        updateMenu(sel,portItems,String(line.upstream_port&&line.upstream_port!==d.primary_upstream_port?line.upstream_port:0),!!(busy||d.active));
        fieldLabel(fields[1],'② 绑定上游端口',line.upstream_port?(':'+line.upstream_port):'未绑定');
      }else{
        const tested=n=>d.trial_results?.[n]?' · '+d.trial_results[n].replace('两次一致 · ',''):'';
        updateMenu(sel,[[hint,'',true],...options.map(n=>[(n===line.node?'✓ ':'')+n.slice(4)+tested(n),n])],
          selected,!canSwitch||!options.length);
        fieldLabel(fields[1],(d.dual?'③':'②')+' 同国固定节点',selected?'':options.length+' 个可选');
      }
      let report=card.querySelector('.mac-report');
      if(!report){
        report=document.createElement('div');report.className='mac-report';
        card.append(report);
      }
      const blocked=isBlockedGroup||!!line.lease_expired||d.denied.includes(i);
      const live=d.clash_tun&&!d.owned;
      const region=code=>d.countries.find(c=>c.code===code)?.name||({JP:'日本',HK:'香港'}[code])||code;
      const actual=live?line.actual_country:line.measured_country;
      const mismatch=!!(actual&&line.country&&actual!==line.country&&!pending&&!isPort);
      const verified=live?d.guarded&&d.guard_groups[i]&&line.clash_sample!=='未核验'&&line.clash_expected===line.clash_sample:
        d.active&&!d.paused&&line.ok;
      const badge=card.querySelector('.latency-pill');
      const source=live?'Clash':isPort?'上游':'当前';
      badge.textContent=d.ownership_lost?'出口未确认':isBlockedGroup?'已阻断':line.switch_target?'核验中':line.lease_expired?'未连通':blocked?'已阻断':direct?'手动直连':d.recovery?'待恢复':d.starting?'接管中':
        pending?'草稿中':line.probe_warning?'告警重试':
        !live&&!d.active?(isPort?(line.upstream_port?'跟随上游':'待选端口'):line.missing?'待重选':line.preset?'已保存':'待配置'):
        !live&&d.paused?'已暂停':actual?source+' · '+region(actual):'待核验';
      const good=!d.ownership_lost&&verified&&actual&&!mismatch&&!direct&&!blocked&&!d.starting&&!d.recovery&&!line.probe_warning;
      badge.className='latency-pill'+(blocked?' bad':good?'':' slow');
      card.className='route-card'+(blocked?' state-bad':good?'':' state-idle');
      badge.title=blocked?(line.lease_expired?'租约已过期':'本组已阻断'):direct?'正在使用本机原网络':mismatch?'实际出口与预设国家不同':
        good?'IPv4 与当前网络基准一致':'待核实';
      report.textContent=showIP&&!direct?(
        live?'Clash · '+line.clash_sample+'\n基准 · '+line.clash_expected:
        (d.active?'实测 · '+line.actual+'\n':'')+'基准 · '+line.expected):'';
      let reset=card.querySelector('.mac-reset');
      if(!reset){reset=button('',null);reset.classList.add('mac-reset');}
      if(line.switch_target&&line.switch_id){
        if(reset.parentElement!==tun)tun.append(reset);
        tun.hidden=reset.hidden=reset.disabled=false;
        reset.textContent='取消切换';
        reset.onclick=()=>action('select/cancel?'+new URLSearchParams({group:line.id,token:line.switch_id}));
        return;
      }
      const needsRecover=isBlockedGroup||!!line.lease_expired;
      const resetRow=needsRecover||pending?tun:fields[1].querySelector('.inline-field-label');
      if(reset.parentElement!==resetRow)resetRow.append(reset);
      reset.hidden=isPort?(!needsRecover):((!!d.active&&!needsRecover&&!pending)||(!needsRecover&&!pending&&!line.preset&&!line.country));
      tun.hidden=control.hidden&&(reset.hidden||resetRow!==tun);
      reset.textContent=needsRecover?'恢复本组':pending?'取消更改':'清除预设';
      reset.disabled=busy||line.group_state==='recovering';
      if(line.group_state==='recovering')reset.textContent='正在恢复…';
      reset.onclick=()=>needsRecover?saveLine(line.id,'group/recover',{id:line.id},data=>
        data.recovering?'正在恢复原节点，请等待出口核验。':'已人工复核并恢复本组'):
        pending?saveLine(line.id,'draft/cancel',{id:line.id},'已取消国家更改，保留原绑定'):
        action('clear-pin?group='+encodeURIComponent(line.id));
    });
  };
}
