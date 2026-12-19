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
  const bar = document.querySelector('.parent-top-line');
  bar.querySelector('.layer-pill').textContent='本地文件 · 双通道独立选择';
  bar.lastElementChild.replaceChildren();
  for (const [label, url] of [['导入通道 1','import?slot=1'],['导入通道 2','import?slot=2'],['多设备出口','peer'],['重设出口锁','unlock']]) {
    const button=document.createElement('button');
    button.className='btn btn-sm';button.textContent=label;
    button.onclick=()=>action(url);bar.lastElementChild.append(button);
  }
  el('channelRow1').textContent='只读取本地 YAML / JSON 中的独立节点。未设置的组拒绝连接。路径变化或出口异常时停止入口。';
  el('channelRow1').className='sec-hint';
  el('channelRow1').style.paddingTop='10px';
  const title = el('routeSummary').parentElement;
  title.querySelector('h2').textContent='出口线路 · 固定节点与双栈验证';
  title.nextElementSibling.textContent='仅本地 TCP · 无系统级阻断 · 不接管 TUN';
  title.nextElementSibling.className='sec-hint';
  for (const id of ['btnUpdate','seg-whitelist','seg-conns','cnGameDirectBanner']) el(id).style.setProperty('display','none','important');
  document.querySelectorAll('#settingsModal .setting-row, #settingsModal button[onclick="restartCore()"]').forEach(n=>n.hidden=true);
  document.querySelectorAll('#settingsModal .setting-row').forEach(n=>n.style.display='none');
  const note=document.createElement('div');
  note.className='setting-desc';
  note.textContent='预览版关闭窗口后驻留菜单栏。可从菜单栏停止入口或恢复上一份配置。未注册系统登录项，未启用系统代理、TUN 或自动安装。';
  el('repoFooter').parentElement.before(note);
  el('btnToggle').title='仅控制本地入口';
  el('btnProbe').textContent='核验出口';
  el('btnProbe').title='经已选通道验证双栈地址和 ASN';
  el('kpiSource').parentElement.removeAttribute('onclick');
  el('kpiSource').parentElement.removeAttribute('title');
  el('kpiSource').parentElement.classList.remove('clickable');
  document.querySelectorAll('.metric-k').forEach((n,i)=>n.lastChild.textContent=['本地 TCP 入口','节点来源','出口锁','入口连接'][i]);
  const render=refresh;
  refresh=async () => {
    await render();
    const d=latestStatus;
    if (!d || el('statusText').textContent.includes('中断')) return;
    set('statusText',d.reason);
    set('btnToggle',d.active?'停止入口':'验证并启动');
    set('kpiSysProxy','系统代理与 TUN 未接管');
    set('kpiSource',d.counts.reduce((a,b)=>a+b) ? '本地导入' : '等待导入');
    set('kpiCountryCount',`通道 1 · ${d.counts[0]} 节点　通道 2 · ${d.counts[1]} 节点`);
    set('kpiHijack',!d.valid?'身份待核实':d.paused?'未放行':'比对通过');
    set('kpiLastHijack','异常停用全部入口连接');
    set('kpiConns',d.connections+' 条');
    set('kpiUptime','不记录目标地址');
    set('routeSummary',d.paused?'入口未放行':'仅显式代理');
    el('btnProbe').disabled=d.paused;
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
      sel.disabled=d.active;
      card.querySelector('.latency-pill').textContent=line.node==='REJECT'?'拒绝连接':line.ok?'已核验':'未放行';
    });
  };
}
