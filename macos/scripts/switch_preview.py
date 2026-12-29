"""Build an offline, mock-only demo from the Mac WebKit fixture and embedded UI."""
from pathlib import Path
import json

root = Path(__file__).resolve().parents[1]
out = root / 'out' / 'switch_1229'
fixture = json.loads((out / 'mock.json').read_text())
assert [s['title'] for s in fixture['subscriptions']] == ['模拟订阅','模拟订阅 B']
assert not fixture['active'] and not fixture['audit_events'] and not fixture['logs']
fixture['core_info']['path'] = ''
assert not any(v in str(fixture) for v in ('/Users/', '/Volumes/', 'https://', 'http://'))
for j, s in enumerate(fixture['subscriptions']):
    s['id'] = fixture['source_ids'][j] = 'demo-' + str(j+1)
    s['node_names'] = [dict(country='JP',name=f'日本 0{i} · '+city) for i,city in enumerate(['东京','大阪','东京专线'],1)]
    s['count'] = 3
fixture.update(active=True, owned=True, paused=False, watching=True, supervised=True, port_alive=True,
               slot_pinned=[True,True],countries=[dict(code='JP',name='日本',count=6)],
               controller=dict(kind='stabilizer_owned',label='模拟运行 · 不影响现网',port=17891,external_conflict=False,detail='离线交互试用'))
for i, line in enumerate(fixture['route_lines']):
    line.update(can_switch=True,can_clear=True,can_country=True,country='JP',country_name='日本',
                ok=True,preset=True,measured_country='JP',node=('1' if i==1 else '2')+' · 日本 03 · 东京专线',
                options=[str(k+1)+' · '+n['name'] for k,s in enumerate(fixture['subscriptions']) for n in s['node_names']])
resources = out / 'RouterTest.app/Contents/Resources'
if not resources.is_dir():
    resources = root / 'out/release_1116/IPExitStabilizer.app/Contents/Resources'
page = (resources / 'index.html').read_text()
adapter=(root/'yulan/adapter.js').read_text().replace('window.webkit.messageHandlers.router.postMessage(', 'mockRequest(')
assert 'connect-src' in page and page.count('installMacAdapter();')==1
js=r"""
const demoState=DEMO_FIXTURE;
async function mockRequest({url,body}){
  const d=demoState;
  if(url==='/api/status')return structuredClone(d);
  if(url==='/api/processes')return {ok:true,processes:[]};
  if(url==='/api/channels/promote'){
    d.source_ids.reverse();
    for(const l of d.route_lines)l.node=(l.node[0]==='1'?'2':'1')+l.node.slice(1);
    return {ok:true};
  }
  if(url==='/api/channels/apply'||url==='/api/select'){
    const l=d.route_lines.find(v=>v.id===body.group);
    const node=body.node||((d.source_ids.indexOf(body.source)+1)+' · '+body.name);
    if(!l||!l.options.includes(node)||d.hot_busy)return {ok:false,error:'请重选模拟线路'};
    l.switch_target=node;l.switch_id='demo';d.hot_busy=true;
    setTimeout(()=>{
      if(!l.switch_target)return;
      l.node=node;l.switch_target=l.switch_id='';d.hot_busy=false;refresh();
      showToast('模拟切换完成，仅 '+l.name+' 变化');
    },1500);
    return {ok:true};
  }
  if(url.startsWith('/api/select/cancel?')){
    d.hot_busy=false;
    d.route_lines.forEach(l=>l.switch_target=l.switch_id='');
    return {ok:true};
  }
  return {ok:false,error:'此离线试用仅演示分组换线，未操作系统代理'};
}
""".replace('DEMO_FIXTURE',json.dumps(fixture,ensure_ascii=False).replace('<',r'\u003c'))
page=page.replace('installMacAdapter();',js+'\n'+adapter+'\ninstallMacAdapter();')
page=page.replace('<title>', '<title>离线试用 · ').replace('<body>', '<body><div style="padding:8px;text-align:center;background:#ffefc0;color:#654000;font-size:13px">离线试用 · 模拟订阅 · 可在 01 和 02 区切换应用组节点，刷新页面复位</div>')
(out/'switch-demo.html').write_text(page)
