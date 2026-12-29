import Cocoa
import WebKit
class T: NSObject, WKNavigationDelegate {
 let web = WKWebView(frame:NSRect(x:0,y:0,width:1200,height:910))
 func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
  web.callAsyncJavaScript("""
  const delay=ms=>new Promise(r=>setTimeout(r,ms)); await delay(600);
  const q=s=>document.querySelector(s);
  const choose=(x,v)=>{x.value=v;x.dispatchEvent(new Event('change',{bubbles:true}));};
  const group=q('#channelRow2 .quick-group'),node=q('#channelRow2 .quick-node'),btn=q('#channelRow2 .quick-apply');
  if(!group||group.disabled) throw Error('group missing or disabled');
  choose(group,latestStatus.route_lines[1].id);
  choose(node,node.options[1].value);
  if(btn.disabled)throw Error('apply disabled');
  const old=latestStatus.route_lines.map(l=>l.node);
  btn.click();await delay(500);
  if(!latestStatus.hot_busy)throw Error('no preview progress');
  await delay(1650);
  const now=latestStatus.route_lines.map(l=>l.node);
  if(now[1]===old[1]||now[0]!==old[0]||now[2]!==old[2]||!now[1].startsWith('2 · '))throw Error('wrong group');
  return ['PASS offline top-row Gemini preview',q('.parent-channel-card').offsetHeight];
  """,arguments:[:],in:nil,in:.page){ result in print(result); if case .success = result {exit(0)}; exit(1) }
 }
}
let app=NSApplication.shared
let t=T(); t.web.navigationDelegate=t
let file=URL(fileURLWithPath:FileManager.default.currentDirectoryPath).appendingPathComponent("switch-demo.html")
t.web.loadFileURL(file,allowingReadAccessTo:file)
DispatchQueue.main.asyncAfter(deadline:.now()+14){exit(5)}
app.run()
