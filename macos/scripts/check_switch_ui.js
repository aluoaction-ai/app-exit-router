// Run the actual WebKit command handler with a local mock bridge. No app, sockets or web requests.
'use strict';
const assert = require('node:assert/strict');
const vm = require('node:vm');
const source = require('node:fs').readFileSync(__dirname + '/../yulan/adapter.js', 'utf8');
const start = source.indexOf('  let saving=null;');
const end = source.indexOf('  function updateMenu(', start);
assert(start >= 0 && end > start);
assert(!source.includes('group/quit-apps') && !source.includes('mac-quit-apps'));
const calls = [];
const line = {id:'browser', can_country:true, can_switch:true};
const ctx = {
  latestStatus:{active:true, route_lines:[line]}, intent:null, chosenSlot:new Map(),
  document:{querySelectorAll:()=>[]}, showToast:()=>{}, refresh:async()=>{},
  request:async(url,opts)=>{
    calls.push([url,JSON.parse(opts.body)]);
    return {json:async()=>({ok:true})};
  }
};
vm.runInNewContext(source.slice(start,end), ctx);
(async()=>{
  await ctx.changeLineCountry(line.id,'browser','HK');
  const key = JSON.stringify([line.id,line.country,ctx.latestStatus.source_ids]);
  ctx.chosenSlot.set(key,'2');
  await ctx.selectNode(line.id,'2 · 香港 01');
  assert.equal(ctx.chosenSlot.get(key),'2');
  assert.equal(calls[1][1].node,'2 · 香港 01');
  assert.deepEqual(calls.map(x=>x[0]),['/api/route-lines','/api/select']);
  assert.equal(calls[0][1].country,'HK');
  for (const [blocked,expired,state,expected] of [
    [false,true,'lease_expired',1],[true,false,'blocked',1],
    [false,false,'protected',0],[true,false,'recovering',0]
  ]) {
    Object.assign(line,{blocked_group:blocked,lease_expired:expired,group_state:state});
    const old = calls.length;
    await ctx.saveLine(line.id,'group/recover',{id:line.id},'');
    assert.equal(calls.length-old,expected);
    if(expected) assert.equal(calls.at(-1)[0],'/api/group/recover');
  }
  console.log('PASS UI switch and recovery requests, no application-quit action');
})().catch(error=>{console.error(error);process.exitCode=1;});
