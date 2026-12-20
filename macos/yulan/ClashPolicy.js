// Offline template. Only the local installer supplies a profile and node digests.
// Do not log or persist a subscription object here.
function main(config, profileName) {
  const policy = /* LOCAL_POLICY */ null;
  if (!policy || policy.profile !== profileName) return config;
  // Clash Verge uses Boa without WebCrypto. SHA-256 over canonical UTF-8 JSON.
  // The installer independently checks the results against native SHA-256.
  function digest(text) {
    const bytes = [];
    const encoded = encodeURIComponent(text);
    for (let i=0; i<encoded.length; i++) {
      if (encoded[i]==='%') { bytes.push(parseInt(encoded.slice(i+1,i+3),16)); i+=2; }
      else bytes.push(encoded.charCodeAt(i));
    }
    const k = [
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ];
    const h=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const bits=bytes.length*8;
    bytes.push(128);
    while (bytes.length%64!==56) bytes.push(0);
    bytes.push(0,0,0,0,bits>>>24,(bits>>>16)&255,(bits>>>8)&255,bits&255);
    function rot(x,n) {return (x>>>n)|(x<<(32-n));}
    for (let offset=0; offset<bytes.length; offset+=64) {
      const w=[];
      for(let j=offset;j<offset+64;j+=4)
        w.push((bytes[j]<<24)|(bytes[j+1]<<16)|(bytes[j+2]<<8)|bytes[j+3]);
      for(let i=16;i<64;i++) {
        const x=w[i-15],y=w[i-2];
        w.push((w[i-16]+(rot(x,7)^rot(x,18)^(x>>>3))+w[i-7]+(rot(y,17)^rot(y,19)^(y>>>10)))|0);
      }
      let [a,b,c,d,e,f,g,t]=h;
      for(let i=0;i<64;i++) {
        const u=(t+(rot(e,6)^rot(e,11)^rot(e,25))+((e&f)^(~e&g))+k[i]+w[i])|0;
        const v=((rot(a,2)^rot(a,13)^rot(a,22))+((a&b)^(a&c)^(b&c)))|0;
        t=g;g=f;f=e;e=(d+u)|0;d=c;c=b;b=a;a=(u+v)|0;
      }
      [a,b,c,d,e,f,g,t].forEach((v,i)=>{h[i]=(h[i]+v)|0;});
    }
    return h.map(x=>('00000000'+(x>>>0).toString(16)).slice(-8)).join('');
  }
  function canonical(x) {
    if (Array.isArray(x)) return '['+x.map(canonical).join(',')+']';
    if (x===null || typeof x!=='object') return JSON.stringify(x);
    return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k])).join(',')+'}';
  }
  try {
    const nodes=config.proxies || [];
    const valid=[];
    for(const binding of policy.nodes) {
      const matches=nodes.filter(n=>n.name===binding.name);
      if (matches.length!==1) continue;
      const node=matches[0];
      const hash=digest(canonical(node));
      if (hash!==binding.original && hash!==binding.fixed) continue;
      node.server=binding.server;
      valid.push(node.name);
    }
    config['find-process-mode']='always';
    config.mode='rule';
    const groups=config['proxy-groups'] || [];
    for(const pin of policy.groups) {
      const index=groups.findIndex(g=>g.name===pin.name);
      const allowed=valid.includes(pin.target);
      const group={name:pin.name,type:'select',proxies:[allowed?pin.target:'REJECT']};
      if(allowed && ['Guard-OpenAI','Guard-Google','Guard-Browser','Guard-Other'].includes(pin.name)) group.proxies.push('REJECT');
      if(index<0) groups.push(group);
      else groups[index]=group;
    }
    config['proxy-groups']=groups.map(g=>g.type==='select'?g:{name:g.name,type:'select',proxies:['REJECT']});
    const rest=(config.rules || []).filter(r=>!policy.rules.includes(r) && !/^MATCH,/i.test(r));
    // TUN-only selectors never send an unmatched app to DIRECT. An explicit
    // HTTP/SOCKS request continues through the original process rules.
    const scoped=[];
    ['Guard-OpenAI','Guard-Google','Guard-Browser'].forEach((target,i)=>{
      const name='IPExit-TUN-'+i;
      if(!groups.some(g=>g.name===target)||groups.some(g=>g.name===name)||nodes.some(n=>n.name===name))
        throw new Error('invalid tunnel scope');
      const tests=policy.rules.filter(r=>/^PROCESS-(PATH-REGEX|NAME),/.test(r)&&r.endsWith(','+target));
      if(!tests.length)throw new Error('missing process policy');
      config['proxy-groups'].push({name,type:'select',proxies:[target,'REJECT']});
      for(const rule of tests)scoped.push('AND,((IN-TYPE,TUN),('+rule.slice(0,-target.length-1)+')),'+name);
    });
    config.rules=scoped.concat(policy.rules,rest,['MATCH,Guard-Other']);
  } catch (_) {
    config.rules=['MATCH,REJECT'];
  }
  return config;
}
