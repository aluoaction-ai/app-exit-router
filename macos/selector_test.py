"""Optional development-only test. A private socket and two loopback HTTP fixtures."""
import http.server, json, pathlib, socket, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

class Mock(http.server.BaseHTTPRequestHandler):
    def do_CONNECT(self):
        self.send_response(200)
        self.end_headers()
        while True:
            line=self.rfile.readline()
            if not line: return
            if not line.strip(): break
        self.wfile.write(b'HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\n'+self.server.tag.encode())
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.server.tag.encode())
    def log_message(self,*args): pass

names = ['Guard-OpenAI','Guard-Google','Guard-Browser','Guard-Other']
def call(path,method='GET',data=None):
    cmd=['/usr/bin/curl','-q','--noproxy','*','--unix-socket',sock,'-fsS','--max-time','3','-X',method]
    if data is not None: cmd+=['-H','Content-Type: application/json','--data-binary',json.dumps(data)]
    return json.loads(subprocess.check_output(cmd+['http://localhost/'+path]) or b'{}')
def get(i):
    return subprocess.run(['/usr/bin/curl','-q','-fs','--max-time','2','--noproxy','','-x',f'http://127.0.0.1:{port}',f'http://g{i}.invalid/'],capture_output=True).stdout
def verify(blocked=-1):
    with ThreadPoolExecutor(4) as pool:
        observed=list(pool.map(get,range(4)))
    assert observed==[b'' if i==blocked else tag.encode() for i,tag in enumerate(tags)],observed

def hold(i):
    conn=socket.create_connection(('127.0.0.1',port),timeout=3)
    host=f'g{i}.invalid:443'
    conn.sendall(f'CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n'.encode())
    response=b''
    while b'\r\n\r\n' not in response:
        part=conn.recv(1024)
        assert part
        response+=part
    assert b'200' in response
    conn.sendall(b'pending')
    return conn

def chains():
    return {row['chains'][-1]:row['id'] for row in call('connections')['connections'] or []
            if row['chains'] and row['chains'][-1] in names}

with tempfile.TemporaryDirectory(dir='/private/tmp') as folder:
    sock=folder+'/test.sock'
    with socket.socket() as s:
        s.bind(('127.0.0.1',0))
        port=s.getsockname()[1]
    nodes=[]
    for tag in ['A','B']:
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Mock)
        server.tag=tag
        threading.Thread(target=server.serve_forever,daemon=True).start()
        nodes.append(dict(name=tag,type='http',server='127.0.0.1',port=server.server_port))
    tags='ABBB'
    config={'external-controller-unix':sock,'mixed-port':port,'mode':'rule','allow-lan':False,'tun':{'enable':False},'log-level':'silent','proxies':nodes,
            'proxy-groups':[dict(name=name,type='select',proxies=[tags[i]]) for i,name in enumerate(names)],
            'rules':[f'DOMAIN,g{i}.invalid,{name}' for i,name in enumerate(names)]+['MATCH,REJECT']}
    core=str(pathlib.Path(sys.argv[1]).resolve(strict=True))
    proc=subprocess.Popen([core,'-d',folder,'-f','-'],cwd=folder,env={'HOME':folder,'PATH':'/usr/bin:/bin'},stdin=subprocess.PIPE,stdout=subprocess.DEVNULL)
    try:
        proc.stdin.write(json.dumps(config).encode())
        proc.stdin.close()
        time.sleep(1)
        assert call('configs')['mixed-port']==port
        verify()
        original=json.dumps(config)
        for g in config['proxy-groups']: g['proxies'].append('REJECT')
        call('configs?force=false','PUT',dict(payload=json.dumps(config)))
        verify()
        for i,group in enumerate(names):
            keep=names[(i+1)%4]
            with hold(i) as old, hold((i+1)%4) as healthy:
                time.sleep(.2)
                before=chains()
                assert group in before and keep in before
                call('proxies/'+group,'PUT',dict(name='REJECT'))
                if group in chains():
                    call('connections/'+before[group],'DELETE')
                time.sleep(.1)
                remaining=chains()
                assert group not in remaining and remaining[keep]==before[keep]
                assert old.recv(1)==b''
                healthy.sendall(b'\r\n\r\n')
                assert b'200' in healthy.recv(1024)
            assert call('proxies/'+group)['now']=='REJECT'
            verify(i)
            call('proxies/'+group,'PUT',dict(name=tags[i]))
            verify()
        call('configs?force=false','PUT',dict(payload=original))
        verify()
        print('PASS isolated non-force reload, four selective blocks with old connection cleanup, unaffected peers, manual return and rollback')
    finally:
        proc.terminate()
        proc.wait(timeout=5)
