#!/usr/bin/env python3
"""Real private-port Nginx checks for fresh, example and migrated split frontends."""
import datetime, http.client, http.server, importlib.util, json, os, pathlib, re, shutil, socket, subprocess, threading, time

ROOT=pathlib.Path(__file__).resolve().parents[1]
WORK=ROOT/'logs'/('web-abuse-edge-'+datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
WORK.mkdir(parents=True,exist_ok=False)
assert WORK.resolve().is_relative_to((ROOT/'logs').resolve())
NGINX=os.environ.get('NGINX_BIN') or shutil.which('nginx') or '/usr/sbin/nginx'
BASH=shutil.which('bash') or ('C:/Program Files/Git/bin/bash.exe' if os.name=='nt' else '/bin/bash')
assert pathlib.Path(NGINX).is_file(), 'A real Nginx binary is required'
spec=importlib.util.spec_from_file_location('web_edge_normalizer',ROOT/'scripts/harden-nginx-logging.py')
normalizer=importlib.util.module_from_spec(spec);spec.loader.exec_module(normalizer)
kwargs={'creationflags':subprocess.CREATE_NO_WINDOW} if os.name=='nt' else {}
measurements=[]

class Echo(http.server.BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'
    def log_message(self,*args):pass
    def do_GET(self):self.respond()
    def do_POST(self):self.respond()
    def respond(self):
        body=self.rfile.read(int(self.headers.get('Content-Length','0')))
        if self.path.startswith('/api/ws/') and self.headers.get('Upgrade')=='websocket':
            self.send_response(101);self.send_header('Upgrade','websocket');self.send_header('Connection','upgrade');self.end_headers();self.close_connection=True;return
        payload=json.dumps({'method':self.command,'path':self.path,'body':body.decode(),
            'authorization':self.headers.get('Authorization'),'cookie':self.headers.get('Cookie'),
            'control':self.headers.get('X-Synthetic-Control')}).encode()
        self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(payload)));self.end_headers();self.wfile.write(payload)

backend=http.server.ThreadingHTTPServer(('127.0.0.1',0),Echo)
thread=threading.Thread(target=backend.serve_forever,daemon=True);thread.start()

def available_port():
    with socket.socket() as sock:sock.bind(('127.0.0.1',0));return sock.getsockname()[1]

def fetch(port,host,path,method='GET',body=None,headers=None):
    connection=http.client.HTTPConnection('127.0.0.1',port,timeout=5)
    try:
        connection.request(method,path,body,{'Host':host,**(headers or {})})
        response=connection.getresponse();data=response.read() if response.status!=101 else b''
        return response.status,dict((k.lower(),v) for k,v in response.getheaders()),data
    finally:connection.close()

def check(condition,label,mode):
    measurements.append({'mode':mode,'check':label,'passed':bool(condition)})
    assert condition, mode+': '+label

example=(ROOT/'deploy/nginx-split-intranet.conf.example').read_text(encoding='utf-8')
legacy=re.sub(r'(?m)^\s*add_header X-Robots-Tag[^\n]+\n','\n',example).replace(normalizer.PROBE_LOCATION,'')
for match in reversed(list(re.finditer(r'(?m)^\s*location\s*=\s*/robots[.]txt\s*\{',legacy))):
    opened=legacy.index('{',match.start(),match.end());end=normalizer.block_end(legacy,opened)
    legacy=legacy[:match.start()]+legacy[end:]
assert 'X-Robots-Tag' not in legacy and 'location = /robots.txt' not in legacy
fresh=subprocess.check_output([BASH,'-c','source scripts/install-panel.sh; write_nginx_split_maps; write_nginx_split_server_block panel.example.com /opt/incudal/current/client/dist/user; write_nginx_split_server_block admin.example.com /opt/incudal/current/client/dist/admin'],cwd=ROOT,**kwargs).decode('utf-8')
custom=example.replace('User-agent: *\\nDisallow: /\\n','User-agent: *\\nAllow: /\\n')
sources={'example':example,'fresh':fresh,'legacy':normalizer.harden(legacy),'custom-robots':normalizer.harden(custom)}

try:
    for mode,source in sources.items():
        check(normalizer.harden(normalizer.harden(source))==normalizer.harden(source),'repeat migration is idempotent',mode)
        directory=WORK/mode;directory.mkdir();(directory/'logs').mkdir();(directory/'temp').mkdir()
        for entry in ['user','admin']:
            target=directory/entry;target.mkdir()
            (target/'index.html').write_text('<html>'+entry+' controlled HTML</html>',encoding='utf-8')
            (target/'.status-info').write_text('normal-dotfile-control',encoding='utf-8')
            challenge=target/'.well-known/acme-challenge';challenge.mkdir(parents=True);(challenge/'fixture').write_text('certificate-control')
        port=available_port();backend_port=backend.server_address[1]
        source=source.replace('/opt/incudal/current/client/dist/user',(directory/'user').as_posix()).replace('/opt/incudal/current/client/dist/admin',(directory/'admin').as_posix())
        source=source.replace('10.0.0.12:3001','127.0.0.1:'+str(backend_port)).replace('127.0.0.1:3001','127.0.0.1:'+str(backend_port))
        source=re.sub(r'listen 80;',f'listen 127.0.0.1:{port};',source);source=re.sub(r'(?m)^\s*listen \[::\]:80;\s*$', '',source)
        if os.name=='nt':source=source.replace('error_log /dev/null;',f'error_log "{(directory/"errors.log").as_posix()}";')
        config='worker_processes 1;\npid "'+(directory/'nginx.pid').as_posix()+'";\nerror_log "'+(directory/'main-errors.log').as_posix()+'";\nevents { worker_connections 128; }\nhttp {\n'+source+'\n}\n'
        path=directory/'nginx.conf';path.write_text(config,encoding='utf-8')
        prefix=directory.as_posix()+'/'
        syntax=subprocess.run([NGINX,'-p',prefix,'-c',str(path),'-t'],capture_output=True,timeout=10,**kwargs)
        (directory/'syntax-stderr.txt').write_bytes(syntax.stderr)
        assert syntax.returncode==0, syntax.stderr.decode('utf-8',errors='replace')
        process=subprocess.Popen([NGINX,'-p',prefix,'-c',str(path),'-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,**kwargs)
        try:
            deadline=time.monotonic()+10
            while True:
                try:fetch(port,'panel.example.com','/healthz');break
                except OSError:
                    assert time.monotonic()<deadline, 'private test Nginx failed to start'
                    time.sleep(.05)
            for host,entry in [('panel.example.com','user'),('admin.example.com','admin')]:
                for ua in ['Mozilla/5.0 Chrome/130.0','Mozilla/5.0 GPTBot/1.0']:
                    for route in ['/login','/admin/resources/hosts/243','/dashboard','/index.html']:
                        status,headers,body=fetch(port,host,route,headers={'User-Agent':ua})
                        check(status==200 and (entry+' controlled HTML').encode() in body,'HTML has no new challenge: '+route+' / '+ua,mode)
                        check('noindex' in headers.get('x-robots-tag',''),'actual indexing response header',mode)
                status,headers,body=fetch(port,host,'/robots.txt',headers={'User-Agent':'GPTBot'})
                expected=b'User-agent: *\nAllow: /\n' if mode=='custom-robots' else b'User-agent: *\nDisallow: /\n'
                check(status==200 and body==expected,'policy endpoint / custom policy preserved',mode)
                for probe in ['/.env','/%2eenv','/.git/HEAD','/shell.php','/wp-login.php']:
                    check(fetch(port,host,probe)[0]==404,'probe rejected: '+probe,mode)
                check(fetch(port,host,'/.well-known/acme-challenge/fixture')[2]==b'certificate-control','certificate path retained',mode)
                check(fetch(port,host,'/.status-info')[2]==b'normal-dotfile-control','legitimate dotted file retained',mode)
                check(fetch(port,host,'/assets/absent.js')[0]==404,'missing assets keep original 404',mode)
                synthetic_headers={'User-Agent':'GPTBot','Authorization':'Bearer synthetic-control','Cookie':'control=synthetic', 'X-Synthetic-Control':'preserved'}
                for route in ['/api/v1/me','/api/v1/fixture.php','/api/oauth/callback/fixture','/api/oauth-provider/authorize']:
                    status,_,body=fetch(port,host,route,headers=synthetic_headers);record=json.loads(body)
                    check(status==200 and record['path']==route and record['authorization']=='Bearer synthetic-control' and record['cookie']=='control=synthetic','API routing and headers retained: '+route,mode)
                for route in ['/api/agent/heartbeat','/api/recharge/callback/fixture','/api/telegram/webhook/fixture']:
                    status,_,body=fetch(port,host,route,'POST','{"fixture":true}',synthetic_headers);record=json.loads(body)
                    check(status==200 and record['method']=='POST' and record['body']=='{"fixture":true}' and record['control']=='preserved','automation routing/body retained: '+route,mode)
                status,headers,_=fetch(port,host,'/api/ws/instances/1/terminal',headers={**synthetic_headers,'Upgrade':'websocket','Connection':'Upgrade'})
                check(status==101 and headers.get('upgrade')=='websocket','upgrade routing retained',mode)
            print('PASS native Nginx '+mode+': user/admin HTML, policy/probes/certificate, API/Agent/callback/WS routing; destination authentication remains separate')
        finally:
            subprocess.run([NGINX,'-p',prefix,'-c',str(path),'-s','quit'],capture_output=True,check=True,timeout=10,**kwargs)
            process.wait(timeout=10)
    print('Native edge evidence: '+str(WORK))
finally:
    (WORK/'measurements.json').write_text(json.dumps(measurements,indent=2),encoding='utf-8')
    backend.shutdown();backend.server_close();thread.join(timeout=5)
