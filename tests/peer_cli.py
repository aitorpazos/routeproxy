"""Two independent RouteProxy processes. Target name exists only at the exit."""
import socketserver, subprocess, sys, tempfile, time, socket, os, threading, contextlib
from pathlib import Path
binary = os.path.abspath(sys.argv[1])
class Resolver(socketserver.StreamRequestHandler):
    def handle(self):
        length = self.rfile.read(2)
        if not length:return  # exit readiness probe
        q = self.rfile.read(int.from_bytes(length,'big'))
        name=b'\x03git\x04home\x04test\x00'
        assert q[12:12+len(name)]==name,q
        question=q[12:12+len(name)+4]
        v4=question.endswith(b'\x00\x01\x00\x01')
        ans=q[:2]+bytes.fromhex('81800001000000000000')+question
        if v4:ans=ans[:7]+b'\x01'+ans[8:]+bytes.fromhex('c00c000100010000000400047f000001')
        self.wfile.write(len(ans).to_bytes(2,'big')+ans)
class Origin(socketserver.StreamRequestHandler):
    def handle(self):
        assert self.rfile.readline().startswith(b'GET /')
        while self.rfile.readline().strip():pass
        self.wfile.write(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\nprivate')

def profile(n):
    return f"""version=1
default='deny'
unknown_ip='deny'
[listen]
socks5='127.0.0.1:{n}'
http='127.0.0.1:{n+1}'
dns='127.0.0.1:{n+2}'
pac='127.0.0.1:{n+3}'
[exits.local]
kind='direct'
pac='through'
dns='system'
"""
@contextlib.contextmanager
def daemon(dir,action,text,ready):
    config=Path(dir)/'lab.toml';config.write_text(text)
    opts=['--data-dir',dir,'--config',str(config)]
    p=subprocess.Popen([binary,action,*opts])
    try:
        for _ in range(150):
            assert p.poll() is None
            try:socket.create_connection(('127.0.0.1',ready),.2).close();break
            except OSError:time.sleep(.1)
        else:raise TimeoutError('daemon startup')
        yield opts
    finally:
        if p.poll() is None:p.terminate()
        p.wait(timeout=10)

def identity(d):return subprocess.check_output([binary,'peer-id','--data-dir',d],text=True).strip()
with tempfile.TemporaryDirectory() as a,tempfile.TemporaryDirectory() as b, socketserver.ThreadingTCPServer(('127.0.0.1',0),Resolver) as dns, socketserver.ThreadingTCPServer(('127.0.0.1',0),Origin) as origin:
    for srv in [dns,origin]:threading.Thread(target=srv.serve_forever,daemon=True).start()
    port=origin.server_address[1];remote=identity(a);client=identity(b)
    assert remote!=client and remote==identity(a)
    server=profile(33080)+f"""
[peer]
enabled=true
bind='127.0.0.1:33089'
[[peer.clients]]
id='{client}'
cidrs=['127.0.0.1/32']
ports=[{port}]
resolver='127.0.0.1:{dns.server_address[1]}'
"""
    phone=profile(33180)+f"""
[peer.direct]
'{remote}'='127.0.0.1:33089'
[exits.home]
kind='iroh'
peer_id='{remote}'
dns='peer'
[[rules]]
suffix='home.test'
exit='home'
"""
    with daemon(b,'run',phone,33183) as opts:
        cmd=['curl','-fsS','--noproxy','','--max-time','18','-x','socks5h://127.0.0.1:33180',f'http://git.home.test:{port}/']
        with daemon(a,'exit',server,33083):
            assert '127.0.0.1' in subprocess.check_output([binary,'resolve','git.home.test',*opts],text=True)
            assert subprocess.check_output(cmd)==b'private'
        assert subprocess.run(cmd).returncode!=0
        print('PASS Iroh exit DNS, private hostname, stream, disconnect')
