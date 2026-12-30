"""Exercise a private-only target via the distributed CLI, without Internet access."""
import os, socket, socketserver, struct, subprocess, sys, tempfile, threading, time
from pathlib import Path

HOST = 'git.home.test'
QUERY = bytes.fromhex('123401000001000000000000') + b'\x03git\x04home\x04test\0\0\x01\0\x01'
ANSWER = QUERY[:2] + bytes.fromhex('81800001000100000000') + QUERY[12:] + bytes.fromhex('c00c00010001000000040004c0000201')
seen=[]
def read(s,n):
    buf=b''
    while len(buf)<n:
        data=s.recv(n-len(buf))
        if not data:raise EOFError
        buf+=data
    return buf

def frame(data):return struct.pack('!H',len(data))+data

def receive(s):return read(s,int.from_bytes(read(s,2),'big'))

class Parent(socketserver.BaseRequestHandler):
    def handle(self):
        s=self.request;s.settimeout(4)
        assert read(s,1)==b'\x05'
        assert 0 in read(s,read(s,1)[0]);s.sendall(b'\x05\0')
        assert read(s,3)==b'\x05\x01\0'
        typ=read(s,1)[0]
        if typ==3:host=read(s,read(s,1)[0]).decode()
        elif typ==1:host=socket.inet_ntoa(read(s,4))
        else:raise AssertionError(typ)
        port=int.from_bytes(read(s,2),'big');seen.append((host,port))
        s.sendall(bytes.fromhex('050000017f0000010050'))
        if port==53:
            assert host=='192.0.2.53'
            msg=receive(s);assert msg[12:27]==QUERY[12:27]
            s.sendall(frame(msg[:2]+ANSWER[2:]))
        else:
            assert host==HOST and port==80
            assert s.recv(4096).startswith(b'GET /')
            s.sendall(b'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\nprivate')

binary=os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as work, socketserver.ThreadingTCPServer(('127.0.0.1',0),Parent) as server:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    conf=Path(work)/'test.toml'
    conf.write_text(r'''version=1
default="local"
unknown_ip="deny"
[listen]
socks5="127.0.0.1:32080"
http="127.0.0.1:32081"
dns="127.0.0.1:32053"
pac="127.0.0.1:32082"
[exits.local]
kind="direct"
pac="through"
dns="system"
[exits.remote]
kind="socks5"
address="127.0.0.1:PORT"
dns="tcp://192.0.2.53:53"
[[rules]]
regex='(^|\.)home\.test$'
exit="remote"
'''.replace('PORT',str(server.server_address[1])))
    p=subprocess.Popen([binary,'run','--config',str(conf),'--data-dir',work])
    try:
        for _ in range(150):
            assert p.poll() is None
            try:socket.create_connection(('127.0.0.1',32082),.25).close();break
            except OSError:time.sleep(.1)
        for method in ['http://127.0.0.1:32081','socks5h://127.0.0.1:32080']:
            assert subprocess.check_output(['curl','-fsS','--max-time','5','--noproxy','','-x',method,'http://'+HOST+'/'])==b'private'
        addr=('127.0.0.1',32053)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
            udp.settimeout(6);udp.sendto(QUERY,addr);reply=udp.recv(4096)
            assert reply[:2]==QUERY[:2] and reply[-4:]==ANSWER[-4:],reply
        with socket.create_connection(addr,6) as tcp:
            tcp.sendall(frame(QUERY));reply=receive(tcp)
            assert reply[:2]==QUERY[:2] and reply[-4:]==ANSWER[-4:],reply
        assert seen.count((HOST,80))==2 and ('192.0.2.53',53) in seen,seen
        server.shutdown();server.server_close()
        assert subprocess.run(['curl','-fsS','--max-time','5','--noproxy','','-x','http://127.0.0.1:32081','http://'+HOST+'/']).returncode!=0
        print('PASS private name via SOCKS5 parent, UDP/TCP DNS, parent outage',seen)
    finally:p.terminate();p.wait(timeout=10)
