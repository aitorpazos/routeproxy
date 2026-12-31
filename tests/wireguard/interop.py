"""Run with paths to routeproxy and the built Go fixture. Keys never leave the temp dir."""
import concurrent.futures, os, socket, struct, subprocess as sp, sys, tempfile, time
from pathlib import Path
binary, fixture = map(os.path.abspath, sys.argv[1:])

def http(name, via='socks5h://127.0.0.1:31081'):
    return sp.run(['curl','-fsS','--noproxy','','--max-time','13','-x',via,
                   f'http://{name}.test:8080/'], capture_output=True).stdout.decode()

def udp(name):
    with socket.create_connection(('127.0.0.1',31081),8) as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
        tcp.sendall(b'\x05\x01\x00');reader=tcp.makefile('rb');assert reader.read(2)==b'\x05\x00'
        tcp.sendall(bytes.fromhex('05030001000000000000'));reply=reader.read(10);assert reply[:4]==bytes.fromhex('05000001')
        client.settimeout(8);host=(name+'.test').encode()
        client.sendto(b'\0\0\0\x03'+bytes([len(host)])+host+struct.pack('!H',4242)+b'test',('127.0.0.1',int.from_bytes(reply[-2:],'big')))
        assert client.recv(4096)[10:]==name.encode()

with tempfile.TemporaryDirectory() as d:
    path=Path(d)/'profile.toml';server=sp.Popen([fixture,path],stdin=sp.PIPE,stdout=sp.PIPE,text=True);daemon=None
    try:
        assert server.stdout.readline().strip()=='ready'
        path.write_text('''version=1
default="deny"
unknown_ip="deny"
[listen]
socks5="127.0.0.1:31081"
http="127.0.0.1:31082"
dns="127.0.0.1:31083"
pac="127.0.0.1:31084"
'''+path.read_text())
        opts=['-c',path,'--data-dir',d]
        sp.run([binary,'check',*opts],check=True)
        daemon=sp.Popen([binary,'run',*opts])
        for _ in range(100):
            assert daemon.poll() is None
            try:socket.create_connection(('127.0.0.1',31084),.1).close();break
            except OSError:time.sleep(.1)
        names=['red','blue']
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            assert list(pool.map(http,names))==names
            list(pool.map(udp,names))
        for name in names:
            assert http(name,'http://127.0.0.1:31082')==name
            assert '10.88.0.1' in sp.check_output([binary,'resolve',name+'.test',*opts],text=True)
        print('PASS simultaneous TCP, HTTP, UDP, UDP/TCP DNS with identical addresses')
        server.stdin.write('stop red\n');server.stdin.flush();assert server.stdout.readline().strip()=='red stopped'
        assert sp.run([binary,'resolve','red.test',*opts],capture_output=True).returncode!=0
        assert not http('red') and http('blue')=='blue'
        print('PASS red offline; blue remains isolated and reachable')
    finally:
        if daemon:daemon.terminate();daemon.wait(10)
        server.stdin.close();server.wait(10)
