"""Run against a built executable, without external network access."""
import http.server, socket, subprocess, sys, tempfile, time, threading, pathlib, os
binary = os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as work:
    os.chdir(work)
    pathlib.Path('probe').write_text('routeproxy-ok')
    origin = http.server.ThreadingHTTPServer(('127.0.0.1',0), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=origin.serve_forever,daemon=True).start()
    conf = pathlib.Path('lab.toml')
    conf.write_text(r'''version=1
default="local"
unknown_ip="local"
[listen]
socks5="127.0.0.1:31080"
http="127.0.0.1:31081"
dns="127.0.0.1:31053"
pac="127.0.0.1:31082"
[exits.local]
kind="direct"
pac="through"
dns="system"
[exits.skip]
kind="direct"
pac="skip"
dns="system"
[[rules]]
suffix="printer.test"
exit="skip"
''')
    def cli(*args):return [binary,*args,'--config',str(conf),'--data-dir',work]
    subprocess.run(cli('check'),check=True)
    assert b'skip' in subprocess.check_output(cli('explain','a.printer.test'))
    p=subprocess.Popen(cli('run'))
    try:
        for _ in range(100):
            assert p.poll() is None
            try:socket.create_connection(('127.0.0.1',31082),.25).close();break
            except OSError:time.sleep(.1)
        def curl(*args):return subprocess.check_output(['curl','-fsS','--max-time','5','--noproxy','',*args])
        assert b'FindProxyForURL' in curl('-x','','http://127.0.0.1:31082/proxy.pac')
        for method in [['-x','socks5h://127.0.0.1:31080'],['-x','http://127.0.0.1:31081'],['-p','-x','http://127.0.0.1:31081']]:
            assert curl(*method,f'http://127.0.0.1:{origin.server_port}/probe')==b'routeproxy-ok'
    finally:
        p.terminate();p.wait(timeout=10)
    print('PASS check explain PAC SOCKS HTTP CONNECT shutdown')
