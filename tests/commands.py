import subprocess,sys
bin=sys.argv[1]
for args in (['pac','export','--help'],['resolve','--help'],['upstreams','status','--help']):
    subprocess.run([bin,*args],check=True)
assert 'browser=DIRECT' in subprocess.check_output([bin,'explain','a.printer.test','--config','examples/routeproxy.toml'],text=True)
