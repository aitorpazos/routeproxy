import plistlib, pathlib, configparser
p = pathlib.Path('packaging')
with (p/'launchd/app.routeproxy.agent.plist').open('rb') as f:
    args = plistlib.load(f)['ProgramArguments']
unit = configparser.ConfigParser(interpolation=None)
unit.read(p/'systemd/routeproxy.service')
assert unit['Service']['ExecStart'].split()[:3] == args[:3] == ['/usr/local/bin/routeproxy','run','--config']
assert unit['Service']['StateDirectoryMode']=='0700'
print('PASS service entry points')
