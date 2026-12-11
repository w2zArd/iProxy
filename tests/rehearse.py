"""Offline two-package migration rehearsal, no root or router access.
The opkg database, UCI CLI and kernel responses are simulated. This exercise
uses actual control and data archives, a modified UCI file, and the shipped
migration logic. It does not execute the target's maintainer scripts.
"""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
from unittest.mock import patch

base=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('migration',base/'tools/migrate-r7.py')
m=importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
old,new=map(lambda p:Path(p).resolve(),sys.argv[1:])
def read_pkg(path,expected_sha,expected_package):
    assert m.digest(path)==expected_sha
    with tarfile.open(path) as outer:
        def component(name):
            b=outer.extractfile('./'+name+'.tar.gz').read()
            with tarfile.open(fileobj=io.BytesIO(b)) as stream:
                items={}
                for f in stream:
                    k=f.name.removeprefix('./')
                    assert not k.startswith('/') and '..' not in k.split('/') and f.uid==f.gid==0
                    if f.isdir():continue
                    assert f.isfile() and k not in items
                    items[k]=(stream.extractfile(f).read(),f.mode)
                return items
        c,data=component('control'),component('data')
    fields=dict(x.split(': ',1) for x in c['control'][0].decode().splitlines() if x and x[0]!=' ' and ': ' in x)
    assert fields['Package']==expected_package and fields['Architecture']=='x86_64'
    assert c['conffiles'][0].strip()==b'/etc/config/'+expected_package.split('-')[-1].encode()
    return fields,data

old_meta,old_files=read_pkg(old,'5a367515ce6412a351c8701e509381cf693491664fd4aa21e00e96ad38e69336',m.OLD)
new_meta,new_files=read_pkg(new,m.SHA256,m.NEW)
assert new_meta['Conflicts']==m.OLD
assert new_meta['Depends']==old_meta['Depends']
assert old_files['usr/libexec/istar/mihomo']==new_files['usr/libexec/iproxy/mihomo']
def link(name):
    return m.ROOT/name
def install(files):
    for k,(b,mode) in files.items():
        p=link(k)
        p.parent.mkdir(parents=True,exist_ok=True)
        assert not p.exists()
        p.write_bytes(b);p.chmod(mode)

with tempfile.TemporaryDirectory() as tmp:
    m.ROOT=Path(tmp)
    state={m.OLD:old_meta['Version']}
    install(old_files)
    link('var/run/istar').mkdir(parents=True,mode=0o700)
    link('var/run/istar/supervisor.lock').touch(mode=0o600)
    link('etc/istar/cache').mkdir(parents=True,mode=0o700)
    server='192.0.2.31'
    feed='https://example.org/subscription'
    address=hashlib.sha256(feed.encode()).hexdigest()
    identity=hashlib.sha256(json.dumps(['node','source',address,'Lab','Fixture','socks5',server,1080,None,None,None]).encode()).hexdigest()[:32]
    cache={'nodes':[dict(server=server,port=1080,name='Fixture',type='socks5')],'groups':[],'usage':{},'node_schema':5}
    link('etc/istar/cache/'+address+'.json').write_text(json.dumps(cache))
    link('etc/istar/cache/summary').write_text('[]')
    conf=link('etc/config/istar')
    text=conf.read_text().replace("option post '0'","option post '1'").replace("option lan 'br-lan'","option lan 'eth0'")
    text+=f"""
    option post_id '{identity}'
    option bootstrap_dns '192.168.0.1'
    list bypass_domains 'example.com'
config source 'feed'
    option url '{feed}'
    option label 'Lab'
config limit 'limit'
    option node_id '{identity}'
    option sessions '8'
"""
    conf.write_text(text)
    def query(*cmd):
        if cmd[:2]==('opkg','list-installed'):
            return '\n'.join(k+' - '+v for k,v in state.items())
        if cmd[:2]==('opkg','status'):
            assert cmd[-1] in state
            return 'Status: install user installed'
        if cmd[:3]==('uci','-q','changes'):return ''
        if cmd[:3]==('uci','-q','get'):
            name,section,key=cmd[-1].split('.')
            assert section=='main'
            return re.search(r"option "+key+r" '([^']+)'",link('etc/config/'+name).read_text())[1]
        if cmd[:3]==('ubus','call','service'):return '{}'
        if cmd[0]=='nft':return '{"nftables":[{"table":{"family":"inet","name":"fw4"}}]}'
        if cmd[0]=='ip':return '[{"table":354,"fwmark":"0x162"}]'
        raise AssertionError(str(cmd))
    def change(*cmd):
        if cmd==('remove',m.OLD):
            for k in old_files:
                if k!='etc/config/istar':link(k).unlink()
            for d in ('usr/libexec/istar','usr/share/istar/regions','usr/share/istar'):
                link(d).rmdir()
            for item in link('etc/istar/cache').iterdir():item.unlink()
            link('etc/istar/cache').rmdir();link('etc/istar').rmdir()
            del state[m.OLD]
        elif cmd==('install',str(new)):
            assert not state
            install(new_files)
            state[m.NEW]=new_meta['Version']
        else:raise AssertionError(str(cmd))
    with patch.object(m,'change',change),patch.object(m,'query',query),patch.object(m.os,'sync'),patch.object(m.subprocess,'run',side_effect=AssertionError('router commands are prohibited')):
        m.migrate(new)
    assert not list(m.ROOT.rglob('*istar*'))
    assert link('etc/config/iproxy').read_text()==text
    assert not link('etc/iproxy-migrate-r7').exists()
    sys.path.insert(0,str(link('usr/libexec/iproxy')))
    import subscriptions,policy
    cfg={'main':{'.type':'main','post':'1','post_mode':'fixed','post_id':identity,'bootstrap_dns':'192.168.0.1'},
         'feed':{'.type':'source','url':feed,'label':'Lab'}}
    with patch.object(subscriptions,'fetch',side_effect=AssertionError('no external fetch')):
        pools,report,staged,_=subscriptions.collect(cfg,link('etc/iproxy/cache'))
    assert not staged and report[0]['count']==1 and report[0]['state']=='本地缓存'
    plan=policy.build(cfg['main'],pools,'local-only')
    assert next(g for g in plan['proxy-groups'] if g['name']=='POST')['proxies']==['IPROXY_POST_'+identity]
    assert plan['dns']['nameserver'][0].endswith('#POST')
    print('PASS official R7 and release archives, unchanged dependencies/core, deactivated UCI byte equality, restored subscription, stable pinned landing ID, final DNS binding, no stale paths.')
    print('Simulated opkg file actions and system replies. No maintainer scripts, router, kernel or outbound network involved.')
