"""Build an OpenWrt 24.10 tar-style x86_64 IPK; never downloads an unverified binary."""
from pathlib import Path
import gzip, hashlib, io, sys, tarfile, urllib.request
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'root/usr/libexec/iproxy'))
from app_meta import VERSION
NAME='luci-app-iproxy'
DO='https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/mihomo-linux-amd64-v1-v1.19.34.gz'
SHA='0c07340a01408d033dda4088ea2a4c1e4d82aeed7b2f84f7c046e93b6ff3290c'
def archive(items, level=6):
    b=io.BytesIO()
    with tarfile.open(fileobj=b,mode='w',format=tarfile.GNU_FORMAT) as t:
        dirs={parent.as_posix() for k in items for parent in Path(k).parents if parent.as_posix()!='.'}
        for dirname in sorted(dirs):
            info=tarfile.TarInfo('./'+dirname+'/')
            info.type=tarfile.DIRTYPE
            info.uname=info.gname='root'
            info.mtime=1796860800
            info.mode=0o755
            t.addfile(info)
        for filename,(content,mode) in sorted(items.items()):
            info=tarfile.TarInfo('./'+filename)
            info.size=len(content)
            info.mtime=1796860800
            info.mode=mode
            info.uname=info.gname='root'
            t.addfile(info,io.BytesIO(content))
    return gzip.compress(b.getvalue(),compresslevel=level,mtime=0)

def build(gz,output):
    if gz.startswith(b'\x7fELF'):
        binary=gz
        if hashlib.sha256(binary).hexdigest()!='e1140de751b2848973350edcf0ba32d37a1a8ea5833019d8eb6af67151ed4f7a':raise SystemExit('Mihomo binary hash mismatch')
    else:
        if hashlib.sha256(gz).hexdigest()!=SHA:raise SystemExit('Mihomo .gz hash mismatch')
        binary=gzip.decompress(gz)
    files={}
    for p in sorted((ROOT/'root').rglob('*')):
        if not p.is_file() or '__pycache__' in p.parts or p.name.startswith('.') or p.suffix=='.pyc':continue
        name=p.relative_to(ROOT/'root').as_posix()
        mode=0o755 if name.startswith(('etc/init.d/','usr/libexec/rpcd/')) else (0o600 if name=='etc/config/iproxy' else 0o644)
        files[name]=(p.read_bytes(),mode)
    files['usr/libexec/iproxy/mihomo']=(binary,0o755)
    size=sum(len(x[0]) for x in files.values())
    control=f'''Package: {NAME}
Version: {VERSION}
Conflicts: luci-app-istar
Depends: libc, luci-base, rpcd, firewall4, nftables-json, ip-full, kmod-nft-tproxy, kmod-nft-nat, kmod-nft-fib, ca-bundle, python3-light, python3-urllib, python3-openssl, python3-codecs, python3-logging, python3-decimal, python3-yaml
License: MIT AND GPL-3.0-only
Section: luci
Architecture: x86_64
Installed-Size: {size}
Maintainer: iProxy contributors
Description: iProxy for iStoreOS, LuCI dashboard and bundled Mihomo v1.19.34.
 Multi-source proxy routing with optional upstream and fixed landing SOCKS5,
 fail-closed IPv4 TPROXY, encrypted DNS, traffic counters and health checks.
'''
    scripts={p.name:(p.read_bytes(),0o755) for p in (ROOT/'controls').iterdir() if p.is_file() and p.name in ("preinst","postinst","prerm","postrm")}
    scripts.update({'control':(control.encode(),0o644),'conffiles':(b'/etc/config/iproxy\n',0o644)})
    data=archive(files)
    pkg=archive({'debian-binary':(b'2.0\n',0o644),'data.tar.gz':(data,0o644),'control.tar.gz':(archive(scripts),0o644)},1)
    output.mkdir(exist_ok=True,parents=True)
    target=output/('iProxy'+'_'+VERSION+'_x86_64.ipk')
    target.write_bytes(pkg)
    print(target,len(pkg),hashlib.sha256(pkg).hexdigest())
if __name__=='__main__':
    gz=Path(sys.argv[1]).read_bytes() if len(sys.argv)>1 else urllib.request.urlopen(DO,timeout=90).read()
    build(gz,Path(sys.argv[2]) if len(sys.argv)>2 else ROOT/'dist')
