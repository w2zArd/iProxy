"""Verify archive content, checksums and install modes without running any scripts."""
import hashlib, io, sys, tarfile, tempfile, subprocess
from pathlib import Path
base=Path(__file__).resolve().parents[1]
ipk=Path(sys.argv[1])
with tarfile.open(ipk) as outer:
    assert outer.extractfile('./debian-binary').read()==b'2.0\n'
    members={}
    controls=set()
    size=0
    assert {x.name for x in outer}=={'./debian-binary','./control.tar.gz','./data.tar.gz'}
    for component in ('control','data'):
        with tarfile.open(fileobj=io.BytesIO(outer.extractfile('./'+component+'.tar.gz').read())) as inner:
            dirs=set()
            for entry in inner:
                key=entry.name.removeprefix('./')
                assert not key.startswith('/') and '..' not in key.split('/')
                assert 'istar' not in key.lower(),key
                if entry.isdir():
                    dirs.add(key)
                    continue
                assert entry.isfile() and entry.uid==entry.gid==0
                assert '/' not in key or str(Path(key).parent) in dirs
                b=inner.extractfile(entry).read()
                if component=='control':
                    assert key not in controls
                    controls.add(key)
                    if key=='control':
                        assert b'Conflicts: luci-app-istar\n' in b
                        assert b.lower().count(b'istar')==1
                        control_size=int(next(line.split(b':')[1] for line in b.splitlines() if line.startswith(b'Installed-Size:')))
                        assert b'Version: 2.2.7-r1' in b and b'Description: iProxy' in b and b'Architecture: x86_64' in b and b'Package: luci-app-iproxy' in b
                    elif key=='conffiles':assert b.strip()==b'/etc/config/iproxy'
                    else:assert entry.mode==0o755 and b==(base/'controls'/key).read_bytes()
                    continue
                assert key not in members
                size+=len(b)
                if key!='usr/libexec/iproxy/mihomo' and not key.endswith('.mrs'):
                    assert b'istar' not in b.lower() and b'49535452' not in b and b'1.6.0-r7' not in b,key
                members[key]=hashlib.sha256(b).hexdigest()
                if key=='usr/libexec/iproxy/mihomo':
                    assert entry.mode==0o755 and members[key]=='e1140de751b2848973350edcf0ba32d37a1a8ea5833019d8eb6af67151ed4f7a'
                else:
                    assert b==(base/'root'/key).read_bytes(),key
                    if key in ('etc/init.d/iproxy','usr/libexec/rpcd/iproxy'):assert entry.mode==0o755
                    if key=='etc/config/iproxy':assert entry.mode==0o600 and b"option enabled '0'" in b
assert controls=={'control','conffiles','postinst','prerm','postrm'}
assert size==control_size
expected={str(p.relative_to(base/'root')) for p in (base/'root').rglob('*') if p.is_file() and '__pycache__' not in p.parts}
assert expected|{'usr/libexec/iproxy/mihomo'}==set(members)
print(ipk.name,ipk.stat().st_size,hashlib.sha256(ipk.read_bytes()).hexdigest())
print('Verified release namespace, package conflict, exact installed size, controls and complete plugin payload')
print('Verified manifest, parent directories, scripts, file contents, modes, owner, checksum and disabled default')
for k,v in members.items():print(v,k)
