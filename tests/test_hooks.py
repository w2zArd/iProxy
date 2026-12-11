"""Execute the release shell hooks on local fixtures with simulated router tools."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

BASE=Path(__file__).resolve().parents[1]

class HookTest(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root=r=Path(td.name)
        self.log=r/'calls'
        self.log.touch()
        for d in ['usr/bin','lib','tmp','etc/init.d','etc/config','etc/iproxy/cache','var/run/iproxy']:
            (r/d).mkdir(parents=True,exist_ok=True)
        self.cfg=r/'etc/config/iproxy'
        self.cfg.write_bytes((BASE/'root/etc/config/iproxy').read_bytes())
        self.cfg.chmod(0o644)
        (r/'lib/functions.sh').write_text('default_postinst(){ echo install >> "$LOG"; }\ndefault_prerm(){ echo uninstall >> "$LOG"; }\n')
        self.exe('usr/bin/python3','echo "python $*" >> "$LOG"')
        self.exe('etc/init.d/iproxy','echo "init $*" >> "$LOG"')
        self.exe('etc/init.d/rpcd','echo "rpcd $*" >> "$LOG"')
        self.exe('usr/bin/ubus','[ "$FAIL" != 1 ] || exit 1\necho "$SERVICE"')
        self.exe('usr/bin/uci','''case "$3" in
iproxy.main.schema) echo "$SCHEMA";;
iproxy.main.enabled) echo "$ON";;
iproxy.main.transparent|iproxy.main.kill_switch) echo 1;;
iproxy.main.lan) echo eth0;;
*) exit 1;;
esac''')
        self.exe('usr/bin/nft','[ "$1" = "-f" ] || exit 1\ncat >> "$LOG"')
        self.cached=r/'tmp/luci-indexcache'
        self.cached.touch()

    def exe(self,name,body):
        f=self.root/name
        f.write_text('#!/bin/sh\n'+body+'\n')
        f.chmod(0o755)

    def invoke(self,path,action='',**override):
        # Redirect all absolute writes to an isolated temporary tree.
        script=(BASE/path).read_text()
        for prefix in ['/etc/', '/var/run/', '/tmp/', '/lib/functions.sh', '/usr/bin/python3']:
            script=script.replace(prefix,'$ROOT'+prefix)
        env=dict(ROOT=str(self.root),LOG=str(self.log),PATH=str(self.root/'usr/bin')+':/usr/bin:/bin',
                 SCHEMA='4',ON='0',SERVICE='{}',PKG_UPGRADE='0')
        env.update(override)
        return subprocess.run(['sh','-c',script+'\n'+action],env=env,cwd=self.root,
                              capture_output=True,timeout=3,text=True).returncode

    def test_install_validation(self):
        original=self.cfg.read_bytes()
        self.assertEqual(self.invoke('controls/postinst',SCHEMA='7'),1)
        self.assertEqual(self.log.read_text(),'')
        self.assertEqual(self.cfg.read_bytes(),original)
        self.assertEqual(self.invoke('controls/postinst'),0)
        self.assertEqual(self.log.read_text(),'install\nrpcd reload\n')
        self.assertEqual(self.cfg.stat().st_mode&0o777,0o600)
        self.assertFalse(self.cached.exists())

    def test_remove_idle_and_upgrade_registered(self):
        self.assertNotEqual(self.invoke('controls/prerm',FAIL='1'),0)
        self.assertEqual(self.log.read_text(),'')
        self.assertEqual(self.invoke('controls/prerm',SERVICE=' { } '),0)
        self.assertEqual(self.log.read_text(),'init disable\npython -B /usr/libexec/iproxy/protection.py release\n')
        self.log.write_text('')
        self.assertEqual(self.invoke('controls/prerm',PKG_UPGRADE='1',SERVICE='{"iproxy":{}}'),0)
        self.assertEqual(self.log.read_text(),'uninstall\n')

    def test_cache_removal_scope(self):
        saved=self.root/'etc/iproxy/cache'/('a'*64+'.json')
        foreign=saved.with_name('other.json')
        log=self.root/'var/run/iproxy/core.log'
        for p in (saved,foreign,log):p.touch()
        self.assertEqual(self.invoke('controls/postrm',PKG_UPGRADE='1'),0)
        self.assertTrue(saved.is_file() and log.is_file())
        self.assertEqual(self.invoke('controls/postrm'),0)
        self.assertTrue(foreign.is_file() and self.cfg.is_file())
        self.assertFalse(log.exists() or saved.exists())

    def test_reload_and_explicit_restart_are_distinct(self):
        rc='root/etc/init.d/iproxy'
        for action,cmd in [('reload_service','notify'),('restart','force-restart')]:
            self.log.write_text('')
            self.assertEqual(self.invoke(rc,action,ON='1'),0)
            self.assertEqual(self.log.read_text(),'python -B /usr/libexec/iproxy/service.py '+cmd+'\n')

    def test_service_stop_and_emergency_lock(self):
        rc='root/etc/init.d/iproxy'
        self.assertEqual(self.invoke(rc,'start_service'),0)
        self.assertEqual(self.log.read_text(),'')
        for on,verb in [('1','stop'),('0','release')]:
            self.log.write_text('')
            self.assertEqual(self.invoke(rc,'action=stop; stop_service',ON=on),0)
            self.assertEqual(self.log.read_text(),'python -B /usr/libexec/iproxy/protection.py '+verb+'\n')
        self.assertEqual(self.invoke(rc,'emergency_lock',ON='1'),0)
        rules=self.log.read_text()
        self.assertIn('create table inet iproxy',rules)
        self.assertIn('chain iproxy_0000000000000000',rules)
        self.assertIn('iifname "eth0" drop',rules)

if __name__=='__main__':unittest.main()
