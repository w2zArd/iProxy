#!/usr/bin/python3 -I
"""One-time offline migration for the original R7 package. Not installed by the IPK.
Pause managed clients, turn the R7 master switch off, apply and close the UI.
Upload this file and the official IPK side by side. Run python3 -I /tmp/migrate-r7.py.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

SHA256 = '72e0af2669623ded569f16711c29ee1b2ea44f227d2de34e29739f4ad74b9711'
VERSION = '2.0.0-r1'
IPK = 'iProxy_' + VERSION + '_x86_64.ipk'
OLD, NEW = 'luci-app-istar', 'luci-app-iproxy'
ROOT = Path('/')
CACHE_FILE = re.compile(r'(?:[0-9a-f]{64}\.json|last|summary)')
OLD_DEFAULT = 'bbefcc08d5a4cc7af97cb477e370ba464e088900c63703e6fabc93708d281d93'


class Stop(Exception):
    pass


def require(test, message):
    if not test:
        raise Stop(message)


def owned(path, directory=False):
    s = path.lstat()
    valid = stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink == 1
    require(valid and s.st_uid == os.geteuid() and not s.st_mode & 0o022,
            '路径类型、所有者或写权限异常，已保留 ' + str(path))
    return path


def digest(path):
    h = hashlib.sha256()
    with owned(path).open('rb') as f:
        for buf in iter(lambda: f.read(262144), b''):
            h.update(buf)
    return h.hexdigest()


def query(*args):
    # Never echo UCI data or subscription addresses.
    result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
    require(not result.returncode and not (args[0] == 'ip' and result.stderr),
            '读取系统状态失败，请检查 ' + args[0])
    return result.stdout.decode(errors='replace').strip()


def packages():
    rows = {}
    for row in query('opkg', 'list-installed').splitlines():
        parts = row.split(' - ')
        if len(parts) >= 2 and parts[0] in (OLD, NEW):
            status = query('opkg', 'status', parts[0])
            if re.search(r'(?m)^Status: \S+ \S+ (?:config-files|not-installed)$', status):
                continue
            require(re.search(r'(?m)^Status: \S+ \S+ installed$', status),
                    '软件包状态不完整，请检查 opkg status ' + parts[0])
            rows[parts[0]] = parts[1].strip()
    require(rows in ({}, {OLD: '1.6.0-r7'}, {NEW: VERSION}), '需要单独安装的 R7 1.6.0-r7 或本次中断的迁移')
    return rows


def no_old_runtime():
    # A failed forced removal can disappear from opkg while leaving files on disk.
    paths = [ROOT / p for p in ('etc/init.d/istar', 'usr/libexec/rpcd/istar',
             'usr/share/luci/menu.d/luci-app-istar.json', 'usr/share/rpcd/acl.d/luci-app-istar.json',
             'www/luci-static/resources/view/istar.js')]
    paths.extend((ROOT / 'etc/rc.d').glob('[SK][0-9][0-9]istar'))
    for p in paths:
        require(not os.path.lexists(p), '发现旧服务残留，已停止。请核实文件归属 ' + str(p))
    for p in (ROOT / 'usr/libexec/istar', ROOT / 'usr/share/istar'):
        if os.path.lexists(p):
            owned(p, True)
            # opkg may leave an empty regions directory after removing its files.
            if p == ROOT / 'usr/share/istar' and os.path.lexists(p / 'regions'):
                regions = owned(p / 'regions', True)
                if not any(regions.iterdir()):
                    regions.rmdir()
            require(not any(p.iterdir()), '旧目录仍有文件，已停止。请核实文件归属 ' + str(p))
            p.rmdir()


def change(*args):
    require(subprocess.run(['opkg', *args]).returncode == 0, 'opkg 操作失败，排除上方错误后重新运行本脚本')


def disabled(name):
    require(not query('uci', '-q', 'changes', name), '请先处理未提交的 UCI 更改')
    require(query('uci', '-q', 'get', name + '.main.schema') == '4', '配置版本不匹配')
    require(query('uci', '-q', 'get', name + '.main.enabled') == '0',
            '请先暂停受管客户端流量，关闭总开关并应用，然后关闭管理页面。仅停止核心无效')


def idle():
    for name in ('istar', 'iproxy'):
        service = json.loads(query('ubus', 'call', 'service', 'list', json.dumps({'name': name})))
        require(isinstance(service, dict) and not service.get(name, {}).get('instances'), '服务未退出，请确认已停用并稍后重试')
        run = ROOT / 'var/run' / name
        if os.path.lexists(run):
            owned(run, True)
            for job in ('supervisor', 'standalone', 'sync', 'cache'):
                path = run / (job + '.lock')
                if os.path.lexists(path):
                    with owned(path).open('rb') as handle:
                        try:
                            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            raise Stop('服务、测速或订阅同步仍在运行，请稍后重试') from None
    for exe in (ROOT / 'proc').glob('[0-9]*/exe'):
        try:
            target = os.readlink(exe)
        except (FileNotFoundError, ProcessLookupError):
            continue
        require(target.removesuffix(' (deleted)') not in ('/usr/libexec/istar/mihomo', '/usr/libexec/iproxy/mihomo'),
                '仍有代理核心未退出')
    tables = json.loads(query('nft', '-j', 'list', 'tables'))['nftables']
    require(isinstance(tables, list) and all(t.get('family') != 'inet' or t.get('name') not in
            ('istar', 'iproxy', 'istar_monitor', 'iproxy_monitor') for t in (r.get('table', {}) for r in tables)),
            '断网保护或监控表仍存在，未解除规则。请检查原服务状态')
    rules = json.loads(query('ip', '-j', '-4', '-N', 'rule', 'show'))
    routes = json.loads(query('ip', '-j', '-4', '-N', 'route', 'show', 'table', 'all'))
    require(isinstance(rules, list) and isinstance(routes, list) and
            not any(str(r.get('table')) == '17531' for r in rules + routes) and
            not any(str(r.get('priority')) == '17531' or int(str(r.get('fwmark', 0)).split('/')[0], 0)
                    in (0x49535452, 0x49505258) for r in rules), '策略路由仍在使用，未更改路由')


def cache_files(name):
    base = ROOT / 'etc' / name
    if os.path.lexists(base):
        owned(base, True)
    folder = base / 'cache'
    result = {}
    if os.path.lexists(folder):
        for p in owned(folder, True).iterdir():
            # R7 postrm removes *.json. Do not let it delete unrelated files.
            require(CACHE_FILE.fullmatch(p.name), '缓存目录含未知文件，已中止')
            result[p.name] = owned(p)
    return result


def save_file(source, dest):
    with owned(source).open('rb') as src, tempfile.NamedTemporaryFile(dir=dest.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            shutil.copyfileobj(src, out)
            out.flush()
            os.fsync(out.fileno())
            require(digest(tmp) == digest(source), '复制校验失败')
            os.replace(tmp, dest)
        finally:
            tmp.unlink(missing_ok=True)


def snapshot(stage, sources):
    tmp = Path(tempfile.mkdtemp(dir=stage.parent, prefix='.iproxy-r7-'))
    try:
        hashes = {k: digest(p) for k, p in sources.items()}
        for key, p in sources.items():
            save_file(p, tmp / key)
        (tmp / 'manifest').write_text(json.dumps(hashes))
        tmp.rename(stage)
        os.sync()
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def cleanup(config, expected):
    for path in (config, config.with_name('istar-opkg')):
        if os.path.lexists(path):
            if digest(path) in (expected, OLD_DEFAULT):
                path.unlink()
            else:
                print('已保留内容不同的文件', path)
    run = ROOT / 'var/run/istar'
    if os.path.lexists(run):
        for p in owned(run, True).iterdir():
            if re.fullmatch(r'(supervisor|sync|standalone|cache)\.lock|core\.log|cache\.db|'
                            r'(sync|standalone|standalone-results|measurements|status)\.json|'
                            r'(cn|us|hk|tw|jp|sg|cn-site)\.mrs|core\.pid|config\.yaml|probe|refresh|reload', p.name):
                owned(p).unlink()
        if any(run.iterdir()):
            print('已保留未知的临时文件，目录为', run)
        else:
            run.rmdir()


def migrate(package):
    require(digest(package) == SHA256, '正式版 IPK 校验失败，未执行迁移')
    etc = ROOT / 'etc'
    stage = etc / 'iproxy-migrate-r7'
    old, new = etc / 'config/istar', etc / 'config/iproxy'
    state = packages()
    resume = os.path.lexists(stage)
    require(resume or OLD in state, '未发现已安装的 R7，首次安装请直接使用正式版 IPK')
    if NEW not in state:
        require(not os.path.lexists(new) and not cache_files('iproxy'), '发现已有正式版配置或缓存，已拒绝覆盖')
    if OLD in state:
        owned(old)
        disabled('istar')
        idle()
        sources = {'config': old, **cache_files('istar')}
        if not resume:
            snapshot(stage, sources)
    owned(stage, True)
    hashes = json.loads(owned(stage / 'manifest').read_bytes())
    require('config' in hashes and all((k == 'config' or CACHE_FILE.fullmatch(k)) and
            digest(stage / k) == h for k, h in hashes.items()), '暂存校验失败，已中止')
    if OLD in state:
        disabled('istar')
        idle()
        require(hashes == {k: digest(p) for k, p in {'config': old, **cache_files('istar')}.items()},
                'R7 数据已改变，已保留两份数据并中止')
        change('remove', OLD)
        require(not packages(), '旧包未完整移除')
    no_old_runtime()
    if NEW not in state:
        idle()
        require(digest(package) == SHA256, '安装包已变化，请恢复原文件后再运行')
        change('install', str(package))
    require(packages() == {NEW: VERSION}, '正式版尚未正确安装，请检查 opkg 状态')
    idle()
    disabled('iproxy')
    require(digest(new) in (hashes['config'], digest(ROOT / 'usr/share/iproxy/default-config')),
            '正式版配置已改变，已拒绝覆盖')
    found = cache_files('iproxy')
    require(all(digest(p) == hashes.get(k) for k, p in found.items()), '正式版缓存已改变，已拒绝覆盖')
    dest = etc / 'iproxy/cache'
    dest.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest.chmod(0o700)
    for k in hashes:
        if k != 'config' and k not in found:
            save_file(stage / k, dest / k)
    save_file(stage / 'config', new)
    disabled('iproxy')
    require(hashes == {k: digest(p) for k, p in {'config': new, **cache_files('iproxy')}.items()},
            '迁移后校验失败')
    os.sync()
    cleanup(old, hashes['config'])
    # No private stage is needed after data verification and sync.
    require({p.name for p in stage.iterdir()} == set(hashes) | {'manifest'}, '暂存目录含未知文件，已保留')
    for k in (*hashes, 'manifest'):
        (stage / k).unlink()
    stage.rmdir()
    print('迁移完成，配置和缓存已逐文件校验。总开关仍关闭，请重新登录 LuCI，核对配置后再启用。')


if __name__ == '__main__':
    os.umask(0o077)
    os.environ['PATH'] = '/usr/sbin:/usr/bin:/sbin:/bin'
    try:
        require(os.geteuid() == 0 and len(sys.argv) <= 2, '请以 root 执行 python3 -I /tmp/migrate-r7.py [IPK路径]')
        lock = os.open('/etc', os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        migrate(Path(sys.argv[1]).absolute() if len(sys.argv) > 1 else Path(__file__).absolute().with_name(IPK))
    except (Stop, OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        print('迁移中止。', str(exc) if isinstance(exc, (Stop, OSError)) else '系统返回异常，请检查命令及系统状态。', file=sys.stderr)
        if Path('/etc/iproxy-migrate-r7').exists():
            print('私有配置暂存于 /etc/iproxy-migrate-r7，请勿公开。排除错误后可重新运行。', file=sys.stderr)
        sys.exit(1)
