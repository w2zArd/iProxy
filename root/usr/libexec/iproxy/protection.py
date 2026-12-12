"""Maintain the forwarding guard independently of the Mihomo process."""
import fcntl
import json
import os
import re
import subprocess
import sys
import time
import firewall


def present(name):
    return bool(isinstance(name, str) and re.fullmatch('[a-zA-Z0-9_.-]{1,15}', name)
                and name not in ('.', '..', 'lo') and os.path.exists('/sys/class/net/' + name))


def lan_hint(configured):
    # Only netifd's logical LAN is considered; never infer LAN from a WAN
    # default route, private subnet or first available physical port.
    try:
        result = subprocess.run(['ubus', '-t', '1', 'call', 'network.interface.lan', 'status'],
                                capture_output=True, text=True, timeout=1.3)
        if result.returncode:
            return ''
        net = json.loads(result.stdout)
        if not isinstance(net, dict):
            return ''
        for key in ('l3_device', 'device'):
            device = net.get(key)
            if present(device):
                return device if device != configured else ''
    except (ValueError, OSError, subprocess.SubprocessError, TimeoutError):
        pass
    return ''


def hints(lan):
    data=dict(lan_suggestion=lan_hint(lan),_lan=lan,_at=time.monotonic())
    try:
        defaults=subprocess.run(['uci','-q','show','firewall.@defaults[0]'],capture_output=True,text=True,timeout=2)
        data['offload']=any(line.split('=',1)[0].endswith(('.flow_offloading','.flow_offloading_hw'))
                  and line.partition('=')[2].strip().strip("'").lower() in ('1','on','true') for line in defaults.stdout.splitlines())
    except Exception:pass
    return data


def report(info, supervising):
    # Read the real nft state even if the supervisor's last heartbeat said healthy.
    lan='br-lan'
    try:
        p=subprocess.run(['uci','-q','get','iproxy.main.lan'],capture_output=True,text=True,timeout=2)
        if p.returncode==0:lan=p.stdout.strip()
    except Exception:pass
    valid=present(lan)
    try:
        state=firewall._state() or {}
        guard=bool(state.get('guard'))
        rules=firewall._run('nft','list','chain','inet','iproxy','guard') if guard and valid else ''
        bound=('iifname "'+lan+'"' in rules or 'iifname != "'+lan+'"' in rules)
    except Exception:guard=bound=False
    data=dict(guard=guard,guard_bound=bound,lan_present=valid,supervising=supervising,lan_device=lan)
    extra=info.get('_hints') or {}
    if not supervising or extra.get('_lan')!=lan or not 0<=time.monotonic()-extra.get('_at',0)<20:
        extra=hints(lan)
    data.update({k:extra[k] for k in ('lan_suggestion','offload') if k in extra})
    if not supervising and guard:
        data.update(message='核心已停止，受管设备仍被拦截。直连例外遵循设备规则。' if bound else '保护接口未确认，请检查 LAN 设备名和防火墙。')
    if info.get('running'):
        import service
        try:
            pid=int(service.read(service.PID))
            if pid<=1 or not os.path.samefile('/proc/%d/exe'%pid,service.CORE):raise ValueError()
        except Exception:
            data.update(running=False,healthy=False,traffic={},groups=[],metrics={},message='核心进程已退出，请检查断网保护状态。')
    return data

class StopTimeout(RuntimeError):
    """The supervisor still holds its lock past procd's terminate deadline."""


def cleanup(protected):
    import service
    os.umask(0o077)
    service.private(service.RUN)
    with service.LOCK.open('a') as lock:
        deadline=time.monotonic()+12
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise StopTimeout()
                time.sleep(.1)
        # Never remove the guard between procd stopping and this hook running.
        if protected:
            cfg=service.main_config()
            cfg.update(transparent='1',kill_switch='1')
            try:firewall.apply(cfg,'lock')
            except ValueError:firewall.apply({'lan':cfg.get('lan','br-lan')},'lock')
        service.cleanup_orphan()
        import telemetry
        telemetry.cleanup()
        if protected:
            firewall._route_cleanup()
        else:
            firewall.apply({},'off')
        for name in ('status.json','config.yaml','measurements.json','probe','refresh','reload','restart-core','exit-recheck','exit-confirm.json'):
            (service.RUN/name).unlink(missing_ok=True)


def stopped():
    cleanup(True)


def main(mode):
    if mode not in ('stop','release'):
        return 2
    try:
        cleanup(mode == 'stop')
        return 0
    except StopTimeout:
        marker='IPROXY_STOP_TIMEOUT'
    except firewall.RouteError:
        marker='IPROXY_ROUTE_ERROR'
    except Exception:
        marker='IPROXY_GUARD_ERROR' if mode == 'stop' else 'IPROXY_RELEASE_ERROR'
    print(marker, file=sys.stderr)
    return 1


if __name__=='__main__':
    sys.exit(main(sys.argv[1] if len(sys.argv)>1 else 'stop'))
