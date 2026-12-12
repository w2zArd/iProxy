"""Replay identical controlled faults on one source tree (2.2.4 or 2.2.5).

Use a fresh Python process for each revision. The input directory must be a
trusted iProxy source tree. All clocks, internet endpoints and nft calls are
simulated. Counts describe these particular stimuli, not real disconnect rates.
"""
from pathlib import Path
from unittest.mock import patch
import sys, json

source=Path(sys.argv[1]).resolve()
sys.path.insert(0,str(source/'tests'))
import test_recheck_224 as test
from test_exitip import packet
import service, monitor


def run(case):
    f=test.Recheck()
    try:
        f.setUp()
        s=f.s
        s.main.update(ipinfo_enabled='0',test_fallback='')
        s.state['healthy']=True
        if case=='strict':
            (f.root/'approved-exit.json').write_text(json.dumps(dict(ip=test.A)))
            f.pending(f.tick())
            f.finish(test.A)
        else:
            s.main.update(strict_exit='0',auto_exitip='0')
            s.mode='live'
            f.tick()
        assert s.mode=='live'
        f.apply.reset_mock()
        f.starts.clear()
        before=s.state['connected_at']
        if case=='strict':
            f.pending(f.tick(s.exit_retry_at-f.now))
            name='exitip_auto'
            series=[TimeoutError(),(200,dict(ttfb_ms=24),packet(dict(ip=test.A)))]
        elif case=='health':
            s.next_health=0
            f.tick()
            name='health'
            series=[(503,{},b''),(204,dict(ttfb_ms=24),b'')]
        else:
            f.paths('m2')
            f.tick()
            name='health'
            series=[(204,dict(ttfb_ms=24),b'')]
        fn,args=f.work[name]
        f.https.side_effect=series
        with patch.object(monitor,'dns_probe'),patch.object(service.STOP,'wait',return_value=False):
            try:result,err=fn(*args),None
            except monitor.ProbeFailure as problem:result,err=None,problem
        state=f.reply(name,result,err)
        return dict(case=case,guard_lock_calls=sum(c.args[1]=='lock' for c in f.apply.call_args_list),
                    close_jobs=f.starts.count('close'),full_test_jobs=f.starts.count('test'),
                    uptime_reset=before!=state['connected_at'],healthy=state['healthy'])
    finally:f.doCleanups()

print(service.APP_VERSION)
for case in ('strict','health','selector'):
    print(json.dumps(run(case),sort_keys=True))
