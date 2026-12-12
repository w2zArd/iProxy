"""R2 fixture suite. No real subscription, external request or host firewall changes."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/'root/usr/libexec/iproxy'))
import monitor
import policy
import service
import subscriptions as sub

def feed(role):
    return {'.type':'source','label':'Feed '+role,'url':'https://private.example/'+role+'?token=do-not-show',
            'filter':'^(Shared|other)','role':role}

def rows(count=2):
    return [dict(name='Shared',type='socks5',server='private.host.test',port=1024+i,
                 username='my-login',password='local-only') for i in range(count)]

class Selection(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.d=Path(t.name)
        self.cache=self.d/'cache'
        self.cache.mkdir(mode=0o700)
        self.run=self.d/'run'
        self.run.mkdir(mode=0o700)
        self.cfg={'main':{'.type':'main','enabled':'0','schema':'4'},'a':feed('pre'),'b':feed('main'),'c':feed('post')}
        for k,v in dict(CACHE=self.cache,RUN=self.run,STATUS=self.run/'status.json',
                        LOCK=self.run/'supervisor.lock',PID=self.run/'core.pid').items():
            p=patch.object(service,k,v)
            p.start()
            self.addCleanup(p.stop)
        p=patch.object(service,'settings',return_value=self.cfg)
        p.start()
        self.addCleanup(p.stop)

    def sync(self,items):
        with patch.object(sub,'fetch',return_value=json.dumps(dict(proxies=items))), \
             patch.object(service.firewall,'apply',side_effect=AssertionError()):
            service.sync_worker()
        status=service.sync_state()
        self.assertIn('3/3',status['message'])
        self.assertFalse(status['busy'])

    def test_inactive_catalog_and_reordered_pins(self):
        self.sync(rows()+[dict(rows()[0],name='ignored')])
        self.cfg['bad']={'.type':'node','role':'pre','server':'x','password':'bad'}
        with patch.object(sub,'fetch',side_effect=AssertionError()):
            page=service.catalog({})
        self.assertEqual(page['total'],9)
        self.assertEqual(len(set(p['id'] for p in page['nodes'])),9)
        self.assertTrue(all(p['name'] in ('Shared','全部节点') and p['alive'] is None for p in page['nodes']))
        for secret in ('my-login','local-only','private.example','private.host','do-not-show'):
            self.assertNotIn(secret,json.dumps(page))
        self.cfg.pop('bad')
        m=self.cfg['main']
        m.update(pre='1',post='1',stream='1',post_match='ignore-legacy')
        for role in policy.ROLES:
            m[role+'_mode']='fixed'
            m[role+'_id']=[p['id'] for p in page['nodes'] if p['source']=='Feed '+role and p['kind']=='node'][-1]
        self.sync(rows()[::-1])
        pool,_,_,_=sub.collect(self.cfg,self.cache)
        core=policy.build(m,pool,'secret')
        self.assertEqual([p['port'] for p in core['proxies']],[1025]*3)
        self.assertEqual([p.get('dialer-proxy') for p in core['proxies']],[None,'PRE','MAIN'])
        self.assertTrue(all(len(g['proxies'])==1 for g in core['proxy-groups'] if g['type']=='url-test'))
        self.assertNotIn('_source',json.dumps(core))
        self.assertEqual(service.catalog({})['total'],9)
        self.assertNotEqual(service.catalog({})['version'],page['version'])
        for role in policy.ROLES:
            with self.assertRaises(policy.SelectionError):
                policy.build(dict(m,**{role+'_id':'missing'}),pool,'secret')

    def test_cached_legacy_and_duplicate_source(self):
        self.sync(rows(1))
        self.cfg['d']=dict(feed('main'),url='https://alt.test/path')
        self.cfg['e']={'.type':'node','role':'post','server':'x.test','label':'home',
                       'username':'abc','password':'local-only'}
        with patch.object(sub,'fetch',return_value=json.dumps([rows()[0]])):
            service.sync_worker()
        page=service.catalog({})
        self.assertEqual(len(set(p['id'] for p in page['nodes'])),9)
        m=self.cfg['main']
        m.update(post='1',post_mode='fixed',post_id=next(n['id'] for n in page['nodes'] if n['name']=='home'))
        pool,_,_,_=sub.collect(self.cfg,self.cache)
        self.assertEqual(policy.build(m,pool,'key')['proxies'][-1]['server'],'x.test')
        self.assertRaises(policy.SelectionError,policy.build,dict(m,post_id='missing'),pool,'key')
        with patch.object(sub,'fetch',side_effect=TimeoutError):service.sync_worker()
        self.assertEqual(page,service.catalog({}))

    def test_pages_and_status(self):
        self.sync(rows(110))
        start=service.catalog({'offset':0,'limit':999})
        self.assertEqual((start['total'],len(start['nodes'])),(333,100))
        last=service.catalog({'offset':332,'limit':100})
        self.assertEqual((len(last['nodes']),start['version']),(1,last['version']))
        pool,_,_,_=sub.collect(self.cfg,self.cache)
        main=next(n for n in pool['main'] if n['_source']=='Feed main' and n.get('_kind')=='node')
        core=policy.build(self.cfg['main'],pool,'test')
        url=core['proxy-groups'][0]['url']
        details=dict(history=[{'delay':i} for i in range(20)],alive=True)
        proxies={main['name']:dict(extra={url:details}),'MAIN':dict(now=main['name'])}
        labels={main['name']:sub.public(main)}
        with patch.object(monitor,'api',return_value=dict(proxies=proxies)):
            info,timing=monitor.paths('test',core,labels)
        grp=info['groups'][0]
        self.assertEqual((grp['node'],grp['source'],grp['type']),('Shared','Feed main','socks5'))
        service.atomic(self.run/'measurements.json',json.dumps(info.pop('measurements')))
        service.save_state(dict(info,running=True))
        with patch.object(service,'busy',return_value=True):
            row=service.catalog(dict(offset=111,limit=1))['nodes'][0]
        self.assertEqual((row['id'],row['history'],row['current']),(grp['id'],list(range(10,20)),True))
        self.assertEqual(row['delay'],19)

    def test_sync_serialized(self):
        import fcntl
        with (self.run/'cache.lock').open('a') as file:
            fcntl.flock(file,fcntl.LOCK_EX)
            self.assertFalse(service.action('sync')['ok'])
        self.assertFalse(service.sync_state()['busy'])

    def test_refresh_does_not_revive_missing_pin(self):
        self.sync(rows())
        previous=next(p['id'] for p in service.catalog({})['nodes'] if p['source']=='Feed main' and p['kind']=='node')
        self.cfg['main'].update(enabled='1',transparent='0',main_mode='fixed',main_id=previous)
        with patch.object(service.firewall,'active',return_value=True),patch.object(service.firewall,'apply'), \
             patch.object(service,'main_config',return_value=self.cfg['main']), \
             patch.object(sub,'fetch',return_value=json.dumps(rows()[1:])):
            manager=service.Supervisor()
            result=service.candidate(self.cfg,True,'secret')
            manager.result('config',result,None)
            self.assertIsNone(manager.config)
            self.assertNotIn(previous,[p['id'] for p in service.catalog({})['nodes']])
            self.assertRaises(policy.SelectionError,service.validate,self.cfg,False,'secret')

    def test_stale_pin_stops_old_core(self):
        with patch.object(service.firewall,'active',return_value=True),patch.object(service.firewall,'apply') as apply, \
                patch.object(service,'main_config',return_value={}):
            daemon=service.Supervisor()
            daemon.mode='live'
            daemon.config={'old':True}
            daemon.result('config',None,policy.SelectionError('stale'))
            apply.assert_called_once_with({},'lock')
            self.assertIsNone(daemon.config)
            self.assertFalse(daemon.state['healthy'])

    def test_rpcd_schema(self):
        schema=json.loads(subprocess.check_output(['sh',BASE/'root/usr/libexec/rpcd/iproxy','list']))
        self.assertEqual(schema['catalog'],dict(limit=0,offset=0))
        acl=json.loads((BASE/'root/usr/share/rpcd/acl.d/luci-app-iproxy.json').read_text())['luci-app-iproxy']
        self.assertIn('catalog',acl['read']['ubus']['iproxy'])
        self.assertNotIn('sync',acl['read']['ubus']['iproxy'])
        self.assertIn('sync',acl['write']['ubus']['iproxy'])

if __name__=='__main__':unittest.main()
