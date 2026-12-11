"""R4 shared catalog, explicit strategy graphs, parallel probe and runtime accounting."""
import json,os,subprocess,tempfile,threading,time,unittest
from pathlib import Path
from unittest.mock import patch
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'root/usr/libexec/iproxy'))
import subscriptions as sub,policy,monitor,capacity

def fixture():
    cfg={'main':{'schema':'4','pre':'1','post':'1','pre_mode':'fixed','main_mode':'fixed','post_mode':'fixed'},
         'feed':{'.type':'source','label':'订阅 A','url':'https://example.org/feed'},
         'landing':{'.type':'node','label':'落地','server':'203.0.113.20','port':'1080'}}
    doc={'proxies':[dict(name=x,type='socks5',server='192.0.2.'+str(i+10),port=1080) for i,x in enumerate(['A','B','C'])],
         'proxy-groups':[
            {'name':'香港自动','type':'url-test','proxies':['A','B','DIRECT']},
            {'name':'自动选择','type':'fallback','proxies':['香港自动','C']},
            {'name':'负载','type':'load-balance','proxies':['B','C'],'strategy':'round-robin'},
            {'name':'选择','type':'select','proxies':['香港自动','C']},
            {'name':'循环','type':'select','proxies':['循环']},
            {'name':'只直连','type':'select','proxies':['DIRECT']},
            {'name':'不完整','type':'fallback','proxies':['A','missing']},
            {'name':'外部提供者','type':'select','use':['external']}]}
    return cfg,doc

class R4(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.path=Path(self.tmp.name)
        self.cfg,self.doc=fixture()
        with patch.object(sub,'fetch',return_value=json.dumps(self.doc,ensure_ascii=False)):
            self.pools,self.report,staged,_=sub.collect(self.cfg,self.path,True)
        for path,data in staged.items():path.write_text(data)
        self.ids={p['_original']:p['_id'] for p in self.pools['main']}
        self.cfg['main'].update(pre_id=self.ids['香港自动'],main_id=self.ids['自动选择'],post_id=self.ids['落地'])
    def test_shared_pool_and_group_graph(self):
        self.assertEqual(set(self.ids),{'A','B','C','香港自动','自动选择','负载','选择','全部节点','落地'})
        for r in policy.ROLES:
            self.assertEqual(set(p['_id'] for p in self.pools[r]),set(self.ids.values()))
        self.assertEqual(sub.page(self.pools,{},[],{})['total'],9)
        self.assertEqual(self.report[0]['groups'],4)
        conf=policy.build(self.cfg['main'],self.pools,'test')
        self.assertNotIn('DIRECT',json.dumps(conf))
        self.assertEqual(len(conf['proxies']),6)
        lookup={p['name']:p for p in conf['proxies']+conf['proxy-groups']}
        for r in ('PRE','MAIN'):
            self.assertEqual(lookup[r]['type'],'select')
        self.assertEqual(lookup[lookup['PRE']['proxies'][0]]['type'],'url-test')
        self.assertEqual(lookup[lookup['MAIN']['proxies'][0]]['type'],'fallback')
        self.assertEqual(lookup['POST']['type'],'url-test')
        self.assertEqual(conf['dns']['nameserver'],['https://1.1.1.1/dns-query#POST'])
        self.assertTrue(any(x['name'].startswith('IPROXY_POST_') for x in conf['proxies']))
        self.assertTrue(all(x.get('dialer-proxy')=='MAIN' for x in conf['proxies'] if x['name'].startswith('IPROXY_POST_')))
        with self.assertRaises(policy.SelectionError):policy.build(dict(self.cfg['main'],main_id='gone'),self.pools,'test')
    def test_cache_and_reorder_preserve_identity(self):
        self.doc['proxies'].reverse();self.doc['proxy-groups'].reverse()
        with patch.object(sub,'fetch',return_value=json.dumps(self.doc,ensure_ascii=False)):
            pools,_,_,_=sub.collect(self.cfg,self.path,True)
        self.assertEqual({p['_original']:p['_id'] for p in pools['main']},self.ids)
        with patch.object(sub,'fetch',side_effect=AssertionError()):
            pools,_,_,_=sub.collect(self.cfg,self.path,catalog=True)
        self.assertEqual({p['_original']:p['_id'] for p in pools['main']},self.ids)
    def test_actual_core_configurations(self):
        core=Path(os.environ.get('M_CORE','./mihomo')).resolve()
        if not core.is_file():self.skipTest('Set M_CORE')
        for chosen in ['自动选择','负载','选择','全部节点','香港自动']:
            conf=policy.build(dict(self.cfg['main'],main_id=self.ids[chosen]),self.pools,'test')
            f=self.path/'config.yaml';f.write_text(json.dumps(conf))
            p=subprocess.run([core,'-d',self.path,'-f',f,'-t'],capture_output=True,timeout=10)
            self.assertEqual(p.returncode,0,p.stdout.decode(errors='replace'))
    def test_parallel_probe_bound_and_progress(self):
        active=peak=0;lock=threading.Lock();progress=[]
        def fake(*a,**kw):
            nonlocal active,peak
            with lock:active+=1;peak=max(peak,active)
            time.sleep(.025)
            with lock:active-=1
            if 'N2/' in a[1]:raise OSError()
            return {'delay':12}
        cfg={'proxies':[{'name':'N'+str(i)} for i in range(11)],'proxy-groups':[{'url':'https://example.org/test'}]}
        with patch.object(monitor,'api',side_effect=fake):r=monitor.retest('secret',cfg,4,progress.append)
        self.assertEqual(peak,4);self.assertEqual((r['total'],r['done'],r['ok'],r['failed']),(11,11,10,1))
        self.assertEqual([p['done'] for p in progress],list(range(12)))
    def test_shared_limit_counts_across_stages(self):
        # A repeated resource has two separate instances; both legs consume a common bucket.
        conf=policy.build(dict(self.cfg['main'],pre_id=self.ids['A'],main_id=self.ids['A']),self.pools,'test')
        live={p['name'] for p in conf['proxies']+conf['proxy-groups']}
        labels={p['name']:dict(sub.public(p),role=r) for r,pool in self.pools.items() for p in pool if p['name'] in live}
        self.cfg['limit']={'.type':'limit','node_id':self.ids['A'],'sessions':'9'}
        mgr=capacity.Manager(self.cfg,labels,conf)
        a,b,c=[p['name'] for p in conf['proxies']]
        current=[dict(name=r,now=n) for r,n in [('PRE',a),('MAIN',b),('POST',c)]]
        snap={'connections':[dict(id='x',metadata={'inboundName':'gateway'},chains=[c,'POST'],upload=10,download=20)]}
        out=mgr.sample(snap,current,{},1,None,False)
        self.assertEqual(len(out['items']),2)
        self.assertTrue(all(row['active']==2 for row in out['items']))
    def test_nested_topology_and_stage_metrics(self):
        conf=policy.build(self.cfg['main'],self.pools,'test')
        defs={p['name']:p for p in conf['proxy-groups']}
        labels={p['name']:dict(sub.public(p),role=r) for r,pool in self.pools.items() for p in pool}
        data={n:{'now':g['proxies'][0]} for n,g in defs.items()}
        for p in conf['proxies']:
            data[p['name']]={'extra':{defs['PRE']['url']:{'alive':True,'history':[{'delay':17}]}}}
        with patch.object(monitor,'api',return_value={'proxies':data}):summary,_=monitor.paths('secret',conf,labels)
        pre=summary['groups'][0]
        self.assertEqual((pre['resource'],pre['node']),('香港自动','A'))
        self.assertEqual(set(summary['measurements'][self.ids['A']]['paths']),{'pre','main'})
        page=sub.page(self.pools,summary['measurements'],summary['groups'],{})
        a=next(n for n in page['nodes'] if n['name']=='A')
        self.assertEqual(a['current_roles'],['main','pre'])

if __name__=='__main__':unittest.main()
