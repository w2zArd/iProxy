"""Synthetic counters for unit/rounding edge cases. See tests/r3vm for LAN traffic."""
import sys, unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import capacity
from policy import ConfigError

def conn(token='a',node='out',up=0,down=0,entrance='gateway',kind='TProxy'):
    return dict(id=token,metadata=dict(inboundName=entrance,type=kind),
                chains=[node,'POST'],upload=up,download=down)

def rule(node,**k):
    return {'.type':'limit','node_id':node*32,**k}

class TestCapacity(unittest.TestCase):
    def setUp(self):
        self.config={'proxies':[], 'proxy-groups':[], 'tcp-concurrent':True}
        self.labels={}
        self.observed={}
        self.groups=[]
        self.choices=Mock()
        previous=None
        for role,nodes in [('PRE',['entry']),('MAIN',['a','b','c']),('POST',['out'])]:
            self.config['proxy-groups'].append(dict(name=role,proxies=nodes,type='url-test'))
            self.groups.append(dict(name=role,now=nodes[0]))
            for i,node in enumerate(nodes):
                proxy=dict(name=node)
                if previous:proxy['dialer-proxy']=previous
                self.config['proxies'].append(proxy)
                key=node[0]*32
                if node=='out':key='f'*32
                self.labels[node]=dict(id=key,node=node,role=role.lower(),source='offline')
                self.observed[key]=dict(alive=True,delay=i*20+1)
            previous=role

    def make(self,*rows,**main):
        config={'main':main,**{str(i):r for i,r in enumerate(rows)}}
        self.manager=capacity.Manager(config,self.labels,self.config)

    def sample(self,t,*cs,healthy=True):
        self.status=self.manager.sample({'connections':list(cs)},self.groups,self.observed,t,self.choices,healthy)
        return {x['name']:x for x in self.status['items']}

    def test_nested_hops_real_clients_only_and_persistent_ownership(self):
        self.make(rule('a',sessions=1),rule('b',sessions=2),rule('f',sessions=1),rule('e',sessions=4))
        self.assertFalse(self.config['tcp-concurrent'])
        maintenance=[conn('control',entrance='health'),conn('dns',entrance='',kind='Inner'),
                     conn('relay','a',entrance='',kind='Inner'),conn('bypass','DIRECT')]
        before=self.sample(0,*maintenance)
        self.assertFalse(any(x['active'] for x in before.values()))
        loaded=self.sample(2,*maintenance,conn())
        self.choices.assert_called_once_with('MAIN','b')
        self.assertTrue(self.status['quiet'])
        self.assertTrue(loaded['out']['busy'])
        self.groups[1]['now']='b'
        kept=self.sample(4,conn(down=4000),conn('new',entrance='gateway-force'))
        self.assertEqual(kept['a']['down'],2000)
        self.assertEqual(kept['a']['active'],1)
        self.assertEqual(kept['b']['active'],1)
        self.assertEqual(kept['out']['active'],2)
        self.assertEqual(kept['entry']['active'],2)
        self.assertFalse(kept['a']['current'])
        self.assertTrue(kept['b']['current'])
        self.sample(25)
        self.choices.assert_called_once()
        self.sample(64)
        self.choices.assert_called_with('MAIN',None)
        self.assertFalse(self.status['quiet'])
        self.assertFalse(self.manager.routes)

    def test_direct_traffic_never_consumes_node_slots(self):
        self.make(rule('a',sessions=100),rule('f',sessions=100),rule('e',sessions=100))
        direct=[conn('direct'+str(i),'DIRECT',down=1000000) for i in range(200)]
        clients=[conn('proxy'+str(i),down=1000) for i in range(30)]
        # Direct kernel-forwarded flows are not part of the core snapshot.
        self.sample(0,*direct,*clients)
        result=self.sample(2,*[dict(c,download=2000000) for c in direct],
                           *[dict(c,download=3000) for c in clients])
        for name in ('a','out','entry'):
            self.assertEqual(result[name]['active'],30)
            self.assertEqual(result[name]['down'],30000)
            self.assertFalse(result[name]['busy'])
        self.choices.assert_not_called()
        self.assertFalse(self.status['quiet'])
        result=self.sample(4,*direct)
        self.assertTrue(all(r['active']==0 and r['down']==0 for r in result.values()))

    def test_shared_pool_uses_min_nonzero_and_does_not_switch_within(self):
        self.make(rule('a',pool='A',down_mbps='10',sessions='9'),
                  rule('b',pool='A',down_mbps='5.1',up_mbps='1.250',sessions='3'))
        state=self.sample(2,conn('1','a'),conn('2','b',entrance='lan-socks'),conn('3','b'))
        for row in state.values():
            self.assertEqual((row['sessions'],row['active'],row['up_mbps'],row['down_mbps']),(3,3,1.25,5.1))
        self.choices.assert_called_once_with('MAIN','c')

    def test_sustained_rate_both_directions(self):
        for field,key in [('up_mbps','up'),('down_mbps','down')]:
            with self.subTest(field=field):
                self.choices.reset_mock()
                self.make(rule('a',**{field:'1.250'}))
                for i in range(3):
                    st=self.sample(i*2,conn(**{key:312500*i}))
                    if i<2:self.choices.assert_not_called()
                self.assertEqual(st['a'][key],156250)
                self.assertEqual(st['a']['load'],100)
                self.choices.assert_called_once_with('MAIN','b')

    def test_unknown_and_all_saturated_never_forced(self):
        self.make(rule('a',sessions=1),rule('b',sessions=1))
        self.observed['c'*32]['alive']=False
        self.sample(0,conn(),conn('new','b'))
        self.assertIn('暂无',self.status['message'])
        self.observed.clear()
        self.sample(4,conn())
        self.choices.assert_not_called()
        self.assertEqual(self.manager.unavailable()['items'],[])

    def test_falling_rate_debounce_and_gaps(self):
        self.make(rule('a',up_mbps=1))
        self.sample(0,conn(up=12000))
        self.sample(2,conn(up=400000))
        self.sample(4,conn(up=100))
        self.sample(6,conn(up=600000))
        self.sample(26,conn(up=1200000))
        self.sample(28,conn(up=1600000))
        self.choices.assert_not_called()

    def test_reservations_and_opt_out(self):
        self.make(rule('a',sessions=3),capacity_reserve=1,capacity_auto='0',capacity_quiet='0')
        self.sample(0,conn(),conn('b'))
        self.assertTrue(self.status['items'][0]['busy'])
        self.assertFalse(self.status['quiet'])
        self.assertTrue(self.config['tcp-concurrent'])
        self.choices.assert_not_called()

    def test_missing_or_disabled_limits(self):
        self.make(rule('d',sessions='2'),rule('a',enabled='0',sessions='1'))
        self.assertFalse(self.sample(0,conn()))
        self.assertIn('未参与',self.status['message'])
        self.assertTrue(self.config['tcp-concurrent'])

    def test_health_gate_selector_failure_and_retry(self):
        self.make(rule('a',sessions=1))
        self.sample(0,conn(),healthy=False)
        self.choices.assert_not_called()
        self.choices.side_effect=OSError('private message')
        self.sample(1,conn())
        self.assertIn('失败',self.status['message'])
        self.assertNotIn('private',str(self.status))
        self.choices.side_effect=None
        self.sample(3,conn())
        self.choices.assert_called_once()
        self.sample(12,conn())
        self.assertEqual(self.choices.call_count,2)
        self.choices.assert_called_with('MAIN','b')

    def test_invalid_limits(self):
        for rows in ([rule('a',sessions='1.1')],[rule('a',sessions=1000001)],[rule('a',down_mbps='1.0001')],
                     [rule('a',pool='bad\nname',sessions=1)],[rule('a',up_mbps='nan')],[rule('a',sessions='0')],
                     [rule('a',sessions=1),rule('a',sessions=1)]):
            with self.subTest(rows=rows),self.assertRaises(ConfigError):self.make(*rows)
        for param in [dict(capacity_threshold=49),dict(capacity_reserve='1001'),dict(capacity_cooldown='9')]:
            with self.assertRaises(ConfigError):self.make(**param)
        self.make(rule('a',pool='x'),rule('b',pool='x',sessions=5))
        self.assertEqual(self.sample(0)['a']['sessions'],5)

if __name__=='__main__':unittest.main()
