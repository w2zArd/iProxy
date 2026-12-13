"""Offline connection-detail, DNS-maintenance and default fallback contracts."""
import json,sys,unittest,subprocess
from pathlib import Path
from unittest.mock import Mock,patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import connection_details as details
import dns_cache, dnsquality, monitor, policy

ID='00000000-0000-0000-0000-000000000001'
NODE='IPROXY_POST_'+'a'*32
CFG={'proxies':[{'name':NODE,'dialer-proxy':'MAIN'}], 'proxy-groups':[{'name':'POST'},{'name':'MAIN'}], 'external-controller':'127.0.0.1:17534','secret':'a'*64}
STATE={'running':True,'diagnostic_run':'r1','core_started_at':123,'traffic':{'forward':{'available':True,'flows':1}}}

def connection(chains,host='example.test',inbound='gateway',n=1):
    return {'id':ID[:-1]+str(n),'metadata':{'inboundName':inbound,'sourceIP':'192.168.0.100','sourcePort':'12345','destinationIP':'203.0.113.2','destinationPort':'443','network':'tcp','host':host},'chains':chains,'rule':'Match','rulePayload':'','upload':100,'download':200,'start':'2026-12-12T11:00:00Z'}

def bypass():
    return [{'set':{'name':'flow4','elem':[{'concat':['192.168.0.100','198.51.100.3','udp',50000,443]}]}},{'set':{'name':'flow6','elem':[]}}]

class Details(unittest.TestCase):
    def test_filters_and_non_client_exclusion(self):
        cs=[connection([NODE,'POST'],n=1),connection(['DIRECT'],'live.example.test',n=2),connection(['REJECT'],n=3),connection([NODE],inbound='health',n=4),connection(['POST'],'unknown.example.test',n=5)]
        rows,status=details.bypass_rows(bypass())
        self.assertEqual(status,'observed')
        for kind,expected in [('all',5),('direct',2),('proxy',1),('other',2)]:
            out=details.select({'connections':cs},CFG,kind,observed=rows,bypass_status=status)
            self.assertEqual(out['matching'],expected)
            self.assertEqual(out['counts'],{'direct':1,'proxy':1,'other':2})
            if kind!='all':self.assertTrue(all(r['kind']==kind for r in out['rows']))
        out=details.select({'connections':cs},CFG,'direct','live.example')
        self.assertEqual(out['matching'],1)
        r=details.select({'connections':cs},CFG,'proxy')['rows'][0]
        self.assertEqual(r['route'],['POST']);self.assertEqual(r['configured_dialer'],['MAIN'])
        self.assertIsNone(rows[0]['down']);self.assertEqual(rows[0]['host'],'')
    def test_redaction_and_unknown(self):
        c=connection(['DIRECT','not-a-known-group'],'https://user:pass@example.test/path')
        c['rule']='DomainSuffix';c['rulePayload']='https://example.test/?token=secret'
        c['metadata']['sourceIP']='bad';c['metadata']['processPath']='private'
        r=details.select({'connections':[c]},CFG)['rows'][0]
        self.assertEqual((r['kind'],r['host'],r['payload'],r['source']),('other','','',''))
        self.assertNotIn('private',json.dumps(r))
        self.assertNotIn('token',json.dumps(r))
    def test_bounded_with_validated_filters(self):
        cs=[connection([NODE,'POST']) for _ in range(1000)]
        out=details.select({'connections':cs},CFG,'proxy')
        self.assertEqual(out['matching'],1000);self.assertLessEqual(out['shown'],60);self.assertTrue(out['truncated'])
        with self.assertRaises(ValueError):details.select({'connections':cs},CFG,'invalid')
    def test_generation_gate_and_lazy_bypass(self):
        api=Mock(return_value={'connections':[connection([NODE,'POST'])]});read=Mock(return_value=('owner',bypass()))
        out=details.snapshot(STATE,CFG,'proxy','',api,read,lambda:STATE)
        self.assertTrue(out['ok']);read.assert_not_called();api.assert_called_once_with(CFG['secret'],'/connections',timeout=1.5)
        out=details.snapshot(STATE,CFG,'direct','',api,read,lambda:dict(STATE,diagnostic_run='r2'))
        self.assertFalse(out['ok']);read.assert_called_once()
        self.assertFalse(details.snapshot(STATE,dict(CFG,secret='invalid'),'all','',api,read,lambda:STATE)['ok'])
    def test_saturation_marked_partial(self):
        before=dict(STATE,traffic={'forward':{'available':True,'saturated':True}})
        out=details.snapshot(before,CFG,'all','',lambda *a,**k:{'connections':[]},lambda:('owner',bypass()),lambda:before)
        self.assertEqual(out['bypass_status'],'partial');self.assertIsNone(out['bypass_count'])

class Cache(unittest.TestCase):
    def test_native_capacity(self):
        self.assertEqual(dnsquality.cache_config({'dns_cache_size':'16384'})['cache-max-size'],16384)
        self.assertEqual(dnsquality.cache_config({'dns_cache_size':'auto','dns_quality_mode':'speed'})['cache-max-size'],8192)
        with self.assertRaises(ValueError):dnsquality.options({'dns_cache_size':'0'})
    def test_core_ack_only(self):
        api=Mock(return_value={})
        self.assertTrue(dns_cache.core(STATE,CFG,api,lambda:STATE)['ok'])
        api.assert_called_once_with(CFG['secret'],'/cache/dns/flush','POST',timeout=2)
        self.assertFalse(dns_cache.core(STATE,CFG,api,lambda:dict(STATE,core_started_at=124))['ok'])
        self.assertFalse(dns_cache.core(dict(STATE,running=False),CFG,api,lambda:STATE)['ok'])
    def test_router_verified_instances(self):
        fixture={'dnsmasq':{'instances':{'a':{'running':True,'command':['/usr/sbin/dnsmasq']},'bad':{'running':True,'command':['/bin/sh']},'stopped':{'running':False,'command':['/usr/sbin/dnsmasq']}}}}
        run=Mock(side_effect=[subprocess.CompletedProcess([],0,stdout=json.dumps(fixture)),subprocess.CompletedProcess([],0,stdout='{}')])
        out=dns_cache.router(run)
        self.assertFalse(out['ok']);self.assertEqual((out['accepted'],out['failed']),(1,1))
        self.assertEqual(json.loads(run.call_args.args[0][-1]),{'name':'dnsmasq','instance':'a','signal':1})
    def test_scope_partial_failure(self):
        core=Mock(return_value={'ok':True,'message':'accepted'});router=Mock(return_value={'ok':False,'message':'failed'})
        self.assertFalse(dns_cache.clear('invalid',core,router)['ok']);core.assert_not_called();router.assert_not_called()
        self.assertTrue(dns_cache.clear('core',core,router)['ok']);router.assert_not_called()
        self.assertFalse(dns_cache.clear('all',core,router)['ok'])

class Fallback(unittest.TestCase):
    def test_default_custom_disable_and_no_duplicate(self):
        self.assertEqual(policy.health_fallback({}),policy.SECONDARY_TEST)
        self.assertEqual(policy.health_fallback({'test_url':policy.SECONDARY_TEST}),policy.DEFAULT_TEST)
        self.assertEqual(policy.health_fallback({'test_fallback_auto':'0'}),'')
        self.assertEqual(policy.health_fallback({'test_fallback_auto':'0','test_fallback':'https://example.test/204'}),'https://example.test/204')
        self.assertEqual(policy.health_fallback({'test_fallback':policy.DEFAULT_TEST}),'')
    def test_default_backup_does_not_override_dns_or_certificate(self):
        with patch.object(monitor,'request_via',side_effect=[(503,{},b''),(204,{},b'')]) as call,patch.object(monitor,'dns_probe',side_effect=TimeoutError()):
            with self.assertRaises(monitor.ProbeFailure):monitor.probe(policy.DEFAULT_TEST,fallback=policy.health_fallback({}))
            self.assertEqual([a.args[:2] for a in call.call_args_list],[(17532,policy.DEFAULT_TEST),(17532,policy.SECONDARY_TEST)])
        with patch.object(monitor,'request_via',side_effect=monitor.StageError('TLS 证书校验失败')) as call,patch.object(monitor,'dns_probe'):
            with self.assertRaises(monitor.ProbeFailure):monitor.probe(policy.DEFAULT_TEST,fallback=policy.health_fallback({}))
            call.assert_called_once()
