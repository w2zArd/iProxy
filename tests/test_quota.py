import json
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
from quota import metadata, describe
import subscriptions
class QuotaTests(unittest.TestCase):
    def test_units_and_days(self):
        info=metadata('upload=1073741824; download=2147483648; total=10737418240; expire=2082758400',100)
        d=describe(info,2082758400-86401)
        self.assertEqual((d['used'],d['remaining'],d['days'],d['updated']),(3221225472,7516192768,2,100))
        self.assertEqual(describe(info,2082758401)['days'],0)
        self.assertEqual(describe(info,2082758400)['days'],0)
    def test_unknown(self):
        d=describe(metadata('upload=33; total=400; expire=0'))
        self.assertIsNone(d['remaining'])
        self.assertIsNone(d['days'])
        self.assertEqual(d['expire'],0)
        d=describe(metadata(None))
        self.assertIsNone(d['used'])
        self.assertIsNone(d['expire'])
        self.assertIsNone(d['remaining'])
    def test_bad_input(self):
        d=describe(metadata('download=NaN; upload=-10; total=0; expire=bad'))
        self.assertIsNone(d['remaining'])
        self.assertIsNone(d['expire'])
        self.assertIsNone(d['total'])
        d=describe(metadata('UPLOAD=20;DownLoad=30.0;TOTAL=40;EXPIRE=2082758400000'))
        self.assertEqual(d['remaining'],0)
        self.assertEqual(d['expire'],2082758400)
    def test_cache_keeps_last_quota(self):
        cfg={'main':{},'a':{'.type':'source','url':'https://sub.test/1'}}
        with tempfile.TemporaryDirectory() as d:
            feed=('socks5://192.0.2.10:1080#home',metadata('upload=3; download=6; total=20; expire=2082758400'))
            with patch.object(subscriptions,'fetch',return_value=feed):
                _,r,changes,_=subscriptions.collect(cfg,Path(d),True)
            for f,s in changes.items():f.write_text(s)
            with patch.object(subscriptions,'fetch',side_effect=TimeoutError):
                _,r,changes,_=subscriptions.collect(cfg,Path(d),True)
            self.assertEqual(r[0]['quota']['remaining'],11)
            self.assertEqual(r[0]['quota']['updated'],feed[1]['updated'])
            self.assertIn('缓存',r[0]['state'])
    def test_empty_expired(self):
        with tempfile.TemporaryDirectory() as d,patch.object(subscriptions,'fetch',return_value=('proxies: []',metadata('expire=1750000000'))):
            _,r,_,_=subscriptions.collect({'main':{},'x':{'.type':'source','url':'https://sub.test'}},Path(d),True)
            self.assertEqual(r[0]['quota']['days'],0)
            self.assertEqual(r[0]['count'],0)
