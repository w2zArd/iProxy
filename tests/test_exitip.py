"""Exit IP is queried over the health SOCKS listener, never a direct retry."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import exitip

def packet(data,status=200,chunked=False):
    body=json.dumps(data).encode()
    head=f'HTTP/1.1 {status} response\r\n'.encode()
    if chunked:
        return (head+b'Transfer-Encoding: chunked\r\n\r\n'+hex(len(body))[2:].encode()+b'\r\n'+
                body+b'\r\n0\r\n\r\n')
    return head+f'Content-Length: {len(body)}\r\n\r\n'.encode()+body

class ExitIP(unittest.TestCase):
    def test_no_inactive_lookup(self):
        with patch.object(exitip.monitor,'request_via') as request:
            for active,running,healthy in [(False,True,True),(True,False,True),(True,True,False)]:
                self.assertFalse(exitip.lookup(active,dict(running=running,healthy=healthy))['ok'])
            request.assert_not_called()

    def test_exit_only(self):
        body=packet(dict(ip='203.0.113.5',country='Example ',country_code='XX',asn=64500,
                         city=['unknown'],organization='a'*250,unwanted='secret'),chunked=True)
        with patch.object(exitip.monitor,'request_via',return_value=(200,{'ttfb_ms':50},body)) as request:
            result=exitip.lookup(True,dict(running=True,healthy=True))
            request.assert_called_once_with(17532,'https://'+exitip.HOST+'/geoip','GET',timeout=4)
        self.assertTrue(result['ok'])
        self.assertEqual(result['ms'],50)
        self.assertEqual(result['geo'],dict(ip='203.0.113.5',country='Example',country_code='XX',asn='64500',
                                            organization='a'*96))

    def test_malformed_responses(self):
        for response in (packet(dict(ip='not an address')),packet({'no':'ip'}),
                         packet({'ip':'203.0.113.1','pad':'x'*16400}),
                         packet({'ip':'203.0.113.1'},403),b'HTTP/1.1 200 OK\r\n\r\ninvalid'):
            with patch.object(exitip.monitor,'request_via',return_value=(200,{'ttfb_ms':3},response)) as request:
                self.assertFalse(exitip.lookup(True,dict(running=True,healthy=True))['ok'])
                request.assert_called_once()
        with patch.object(exitip.monitor,'request_via',side_effect=TimeoutError) as request:
            self.assertFalse(exitip.lookup(True,dict(running=True,healthy=True))['ok'])
            request.assert_called_once()

if __name__=='__main__':unittest.main()
