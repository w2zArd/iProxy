"""DNS health regression tests. All sockets are mocked or bound to loopback."""
import socket
import struct
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'root/usr/libexec/iproxy'))
import monitor

QUESTION = b'\x07example\x03org\x00\x00\x01\x00\x01'
NAME = b'\xc0\x0c'
ALIAS = b'\x03cdn'+NAME
IP = b'\xc0\x00\x02\x01'


def rr(owner, typ, data, cls=1):
    return owner+struct.pack('!HHIH', typ, cls, 60, len(data))+data


def response(*records, flags=0x8180, ident=b'ID', q=QUESTION):
    return ident+struct.pack('!HHHHH', flags, 1, len(records), 0, 0)+q+b''.join(records)


A = rr(NAME, 1, IP)
CNAME = rr(NAME, 5, ALIAS)
TRUNCATED = response(A, flags=0x8380)


class DNSWire(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(monitor.os, 'urandom', return_value=b'ID'))

    def probe(self, packet):
        with patch.object(monitor.socket, 'socket') as factory:
            udp = factory.return_value.__enter__.return_value
            udp.recv.return_value = packet
            try:
                monitor.dns_probe('example.org')
            finally:
                factory.assert_called_once_with(socket.AF_INET, socket.SOCK_DGRAM)
                udp.connect.assert_called_once_with(('127.0.0.1', 17530))

    def test_positive(self):
        for packet in (response(A), response(CNAME, rr(ALIAS,1,IP)), response(rr(ALIAS,1,IP),CNAME),
                       response(CNAME,rr(b'\xc0\x29',1,IP)),
                       response(A,q=QUESTION.upper()),
                       response(CNAME,rr(ALIAS,5,b'\x01b'+NAME),rr(b'\x01b'+NAME,1,IP))):
            with self.subTest(packet=packet):
                self.probe(packet)

    def test_no_related_a(self):
        for record in [(CNAME,), (CNAME,rr(b'\x03www'+NAME,1,IP)), (rr(ALIAS,1,IP),),
                       (rr(NAME,1,IP,3),), (rr(NAME,1,b'123'),), (rr(NAME,28,bytes(16)),)]:
            with self.subTest(record=record), self.assertRaisesRegex(monitor.StageError, '无 A 记录'):
                self.probe(response(*record))

    def test_invalid(self):
        cases = [(response(CNAME,rr(ALIAS,5,NAME)), '循环'),
                 (response(A,q=QUESTION.replace(b'example',b'samples')), '问题'),
                 (response(A)[:-1],'截断'), (response(A, ident=b'XX'),'无效'),
                 (response(rr(b'\xc0\x1d',1,IP)), '指针'),
                 (response(rr(NAME,5,ALIAS+b'junk')),'别名'),
                 (response(A,flags=0x8980),'无效'),
                 (response(flags=0x8182),'SERVFAIL'), (response(flags=0x8183),'NXDOMAIN')]
        for packet, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(monitor.StageError, reason):
                self.probe(packet)

    def test_no_tcp_if_deadline_expired(self):
        with patch.object(monitor.socket, 'socket') as factory, \
                patch.object(monitor.time, 'monotonic', side_effect=[0,0,0,0,5]):
            factory.return_value.__enter__.return_value.recv.return_value = TRUNCATED
            with self.assertRaises(TimeoutError):
                monitor.dns_probe('example.org',timeout=5)
            factory.return_value.__enter__.return_value.connect.assert_called_once_with(('127.0.0.1',17530))

    def test_partial_tcp_reply_shares_deadline(self):
        udp, tcp = MagicMock(), MagicMock()
        udp.__enter__.return_value.recv.return_value = TRUNCATED
        stream = tcp.__enter__.return_value
        stream.recv.side_effect = [b'\x00', b'\x20', b'1']
        with patch.object(monitor.socket,'socket',side_effect=[udp,tcp]), \
                patch.object(monitor.time,'monotonic',side_effect=[0,0,0,0,3,3,3,3,4,5]):
            with self.assertRaises(TimeoutError):
                monitor.dns_probe('example.org',timeout=5)
            stream.connect.assert_called_once_with(('127.0.0.1',17530))
            self.assertEqual(stream.settimeout.call_args.args, (1,))

    def test_tc_over_tcp_and_eof(self):
        for chunks, reason in [([b'\x00',bytes([len(TRUNCATED)]),TRUNCATED],'截断'), ([b'\x00',b''],'提前关闭')]:
            udp, tcp = MagicMock(), MagicMock()
            udp.__enter__.return_value.recv.return_value = TRUNCATED
            tcp.__enter__.return_value.recv.side_effect = chunks
            with patch.object(monitor.socket,'socket',side_effect=[udp,tcp]) as factory:
                with self.assertRaisesRegex(monitor.StageError, reason):
                    monitor.dns_probe('example.org')
                self.assertEqual(factory.call_count, 2)

    def test_real_loopback_tcp(self):
        with socket.socket() as stream, socket.socket(type=socket.SOCK_DGRAM) as udp:
            stream.bind(('127.0.0.1',0))
            addr = stream.getsockname()
            udp.bind(addr)
            stream.listen(1)
            udp.settimeout(2)
            stream.settimeout(2)
            errors = []
            def serve():
                try:
                    q, client = udp.recvfrom(1024)
                    self.assertEqual(q[12:],QUESTION)
                    udp.sendto(TRUNCATED,client)
                    s, _ = stream.accept()
                    with s:
                        s.settimeout(2)
                        self.assertEqual(monitor.read_exact(s,2+len(q)),struct.pack('!H',len(q))+q)
                        payload = response(CNAME,rr(ALIAS,1,IP))
                        s.sendall(struct.pack('!H',len(payload))+payload)
                except Exception as exc:
                    errors.append(exc)
            worker = threading.Thread(target=serve,daemon=True)
            worker.start()
            with patch.object(monitor,'_DNS_CORE',addr):
                monitor.dns_probe('example.org', timeout=2)
            worker.join(3)
            self.assertFalse(worker.is_alive())
            self.assertFalse(errors,errors)


if __name__ == '__main__':
    unittest.main()
