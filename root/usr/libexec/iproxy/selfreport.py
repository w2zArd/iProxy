"""Admin-triggered classification of this connection's own public address only."""
import http.client
import ipaddress
import json
import re
import time

from exitip import Stream
import monitor

ENDPOINT = 'https://api.ipquery.io/?format=json'
STACK_ENDPOINT = 'https://tcpip.incolumitas.com/classify?detail=1'
TIMING_ENDPOINT = 'https://tls.peet.ws/api/all'
FIXED_URLS = (ENDPOINT, STACK_ENDPOINT, TIMING_ENDPOINT)
MAX_BODY = 96 * 1024
ZONE = re.compile(r'[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,3}')


def get_json(address):
    # No user-controlled host, address, headers or redirect destination.
    if address not in FIXED_URLS:
        raise ValueError()
    code, _, packet = monitor.request_via(17532, address, 'GET', timeout=4)
    if code != 200 or len(packet) > MAX_BODY + 32768 or b'\r\n\r\n' not in packet:
        raise ValueError()
    response = http.client.HTTPResponse(Stream(packet))
    try:
        response.begin()
        if response.status != 200 or response.headers.defects:
            raise ValueError()
        headers = response.headers
        lengths = headers.get_all('content-length', [])
        encodings = headers.get_all('transfer-encoding', [])
        if encodings and (len(encodings) != 1 or not response.chunked or lengths
                          or not packet.endswith(b'\r\n\r\n')):
            raise ValueError()
        if lengths and (len(lengths) != 1 or not lengths[0].isascii()
                        or not lengths[0].isdigit() or int(lengths[0]) > MAX_BODY):
            raise ValueError()
        if headers.get('content-encoding', 'identity').lower() != 'identity':
            raise ValueError()
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY or (lengths and len(raw) != int(lengths[0])):
            raise ValueError()
        data = json.loads(raw.decode('utf-8'))
        if not isinstance(data, dict):
            raise ValueError()
        return data
    finally:
        response.close()


def _public(address):
    if not isinstance(address, str) or '%' in address:
        raise ValueError()
    ip = ipaddress.ip_address(address)
    if not ip.is_global or ip.is_multicast:
        raise ValueError()
    return str(ip)


def parse(data):
    ip = _public(data.get('ip'))
    location = data.get('location')
    zone = location.get('timezone') if isinstance(location, dict) else None
    if not isinstance(zone, str) or len(zone) > 64 or not ZONE.fullmatch(zone):
        zone = ''
    risk = data.get('risk')
    out = dict(ip=str(ip), zone=zone)
    for name, field in (('vpn', 'is_vpn'), ('proxy', 'is_proxy'),
                        ('tor', 'is_tor'), ('hosting', 'is_datacenter')):
        value = risk.get(field) if isinstance(risk, dict) else None
        # The absence of a signal is not a confirmed negative.
        out[name] = value if type(value) is bool else None
    return out


def _record(value):
    return value if isinstance(value, dict) else {}


def _same_source(*values):
    sources = {_public(address) for address in values if address is not None}
    if len(sources) != 1:
        raise ValueError()
    return sources.pop()


def _peer(value):
    # The TLS echo may include a transport port in addition to a raw address.
    if isinstance(value, str):
        match = re.fullmatch(r'(?:\[([0-9A-Fa-f:]+)\]|([0-9.]+)):([0-9]{1,5})', value)
        if match:
            if not 1 <= int(match[3]) <= 65535:
                raise ValueError()
            return match[1] or match[2]
    return value


def _mss(value):
    return value if type(value) is int and 0 < value <= 65535 else None


def _rtt(value):
    # Also rejects NaN, infinities, strings, bool and missing measurements.
    return value if type(value) in (int, float) and 0 < value <= 120000 else None


_OS = {'linux': 'Linux', 'windows': 'Windows', 'windows nt': 'Windows',
       'mac os': 'macOS', 'mac os x': 'macOS', 'macos': 'macOS', 'os x': 'macOS',
       'ios': 'iOS', 'ipados': 'iOS', 'android': 'Android', 'freebsd': 'FreeBSD',
       'openbsd': 'OpenBSD', 'netbsd': 'NetBSD', 'chrome os': 'ChromeOS'}


def _family(label):
    return _OS.get(label.strip().casefold()) if isinstance(label, str) else None


def parse_stack(data):
    details, fp = _record(data.get('details')), _record(data.get('fp'))
    ip = _same_source(details.get('client_ip'), details.get('lookup_ip'), fp.get('src_ip'))
    family = _family(details.get('os_highest_class'))
    count, confidence = details.get('num_fingerprints'), details.get('highest_os_avg')
    if 'num_fingerprints' in details and (type(count) is not int or count <= 0):
        family = None
    if 'highest_os_avg' in details and not (type(confidence) in (int, float) and 0 < confidence < float('inf')):
        family = None
    scores = _record(data.get('avg_score_os_class'))
    if scores:
        valid = {k: v for k, v in scores.items() if type(v) in (int, float) and 0 < v < float('inf')}
        best = max(valid.values(), default=None)
        if not valid or {_family(k) for k, v in valid.items() if v == best} != {family}:
            family = None
    return dict(ip=ip, os=family, mss=_mss(fp.get('tcp_mss')))


def parse_timing(data):
    tcpip, measure = _record(data.get('tcpip')), _record(data.get('timing'))
    syn = _record(tcpip.get('tcp_syn'))
    ip = _same_source(_peer(data.get('ip')), _record(tcpip.get('ip')).get('src_ip'),
                      syn.get('src_ip'))
    tcp = _rtt(measure.get('tcp_handshake_rtt_ms'))
    suspect = measure.get('proxy_suspected')
    return dict(ip=ip, tcp=tcp, tls=_rtt(measure.get('tls_rtt_ms')),
                suspected=suspect if type(suspect) is bool else None, mss=_mss(syn.get('mss')))


def _lookup(active, info, endpoint, parser, title):
    if not active or info.get('running') is not True or info.get('healthy') is not True:
        return dict(ok=False, message='链路未就绪，未发起' + title + '查询')
    try:
        data = parser(get_json(endpoint))
        return dict(ok=True, stamp=int(time.time()), **data)
    except Exception:
        return dict(ok=False, message=title + '暂不可用，未回退直连')


def lookup(active, info):
    return _lookup(active, info, ENDPOINT, parse, '出口分类')


def stack(active, info):
    return _lookup(active, info, STACK_ENDPOINT, parse_stack, '网络栈')


def timing(active, info):
    return _lookup(active, info, TIMING_ENDPOINT, parse_timing, '握手耗时')
