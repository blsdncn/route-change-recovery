"""Strict invocation and immutable workload plan for the TCP/H2 worker."""
import argparse
import ipaddress
import re
import socket
import time

from trp.schema import IDENTITY
from trp.storage import read_json
from trp.validation import array, enum, ident, nullable, require, sha256, shape, text

MAX_NS = (1 << 63) - 1


def monotonic_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def uint(value, path):
    require(type(value) is int and 0 <= value <= MAX_NS, path, 'expected a nonnegative signed 64-bit integer')


def positive_uint(value, path):
    uint(value, path)
    require(value > 0, path, 'expected a positive integer')


def description(value, path):
    text(value, path)
    value.encode('utf-8', errors='strict')  # Reject unpaired JSON surrogate escapes.


def object_path(value, path):
    require(type(value) is str and re.fullmatch(r'/[!-~]*', value) is not None and
            '?' not in value and '#' not in value, path, 'expected an ASCII origin-form static path')


_object = shape(path=object_path, bytes=positive_uint, sha256=sha256)


def catalog(value, path):
    require(type(value) is dict and value, path, 'expected a nonempty object catalog')
    for key, obj in value.items():
        ident(key, path + '.<key>')
        _object(obj, path + '.' + key)


_plan_fields = dict(
    identity=shape(**IDENTITY), workload=enum('bulk', 'sparse', 'pageload'), session_count=positive_uint,
    monotonic_origin_ns=uint, start_offset_ns=uint, observation_end_offset_ns=uint,
    connect_timeout_ns=positive_uint, request_timeout_ns=positive_uint, progress_interval_ns=positive_uint,
    seed=uint, draw_algorithm=description, phase_distribution=description, think_distribution=nullable(description),
    objects=catalog, sessions=array(shape(session_id=ident, phase_ns=uint, requests=array(ident, 1),
                                         think_times_ns=array(uint)), 1),
)
_plan = shape(**_plan_fields)
_WAVE_ORDER = ('W0', 'W1', 'W2')
_OBJECT_TYPES = ('html', 'css', 'js', 'image', 'font', 'frame', 'other')
_W2_BARRIER = {'after_wave': 'W1', 'types': ['css', 'js']}
_pageload_plan = shape(
    pages=array(shape(
        page_id=ident, start_offset_ns=uint,
        waves=array(shape(
            wave=enum(*_WAVE_ORDER),
            barrier=nullable(shape(after_wave=enum(*_WAVE_ORDER), types=array(enum(*_OBJECT_TYPES), 1))),
            objects=array(shape(object_id=ident, path=object_path, bytes=positive_uint,
                                sha256=sha256, type=enum(*_OBJECT_TYPES)), 1),
        ), 3),
    ), 1),
    object_timeout_ns=positive_uint,
    readiness_end_offset_ns=positive_uint,
    **_plan_fields,
)


def _validate_pageload(plan, max_stop):
    uint(max_stop + plan['object_timeout_ns'], 'plan latest instant with object_timeout_ns')
    uint(max_stop + plan['readiness_end_offset_ns'], 'plan latest instant with readiness_end_offset_ns')
    require(plan['session_count'] == 1 and len(plan['sessions']) == 1, 'plan', 'pageload requires 1 session')
    pages = plan['pages']
    require(1 <= len(pages) <= 7, 'plan.pages', 'pageload requires 1..7 pages')
    require([p['page_id'] for p in pages] == ['P{}'.format(k) for k in range(len(pages))],
            'plan.pages', 'pages must be P0-anchored prefix P0..Pk')
    prev_start = None
    seen = set()
    dispatch_order = []
    for idx, page in enumerate(pages):
        start_ns = page['start_offset_ns']
        if idx == 0:
            require(start_ns == 0, 'plan.pages[0].start_offset_ns', 'P0 start_offset_ns must be 0')
        else:
            require(start_ns >= prev_start, 'plan.pages[{}].start_offset_ns'.format(idx), 'must be non-decreasing')
        prev_start = start_ns
        require([w['wave'] for w in page['waves']] == list(_WAVE_ORDER), 'plan.pages.waves', 'must be W0, W1, W2')
        require(page['waves'][0]['barrier'] is None and page['waves'][1]['barrier'] is None,
                'plan.pages.waves', 'only W2 carries a barrier')
        require(page['waves'][2]['barrier'] == _W2_BARRIER, 'plan.pages.waves', 'W2 barrier must be W1 css+js')
        for wave in page['waves']:
            for obj in wave['objects']:
                oid = obj['object_id']
                require(oid not in seen, 'plan.pages', 'duplicate object_id ' + oid)
                seen.add(oid)
                require(plan['objects'].get(oid) == {
                    'path': obj['path'], 'bytes': obj['bytes'], 'sha256': obj['sha256']},
                    'plan.objects', 'catalog mismatch for ' + oid)
                dispatch_order.append(oid)
    require(set(plan['objects']) == seen, 'plan.objects', 'catalog has unreferenced objects')
    session = plan['sessions'][0]
    require(session['requests'] == dispatch_order, 'plan.sessions[0].requests', 'must match page dispatch order')
    require(session['think_times_ns'] == [0] * (len(dispatch_order) - 1),
            'plan.sessions[0].think_times_ns', 'pageload gaps must all be zero')


def load_plan(path, session_id):
    plan = read_json(path)
    is_pageload = isinstance(plan, dict) and plan.get('workload') == 'pageload'
    (_pageload_plan if is_pageload else _plan)(plan, 'plan')
    origin, start, stop = (plan[k] for k in ('monotonic_origin_ns', 'start_offset_ns', 'observation_end_offset_ns'))
    require(start < stop and origin < monotonic_ns() < origin + stop, 'plan', 'invalid origin, start or observation stop')
    bulk = plan['workload'] == 'bulk'
    require((plan['think_distribution'] is None) == bulk, 'plan.think_distribution', 'null only for bulk')
    require(plan['progress_interval_ns'] <= 25_000_000, 'plan.progress_interval_ns', 'exceeds 25 ms')
    max_stop = origin + stop
    uint(max_stop, 'plan absolute observation stop')
    for key in ('connect_timeout_ns', 'request_timeout_ns', 'progress_interval_ns'):
        uint(max_stop + plan[key], 'plan latest instant with ' + key)
    if is_pageload:
        _validate_pageload(plan, max_stop)

    sessions = {}
    for session in plan['sessions']:
        sid = session['session_id']
        where = 'plan session ' + sid
        require(sid not in sessions, where, 'duplicate session ID')
        require(start + session['phase_ns'] < stop, where, 'nominal start not before observation stop')
        requests, gaps = session['requests'], session['think_times_ns']
        require(len(requests) == 1 if bulk else len(requests) >= 2, where, 'wrong request count')
        require(len(gaps) == len(requests) - 1, where, 'wrong gap count')
        for gap in gaps:
            uint(max_stop + gap, where + ' latest eligibility')
        require(all(obj in plan['objects'] for obj in requests), where, 'unknown object ID')
        uint(sum(plan['objects'][obj]['bytes'] for obj in requests), where + ' total expected bytes')
        sessions[sid] = session
    require(len(sessions) == plan['session_count'], 'plan.session_count', 'does not match sessions')
    require(session_id in sessions, '--session-id', 'not in plan')
    return plan, sessions[session_id]


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error('duplicate option ' + option_string)
        setattr(namespace, self.dest, values)


def literal_ip(value):
    # No scope/interface suffix, resolver, address aliases, or kernel discovery.
    if '%' in value:
        raise ValueError('expected a literal IP address without a zone suffix')
    return ipaddress.ip_address(value)


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag, metavar in (('plan', 'FILE'), ('session-id', 'ID'), ('peer', 'IP:PORT'),
                          ('server-name', 'DNS_NAME'), ('tls-ca', 'PEM'), ('events', 'PATH|-'),
                          ('bind-address', 'IP'), ('no-progress-deadline-ms', 'MS')):
        parser.add_argument('--' + flag, metavar=metavar, action=Once,
                            required=flag not in ('bind-address', 'no-progress-deadline-ms'))
    args = parser.parse_args(argv)
    try:
        # Absent: no retry (single-socket worker). Present: bulk one-shot reconnect + Range resume.
        args.no_progress_deadline_ns = None
        if args.no_progress_deadline_ms is not None:
            if not re.fullmatch(r'[0-9]+', args.no_progress_deadline_ms):
                raise ValueError('no-progress-deadline-ms must be a positive integer')
            deadline_ms = int(args.no_progress_deadline_ms)
            if deadline_ms <= 0 or deadline_ms > MAX_NS // 1_000_000:
                raise ValueError('no-progress-deadline-ms must be a positive integer')
            args.no_progress_deadline_ns = deadline_ms * 1_000_000
        match = re.fullmatch(r'(?:\[([^\[\]]+)\]|([^:\[\]]+)):([0-9]{1,5})', args.peer)
        if match is None:
            raise ValueError('expected a literal IP:port (bracket IPv6)')
        ip = literal_ip(match[1] or match[2])
        port = int(match[3])
        if (ip.version == 6) != (match[1] is not None) or not 1 <= port <= 65535 or ip.is_unspecified or ip.is_multicast:
            raise ValueError('expected a literal unicast endpoint with nonzero port (bracket IPv6)')
        args.family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        args.peer = (str(ip), port)
        if args.bind_address is not None:
            bind = literal_ip(args.bind_address)
            if bind.version != ip.version:
                raise ValueError('bind and peer address families do not match')
            args.bind_address = (str(bind), 0)
        name = args.server_name
        if len(name) > 253 or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                                      for label in name.split('.')):
            raise ValueError('server-name must be a DNS certificate name')
        try:
            ipaddress.ip_address(name)
        except ValueError:
            pass
        else:
            raise ValueError('server-name must be a DNS certificate name, not an IP address')
        args.authority = name if port == 443 else '{}:{}'.format(name, port)
    except ValueError as err:
        parser.error(str(err))
    return args
