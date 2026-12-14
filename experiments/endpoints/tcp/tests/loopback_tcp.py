"""Run the TCP/TLS adapter against a local H2/TLS fixture on 127.0.0.1 only."""
import argparse
from contextlib import contextmanager
import copy
import gzip
import hashlib
import json
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import RequestReceived
from h2.settings import SettingCodes, Settings

from tests.adapter_conformance import check_pageload_session, check_session
from tests.loopback_quiche import MS, SMALL, now_ns, object_spec, plan_for, seeded_schedule, stop
from trp.pageload import build_pageload_plan
from trp.schema import iter_events

TINY = b'known H3 body\n'  # Intentional byte-for-byte parity with loopback_quiche.
CHUNK = 4096
PACED_CHUNKS = 48
PARTIAL = SMALL * 2


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.record('accepted', self.client_address)
        self.request.settimeout(8)
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            with self.server.tls.wrap_socket(self.request, server_side=True) as tls:
                alpn = tls.selected_alpn_protocol()
                self.server.record('tls', self.client_address, alpn=alpn, resumed=tls.session_reused)
                if alpn == 'h2':
                    if self.server.multiplex:
                        self.serve_h2_multiplex(tls)
                    else:
                        self.serve_h2(tls)
        except OSError as err:
            # The client may intentionally terminate a live connection or reject TLS.
            self.server.record('socket_end', self.client_address, detail=str(err))

    def serve_h2(self, tls):
        h2 = H2Connection(H2Configuration(client_side=False, header_encoding='ascii'))
        if self.server.block_dispatch:
            h2.local_settings = Settings(client=False, initial_values={SettingCodes.MAX_CONCURRENT_STREAMS: 0})
        h2.initiate_connection()
        tls.sendall(h2.data_to_send())
        body = None
        stalled = False
        while True:
            if body is not None:
                n = min(h2.local_flow_control_window(stream), h2.max_outbound_frame_size, len(body) - offset)
                if n > 0:
                    if path == '/bulk.bin' and offset < PACED_CHUNKS * CHUNK:
                        time.sleep(0.004)
                        n = min(n, CHUNK)
                    done = offset + n == len(body)
                    h2.send_data(stream, body[offset:offset + n], end_stream=done)
                    if done:
                        self.server.record('response_end', self.client_address, stream_id=stream)
                    tls.sendall(h2.data_to_send())
                    offset += n
                    if done:
                        body = None
                        if path in ('/idle-drop.bin', '/goaway.bin'):
                            # Leave the listener up: a reconnect could succeed if attempted.
                            time.sleep(0.10)
                            if path == '/goaway.bin':
                                h2.close_connection(last_stream_id=stream)
                                tls.sendall(h2.data_to_send())
                            else:
                                tls.shutdown(socket.SHUT_RDWR)
                            return
                    continue
            data = tls.recv(64 * 1024)
            if not data:
                return
            for event in h2.receive_data(data):
                if not isinstance(event, RequestReceived):
                    continue
                assert body is None and not stalled, 'more than one outstanding request'
                assert event.stream_ended is not None, 'GET did not end at headers'
                hdr = dict(event.headers)
                assert len(hdr) == len(event.headers)
                assert hdr[':authority'] == 'localhost:{}'.format(self.server.server_address[1])
                assert hdr[':scheme'] == 'https' and hdr[':method'] == 'GET' and hdr['accept-encoding'] == 'identity'
                path, stream = hdr[':path'], event.stream_id
                self.server.record('request', self.client_address, path=path, stream_id=stream, authority=hdr[':authority'])
                if path in ('/stall.bin', '/reset.bin', '/active-drop.bin'):
                    h2.send_headers(stream, [(':status', '200')])
                    # Coalesce two DATA frames, including padding that must not
                    # enter app totals. Leave the body unfinished in every case.
                    for _ in range(2):
                        h2.send_data(stream, SMALL, pad_length=7)
                    if path == '/reset.bin':
                        h2.reset_stream(stream, error_code=ErrorCodes.CANCEL)
                    tls.sendall(h2.data_to_send())
                    if path == '/active-drop.bin':
                        time.sleep(0.04)  # Let the partial TLS record reach the client before aborting TCP.
                        tls.shutdown(socket.SHUT_RDWR)
                        return
                    stalled = True
                else:
                    body = self.server.bodies.get(path, SMALL)
                    headers = [(':status', '200' if path in self.server.bodies else '404'),
                               ('content-length', str(len(body)))]
                    if path == '/encoded.bin':
                        headers.append(('content-encoding', 'gzip'))
                    h2.send_headers(stream, headers)
                    offset = 0
            tls.sendall(h2.data_to_send())

    def serve_h2_multiplex(self, tls):
        """Concurrent multiplexed H2 server (128 streams, round-robin DATA) for pageload loopback."""
        h2 = H2Connection(H2Configuration(client_side=False, header_encoding='ascii'))
        h2.local_settings = Settings(client=False, initial_values={SettingCodes.MAX_CONCURRENT_STREAMS: 128})
        h2.initiate_connection()
        tls.sendall(h2.data_to_send())
        active = {}  # stream_id -> [body, offset]
        tls.settimeout(0.005)
        idle_since = time.monotonic()
        while True:
            try:
                data = tls.recv(64 * 1024)
            except socket.timeout:
                data = None
            if data == b'':
                return
            if data:
                idle_since = time.monotonic()
                for event in h2.receive_data(data):
                    if not isinstance(event, RequestReceived):
                        continue
                    hdr = dict(event.headers)
                    path, stream = hdr[':path'], event.stream_id
                    self.server.record('request', self.client_address, path=path, stream_id=stream)
                    body = self.server.bodies.get(path)
                    if body is None:
                        h2.send_headers(stream, [(':status', '404'), ('content-length', '0')], end_stream=True)
                    else:
                        h2.send_headers(stream, [(':status', '200'), ('content-length', str(len(body)))])
                        active[stream] = [body, 0]
                out = h2.data_to_send()
                if out:
                    tls.sendall(out)
            elif not active:
                if time.monotonic() - idle_since > 8.0:
                    return
                continue
            # Round-robin one chunk per active stream so concurrent streams stay in flight together.
            if active:
                progressed = False
                for stream in list(active):
                    body, offset = active[stream]
                    n = min(h2.local_flow_control_window(stream), h2.max_outbound_frame_size,
                            16 * 1024, len(body) - offset)
                    if n <= 0:
                        continue
                    progressed = True
                    done = offset + n == len(body)
                    h2.send_data(stream, body[offset:offset + n], end_stream=done)
                    if done:
                        del active[stream]
                        self.server.record('response_end', self.client_address, stream_id=stream)
                    else:
                        active[stream][1] = offset + n
                out = h2.data_to_send()
                if out:
                    tls.sendall(out)
                if not progressed:
                    time.sleep(0.001)


class FixtureServer(socketserver.ThreadingTCPServer):
    def __init__(self, work, name, bodies, alpn, block_dispatch, multiplex=False):
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(str(work / 'cert.pem'), str(work / 'key.pem'))
        self.tls.set_alpn_protocols([alpn])
        self.tls.options |= ssl.OP_NO_TICKET
        self.tls.set_servername_callback(self.sni)
        self.bodies = bodies
        self.block_dispatch = block_dispatch
        self.multiplex = multiplex
        self.errors = []
        self.events = []
        self.lock = threading.Lock()
        self.log_path = work / (name + '.server.jsonl')
        super().__init__(('127.0.0.1', 0), Handler)

    def sni(self, sock, name, context):
        self.record('sni', sock.getpeername(), name=name)

    def record(self, kind, peer, **kwargs):
        row = dict(kind=kind, peer='{}:{}'.format(*peer), monotonic_ns=now_ns(), **kwargs)
        with self.lock, self.log_path.open('a', encoding='utf-8') as log:
            self.events.append(row)
            log.write(json.dumps(row) + '\n')

    def count(self, kind):
        with self.lock:
            return sum(row['kind'] == kind for row in self.events)

    def handle_error(self, request, client_address):
        self.errors.append(sys.exc_info()[1])
        super().handle_error(request, client_address)


@contextmanager
def server(work, name, bodies, alpn='h2', block_dispatch=False, multiplex=False):
    with FixtureServer(work, name, bodies, alpn, block_dispatch, multiplex=multiplex) as fixture:
        thread = threading.Thread(target=fixture.serve_forever, kwargs=dict(poll_interval=0.05))
        thread.start()
        try:
            yield fixture
        finally:
            fixture.shutdown()
            thread.join(timeout=2)
            assert not thread.is_alive()
    assert not fixture.errors, fixture.errors


class Worker:
    def __init__(self, args, work, addr, case, session, server_name='localhost', ca='cert.pem',
                 existing=None, stdout=False, bind=True):
        self.plan, plan_path = case
        self.session = session
        name = self.plan['identity']['run_id'] + '-' + session['session_id']
        self.events = existing or work / (name + '.jsonl')
        self.stderr = work / (name + '.stderr')
        assert addr[0] == '127.0.0.1'
        cmd = [sys.executable, str(args.client), '--plan', str(plan_path), '--session-id', session['session_id'],
               '--peer', '{}:{}'.format(*addr), '--server-name', server_name, '--tls-ca', str(work / ca),
               '--events', '-' if stdout else str(self.events)]
        if bind:
            cmd.extend(['--bind-address', '127.0.0.1'])
        self.before = now_ns()
        with self.stderr.open('xb') as err:
            if stdout:
                with self.events.open('xb') as out:
                    self.proc = subprocess.Popen(cmd, stdout=out, stderr=err)
            else:
                self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err)

    def seen(self, predicate, timeout=3):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.proc.poll() is None:
            if self.events.exists():
                for row in iter_events(self.events, self.plan['identity'], allow_partial_tail=True):
                    if predicate(row):
                        return row
            time.sleep(0.004)
        raise AssertionError('record not observed live: {}'.format(self.events))

    def collect(self, expected_exit):
        status = self.proc.wait(timeout=12)
        assert status == expected_exit, (self.events, status, self.stderr.read_text())
        trace = check_session(self.plan, self.session, self.events, 'HTTP/2', status)
        origin = self.plan['monotonic_origin_ns']
        assert self.before <= origin + trace['rows'][0]['event_offset_ns']
        assert origin + max(row['event_offset_ns'] for row in trace['rows']) <= now_ns()
        assert [row['extensions']['stream_id'] for row in trace['start'].values()] == list(range(1, 2 * len(trace['start']), 2))
        return trace


def cohort(args, work, endpoint, case, expected_exit=0, **options):
    workers = []
    try:
        for session in case[0]['sessions']:
            workers.append(Worker(args, work, endpoint, case, session, **options))
        traces = [worker.collect(expected_exit) for worker in workers]
    finally:
        for worker in workers:
            stop(worker.proc)
    if len(traces) > 1:
        assert len({t['connection_id'] for t in traces}) == len(traces)
        assert len({t['established']['extensions']['local_addr'] for t in traces}) == len(traces)
        assert max(t['ready']['event_offset_ns'] for t in traces) < min(t['terminal']['event_offset_ns'] for t in traces)
    return traces


def check_server(fixture, traces, case, accepted_before):
    assert fixture.count('accepted') == accepted_before + len(traces), 'extra/missing physical connections'
    with fixture.lock:
        snapshot = fixture.events[:]
    origin = case[0]['monotonic_origin_ns']
    for trace, session in zip(traces, case[0]['sessions']):
        ext = trace['established']['extensions']
        assert ext['peer_addr'] == '{}:{}'.format(*fixture.server_address)
        records = [e for e in snapshot if e['peer'] == ext['local_addr'] and e['monotonic_ns'] >= origin]
        assert len([e for e in records if e['kind'] == 'accepted']) == 1
        assert [e['name'] for e in records if e['kind'] == 'sni'] == ['localhost']
        assert [(e['alpn'], e['resumed']) for e in records if e['kind'] == 'tls'] == [('h2', False)]
        received = [e for e in records if e['kind'] == 'request']
        assert [e['stream_id'] for e in received] == list(range(1, 2 * len(session['requests']), 2))
        assert [e['path'] for e in received] == [case[0]['objects'][obj]['path'] for obj in session['requests']]
        callbacks = [e for e in records if e['kind'] in ('request', 'response_end')]
        assert [e['kind'] for e in callbacks] == ['request', 'response_end'] * len(received)
        for i in range(len(received)):
            key = 'r{}'.format(i)
            assert origin + trace['start'][key]['event_offset_ns'] <= callbacks[2 * i]['monotonic_ns']
            assert origin + trace['end'][key]['event_offset_ns'] >= callbacks[2 * i + 1]['monotonic_ns']


def sparse(args, work, fixture, objects):
    draws = seeded_schedule(3, 16, 2026, (0, 20), (8, 22))
    assert draws == seeded_schedule(3, 16, 2026, (0, 20), (8, 22))
    assert len({phase for phase, _ in draws}) > 1 and len({tuple(gaps) for _, gaps in draws}) == 3
    assert all(0 <= phase <= 20 and all(8 <= gap <= 22 for gap in gaps) for phase, gaps in draws)
    case = plan_for(work, 'sparse', 'sparse', draws, ['small', 'tiny'] * 8, objects, first=240,
                    phase_distribution='inclusive uniform integer [0,20] ms', thought='inclusive uniform integer [8,22] ms')
    before = fixture.count('accepted')
    traces = cohort(args, work, fixture.server_address, case)
    check_server(fixture, traces, case, before)
    assert sum(t['bytes'] for t in traces) == 3 * 8 * (len(SMALL) + len(TINY))
    for t in traces:
        assert t['ready']['extensions']['next_eligible_start_offset_ns'] == t['start']['r1']['data']['eligible_start_offset_ns']
    print('sparse: 3 overlapping TCP connections x 16 validated H2 requests; max admission lateness ms:',
          [round(t['max_lateness_ns'] / MS, 3) for t in traces], flush=True)

    case = plan_for(work, 'zero-gap', 'sparse', [(0, [0] * 255)], ['small'] * 256, objects,
                    first=0, thought='fixed 0 ns (diagnostic)')
    before = fixture.count('accepted')
    trace, = cohort(args, work, fixture.server_address, case, stdout=True, bind=False)
    check_server(fixture, [trace], case, before)
    assert len(trace['start']) == 256 and all(r['data']['status'] == 'ok' for r in trace['end'].values())
    print('zero-gap: 256 sequential H2 dispatches on one connection, verified stdout events', flush=True)

    case = plan_for(work, 'idle-censor', 'sparse', [(0, [800, 8])], ['small'] * 3, objects, horizon=650)
    trace, = cohort(args, work, fixture.server_address, case)
    assert trace['terminal']['data']['status'] == 'censored'
    assert trace['end']['r0']['data']['status'] == 'ok'
    next_req = trace['end']['r1']['data']
    assert next_req['eligible_start_offset_ns'] > case[0]['observation_end_offset_ns']
    assert next_req['status'] == trace['end']['r2']['data']['status'] == 'not_started'
    print('idle horizon: completed warm-up and retained future eligibility for unissued work', flush=True)


def bulk(args, work, fixture, objects):
    case = plan_for(work, 'bulk', 'bulk', [(0, []), (3, []), (6, [])], ['bulk'], objects,
                    first=300, timeout=5000, horizon=9000)
    before = fixture.count('accepted')
    traces = cohort(args, work, fixture.server_address, case)
    check_server(fixture, traces, case, before)
    assert all(t['terminal']['data']['status'] == 'ok' for t in traces)
    assert sum(t['bytes'] for t in traces) == 3 * objects['bulk']['bytes']
    max_gaps = []
    for t in traces:
        points = [p['event_offset_ns'] for p in t['progress']['r0']
                  if p['data']['cumulative_bytes'] <= PACED_CHUNKS * CHUNK]
        assert len(points) >= 5, points
        gap = max(b - a for a, b in zip(points, points[1:])) / MS
        # 25 ms aggregation plus 4 ms fixture spacing and scheduler slack.
        assert gap <= 55, gap
        max_gaps.append(round(gap, 3))
    print('bulk: 3 overlapping H2 transfers, {} validated bytes, {} progress points; '
          'paced-prefix max delivery gaps {} ms'.format(sum(t['bytes'] for t in traces),
              [len(t['progress']['r0']) for t in traces], max_gaps), flush=True)


def invalid(args, work, fixture, objects, bodies):
    corrupt = dict(objects, corrupt=dict(objects['small'], sha256='1' * 64),
                   wrong_size=dict(objects['small'], bytes=len(SMALL) + 1))
    for name, obj, reason, observed in [
        ('bad-digest', 'corrupt', 'response_sha256_mismatch', SMALL),
        ('bad-size', 'wrong_size', 'response_size_mismatch', SMALL),
        ('bad-status', 'missing', 'response_http_status', SMALL),
        ('bad-encoding', 'encoded', 'response_content_encoding', bodies['/encoded.bin']),
    ]:
        draws = [(0, [])] if name == 'bad-encoding' else [(0, [20])]
        case = plan_for(work, name, 'bulk' if name == 'bad-encoding' else 'sparse', draws,
                        [obj] if name == 'bad-encoding' else [obj, 'small'], corrupt, first=0)
        trace, = cohort(args, work, fixture.server_address, case, expected_exit=1)
        assert trace['end']['r0']['data']['error'] == reason and trace['ready'] is None
        assert trace['end']['r0']['extensions']['body_sha256'] == hashlib.sha256(observed).hexdigest()
        if name != 'bad-encoding':
            assert trace['end']['r1']['data']['status'] == 'not_started'

    for name, opts in [('bad-hostname', dict(server_name='wrong.invalid')), ('untrusted-ca', dict(ca='other-cert.pem'))]:
        case = plan_for(work, name, 'sparse', [(0, [20])], ['small'] * 2, objects, first=0)
        trace, = cohort(args, work, fixture.server_address, case, expected_exit=1, **opts)
        assert trace['established'] is None and not trace['start']
        assert trace['terminal']['data']['error'].startswith('tls_verification:')

    existing = work / 'exclusive.jsonl'
    existing.write_bytes(b'do not replace\n')
    case = plan_for(work, 'exclusive', 'bulk', [(0, [])], ['small'], objects)
    worker = Worker(args, work, fixture.server_address, case, case[0]['sessions'][0], existing=existing)
    try:
        assert worker.proc.wait(timeout=4) == 2
        assert existing.read_bytes() == b'do not replace\n'
    finally:
        stop(worker.proc)

    valid, _ = plan_for(work, 'invalid-plan-base', 'sparse', [(0, [10])], ['small'] * 2, objects, horizon=15000)
    for name, change in [('boolean-time', dict(connect_timeout_ns=True)), ('too-large', dict(seed=1 << 63)),
                         ('bad-count', dict(session_count=2)), ('unknown-key', dict(extra=True)),
                         ('progress-too-slow', dict(progress_interval_ns=25 * MS + 1)),
                         ('late-phase', dict(start_offset_ns=valid['observation_end_offset_ns'])),
                         ('duplicate-key', {})]:
        plan = copy.deepcopy(valid)
        plan['identity']['run_id'] = name
        plan.update(change)
        raw = json.dumps(plan)
        if name == 'duplicate-key':
            raw = raw.replace('"bytes":', '"bytes": 123, "bytes":', 1)
            assert raw != json.dumps(plan)
        path = work / (name + '.plan.json')
        path.write_text(raw, encoding='utf-8')
        worker = Worker(args, work, fixture.server_address, (plan, path), plan['sessions'][0])
        try:
            assert worker.proc.wait(timeout=4) == 2 and not worker.events.exists()
        finally:
            stop(worker.proc)
    print('invalid response, certificate, plan, and exclusive-output cases passed', flush=True)


def failures(args, work, fixture, objects):
    addr = fixture.server_address
    for name, budget, horizon, status, code in [
        ('partial-timeout', 400, 2000, 'timeout', 1), ('partial-censor', 2000, 680, 'censored', 0),
    ]:
        case = plan_for(work, name, 'sparse', [(0, [8])], ['stall', 'small'], objects,
                        timeout=budget, horizon=horizon)
        worker = Worker(args, work, addr, case, case[0]['sessions'][0])
        try:
            # The second progress record must flush during a silent stall, not
            # be synthesized at termination or delayed to the next body read.
            worker.seen(lambda row: row['kind'] == 'progress' and row['data']['cumulative_bytes'] == len(PARTIAL))
            observed = now_ns() - case[0]['monotonic_origin_ns']
            trace = worker.collect(code)
        finally:
            stop(worker.proc)
        end = trace['end']['r0']['data']
        assert end['status'] == status and trace['ready'] is None
        assert end['error'] == ('request_deadline' if status == 'timeout' else 'observation_horizon')
        assert observed < end['end_offset_ns'] - 100 * MS
        assert trace['end']['r1']['data']['status'] == 'not_started' and trace['bytes'] == len(PARTIAL)
        assert trace['end']['r0']['extensions']['body_sha256'] == hashlib.sha256(PARTIAL).hexdigest()

    for name, obj, prefix in [('active-reset', 'reset', 'h2_request_reset:'),
                              ('active-drop', 'active-drop', 'tcp_tls_read:')]:
        before = fixture.count('accepted')
        case = plan_for(work, name, 'sparse', [(0, [8])], [obj, 'small'], objects, first=0)
        trace, = cohort(args, work, addr, case, expected_exit=1)
        assert trace['end']['r0']['data']['error'].startswith(prefix)
        assert trace['end']['r1']['data']['status'] == 'not_started'
        assert [p['data']['cumulative_bytes'] for p in trace['progress']['r0']] == [len(SMALL), len(PARTIAL)]
        assert trace['end']['r0']['extensions']['body_sha256'] == hashlib.sha256(PARTIAL).hexdigest()
        assert fixture.count('accepted') == before + 1

    for obj, prefix in [('idle-drop', 'tcp_tls_read:'), ('goaway', 'h2_peer_goaway_no_reconnect:')]:
        accepted, requests = fixture.count('accepted'), fixture.count('request')
        case = plan_for(work, obj, 'sparse', [(0, [750, 20])], [obj, 'small', 'small'], objects)
        worker = Worker(args, work, addr, case, case[0]['sessions'][0])
        try:
            worker.seen(lambda row: row['kind'] == 'session' and 'next_eligible_start_offset_ns' in row['extensions'])
            trace = worker.collect(1)
        finally:
            stop(worker.proc)
        assert trace['end']['r0']['data']['status'] == 'ok'
        assert trace['end']['r1']['data']['status'] == trace['end']['r2']['data']['status'] == 'not_started'
        assert trace['terminal']['data']['error'].startswith(prefix)
        assert trace['terminal']['event_offset_ns'] < trace['end']['r1']['data']['eligible_start_offset_ns']
        assert fixture.count('accepted') == accepted + 1 and fixture.count('request') == requests + 1

    with socket.socket() as blackhole:
        blackhole.bind(('127.0.0.1', 0))
        blackhole.listen(4)  # TCP connect succeeds; no TLS handshake messages ever arrive.
        for name, connect, horizon, status, reason, code in [
            ('setup-timeout', 120, 2000, 'timeout', 'connection_setup_deadline', 1),
            ('setup-censor', 1500, 650, 'censored', 'observation_horizon', 0),
        ]:
            case = plan_for(work, name, 'sparse', [(0, [20])], ['small'] * 2, objects,
                            connect=connect, horizon=horizon)
            trace, = cohort(args, work, blackhole.getsockname(), case, expected_exit=code)
            assert trace['terminal']['data']['status'] == status and trace['terminal']['data']['error'] == reason
            assert trace['established'] is None and not trace['start']
            if status == 'timeout':
                assert trace['terminal']['event_offset_ns'] == trace['rows'][0]['event_offset_ns'] + connect * MS

    case = plan_for(work, 'interrupted', 'bulk', [(0, [])], ['stall'], objects, timeout=5000, horizon=7000)
    worker = Worker(args, work, addr, case, case[0]['sessions'][0])
    try:
        worker.seen(lambda row: row['kind'] == 'progress' and row['data']['cumulative_bytes'] == len(PARTIAL))
        worker.proc.kill()
        assert worker.proc.wait(timeout=4) < 0
        rows = list(iter_events(worker.events, case[0]['identity'], allow_partial_tail=True))
        assert rows[-1]['kind'] == 'progress'
        assert not any(row['data'].get('end_offset_ns') is not None for row in rows)
    finally:
        stop(worker.proc)
    print('partial timeout/censor, reset, idle/active loss, GOAWAY, setup stop, and incomplete log passed', flush=True)


def pageload(args, work):
    """Acceptance A1 (1 page, 71/71 ok, >=40 W1 peak, W2 after barrier) and A2 (7 pages, 497 objects)."""
    pattern = bytes(range(256))

    def obj_bytes(size):
        return (pattern * (size // 256 + 1))[:size]

    identity = dict(schema_version=1, campaign_id='loopback-pageload',
                    config_sha256='c' * 64, run_id='pl-a1', attempt_id='pl-a1')
    # A1: single page (P0), seed 0.
    plan_a1 = build_pageload_plan(identity, 0, block_seq=0,
                                  monotonic_origin_ns=max(1, now_ns() - 5 * MS),
                                  start_offset_ns=50 * MS,
                                  observation_end_offset_ns=15_000 * MS,
                                  page_slots=range(1), page_interval_ns=0, fixed_instance_seed=0)
    bodies_a1 = {spec['path']: obj_bytes(spec['bytes']) for spec in plan_a1['objects'].values()}
    plan_a1_path = work / 'pageload-a1.plan.json'
    plan_a1_path.write_text(json.dumps(plan_a1), encoding='utf-8')
    ev_a1 = work / 'pageload-a1.events.jsonl'
    with server(work, 'pageload-a1', bodies_a1, multiplex=True) as fixture:
        proc = subprocess.run([
            str(args.client), '--plan', str(plan_a1_path), '--session-id', 's0',
            '--peer', '127.0.0.1:{}'.format(fixture.server_address[1]),
            '--server-name', 'localhost', '--tls-ca', str(work / 'cert.pem'),
            '--events', str(ev_a1),
        ], capture_output=True, text=True, timeout=15)
        assert proc.returncode == 0, (proc.returncode, proc.stderr)
        assert not fixture.errors, fixture.errors
    res_a1 = check_pageload_session(plan_a1, plan_a1['sessions'][0], ev_a1, 'HTTP/2', proc.returncode)
    assert res_a1['page_end']['P0']['data']['completed_objects'] == 71
    assert res_a1['page_end']['P0']['data']['status'] == 'ok'
    assert res_a1['max_inflight_w1'] >= 40, 'W1 peak inflight was {}'.format(res_a1['max_inflight_w1'])
    assert res_a1['w2_after_barrier'], 'W2 dispatched before W1 CSS/JS barrier completed'
    print('A1 pageload loopback passed: 71/71 ok, W1 peak inflight={}, W2 after barrier'.format(
        res_a1['max_inflight_w1']), flush=True)

    # A2: 7 pages x 71 objects = 497 objects on one connection, no credit stall.
    id_a2 = dict(identity, run_id='pl-a2', attempt_id='pl-a2')
    plan_a2 = build_pageload_plan(id_a2, 0, block_seq=0,
                                  monotonic_origin_ns=max(1, now_ns() - 5 * MS),
                                  start_offset_ns=50 * MS,
                                  observation_end_offset_ns=20_000 * MS,
                                  page_slots=range(7), page_interval_ns=20 * MS, fixed_instance_seed=0)
    bodies_a2 = {spec['path']: obj_bytes(spec['bytes']) for spec in plan_a2['objects'].values()}
    plan_a2_path = work / 'pageload-a2.plan.json'
    plan_a2_path.write_text(json.dumps(plan_a2), encoding='utf-8')
    ev_a2 = work / 'pageload-a2.events.jsonl'
    with server(work, 'pageload-a2', bodies_a2, multiplex=True) as fixture:
        proc = subprocess.run([
            str(args.client), '--plan', str(plan_a2_path), '--session-id', 's0',
            '--peer', '127.0.0.1:{}'.format(fixture.server_address[1]),
            '--server-name', 'localhost', '--tls-ca', str(work / 'cert.pem'),
            '--events', str(ev_a2),
        ], capture_output=True, text=True, timeout=25)
        assert proc.returncode == 0, (proc.returncode, proc.stderr)
        assert not fixture.errors, fixture.errors
        assert fixture.count('accepted') == 1
    res_a2 = check_pageload_session(plan_a2, plan_a2['sessions'][0], ev_a2, 'HTTP/2', proc.returncode)
    assert len(res_a2['page_end']) == 7
    assert all(res_a2['page_end']['P{}'.format(k)]['data']['status'] == 'ok' for k in range(7))
    assert all(res_a2['page_end']['P{}'.format(k)]['data']['completed_objects'] == 71 for k in range(7))
    assert res_a2['w2_after_barrier']
    min_credit = min(row['extensions']['stream_credit_left'] for row in res_a2['start'].values())
    assert min_credit > 0, 'credit exhausted: min_credit={}'.format(min_credit)
    late_count = sum(1 for k in range(7) if res_a2['page_end']['P{}'.format(k)]['data']['late'])
    print('A2 pageload loopback passed: 7x71=497 ok on 1 conn, min_credit={}, late_pages={}'.format(
        min_credit, late_count), flush=True)


def cert(work, prefix=''):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', str(work / (prefix + 'key.pem')), '-out', str(work / (prefix + 'cert.pem'))],
                   check=True, capture_output=True)


def main():
    if not __debug__:
        raise RuntimeError('run without Python optimization; checks use asserts')
    repo = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client', type=Path, default=repo / 'clients/tcp-adapter/trp-tcp-adapter')
    parser.add_argument('--scratch', type=Path, default=Path('/tmp'), help='existing directory outside repository')
    parser.add_argument('--sparse-only', action='store_true')
    parser.add_argument('--pageload-only', action='store_true')
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    if scratch == repo or repo in scratch.parents:
        parser.error('--scratch must be outside the repository')
    work = Path(tempfile.mkdtemp(dir=scratch, prefix='tcp-conformance-'))
    print('evidence:', work, flush=True)
    (work / 'www').mkdir()
    bodies = {'/small.bin': SMALL, '/tiny.bin': TINY, '/bulk.bin': SMALL * (16 * 1024),
              '/encoded.bin': gzip.compress(SMALL), '/idle-drop.bin': SMALL, '/goaway.bin': SMALL}
    for path in ('/small.bin', '/tiny.bin', '/bulk.bin'):
        (work / 'www' / path.lstrip('/')).write_bytes(bodies[path])
    objects = {path[1:-4]: object_spec(path, body) for path, body in bodies.items()}
    for name in ('stall', 'reset', 'active-drop'):
        objects[name] = object_spec('/' + name + '.bin', bodies['/bulk.bin'])
    objects['missing'] = object_spec('/not-found', SMALL)
    cert(work)
    cert(work, 'other-')
    if args.pageload_only:
        pageload(args, work)
        print('PASS: pageload loopback conformance (A1+A2)', flush=True)
        return
    with server(work, 'normal', bodies) as fixture:
        sparse(args, work, fixture, objects)
        if not args.sparse_only:
            bulk(args, work, fixture, objects)
            invalid(args, work, fixture, objects, bodies)
            failures(args, work, fixture, objects)
    if not args.sparse_only:
        pageload(args, work)
    with server(work, 'no-h2', bodies, alpn='http/1.1') as fixture:
        case = plan_for(work, 'bad-alpn', 'sparse', [(0, [20])], ['small'] * 2, objects)
        trace, = cohort(args, work, fixture.server_address, case, expected_exit=1)
        assert trace['terminal']['data']['error'] == 'tls_alpn_mismatch' and trace['established'] is None
        assert fixture.count('request') == 0
    with server(work, 'streams-0', bodies, block_dispatch=True) as fixture:
        case = plan_for(work, 'blocked-admission', 'sparse', [(0, [20])], ['small'] * 2, objects, first=350)
        trace, = cohort(args, work, fixture.server_address, case, expected_exit=2)
        assert trace['end']['r0']['data']['error'].startswith('h2_peer_concurrency_limit:')
        assert not trace['start'] and trace['end']['r1']['data']['status'] == 'not_started'
        assert fixture.count('request') == 0 and fixture.count('accepted') == 1
    print('ALPN required; negotiated SETTINGS limit zero yields explicit rejected dispatch', flush=True)
    print('PASS: {} loopback conformance; no shaped-path or campaign qualification claim'.format(
        'sparse' if args.sparse_only else 'sparse and bulk'), flush=True)


if __name__ == '__main__':
    main()
