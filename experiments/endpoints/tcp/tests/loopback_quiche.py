"""Run the pinned quiche adapter/server on 127.0.0.1 only; retain raw evidence."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import random
import re
from select import select
import socket
import subprocess
import tempfile
import threading
import time

from tests.adapter_conformance import check_session
from trp.schema import iter_events

MS = 1_000_000
SMALL = bytes(range(256)) * 4


def now_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextmanager
def server(args, work, name, credit):
    log = work / (name + '.server.log')
    cmd = [args.server, '--listen', '127.0.0.1:0', '--root', str(work / 'www'),
           '--cert', str(work / 'cert.pem'), '--key', str(work / 'key.pem'),
           '--no-retry', '--disable-gso', '--disable-pacing', '--http-version', 'HTTP/3',
           '--cc-algorithm', 'cubic', '--max-streams-bidi', str(credit)]
    env = dict(os.environ, RUST_LOG='info')
    for key in ('QLOGDIR', 'SSLKEYLOGFILE'):
        env.pop(key, None)
    with log.open('w') as output, subprocess.Popen(cmd, stdout=output, stderr=output, env=env) as proc:
        try:
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and proc.poll() is None:
                match = re.search(r'listening on 127\.0\.0\.1:(\d+)', log.read_text())
                if match:
                    yield ('127.0.0.1', int(match.group(1))), proc
                    return
                time.sleep(0.01)
            raise RuntimeError('server did not bind: {}'.format(log))
        finally:
            stop(proc)


@contextmanager
def gated_path(addr, packet_budget=128):
    """For the partial-body fixture: meter then stop relaying server packets."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as front, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as back:
        front.bind(('127.0.0.1', 0))
        back.bind(('127.0.0.1', 0))
        back.connect(addr)
        for sock in (front, back):
            sock.setblocking(False)
        stopped = threading.Event()
        errors = []

        def forward():
            client = None
            sent = 0
            try:
                while not stopped.is_set():
                    ready, _, _ = select([front, back], [], [], 0.025)
                    if front in ready:
                        data, sender = front.recvfrom(65535)
                        if client is None:
                            client = sender
                        assert client == sender
                        back.send(data)
                    if back in ready:
                        data = back.recv(65535)
                        if client is not None and sent < packet_budget:
                            front.sendto(data, client)
                            sent += 1
                            stopped.wait(0.001)
            except Exception as error:
                errors.append(error)

        thread = threading.Thread(target=forward)
        thread.start()
        try:
            yield front.getsockname()
        finally:
            stopped.set()
            thread.join(timeout=2)
            assert not thread.is_alive() and not errors, errors


def seeded_schedule(n, count, seed, phase_bounds, think_bounds):
    schedule = []
    for session in range(n):
        rng = random.Random(seed + session)
        schedule.append((rng.randint(*phase_bounds), [rng.randint(*think_bounds) for _ in range(count - 1)]))
    return schedule


def plan_for(work, name, workload, draws, object_ids, objects, timeout=2000,
             horizon=5000, first=180, progress=25, connect=1500, seed=2026,
             phase_distribution='fixture phases (specified per session)', thought='fixture gaps (specified per session)'):
    plan = dict(identity=dict(schema_version=1, campaign_id='loopback', config_sha256='0' * 64,
                              run_id=name, attempt_id='attempt-' + name),
                workload=workload, session_count=len(draws), monotonic_origin_ns=now_ns(),
                start_offset_ns=first * MS, observation_end_offset_ns=horizon * MS,
                connect_timeout_ns=connect * MS, request_timeout_ns=timeout * MS,
                progress_interval_ns=progress * MS, seed=seed,
                draw_algorithm='fixture-v1: fixed draws or CPython MT19937 randint per session (seed+index)',
                phase_distribution=phase_distribution, think_distribution=thought if workload == 'sparse' else None,
                objects=objects,
                sessions=[dict(session_id='s{}'.format(index), phase_ns=phase * MS,
                               requests=object_ids, think_times_ns=[gap * MS for gap in gaps])
                          for index, (phase, gaps) in enumerate(draws)])
    path = work / (name + '.plan.json')
    path.write_text(json.dumps(plan, sort_keys=True, indent=2), encoding='utf-8')
    return plan, path


def object_spec(path, body):
    return dict(path=path, bytes=len(body), sha256=hashlib.sha256(body).hexdigest())


class Worker:
    def __init__(self, args, work, addr, case, session, server_name='localhost', existing=None, stdout=False):
        self.plan, path = case
        self.session = session
        name = self.plan['identity']['run_id'] + '-' + session['session_id']
        self.events = existing or work / (name + '.jsonl')
        self.stderr = work / (name + '.stderr')
        assert addr[0] == '127.0.0.1'
        cmd = [args.client, '--plan', str(path), '--session-id', session['session_id'],
               '--peer', '{}:{}'.format(*addr), '--bind-address', '127.0.0.1',
               '--server-name', server_name, '--tls-ca', str(work / 'cert.pem'),
               '--events', '-' if stdout else str(self.events)]
        self.before = now_ns()
        with self.stderr.open('wb') as err:
            if stdout:
                with self.events.open('xb') as out:
                    self.proc = subprocess.Popen(cmd, stdout=out, stderr=err)
            else:
                self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=err)

    def seen(self, predicate, timeout=3):
        """Witness an incrementally flushed complete record before stopping the peer."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.proc.poll() is None:
            if self.events.exists():
                for row in iter_events(self.events, self.plan['identity'], allow_partial_tail=True):
                    if predicate(row):
                        return row
            time.sleep(0.005)
        raise AssertionError('record not observed live: {}'.format(self.events))

    def collect(self, expected_exit):
        status = self.proc.wait(timeout=12)
        assert status == expected_exit, (self.events, status, self.stderr.read_text())
        trace = check_session(self.plan, self.session, self.events, 'HTTP/3', status)
        origin = self.plan['monotonic_origin_ns']
        assert self.before <= origin + trace['rows'][0]['event_offset_ns']
        assert origin + max(row['event_offset_ns'] for row in trace['rows']) <= now_ns()
        return trace


def cohort(args, work, addr, case, expected_exit=0, **options):
    workers = []
    try:
        for session in case[0]['sessions']:
            workers.append(Worker(args, work, addr, case, session, **options))
        traces = [worker.collect(expected_exit) for worker in workers]
    finally:
        for worker in workers:
            stop(worker.proc)
    if len(traces) > 1:
        assert len({t['connection_id'] for t in traces}) == len(traces)
        assert len({t['established']['extensions']['local_addr'] for t in traces}) == len(traces)
        assert max(t['ready']['event_offset_ns'] for t in traces) < min(
            t['terminal']['event_offset_ns'] for t in traces)
    return traces


def credit(trace):
    starts = list(trace['start'].values())
    assert all(row['extensions']['stream_id'] == 4 * i for i, row in enumerate(starts))
    minimum = min(row['extensions']['peer_bidi_credit'] for row in starts)
    assert minimum > 0
    return minimum


def sparse(args, work, addr, objects):
    plan = seeded_schedule(3, 16, 2026, (0, 20), (8, 22))
    assert plan == seeded_schedule(3, 16, 2026, (0, 20), (8, 22))
    assert len({p for p, _ in plan}) > 1 and len({tuple(g) for _, g in plan}) == 3
    assert all(8 <= gap <= 22 for _, gaps in plan for gap in gaps)
    case = plan_for(work, 'sparse', 'sparse', plan, ['small', 'tiny'] * 8, objects,
                    phase_distribution='inclusive uniform integer [0,20] ms', thought='inclusive uniform integer [8,22] ms')
    traces = cohort(args, work, addr, case)
    assert sum(t['bytes'] for t in traces) == 3 * 8 * (len(SMALL) + objects['tiny']['bytes'])
    print('sparse: 3 distinct overlapping connections x 16 valid H3 requests; min bidi credits:',
          [credit(t) for t in traces], 'max admission lateness ms:',
          [round(t['max_lateness_ns'] / MS, 3) for t in traces], flush=True)

    stress = plan_for(work, 'credit100', 'sparse', [(0, [0] * 255)], ['small'] * 256, objects,
                      first=0, thought='fixed 0 ns (diagnostic)')
    trace, = cohort(args, work, addr, stress, stdout=True)
    assert len(trace['start']) == 256 and all(r['data']['status'] == 'ok' for r in trace['end'].values())
    print('credit=100: 256 sequential dispatches with zero think time; min credit', credit(trace),
          'max admission lateness ms', round(trace['max_lateness_ns'] / MS, 3), flush=True)

    case = plan_for(work, 'idle-censor', 'sparse', [(0, [700, 8])], ['small'] * 3, objects, horizon=500)
    trace, = cohort(args, work, addr, case)
    assert trace['terminal']['data']['status'] == 'censored'
    assert trace['end']['r0']['data']['status'] == 'ok'
    next_req = trace['end']['r1']['data']
    assert next_req['eligible_start_offset_ns'] > case[0]['observation_end_offset_ns']
    assert next_req['status'] == trace['end']['r2']['data']['status'] == 'not_started'
    print('idle horizon: warm-up completed; future eligibility retained without a fabricated end', flush=True)


def bulk(args, work, addr, objects):
    case = plan_for(work, 'bulk', 'bulk', [(0, []), (3, []), (6, [])], ['bulk'], objects,
                    timeout=5000, horizon=9000)
    traces = cohort(args, work, addr, case)
    assert all(len(t['progress']['r0']) >= 2 for t in traces)
    assert sum(t['bytes'] for t in traces) == 3 * objects['bulk']['bytes']
    assert all(t['terminal']['data']['status'] == 'ok' for t in traces)
    print('bulk: 3 overlapping completed flows,', sum(t['bytes'] for t in traces),
          'validated bytes; progress points:', [len(t['progress']['r0']) for t in traces], flush=True)


def faults(args, work, addr, objects):
    corrupt = dict(objects, corrupt=dict(objects['small'], sha256='1' * 64))
    for name, object_id, reason in [('bad-digest', 'corrupt', 'response_sha256_mismatch'),
                                    ('missing-object', 'missing', 'response_http_status')]:
        case = plan_for(work, name, 'sparse', [(0, [20])], [object_id, 'small'], corrupt, first=0)
        trace, = cohort(args, work, addr, case, expected_exit=1)
        assert trace['end']['r0']['data']['error'] == reason
        assert trace['end']['r1']['data']['status'] == 'not_started' and trace['ready'] is None

    case = plan_for(work, 'bad-tls', 'sparse', [(0, [20])], ['small'] * 2, objects, first=0)
    trace, = cohort(args, work, addr, case, expected_exit=1, server_name='wrong.invalid')
    assert trace['established'] is None and not trace['start']
    assert 'quic_local_close' in trace['terminal']['data']['error']

    # Bound port that never responds: gives a real setup deadline, no ICMP refusal.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as blackhole:
        blackhole.bind(('127.0.0.1', 0))
        case = plan_for(work, 'setup-timeout', 'sparse', [(0, [20])], ['small'] * 2, objects, connect=120)
        trace, = cohort(args, work, blackhole.getsockname(), case, expected_exit=1)
    assert trace['terminal']['data']['error'] == 'connection_setup_deadline'
    assert trace['terminal']['data']['status'] == 'timeout' and not trace['start']

    existing = work / 'exclusive.jsonl'
    existing.write_bytes(b'do not replace\n')
    case = plan_for(work, 'exclusive', 'bulk', [(0, [])], ['small'], objects)
    worker = Worker(args, work, addr, case, case[0]['sessions'][0], existing=existing)
    try:
        assert worker.proc.wait(timeout=4) == 2
        assert existing.read_bytes() == b'do not replace\n'
    finally:
        stop(worker.proc)

    for name, budget, horizon, state, code in [('partial-timeout', 360, 2000, 'timeout', 1),
                                                ('partial-censor', 2000, 530, 'censored', 0)]:
        with gated_path(addr) as proxy:
            # Two requests make the failed warm-up's successor remain unissued.
            case = plan_for(work, name, 'sparse', [(0, [8])], ['bulk', 'small'], objects,
                            timeout=budget, horizon=horizon, first=40)
            trace, = cohort(args, work, proxy, case, expected_exit=code)
        assert trace['end']['r0']['data']['status'] == state
        assert trace['end']['r1']['data']['status'] == 'not_started'
        assert trace['ready'] is None and 0 < trace['bytes'] < objects['bulk']['bytes']
        points = trace['progress']['r0']
        intervals = [b['event_offset_ns'] - a['event_offset_ns'] for a, b in zip(points, points[1:])]
        assert len(points) >= 4 and max(intervals) <= 80 * MS
        print('{}: {} partial bytes, {} progress observations, max observed delivery-stamp gap {:.2f} ms'.format(
            name, trace['bytes'], len(points), max(intervals) / MS), flush=True)
    print('rejected wrong status/digest/TLS and an existing log; setup and request deadlines recorded', flush=True)


def main():
    if not __debug__:
        raise RuntimeError('run without Python optimization; checks use asserts')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--client', default='/quiche/trp-quiche-adapter')
    parser.add_argument('--server', default='/quiche/quiche-server')
    parser.add_argument('--scratch', type=Path, default=Path('/tmp'), help='existing directory outside repository')
    parser.add_argument('--sparse-only', action='store_true')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    scratch = args.scratch.resolve()
    if scratch == repo or repo in scratch.parents:
        parser.error('--scratch must be outside the repository')
    work = Path(tempfile.mkdtemp(dir=scratch, prefix='quiche-conformance-'))
    print('evidence:', work, flush=True)
    (work / 'www').mkdir()
    bulk_body = SMALL * (16 * 1024)
    tiny_body = b'known H3 body\n'
    for filename, body in [('small.bin', SMALL), ('tiny.bin', tiny_body), ('bulk.bin', bulk_body)]:
        (work / 'www' / filename).write_bytes(body)
    objects = dict(small=object_spec('/small.bin', SMALL), tiny=object_spec('/tiny.bin', tiny_body),
                   bulk=object_spec('/bulk.bin', bulk_body), missing=object_spec('/not-found', SMALL))
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost',
                    '-keyout', str(work / 'key.pem'), '-out', str(work / 'cert.pem')],
                   check=True, capture_output=True)
    with server(args, work, 'normal', 100) as (addr, _):
        sparse(args, work, addr, objects)
        if not args.sparse_only:
            bulk(args, work, addr, objects)
            faults(args, work, addr, objects)

    with server(args, work, 'credit1', 1) as (addr, _):
        case = plan_for(work, 'credit1', 'sparse', [(0, [0] * 255)], ['small'] * 256,
                        objects, first=0, thought='fixed 0 ns (diagnostic)')
        trace, = cohort(args, work, addr, case, expected_exit=2)
        failed, = [r for r in trace['end'].values() if r['data']['status'] == 'error']
        assert trace['end']['r0']['data']['status'] == 'ok' and failed == trace['end']['r1']
        assert failed['extensions']['peer_bidi_credit'] == 0
        assert failed['data']['error'] == 'h3_peer_bidi_credit_exhausted'
        assert failed['data']['request_id'] not in trace['start']
        print('credit=1 negative: explicit rejection, no credit wait or reconnection', flush=True)

    if not args.sparse_only:
        with server(args, work, 'disconnect-peer', 100) as (addr, proc):
            case = plan_for(work, 'disconnect', 'sparse', [(0, [600, 20])], ['small'] * 3, objects)
            worker = Worker(args, work, addr, case, case[0]['sessions'][0])
            try:
                ready = worker.seen(lambda row: row['kind'] == 'session' and row['data']['status'] == 'active'
                                    and row['data']['first_byte_offset_ns'] is not None)
                assert ready['data']['connection_ready_offset_ns'] is not None
                stop(proc)
                trace = worker.collect(1)
                assert trace['end']['r0']['data']['status'] == 'ok'
                assert trace['end']['r1']['data']['status'] == 'error'
                assert 'Connection refused' in trace['end']['r1']['data']['error']
                assert trace['end']['r2']['data']['status'] == 'not_started'
                print('disconnect: logged live readiness, recorded failure, no silent replacement', flush=True)
            finally:
                stop(worker.proc)

    print('PASS: {} loopback conformance; no shaped-path or campaign qualification claim'.format(
        'sparse' if args.sparse_only else 'sparse and bulk'), flush=True)


if __name__ == '__main__':
    main()
