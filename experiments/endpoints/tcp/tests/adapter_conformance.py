"""Stack-independent assertions for a worker's v1 stream and materialized plan."""
from trp.schema import iter_events


def check_session(plan, session, events, http_version, exit_code):
    """Check one completed log; return useful timing/accounting coordinates.

    Use with controlled fixture/loopback outcomes. Campaign inclusion and
    readiness-relative transition validation are separate runner decisions.
    """
    if not __debug__:
        raise RuntimeError('conformance checks require asserts')
    rows = list(iter_events(events, plan['identity']))
    assert rows and {row['kind'] for row in rows} <= {'session', 'request', 'flow', 'progress'}
    assert all(row['data']['session_id'] == session['session_id'] for row in rows)
    limit = plan['observation_end_offset_ns']
    assert all(row['event_offset_ns'] <= limit for row in rows)
    bulk = plan['workload'] == 'bulk'
    assert rows[0]['kind'] == 'session'
    sessions = [row for row in rows if row['kind'] == 'session']
    connecting = sessions[0]
    assert connecting['data']['status'] == 'active'
    assert connecting['event_offset_ns'] == connecting['data']['actual_start_offset_ns']
    assert connecting['data']['connection_ready_offset_ns'] is None
    connection_id = connecting['data']['connection_id']
    assert connection_id
    terminal = sessions[-1]
    assert terminal == rows[-1] and terminal['data']['status'] in {'timeout', 'ok', 'error', 'censored'}
    end = terminal['data']['end_offset_ns']
    assert terminal['event_offset_ns'] == end
    assert exit_code in ({0} if terminal['data']['status'] in {'ok', 'censored'} else {1, 2})
    assert {row['data']['connection_id'] for row in rows if row['kind'] != 'progress'} == {connection_id}

    conn_ready = terminal['data']['connection_ready_offset_ns']
    if conn_ready is not None:
        established = sessions[1]
        assert conn_ready == established['event_offset_ns'] and connecting['event_offset_ns'] <= conn_ready
        assert established['data']['status'] == 'active' and established['data']['first_byte_offset_ns'] is None
        assert established['extensions']['alpn'] == {'HTTP/2': 'h2', 'HTTP/3': 'h3'}[http_version]
        assert established['extensions']['local_addr'] and established['extensions']['peer_addr']
        assert {row['data']['http_version'] for row in rows[established['seq']:] if row['kind'] != 'progress'} == {http_version}
    else:
        established = None
        assert len(sessions) == 2
        assert {row['data']['http_version'] for row in rows if row['kind'] != 'progress'} == {None}
    if len(sessions) == 4:
        ready = sessions[2]
        assert conn_ready <= ready['event_offset_ns'] < end
        assert ready['data']['status'] == 'active' and ready['data']['first_byte_offset_ns'] is not None
    else:
        ready = None
        assert len(sessions) == 2 + (established is not None)

    starts, ends, progress = {}, {}, {}
    for row in rows:
        data = row['data']
        if row['kind'] == 'request':
            assert data['request_id'] == 'r{}'.format(data['request_index'])
            target = starts if data['status'] == 'active' else ends
            assert data['request_id'] not in target
            target[data['request_id']] = row
        elif row['kind'] == 'progress':
            assert data['basis'] == 'application_delivered'
            assert data['flow_id'] == ('f0' if bulk else None)
            progress.setdefault(data['request_id'], []).append(row)

    planned = set('r{}'.format(i) for i in range(len(session['requests'])))
    assert planned == set(ends) and set(progress) <= set(starts) <= planned
    assert all(start['event_offset_ns'] < limit for start in starts.values())
    previous = None
    byte_sum = 0
    late = []
    for i, obj in enumerate(session['requests']):
        key = 'r{}'.format(i)
        row = ends[key]
        data = row['data']
        expected = plan['objects'][obj]
        assert data['expected_bytes'] == expected['bytes']
        assert data['timeout_ns'] == plan['request_timeout_ns']
        assert data['flow_id'] == ('f0' if bulk else None)
        assert data['connection_ready_offset_ns'] == conn_ready
        if i == 0:
            scheduled = plan['start_offset_ns'] + session['phase_ns']
            assert scheduled == data['scheduled_start_offset_ns']
            assert data['eligible_start_offset_ns'] == (max(conn_ready, scheduled) if established else None)
            assert data['think_time_ns'] is None
        else:
            gap = session['think_times_ns'][i - 1]
            assert data['scheduled_start_offset_ns'] is None and data['think_time_ns'] == gap
            eligibility = previous['end_offset_ns'] + gap if previous['status'] == 'ok' else None
            assert data['eligible_start_offset_ns'] == eligibility
        previous = data
        if key in starts:
            start = starts[key]
            actual = data['actual_start_offset_ns']
            assert actual == start['event_offset_ns'] and start['seq'] < row['seq']
            assert all(data[name] == start['data'][name] for name in (
                'scheduled_start_offset_ns', 'eligible_start_offset_ns', 'actual_start_offset_ns',
                'think_time_ns', 'connection_ready_offset_ns'))
            late.append(actual - data['eligible_start_offset_ns'])
            assert row['event_offset_ns'] == data['end_offset_ns']
            if data['status'] == 'timeout':
                assert data['end_offset_ns'] == actual + plan['request_timeout_ns']
            elif data['status'] == 'censored':
                assert data['end_offset_ns'] == limit < actual + plan['request_timeout_ns']
            else:
                assert data['end_offset_ns'] < min(limit, actual + plan['request_timeout_ns'])
        else:
            assert data['status'] in {'error', 'not_started'} and data['actual_start_offset_ns'] is None
            assert data['app_delivered_bytes'] is None and row['extensions']['body_sha256'] is None
            if data['status'] == 'not_started':
                assert data['end_offset_ns'] is None

        increments = progress.get(key, [])
        total = 0
        for increment in increments:
            assert starts[key]['seq'] < increment['seq'] < row['seq']
            assert total < increment['data']['cumulative_bytes']
            total = increment['data']['cumulative_bytes']
        if increments:
            stamps = [inc['event_offset_ns'] for inc in increments]
            assert stamps == sorted(stamps)
            assert stamps[0] == data['first_byte_offset_ns'] and stamps[-1] == data['last_byte_offset_ns']
        else:
            assert data['first_byte_offset_ns'] is None and data['last_byte_offset_ns'] is None
        assert total == (data['app_delivered_bytes'] or 0)
        byte_sum += total
        if data['status'] == 'ok':
            assert total == expected['bytes'] and data['http_status'] == 200
            assert row['extensions']['body_sha256'] == expected['sha256']
        elif data['status'] in {'error', 'timeout'}:
            assert data['error']

    assert all(delta >= 0 for delta in late)
    assert byte_sum == terminal['data']['app_delivered_bytes']
    flows = [row for row in rows if row['kind'] == 'flow']
    if bulk:
        assert len(flows) == 1 + len(starts)
        assert flows[-1]['data'].items() <= ends['r0']['data'].items()
        if ready:
            assert ready['event_offset_ns'] == ends['r0']['data']['first_byte_offset_ns']
        if ends['r0']['data']['status'] == 'ok':
            assert ready
    else:
        assert not flows
        warmup = ends['r0']['data']
        assert bool(ready) == (warmup['status'] == 'ok')
        if ready:
            assert ready['event_offset_ns'] == warmup['end_offset_ns']

    return dict(rows=rows, connection_id=connection_id, established=established, ready=ready,
                start=starts, end=ends, terminal=terminal, progress=progress, bytes=byte_sum,
                max_lateness_ns=max(late, default=0))


def check_pageload_session(plan, session, events, http_version, exit_code):
    """Check one completed pageload event stream against adapter_contract §4."""
    if not __debug__:
        raise RuntimeError('conformance checks require asserts')
    rows = list(iter_events(events, plan['identity']))
    assert rows and {row['kind'] for row in rows} <= {'session', 'request', 'progress', 'page_start', 'page_end'}
    assert all(row['data']['session_id'] == session['session_id'] for row in rows)
    limit = plan['observation_end_offset_ns']
    assert all(row['event_offset_ns'] <= limit for row in rows)
    sessions = [row for row in rows if row['kind'] == 'session']
    assert rows[0] == sessions[0] and rows[-1] == sessions[-1]
    connecting, terminal = sessions[0], sessions[-1]
    assert connecting['data']['status'] == 'active' and connecting['data']['connection_ready_offset_ns'] is None
    assert terminal['data']['status'] in {'timeout', 'ok', 'error', 'censored'}
    assert exit_code in ({0} if terminal['data']['status'] in {'ok', 'censored'} else {1, 2})
    connection_id = connecting['data']['connection_id']
    assert connection_id
    assert {row['data']['connection_id'] for row in rows if row['kind'] in {'session', 'request'}} == {connection_id}

    established = sessions[1] if terminal['data']['connection_ready_offset_ns'] is not None else None
    if established is not None:
        assert established['extensions']['alpn'] == {'HTTP/2': 'h2', 'HTTP/3': 'h3'}[http_version]
        assert established['extensions']['local_addr'] and established['extensions']['peer_addr']
    ready = sessions[2] if len(sessions) == 4 else None
    if ready is not None:
        assert ready['data']['status'] == 'active' and ready['data']['first_byte_offset_ns'] is not None

    starts, ends, progress = {}, {}, {}
    page_starts, page_ends = {}, {}
    for row in rows:
        kind, data, ext = row['kind'], row['data'], row['extensions']
        if kind == 'request':
            assert data['request_id'] == 'r{}'.format(data['request_index'])
            assert data['flow_id'] is None
            for key in ('page_id', 'wave', 'object_id', 'stream_id'):
                assert key in ext, (kind, key, row)
            target = starts if data['status'] == 'active' else ends
            assert data['request_id'] not in target
            if data['status'] == 'active':
                assert isinstance(ext.get('stream_credit_left'), int) and ext['stream_credit_left'] >= 0
                assert isinstance(ext['stream_id'], int)
            target[data['request_id']] = row
        elif kind == 'progress':
            assert data['basis'] == 'application_delivered' and data['flow_id'] is None
            assert ext.get('cwnd_packets') is None
            progress.setdefault(data['request_id'], []).append(row)
        elif kind == 'page_start':
            assert data['page_id'] not in page_starts
            page_starts[data['page_id']] = row
        elif kind == 'page_end':
            assert data['page_id'] not in page_ends
            page_ends[data['page_id']] = row

    planned = {'r{}'.format(i) for i in range(len(session['requests']))}
    assert planned == set(ends) and set(progress) <= set(starts) <= planned

    byte_sum = 0
    for i, oid in enumerate(session['requests']):
        key = 'r{}'.format(i)
        end_row = ends[key]
        data = end_row['data']
        expected = plan['objects'][oid]
        assert data['expected_bytes'] == expected['bytes']
        assert data['timeout_ns'] == plan['object_timeout_ns']
        increments = progress.get(key, [])
        total = 0
        for inc in increments:
            assert starts[key]['seq'] < inc['seq'] < end_row['seq']
            assert total < inc['data']['cumulative_bytes']
            total = inc['data']['cumulative_bytes']
        if increments:
            stamps = [inc['event_offset_ns'] for inc in increments]
            assert stamps == sorted(stamps)
            assert stamps[0] == data['first_byte_offset_ns'] and stamps[-1] == data['last_byte_offset_ns']
        assert total == (data['app_delivered_bytes'] or 0)
        byte_sum += total
        if data['status'] == 'ok':
            assert total == expected['bytes'] and data['http_status'] == 200
            assert end_row['extensions']['body_sha256'] == expected['sha256']
    assert byte_sum == terminal['data']['app_delivered_bytes']

    # Compute peak W1 concurrency and verify W2 barrier order across completed pages.
    max_inflight_w1 = 0
    w2_after_barrier = True
    req_index = {oid: i for i, oid in enumerate(session['requests'])}
    for page in plan['pages']:
        pid = page['page_id']
        if pid not in page_ends:
            continue
        pe = page_ends[pid]['data']
        ps = page_starts[pid]['data']
        assert pe['late'] == ps['late'] and pe['actual_start_offset_ns'] == ps['actual_start_offset_ns']
        w1_objs = page['waves'][1]['objects']
        w2_objs = page['waves'][2]['objects']
        # Sweep-line for peak W1 in-flight streams.
        edges = []
        for obj in w1_objs:
            rid = 'r{}'.format(req_index[obj['object_id']])
            if rid in starts:
                s_t = starts[rid]['event_offset_ns']
                e_t = ends[rid]['data']['end_offset_ns'] or terminal['data']['end_offset_ns']
                edges.append((s_t, 1))
                edges.append((e_t, -1))
        edges.sort(key=lambda pair: (pair[0], -pair[1]))  # starts before ends at same ns
        cur = 0
        for _, delta in edges:
            cur += delta
            if cur > max_inflight_w1:
                max_inflight_w1 = cur
        # W2 first dispatch must come at or after the last W1 CSS/JS completion.
        barrier_types = set(page['waves'][2]['barrier']['types'])
        w1_barrier_ends = [ends['r{}'.format(req_index[o['object_id']])]['data']['end_offset_ns']
                           for o in w1_objs if o['type'] in barrier_types
                           and ends['r{}'.format(req_index[o['object_id']])]['data']['status'] == 'ok']
        w2_starts = [starts['r{}'.format(req_index[o['object_id']])]['event_offset_ns']
                     for o in w2_objs if 'r{}'.format(req_index[o['object_id']]) in starts]
        if w2_starts and w1_barrier_ends:
            if min(w2_starts) < max(w1_barrier_ends):
                w2_after_barrier = False

    return dict(rows=rows, connection_id=connection_id, established=established, ready=ready,
                start=starts, end=ends, terminal=terminal, progress=progress,
                page_start=page_starts, page_end=page_ends, bytes=byte_sum,
                max_inflight_w1=max_inflight_w1, w2_after_barrier=w2_after_barrier)
