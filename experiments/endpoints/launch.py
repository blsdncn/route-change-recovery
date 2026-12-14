"""Commands that start the server and the client of one download.

QUIC images come from the QUIC Interop Runner. Each one runs its own start script unchanged, for
one finite download (TESTCASE=transfer). We supply only what the interop runner would: its
/certs /www /logs /downloads layout and the name server4, mapped onto this download's folder.

Those images have no python3, so the client launcher is plain sh. It starts the client at the
planned time on CLOCK_BOOTTIME (/proc/uptime, 10 ms steps, equal to CLOCK_MONOTONIC on a machine
that never suspends), stops it at the end of the observation (exit 124), checks the length and
SHA-256 of the file (exit 125 when they are wrong) and writes a one-line JSON report.
"""

FINISHED, OUT_OF_TIME, WRONG_FILE = 0, 124, 125
RUNNER_ENV = {"TESTCASE": "transfer", "QLOGDIR": "/logs/qlog/", "SSLKEYLOGFILE": "/logs/keys.log"}

PREP = r"""
set -e
printf '#!/bin/sh\nexit 0\n' > /setup.sh
cp /setup.sh /wait-for-it.sh
chmod +x /setup.sh /wait-for-it.sh
if w=$(command -v wait-for-it); then cp /setup.sh "$w"; fi
rm -rf /www /logs /certs /downloads
mkdir -p "$TRP_LOGS/qlog" /certs /downloads
ln -s /run/trp/www /www
ln -s "$TRP_LOGS" /logs
ln -s /run/trp/cert.pem /certs/cert.pem
ln -s /run/trp/key.pem /certs/priv.key
grep -q ' server4' /etc/hosts || echo '10.0.0.8 server4 server' >> /etc/hosts
set +e
"""
SERVER = PREP + r"""
"$@" > "$TRP_LOGS/endpoint.log" 2>&1
"""
WINDOW = PREP + r"""
start=$1 stop=$2 report=$3 file=$4 bytes=$5 digest=$6
shift 6
now() { cut -d' ' -f1 /proc/uptime; }
sleep "$(awk -v a="$start" -v b="$(now)" 'BEGIN { d = a - b; print (d > 0 ? d : 0) }')"
began=$(now)
t0=$(date +%s%N)
timeout -k 1 "$(awk -v a="$stop" -v b="$began" 'BEGIN { d = a - b; print (d > 0.01 ? d : 0.01) }')" \
    "$@" > "$TRP_LOGS/endpoint.log" 2>&1
child=$?
t1=$(date +%s%N)
ended=$(now)
got=$(stat -c %s "$file" 2>/dev/null || echo 0)
sum=
rc=$child
case $child in
    0) if [ "$got" = "$bytes" ]; then sum=$(sha256sum "$file" 2>/dev/null | cut -d' ' -f1); fi
       [ "$digest" = "$sum" ] || rc=125 ;;
    124|137) if awk -v a="$ended" -v b="$stop" 'BEGIN { exit !(a + 0.01 >= b) }'; then rc=124; else rc=126; fi ;;
esac
printf '{"trp_interop_window": true, "start_uptime_s": %s, "end_uptime_s": %s, "start_realtime_ns": %s, "end_realtime_ns": %s, "child_rc": %s, "rc": %s, "body_bytes": %s, "body_sha256": "%s"}\n' \
    "$began" "$ended" "$t0" "$t1" "$child" "$rc" "$got" "$sum" > "$report"
exit $rc
"""


def _seconds(ns):
    return "%d.%09d" % divmod(int(ns), 1000000000)


def _logs_dir(role):
    return "/run/trp/instruments/interop-" + role


def quic_commands(sender, plan):
    obj = plan["objects"]["bulk"]
    origin, sid = plan["monotonic_origin_ns"], plan["sessions"][0]["session_id"]
    server = dict(
        endpoint_id="server-h8", cwd="/run/trp",
        env=dict(RUNNER_ENV, ROLE="server", TRP_LOGS=_logs_dir("server"), **sender.get("server_env", {})),
        argv=["sh", "-c", SERVER, "sh", "bash", "-c", sender["server"]])
    client = dict(
        endpoint_id="client-h1-" + sid, cwd="/run/trp",
        env=dict(RUNNER_ENV, ROLE="client", REQUESTS="https://server4:443" + obj["path"], TRP_LOGS=_logs_dir(sid)),
        argv=["sh", "-c", WINDOW, "sh", _seconds(origin + plan["start_offset_ns"]),
              _seconds(origin + plan["observation_end_offset_ns"]),
              "/run/trp/instruments/interop-window-%s.json" % sid, "/downloads" + obj["path"],
              str(obj["bytes"]), obj["sha256"], "bash", "-c", sender["client"]])
    return [server, client]


def tcp_commands(plan, deadline_ms):
    sid = plan["sessions"][0]["session_id"]
    server = dict(endpoint_id="server-h8", argv=["nginx", "-c", "/etc/trp/tcp-nginx.conf"], cwd="/run/trp", env={})
    client = dict(
        endpoint_id="client-h1-" + sid, cwd="/run/trp", env={},
        argv=["/usr/local/bin/trp-tcp-adapter", "--plan", "plans/%s.plan.json" % sid, "--session-id", sid,
              "--peer", "10.0.0.8:443", "--bind-address", "10.0.0.1", "--server-name", "trp.test",
              "--tls-ca", "tls/ca.pem", "--events", "events/%s.jsonl" % sid,
              "--no-progress-deadline-ms", str(deadline_ms)])
    return [server, client]
