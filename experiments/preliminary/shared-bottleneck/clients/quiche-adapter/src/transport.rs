//! Fixed-tuple variant of quiche_apps' mio client loop: UDP -> quiche -> H3
//! -> drain quiche sends. Application wakeups are not QUIC loss wakeups.
use crate::{plan::Args, AppResult, DriveResult, End, Run, ALPN};
use mio::{net::UdpSocket, Events, Interest, Poll, Token};
use quiche::{h3, Connection, ConnectionId, RecvInfo, SendInfo};
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const UDP_PAYLOAD: usize = 1350; // quiche_apps::client
const FLOW_WINDOW: u64 = 100 * 1024 * 1024;
const IO_BUDGET: usize = 64;
const SOCKET: Token = Token(0);

pub fn configuration(args: &Args) -> AppResult<quiche::Config> {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.set_application_protos(h3::APPLICATION_PROTOCOL)?;
    config.verify_peer(true);
    config.load_verify_locations_from_file(&args.ca)?;
    config.set_cc_algorithm_name("cubic")?;
    config.enable_pacing(true);
    config.set_disable_active_migration(true);
    config.set_max_idle_timeout(30_000);
    config.set_initial_max_data(FLOW_WINDOW);
    config.set_initial_max_stream_data_bidi_local(FLOW_WINDOW);
    config.set_max_connection_window(FLOW_WINDOW);
    config.set_max_stream_window(FLOW_WINDOW);
    config.set_initial_max_stream_data_uni(1024 * 1024);
    config.set_initial_max_streams_uni(16);
    config.set_max_send_udp_payload_size(UDP_PAYLOAD);
    config.set_max_recv_udp_payload_size(UDP_PAYLOAD);
    Ok(config)
}

fn socket_error(run: &Run<'_>, what: &str, e: io::Error) -> End {
    let at = run.now();
    if let Err(end) = run.check_stop(at) {
        return end;
    }
    let reason = format!("{what}: {e}");
    match e.raw_os_error() {
        Some(libc::ECONNREFUSED | libc::ECONNRESET | libc::ENETUNREACH | libc::EHOSTUNREACH) => {
            End::error(at, reason)
        }
        _ => End::adapter(at, reason),
    }
}

struct Io {
    socket: UdpSocket,
    local: SocketAddr,
    peer: SocketAddr,
    poll: Poll,
    events: Events,
    rx: [u8; 65_535],
    tx: [u8; UDP_PAYLOAD],
    pending: Option<(usize, SendInfo)>,
    wants_writable: bool,
}

impl Io {
    fn new(run: &Run<'_>, args: &Args) -> DriveResult<Self> {
        let mut socket = UdpSocket::bind(args.bind)
            .map_err(|e| End::adapter(run.now(), format!("UDP bind: {e}")))?;
        socket
            .connect(args.peer)
            .map_err(|e| socket_error(run, "UDP connect", e))?;
        let local = socket
            .local_addr()
            .map_err(|e| End::adapter(run.now(), format!("UDP local address: {e}")))?;
        let poll = Poll::new().map_err(|e| End::adapter(run.now(), format!("poll create: {e}")))?;
        poll.registry()
            .register(&mut socket, SOCKET, Interest::READABLE)
            .map_err(|e| End::adapter(run.now(), format!("poll register: {e}")))?;
        Ok(Self {
            socket,
            local,
            peer: args.peer,
            poll,
            events: Events::with_capacity(8),
            rx: [0; 65_535],
            tx: [0; UDP_PAYLOAD],
            pending: None,
            wants_writable: false,
        })
    }

    fn receive(&mut self, run: &mut Run<'_>, conn: &mut Connection) -> DriveResult<bool> {
        for _ in 0..IO_BUDGET {
            run.check_time(conn, run.now())?;
            match self.socket.recv(&mut self.rx) {
                Ok(n) => {
                    let info = RecvInfo {
                        to: self.local,
                        from: self.peer,
                    };
                    // Like upstream, a bad datagram is not itself a failed
                    // connection. quiche sets local_error on fatal errors.
                    let _ = conn.recv(&mut self.rx[..n], info);
                    if conn.is_closed() || conn.is_draining() || conn.local_error().is_some() {
                        return Ok(false);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(socket_error(run, "UDP receive", e)),
            }
        }
        // A budget hit is not an edge: keep running until we see EAGAIN.
        Ok(true)
    }

    fn writable_interest(&mut self, run: &Run<'_>, writable: bool) -> DriveResult<()> {
        if self.wants_writable != writable {
            let interest = if writable {
                Interest::READABLE | Interest::WRITABLE
            } else {
                Interest::READABLE
            };
            self.poll
                .registry()
                .reregister(&mut self.socket, SOCKET, interest)
                .map_err(|e| End::adapter(run.now(), format!("poll reregister: {e}")))?;
            self.wants_writable = writable;
        }
        Ok(())
    }

    fn send(&mut self, run: &mut Run<'_>, conn: &mut Connection) -> DriveResult<bool> {
        for _ in 0..IO_BUDGET {
            run.check_time(conn, run.now())?;
            if self.pending.is_none() {
                match conn.send(&mut self.tx) {
                    Ok((n, info)) if info.from == self.local && info.to == self.peer => {
                        self.pending = Some((n, info));
                    }
                    Ok(_) => return Err(End::adapter(run.now(), "quic_unexpected_send_tuple")),
                    Err(quiche::Error::Done) => return Ok(false),
                    Err(e) => {
                        let at = run.now();
                        run.check_stop(at)?;
                        return Err(End::error(at, format!("quic_send: {e:?}")));
                    }
                }
            }
            let (n, info) = self.pending.expect("send must have a pending datagram");
            if info.at > Instant::now() {
                self.writable_interest(run, false)?;
                return Ok(false);
            }
            match self.socket.send(&self.tx[..n]) {
                Ok(sent) if sent == n => {
                    self.pending = None;
                    self.writable_interest(run, false)?;
                }
                Ok(_) => return Err(End::adapter(run.now(), "short UDP datagram write")),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    // Retain the exact datagram already handed out by quiche.
                    self.writable_interest(run, true)?;
                    return Ok(false);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(socket_error(run, "UDP send", e)),
            }
        }
        Ok(true)
    }

    fn wait(&mut self, run: &Run<'_>, conn: &Connection) -> DriveResult<()> {
        let now = Instant::now();
        let app = Duration::from_nanos(run.next_app_wakeup().saturating_sub(run.now()));
        let timeout = [
            Some(app),
            conn.timeout_instant()
                .map(|at| at.saturating_duration_since(now)),
            // After EAGAIN, wait for writable, not a zero-duration pacing timer.
            self.pending
                .filter(|_| !self.wants_writable)
                .map(|(_, info)| info.at.saturating_duration_since(now)),
        ]
        .into_iter()
        .flatten()
        .min();
        match self.poll.poll(&mut self.events, timeout) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::Interrupted => Ok(()),
            Err(e) => Err(End::adapter(run.now(), format!("poll: {e}"))),
        }
    }

    fn close(&mut self, conn: &mut Connection) {
        // Never drain more application bytes or wait past the observation stop.
        // Sending CONNECTION_CLOSE is best effort (including on transport loss).
        let _ = conn.close(true, 0x100, b"adapter complete");
        if let Ok((n, info)) = conn.send(&mut self.tx) {
            if info.from == self.local && info.to == self.peer {
                let _ = self.socket.send(&self.tx[..n]);
            }
        }
    }
}

pub fn drive(
    run: &mut Run<'_>,
    args: &Args,
    cid: &ConnectionId<'_>,
    mut config: quiche::Config,
) -> DriveResult<()> {
    let mut io = Io::new(run, args)?;
    run.check_stop(run.now())?;
    let mut conn = quiche::connect(Some(&args.server_name), cid, io.local, io.peer, &mut config)
        .map_err(|e| End::adapter(run.now(), format!("quiche connect: {e:?}")))?;
    if let Some(dir) = std::env::var_os("QLOGDIR") {
        let log = crate::mech_qlog::RecoveryLog::open(std::path::Path::new(&dir), "h1", io.local.port())
            .map_err(|e| socket_error(run, "open qlog", e))?;
        conn.set_qlog(Box::new(log), "trp quiche client".into(), String::new());
    }
    let result = event_loop(run, &mut io, &mut conn, &args.authority());
    io.close(&mut conn);
    result
}

fn event_loop(
    run: &mut Run<'_>,
    io: &mut Io,
    conn: &mut Connection,
    authority: &str,
) -> DriveResult<()> {
    let mut http = None;
    loop {
        let more_to_receive = io.receive(run, conn)?;
        run.check_time(conn, run.now())?;
        // Receiving may refresh a timer that was due before we drained UDP.
        if conn
            .timeout_instant()
            .is_some_and(|at| Instant::now() >= at)
        {
            conn.on_timeout();
        }
        if conn.is_closed() || conn.is_draining() || conn.local_error().is_some() {
            let at = run.now();
            run.check_stop(at)?;
            let reason = if conn.is_timed_out() {
                "quic_idle_timeout".into()
            } else if let Some(err) = conn.local_error() {
                format!("quic_local_close: {err:?}")
            } else if let Some(err) = conn.peer_error() {
                format!("quic_peer_close: {err:?}")
            } else {
                "quic_connection_lost".into()
            };
            return Err(End::error(at, reason));
        }
        if http.is_none() && conn.is_established() {
            if conn.application_proto() != ALPN {
                return Err(End::error(run.now(), "alpn_not_h3"));
            }
            http = Some(
                h3::Connection::with_transport(
                    conn,
                    &h3::Config::new()
                        .map_err(|e| End::adapter(run.now(), format!("H3 config: {e:?}")))?,
                )
                .map_err(|e| End::error(run.now(), format!("H3 setup: {e:?}")))?,
            );
            let at = run.now();
            run.check_stop(at)?;
            run.connected(at, io.local, io.peer)?;
        }
        if let Some(http) = http.as_mut() {
            run.handle_http(http, conn, authority)?;
            run.dispatch(http, conn, authority)?;
        }
        run.progress(run.now(), false)?;
        let more_to_send = io.send(run, conn)?;
        if !(more_to_receive || more_to_send) {
            io.wait(run, conn)?;
        }
    }
}
