//! Bounded, response-sender-side diagnostics for v2 (not a packet trace).
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const INTERVAL: Duration = Duration::from_millis(100);

pub struct Counters {
    out: BufWriter<File>,
    next: Instant,
}

impl Counters {
    pub fn open() -> io::Result<Option<Self>> {
        let Some(dir) = std::env::var_os("TRP_QUIC_COUNTERS_DIR").filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let dir = Path::new(&dir);
        fs::create_dir_all(dir)?;
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("quiche-server.jsonl"))?;
        Ok(Some(Self {
            out: BufWriter::new(file),
            next: Instant::now(),
        }))
    }

    pub fn timeout(&self) -> Duration {
        self.next.saturating_duration_since(Instant::now())
    }

    pub fn sample<'a>(
        &mut self, connections: impl Iterator<Item = &'a quiche::Connection>,
    ) -> io::Result<()> {
        let now = Instant::now();
        if now < self.next {
            return Ok(());
        }
        self.next = now + INTERVAL;
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let ns = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
        for conn in connections.filter(|c| c.is_established() && !c.is_closed()) {
            let stats = conn.stats();
            // trace_id() at this pin is the original source CID encoded as hex.
            write!(
                self.out,
                concat!(
                    "{{\"monotonic_ns\":{},\"connection_id\":\"{}\",\"sent\":{},\"sent_bytes\":{},",
                    "\"lost\":{},\"lost_bytes\":{},\"retrans\":{},\"stream_retrans_bytes\":{},\"spurious_lost\":{}",
                ),
                ns, conn.trace_id(), stats.sent, stats.sent_bytes, stats.lost, stats.lost_bytes,
                stats.retrans, stats.stream_retrans_bytes, stats.spurious_lost,
            )?;
            if let Some(path) = conn.path_stats().find(|p| p.active) {
                write!(self.out, ",\"total_pto_count\":{},\"cwnd\":{},\"rtt\":{}",
                    path.total_pto_count, path.cwnd, path.rtt.as_nanos())?;
            }
            writeln!(self.out, "}}")?;
        }
        self.out.flush()
    }
}
