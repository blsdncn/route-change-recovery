//! Bounded JSON-SEQ sink shared by the worker and the pinned stock server.
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub struct RecoveryLog {
    file: File,
    row: Vec<u8>,
    remaining: usize,
    header: bool,
    overlong: bool,
}

impl RecoveryLog {
    pub fn open(dir: &Path, role: &str, port: u16) -> io::Result<Self> {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // set_qlog takes its Instant immediately after this open (same kernel clock).
        let ns = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
        let file = OpenOptions::new().write(true).create_new(true)
            .open(dir.join(format!("{role}-{port}-{ns}.qlog")))?;
        Ok(Self { file, row: Vec::new(), remaining: 1_000_000, header: true, overlong: false })
    }
}

impl Write for RecoveryLog {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        for part in buf.split_inclusive(|&b| b == b'\n') {
            if self.remaining == 0 { break; }
            if self.row.len() + part.len() <= 16_384 && !self.overlong {
                self.row.extend_from_slice(part);
            } else {
                self.overlong = true;
            }
            if part.last() != Some(&b'\n') { continue; }
            let keep = |name: &[u8]| self.row.windows(name.len()).any(|x| x == name);
            if self.overlong || (self.header || keep(b"\"quic:recovery_metrics_updated\"") ||
                keep(b"\"quic:packet_lost\"")) && self.row.len() + 64 > self.remaining {
                self.file.write_all(b"\x1e{\"trp_truncated\":true}\n")?;
                self.remaining = 0;
            } else if self.header || keep(b"\"quic:recovery_metrics_updated\"") || keep(b"\"quic:packet_lost\"") {
                self.file.write_all(&self.row)?;
                self.remaining -= self.row.len();
            }
            self.header = false;
            self.row.clear();
            self.overlong = false;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> { self.file.flush() }
}
