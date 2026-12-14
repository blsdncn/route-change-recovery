use crate::plan::{Identity, Plan};
use serde::Serialize;
use serde_json::Value;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

pub struct Log<'a> {
    identity: &'a Identity,
    out: Box<dyn Write>,
    seq: u64,
    line: Vec<u8>,
}

#[derive(Serialize)]
struct Event<'a> {
    #[serde(flatten)]
    identity: &'a Identity,
    record_type: &'static str,
    seq: u64,
    kind: &'static str,
    event_offset_ns: u64,
    data: Value,
    extensions: Value,
}

impl<'a> Log<'a> {
    pub fn new(plan: &'a Plan, path: &Path) -> io::Result<Self> {
        let out: Box<dyn Write> = if path == Path::new("-") {
            Box::new(io::stdout().lock())
        } else {
            Box::new(OpenOptions::new().write(true).create_new(true).open(path)?)
        };
        Ok(Self {
            identity: &plan.identity,
            out,
            seq: 0,
            line: Vec::with_capacity(1024),
        })
    }

    pub fn emit(
        &mut self,
        kind: &'static str,
        at: u64,
        data: Value,
        extensions: Value,
    ) -> io::Result<()> {
        self.line.clear();
        serde_json::to_writer(
            &mut self.line,
            &Event {
                identity: self.identity,
                record_type: "event",
                seq: self.seq,
                kind,
                event_offset_ns: at,
                data,
                extensions,
            },
        )?;
        self.line.push(b'\n');
        self.out.write_all(&self.line)?;
        self.out.flush()?;
        self.seq += 1;
        Ok(())
    }
}
