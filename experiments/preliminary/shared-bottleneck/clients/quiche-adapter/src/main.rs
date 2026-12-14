//! One persistent QUIC connection per worker.
mod events;
mod mech_qlog;
mod plan;
mod transport;

use events::Log;
use plan::{monotonic_ns, Args, Object, Page, PageObject, Plan, Session, Wave, Workload};
use quiche::h3::{self, NameValue};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::process::ExitCode;

const ALPN: &[u8] = b"h3";
const HTTP_VERSION: &str = "HTTP/3";
const BODY_CHUNK: usize = 16_384;

type AppResult<T> = Result<T, Box<dyn Error>>;
type DriveResult<T> = Result<T, End>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Active,
    Ok,
    Error,
    Timeout,
    Censored,
    NotStarted,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Ok => "ok",
            Self::Error => "error",
            Self::Timeout => "timeout",
            Self::Censored => "censored",
            Self::NotStarted => "not_started",
        }
    }
}

#[derive(Debug)]
struct End {
    at: u64,
    status: Status,
    reason: Option<String>,
    code: u8,
}

impl End {
    fn new(at: u64, status: Status, reason: Option<String>) -> Self {
        let code = u8::from(matches!(status, Status::Timeout | Status::Error));
        Self {
            at,
            status,
            reason,
            code,
        }
    }

    fn error(at: u64, reason: impl Into<String>) -> Self {
        Self::new(at, Status::Error, Some(reason.into()))
    }

    fn adapter(at: u64, reason: impl Into<String>) -> Self {
        Self {
            code: 2,
            ..Self::error(at, reason)
        }
    }
}

struct Request {
    index: usize,
    scheduled: Option<u64>,
    eligible: Option<u64>,
    think: Option<u64>,
    actual: Option<u64>,
    stream: Option<u64>,
    credit: Option<u64>,
    http_status: Option<u16>,
    // Non-identity is a validation failure; preserve the observed bytes, not
    // an inferred decoded size. `None` means no final header block yet.
    identity_encoding: Option<bool>,
    first: Option<u64>,
    last: Option<u64>,
    total: u64,
    reported: u64,
    last_report: Option<u64>,
    hash: Sha256,
}

impl Request {
    fn new(
        index: usize,
        scheduled: Option<u64>,
        eligible: Option<u64>,
        think: Option<u64>,
    ) -> Self {
        Self {
            index,
            scheduled,
            eligible,
            think,
            actual: None,
            stream: None,
            credit: None,
            http_status: None,
            identity_encoding: None,
            first: None,
            last: None,
            total: 0,
            reported: 0,
            last_report: None,
            hash: Sha256::new(),
        }
    }

    fn id(&self) -> String {
        format!("r{}", self.index)
    }

    fn needs_report_at(&self, interval: u64) -> Option<u64> {
        (self.total != self.reported).then(|| self.last_report.map_or(0, |last| last + interval))
    }

    fn headers(&mut self, list: &[h3::Header]) -> Result<(), &'static str> {
        let mut statuses = list.iter().filter(|h| h.name() == b":status");
        let Some(status) = statuses.next() else {
            // Trailers may follow, but cannot supply content metadata.
            return if self.http_status.is_some()
                && !list.iter().any(|h| h.name() == b"content-encoding")
            {
                Ok(())
            } else {
                Err("missing_http_status_or_bad_trailers")
            };
        };
        let bytes = status.value();
        if statuses.next().is_some()
            || self.http_status.is_some()
            || bytes.len() != 3
            || !bytes.iter().all(u8::is_ascii_digit)
            || !(b'1'..=b'5').contains(&bytes[0])
        {
            return Err("invalid_http_status");
        }
        let status = u16::from(bytes[0] - b'0') * 100
            + u16::from(bytes[1] - b'0') * 10
            + u16::from(bytes[2] - b'0');
        if status >= 200 {
            self.http_status = Some(status);
            self.identity_encoding = Some(
                list.iter()
                    .filter(|h| h.name() == b"content-encoding")
                    .all(|h| h.value().trim_ascii().eq_ignore_ascii_case(b"identity")),
            );
        }
        Ok(())
    }

    fn validate(&self, object: &Object, digest: &str) -> Option<String> {
        if self.http_status != Some(200) {
            Some("response_http_status".into())
        } else if self.identity_encoding != Some(true) {
            Some("response_content_encoding".into())
        } else if self.total != object.bytes {
            Some("response_size_mismatch".into())
        } else if digest != object.sha256 {
            Some("response_sha256_mismatch".into())
        } else {
            None
        }
    }
}

struct ObjectLink<'a> {
    page: &'a Page,
    wave: &'a Wave,
    object: &'a PageObject,
}

#[derive(Default)]
struct PageRun {
    index: usize,
    next_wave: usize,
    barrier_left: usize,
    completed: usize,
    barrier_failed: bool,
    had_timeout: bool,
    readiness: Option<u64>,
    start: Option<u64>,
    previous_end: u64,
    late: bool,
}

struct Run<'a> {
    plan: &'a Plan,
    session: &'a Session,
    log: Log<'a>,
    connection_id: String,
    connect_at: u64,
    established: Option<u64>,
    index: usize,
    eligible: Option<u64>,
    active: BTreeMap<u64, Request>,
    cancelled: std::collections::BTreeSet<u64>,
    page_run: PageRun,
    object_links: Vec<ObjectLink<'a>>,
    total: u64,
    expected: u64,
    first: Option<u64>,
    last: Option<u64>,
    ready: bool,
}

impl<'a> Run<'a> {
    fn new(plan: &'a Plan, session: &'a Session, log: Log<'a>, connection_id: String) -> Self {
        Self {
            plan,
            session,
            log,
            connection_id,
            connect_at: 0,
            established: None,
            index: 0,
            eligible: None,
            active: BTreeMap::new(),
            cancelled: Default::default(),
            page_run: PageRun::default(),
            object_links: plan.pages.iter().flatten().flat_map(|page| {
                page.waves.iter().flat_map(move |wave| {
                    wave.objects.iter().map(move |object| ObjectLink {page, wave, object})
                })
            }).collect(),
            total: 0,
            first: None,
            last: None,
            ready: false,
            expected: session
                .requests
                .iter()
                .map(|id| plan.objects[id].bytes)
                .sum(),
        }
    }

    fn now(&self) -> u64 {
        monotonic_ns() - self.plan.monotonic_origin_ns
    }

    fn bulk(&self) -> bool {
        self.plan.workload == Workload::Bulk
    }

    fn flow_id(&self) -> Option<&'static str> {
        self.bulk().then_some("f0")
    }

    fn request(&self, index: usize, eligible: Option<u64>) -> Request {
        let nominal = (index == 0).then(|| self.plan.start_offset_ns + self.session.phase_ns);
        if self.plan.pages.is_some() {
            Request::new(index, nominal, None, None)
        } else {
            let think = index.checked_sub(1).map(|i| self.session.think_times_ns[i]);
            Request::new(index, nominal, eligible, think)
        }
    }

    fn page(&self) -> &'a Page {
        &self.plan.pages.as_ref().unwrap()[self.page_run.index]
    }

    fn page_slot(&self) -> u64 {
        self.page_run.readiness.map_or(self.plan.start_offset_ns, |t| t + self.page().start_offset_ns)
    }

    fn page_start(&mut self, at: u64) -> DriveResult<()> {
        let slot = self.page_slot();
        self.page_run.start = Some(at);
        self.page_run.late = self.page_run.previous_end > slot;
        self.page_run.completed = 0;
        let page = self.page();
        self.log.emit("page_start", at, json!({
            "session_id": self.session.session_id, "page_id": page.page_id,
            "scheduled_start_offset_ns": slot, "actual_start_offset_ns": at, "late": self.page_run.late,
        }), json!({})).map_err(|e| self.log_error(e))
    }

    fn page_end(&mut self, at: u64, status: &str) -> DriveResult<()> {
        let page = self.page();
        self.log.emit("page_end", at, json!({
            "session_id": self.session.session_id, "page_id": page.page_id,
            "actual_start_offset_ns": self.page_run.start.take().unwrap(), "end_offset_ns": at,
            "late": self.page_run.late, "status": status,
            "completed_objects": self.page_run.completed, "total_objects": page.object_count(),
        }), json!({})).map_err(|e| self.log_error(e))
    }

    fn page_object_finished(&mut self, index: usize, at: u64, ok: bool) -> DriveResult<()> {
        let link = &self.object_links[index];
        let barrier = link.wave.wave == "W1" && link.object.is_barrier();
        if ok {
            self.page_run.completed += 1;
        } else {
            self.page_run.had_timeout = true;
            self.page_run.barrier_failed |= link.wave.wave == "W0" || barrier;
        }
        if !self.page_run.barrier_failed {
            if self.page_run.next_wave == 1 {
                self.eligible = Some(at);
            } else if self.page_run.next_wave == 2 && barrier {
                self.page_run.barrier_left -= 1;
                if self.page_run.barrier_left == 0 {
                    self.eligible = Some(at);
                }
            }
        }
        if !self.active.is_empty() || !(self.page_run.barrier_failed || self.page_run.next_wave == 3) {
            return Ok(());
        }
        let page = self.page();
        let ok = self.page_run.completed == page.object_count();
        let blocked = End::new(at, Status::NotStarted, Some("pageload_prerequisite_failed".into()));
        while self.object_links.get(self.index).is_some_and(|link| link.page.page_id == page.page_id) {
            let r = self.request(self.index, None);
            self.request_event(&r, at, Some(&blocked), None)?;
            self.index += 1;
        }
        self.page_end(at, if ok { "ok" } else { "error" })?;
        let pages = self.plan.pages.as_ref().unwrap();
        if self.page_run.readiness.is_none() {
            if !ok {
                return Err(End::error(at, "pageload_readiness_failed"));
            }
            self.page_run.readiness = Some(at);
            let next = pages.get(1).map(|p| at + p.start_offset_ns);
            self.session_event(at, None, json!({"next_eligible_start_offset_ns": next}))?;
        }
        self.page_run.previous_end = at;
        self.page_run.index += 1;
        if self.page_run.index == pages.len() {
            return Err(if self.page_run.had_timeout { End::error(at, "pageload_object_error") }
                       else { End::new(at, Status::Ok, None) });
        }
        self.page_run.next_wave = 0;
        self.page_run.barrier_failed = false;
        self.page_run.barrier_left = self.page().barrier_count();
        self.eligible = Some(at.max(self.page_slot()));
        Ok(())
    }

    fn page_extensions(extensions: &mut Value, link: &ObjectLink<'_>) {
        extensions["page_id"] = json!(link.page.page_id);
        extensions["wave"] = json!(link.wave.wave);
        extensions["object_id"] = json!(link.object.object_id);
    }

    fn log_error(&self, error: std::io::Error) -> End {
        End::adapter(self.now(), format!("writing event stream: {error}"))
    }

    fn session_event(&mut self, at: u64, end: Option<&End>, extensions: Value) -> DriveResult<()> {
        let status = end.map_or(Status::Active, |e| e.status);
        let scheduled = self.plan.start_offset_ns + self.session.phase_ns;
        self.log
            .emit(
                "session",
                at,
                json!({
                    "session_id": self.session.session_id,
                    "connection_id": self.connection_id,
                    "http_version": self.established.map(|_| HTTP_VERSION),
                    "scheduled_start_offset_ns": scheduled,
                    "eligible_start_offset_ns": null,
                    "actual_start_offset_ns": self.connect_at,
                    "connection_ready_offset_ns": self.established,
                    "first_byte_offset_ns": self.first,
                    "last_byte_offset_ns": self.last,
                    "end_offset_ns": end.map(|e| e.at),
                    "app_delivered_bytes": self.total,
                    "expected_bytes": self.expected,
                    "status": status.name(),
                    "error": end.and_then(|e| e.reason.as_ref()),
                    "timeout_ns": self.plan.connect_timeout_ns,
                }),
                extensions,
            )
            .map_err(|e| self.log_error(e))
    }

    fn request_event(
        &mut self,
        r: &Request,
        at: u64,
        end: Option<&End>,
        digest: Option<&str>,
    ) -> DriveResult<()> {
        let expected = self.plan.objects[&self.session.requests[r.index]].bytes;
        let mut data = json!({
            "session_id": self.session.session_id,
            "connection_id": self.connection_id,
            "http_version": self.established.map(|_| HTTP_VERSION),
            "scheduled_start_offset_ns": r.scheduled,
            "eligible_start_offset_ns": r.eligible,
            "actual_start_offset_ns": r.actual,
            "connection_ready_offset_ns": self.established,
            "first_byte_offset_ns": r.first,
            "last_byte_offset_ns": r.last,
            // Work never attempted has no end instant; its eligibility, if
            // known, can even lie beyond the observation horizon.
            "end_offset_ns": end.filter(|e| e.status != Status::NotStarted).map(|e| e.at),
            "app_delivered_bytes": r.actual.map(|_| r.total),
            "expected_bytes": expected,
            "status": end.map_or(Status::Active, |e| e.status).name(),
            "error": end.and_then(|e| e.reason.as_ref()),
            "timeout_ns": self.plan.object_timeout(),
            "flow_id": self.flow_id(),
        });
        if self.bulk() {
            self.log
                .emit("flow", at, data.clone(), json!({}))
                .map_err(|e| self.log_error(e))?;
        }
        data["request_id"] = json!(r.id());
        data["request_index"] = json!(r.index);
        data["think_time_ns"] = json!(r.think);
        data["http_status"] = json!(r.http_status);
        let mut extensions = json!({"stream_id": r.stream, "peer_bidi_credit": r.credit});
        if let Some(link) = self.object_links.get(r.index) {
            Self::page_extensions(&mut extensions, link);
            extensions["stream_credit_left"] = json!(r.credit);
            if end.is_some() {
                extensions["sha256_ok"] = json!(digest == Some(link.object.sha256.as_str()));
            }
        }
        if end.is_some() {
            extensions["body_sha256"] = json!(digest);
        }
        self.log
            .emit("request", at, data, extensions)
            .map_err(|e| self.log_error(e))
    }

    fn report(log: &mut Log<'_>, plan: &Plan, session: &Session, links: &[ObjectLink<'_>], r: &mut Request, now: u64, force: bool) -> DriveResult<()> {
        let flow_id = (plan.workload == Workload::Bulk).then_some("f0");
        if r.needs_report_at(plan.progress_interval_ns)
            .is_some_and(|at| force || now >= at)
        {
            let mut extensions = json!({});
            if let Some(link) = links.get(r.index) {
                Self::page_extensions(&mut extensions, link);
                extensions["stream_id"] = json!(r.stream);
                extensions["cwnd_packets"] = Value::Null;
            }
            log.emit("progress", r.last.expect("pending bytes have a timestamp"), json!({
                "session_id": session.session_id, "flow_id": flow_id,
                "request_id": r.id(), "basis": "application_delivered", "cumulative_bytes": r.total,
            }), extensions).map_err(|e| End::adapter(now, format!("writing event stream: {e}")))?;
            r.reported = r.total;
            r.last_report = Some(now);
        }
        Ok(())
    }

    fn progress(&mut self, now: u64, force: bool) -> DriveResult<()> {
        for r in self.active.values_mut() {
            Self::report(&mut self.log, self.plan, self.session, &self.object_links, r, now, force)?;
        }
        Ok(())
    }

    fn connected(&mut self, at: u64, local: SocketAddr, peer: SocketAddr) -> DriveResult<()> {
        self.established = Some(at);
        self.eligible = Some(at.max(self.plan.start_offset_ns + self.session.phase_ns));
        if self.plan.pages.is_some() {
            self.page_run.barrier_left = self.page().barrier_count();
        }
        self.session_event(
            at,
            None,
            json!({
                "alpn": "h3", "local_addr": local.to_string(), "peer_addr": peer.to_string(),
                "cc_algorithm": "cubic", "client_pacing": "userspace_sendinfo_at",
            }),
        )
    }

    fn dispatch(
        &mut self,
        http: &mut h3::Connection,
        conn: &mut quiche::Connection,
        authority: &str,
    ) -> DriveResult<()> {
        let now = self.now();
        self.check_time(conn, now)?;
        if self.eligible.is_none_or(|at| at > now) {
            return Ok(());
        }
        if self.plan.pages.is_some() {
            let when = self.eligible;
            let slot = self.page_slot();
            let count = self.page().waves[self.page_run.next_wave].objects.len();
            self.page_run.next_wave += 1;
            for _ in 0..count {
                let request = Request::new(self.index, Some(slot), when, None);
                self.admit(http, conn, authority, request)?;
            }
            return Ok(());
        }
        debug_assert!(self.active.is_empty());
        let request = self.request(self.index, self.eligible);
        self.admit(http, conn, authority, request)
    }

    fn admit(
        &mut self,
        http: &mut h3::Connection,
        conn: &mut quiche::Connection,
        authority: &str,
        mut request: Request,
    ) -> DriveResult<()> {
        let object = &self.plan.objects[&self.session.requests[request.index]];
        let headers = [
            h3::Header::new(b":method", b"GET"),
            h3::Header::new(b":scheme", b"https"),
            h3::Header::new(b":authority", authority.as_bytes()),
            h3::Header::new(b":path", object.path.as_bytes()),
            h3::Header::new(b"accept-encoding", b"identity"),
        ];
        let at = self.now();
        self.check_stop(at)?;
        let credit = conn.peer_streams_left_bidi();
        request.credit = Some(credit);
        let result = if credit == 0 {
            Err(End::adapter(at, "h3_peer_bidi_credit_exhausted"))
        } else {
            http.send_request(conn, &headers, true)
                .map_err(|e| match e {
                    h3::Error::StreamBlocked
                    | h3::Error::TransportError(quiche::Error::StreamLimit) => {
                        End::adapter(at, format!("h3_admission_blocked: {e:?}"))
                    }
                    _ => End::error(at, format!("h3_request_dispatch: {e:?}")),
                })
        };
        self.eligible = None;
        self.index += 1;
        match result {
            Ok(stream) => {
                // Stamp the entry to the nonblocking send_request call only if
                // it succeeds. This measures application handoff, not UDP TX.
                request.actual = Some(at);
                request.stream = Some(stream);
                if self.plan.pages.is_some() && self.page_run.start.is_none() {
                    self.page_start(at)?;
                }
                let logged = self.request_event(&request, at, None, None);
                self.active.insert(stream, request);
                logged
            }
            Err(end) => {
                self.request_event(&request, at, Some(&end), None)?;
                Err(end)
            }
        }
    }

    fn body(&mut self, stream: u64, at: u64, bytes: &[u8]) -> DriveResult<()> {
        let r = self.active.get_mut(&stream).expect("body belongs to active request");
        if r.http_status.is_none() {
            return Err(End::error(at, "body_before_final_http_status"));
        }
        r.first.get_or_insert(at);
        r.last = Some(at);
        r.total += bytes.len() as u64;
        r.hash.update(bytes);
        let ready_body = r.http_status == Some(200) && r.identity_encoding == Some(true);
        self.first.get_or_insert(at);
        self.last = Some(at);
        self.total += bytes.len() as u64;
        Self::report(&mut self.log, self.plan, self.session, &self.object_links, r, at, false)?;
        if self.bulk() && !self.ready && ready_body {
            self.ready = true;
            self.session_event(at, None, json!({}))?;
        }
        Ok(())
    }

    fn complete(&mut self, stream: u64, at: u64) -> DriveResult<()> {
        let mut r = self.active.remove(&stream).expect("Finished belongs to active request");
        Self::report(&mut self.log, self.plan, self.session, &self.object_links, &mut r, at, true)?;
        let digest = format!("{:x}", r.hash.clone().finalize());
        let object = &self.plan.objects[&self.session.requests[r.index]];
        let failure = r.validate(object, &digest);
        let end = match failure {
            Some(reason) => End::error(at, reason),
            None => End::new(at, Status::Ok, None),
        };
        self.request_event(&r, at, Some(&end), Some(&digest))?;
        if end.status != Status::Ok {
            return Err(end);
        }
        if self.plan.pages.is_some() {
            return self.page_object_finished(r.index, at, true);
        }
        if self.index == self.session.requests.len() {
            return Err(end);
        }
        self.eligible = Some(at + self.session.think_times_ns[self.index - 1]);
        if !self.bulk() && !self.ready {
            self.ready = true;
            self.session_event(at, None, json!({}))?;
        }
        Ok(())
    }

    fn handle_http(
        &mut self,
        http: &mut h3::Connection,
        conn: &mut quiche::Connection,
        authority: &str,
    ) -> DriveResult<()> {
        let mut body = [0; BODY_CHUNK];
        loop {
            self.check_time(conn, self.now())?;
            let event = http.poll(conn);
            let at = self.now();
            self.check_time(conn, at)?;
            match event {
                Ok((_, h3::Event::GoAway)) => {
                    return Err(End::error(at, "h3_peer_goaway_no_reconnect"))
                }
                Ok((stream, _)) if self.cancelled.contains(&stream) => continue,
                Ok((stream, event)) => {
                    let r = self
                        .active
                        .get_mut(&stream)
                        .ok_or_else(|| End::error(at, format!("unexpected_h3_stream: {stream}")))?;
                    match event {
                        h3::Event::Headers { list, .. } => {
                            r.headers(&list).map_err(|reason| End::error(at, reason))?
                        }
                        h3::Event::Data => loop {
                            self.check_time(conn, self.now())?;
                            if self.cancelled.contains(&stream) { break; }
                            let result = http.recv_body(conn, stream, &mut body);
                            let now = self.now();
                            self.check_time(conn, now)?;
                            if self.cancelled.contains(&stream) { break; }
                            match result {
                                Ok(0) | Err(h3::Error::Done) => break,
                                Ok(n) => self.body(stream, now, &body[..n])?,
                                Err(e) => {
                                    return Err(End::error(now, format!("h3_response_body: {e:?}")))
                                }
                            }
                        },
                        h3::Event::Finished => {
                            self.complete(stream, at)?;
                            if self.plan.pages.is_some() && self.eligible.is_some_and(|due| due <= at) {
                                self.dispatch(http, conn, authority)?;
                            }
                        }
                        h3::Event::Reset(code) => {
                            return Err(End::error(at, format!("h3_request_reset: {code}")))
                        }
                        other => {
                            return Err(End::error(at, format!("unexpected_h3_event: {other:?}")))
                        }
                    }
                }
                Err(h3::Error::Done) => return Ok(()),
                Err(e) => return Err(End::error(at, format!("h3_poll: {e:?}"))),
            }
        }
    }

    fn horizon(&self) -> u64 {
        self.page_run.readiness.map_or(self.plan.observation_end_offset_ns, |ready| {
            self.plan.observation_end_offset_ns.min(ready + self.plan.readiness_end_offset_ns.unwrap())
        })
    }

    fn deadline(&self) -> (u64, Option<&'static str>) {
        let stop = self.horizon();
        let deadline = if self.established.is_none() {
            Some((
                self.connect_at + self.plan.connect_timeout_ns,
                "connection_setup_deadline",
            ))
        } else {
            self.active
                .values()
                .filter_map(|r| r.actual)
                .min()
                .map(|actual| (actual + self.plan.object_timeout(), "request_deadline"))
        };
        match deadline {
            Some((at, why)) if at <= stop => (at, Some(why)),
            _ => (stop, None),
        }
    }

    fn check_stop(&self, now: u64) -> DriveResult<()> {
        let (mut at, mut reason) = self.deadline();
        if self.plan.pages.is_some() && reason == Some("request_deadline") {
            (at, reason) = (self.horizon(), None);
        }
        if now < at {
            Ok(())
        } else if let Some(why) = reason {
            Err(End::new(at, Status::Timeout, Some(why.into())))
        } else {
            Err(End::new(
                at,
                Status::Censored,
                Some("observation_horizon".into()),
            ))
        }
    }

    fn check_time(&mut self, conn: &mut quiche::Connection, now: u64) -> DriveResult<()> {
        while self.plan.pages.is_some() {
            let (at, reason) = self.deadline();
            if now < at || reason != Some("request_deadline") { break; }
            let stream = *self.active.keys().next().unwrap(); // dispatch order = stream ID order
            let mut r = self.active.remove(&stream).unwrap();
            self.cancelled.insert(stream);
            Self::report(&mut self.log, self.plan, self.session, &self.object_links, &mut r, at, true)?;
            let end = End::new(at, Status::Timeout, Some("request_deadline".into()));
            let digest = format!("{:x}", r.hash.clone().finalize());
            self.request_event(&r, at, Some(&end), Some(&digest))?;
            // The request write side already sent FIN; stop only this response stream.
            match conn.stream_shutdown(stream, quiche::Shutdown::Read, 0x10c) {
                Ok(()) | Err(quiche::Error::Done) => (),
                Err(e) => return Err(End::error(at, format!("h3_cancel_failed: {e:?}"))),
            }
            self.page_object_finished(r.index, at, false)?;
        }
        self.check_stop(now)
    }

    fn next_app_wakeup(&self) -> u64 {
        let mut at = self.deadline().0;
        if let Some(eligible) = self.eligible {
            at = at.min(eligible);
        }
        for progress in self.active.values().filter_map(|r| r.needs_report_at(self.plan.progress_interval_ns)) {
            at = at.min(progress);
        }
        at
    }

    fn finish(&mut self, end: &End) -> DriveResult<()> {
        for (_, mut r) in std::mem::take(&mut self.active) {
            Self::report(&mut self.log, self.plan, self.session, &self.object_links, &mut r, end.at, true)?;
            let digest = format!("{:x}", r.hash.clone().finalize());
            self.request_event(&r, end.at, Some(end), Some(&digest))?;
        }
        if self.page_run.start.is_some() {
            self.page_end(end.at, if end.status == Status::Censored { "censored" } else { "error" })?;
        }
        let unissued = End::new(end.at, Status::NotStarted, end.reason.clone());
        for index in self.index..self.session.requests.len() {
            let r = self.request(
                index,
                (index == self.index).then_some(self.eligible).flatten(),
            );
            self.request_event(&r, end.at, Some(&unissued), None)?;
        }
        self.session_event(end.at, Some(end), json!({}))
    }
}

fn execute(argv: &[String]) -> AppResult<u8> {
    let args = Args::parse(argv).map_err(|e| format!("{e}\n{}", plan::USAGE))?;
    let plan: Plan = serde_json::from_reader(File::open(&args.plan)?)?;
    let session = plan.validate(&args.session_id, monotonic_ns())?;
    let config = transport::configuration(&args)?;
    let mut raw_cid = [0; quiche::MAX_CONN_ID_LEN];
    File::open("/dev/urandom")?.read_exact(&mut raw_cid)?;
    let cid = quiche::ConnectionId::from_ref(&raw_cid);
    let log = Log::new(&plan, &args.events)?;
    let mut run = Run::new(&plan, session, log, format!("{cid:?}"));
    run.connect_at = run.now();
    if run.connect_at >= plan.observation_end_offset_ns {
        return Err("observation already ended during adapter startup".into());
    }
    let drive = run
        .session_event(run.connect_at, None, json!({}))
        .and_then(|()| transport::drive(&mut run, &args, &cid, config));
    let end = drive.expect_err("event loop always stops with a terminal disposition");
    run.finish(&end).map_err(|e| e.reason.unwrap_or_default())?;
    if let Some(reason) = end.reason {
        eprintln!("{}: {reason}", session.session_id);
    }
    Ok(end.code)
}

fn main() -> ExitCode {
    let argv: Vec<_> = std::env::args().skip(1).collect();
    if argv == ["--help"] {
        println!("{}", plan::USAGE);
        return ExitCode::SUCCESS;
    }
    match execute(&argv) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("trp-quiche-adapter: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_status_encoding_and_digest() {
        let mut request = Request::new(0, Some(10), Some(10), None);
        let object = Object {
            path: "/x".into(),
            bytes: 1,
            sha256: "a".repeat(64),
        };
        assert_eq!(
            request.validate(&object, &object.sha256).as_deref(),
            Some("response_http_status")
        );
        request
            .headers(&[h3::Header::new(b":status", b"103")])
            .unwrap();
        assert!(request.http_status.is_none());
        request
            .headers(&[
                h3::Header::new(b":status", b"200"),
                h3::Header::new(b"content-encoding", b"IDENTITY"),
            ])
            .unwrap();
        assert_eq!(
            request.validate(&object, &object.sha256).as_deref(),
            Some("response_size_mismatch")
        );
        request.total = 1;
        assert_eq!(
            request.validate(&object, "bad").as_deref(),
            Some("response_sha256_mismatch")
        );
        assert!(request.validate(&object, &object.sha256).is_none());
        assert!(request
            .headers(&[h3::Header::new(b":status", b"200")])
            .is_err());
        let mut encoded = Request::new(0, None, None, None);
        encoded
            .headers(&[
                h3::Header::new(b":status", b"200"),
                h3::Header::new(b"content-encoding", b"gzip"),
            ])
            .unwrap();
        assert_eq!(
            encoded.validate(&object, &object.sha256).as_deref(),
            Some("response_content_encoding")
        );
    }

    #[test]
    fn progress_requires_new_bytes_and_bounds_wait() {
        let mut request = Request::new(0, None, None, None);
        assert_eq!(request.needs_report_at(25), None);
        request.total = 100;
        assert_eq!(request.needs_report_at(25), Some(0));
        request.reported = 100;
        request.last_report = Some(10);
        assert_eq!(request.needs_report_at(25), None);
        request.total += 10;
        assert_eq!(request.needs_report_at(25), Some(35));
    }
}
