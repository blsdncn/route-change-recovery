use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

pub const MAX_NS: u64 = i64::MAX as u64;
pub const USAGE: &str = "usage: trp-quiche-adapter --plan FILE --session-id ID --peer IP:PORT \
                         --server-name DNS_NAME --tls-ca PEM --events PATH|- [--bind-address IP]";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub schema_version: u64,
    pub campaign_id: String,
    pub config_sha256: String,
    pub run_id: String,
    pub attempt_id: String,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Workload {
    Bulk,
    Sparse,
    Pageload,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Object {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageObject {
    pub object_id: String,
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Barrier {
    after_wave: String,
    types: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Wave {
    pub wave: String,
    barrier: Option<Barrier>,
    pub objects: Vec<PageObject>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub page_id: String,
    pub start_offset_ns: u64,
    pub waves: Vec<Wave>,
}

impl Page {
    pub fn barrier_count(&self) -> usize {
        self.waves[1].objects.iter().filter(|o| o.is_barrier()).count()
    }

    pub fn object_count(&self) -> usize {
        self.waves.iter().map(|w| w.objects.len()).sum()
    }
}

impl PageObject {
    pub fn is_barrier(&self) -> bool {
        matches!(self.kind.as_str(), "css" | "js")
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    pub session_id: String,
    pub phase_ns: u64,
    pub requests: Vec<String>,
    pub think_times_ns: Vec<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub identity: Identity,
    pub workload: Workload,
    pub session_count: usize,
    pub monotonic_origin_ns: u64,
    pub start_offset_ns: u64,
    pub observation_end_offset_ns: u64,
    pub connect_timeout_ns: u64,
    pub request_timeout_ns: u64,
    pub progress_interval_ns: u64,
    pub seed: u64,
    pub draw_algorithm: String,
    pub phase_distribution: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub think_distribution: Option<String>,
    #[serde(deserialize_with = "unique_objects")]
    pub objects: BTreeMap<String, Object>,
    pub sessions: Vec<Session>,
    #[serde(default, deserialize_with = "present")]
    pub pages: Option<Vec<Page>>,
    #[serde(default, deserialize_with = "present")]
    pub object_timeout_ns: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    pub readiness_end_offset_ns: Option<u64>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

// serde's ordinary map deserializer surreptitiously replaces duplicate keys.
fn unique_objects<'de, D>(deserializer: D) -> Result<BTreeMap<String, Object>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = BTreeMap<String, Object>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "an object catalog without duplicate IDs")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((key, object)) = map.next_entry()? {
                if out.insert(key, object).is_some() {
                    return Err(de::Error::custom("duplicate object ID"));
                }
            }
            Ok(out)
        }
    }
    deserializer.deserialize_map(Unique)
}

fn ident(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn text(value: &str) -> bool {
    !value.trim().is_empty() && !value.contains('\0')
}

impl Plan {
    pub fn validate(&self, session_id: &str, now: u64) -> Result<&Session, String> {
        let identity = &self.identity;
        if identity.schema_version != 1
            || !ident(&identity.campaign_id)
            || !ident(&identity.run_id)
            || !ident(&identity.attempt_id)
            || !digest(&identity.config_sha256)
        {
            return Err("invalid v1 plan identity".into());
        }
        if self.monotonic_origin_ns > now
            || self.start_offset_ns >= self.observation_end_offset_ns
            || self.observation_end_offset_ns <= now - self.monotonic_origin_ns
            || self.connect_timeout_ns == 0
            || self.request_timeout_ns == 0
            || !(1..=25_000_000).contains(&self.progress_interval_ns)
            || [
                self.connect_timeout_ns,
                self.request_timeout_ns,
                self.progress_interval_ns,
            ]
            .into_iter()
            .any(|d| {
                self.observation_end_offset_ns
                    .checked_add(d)
                    .and_then(|t| t.checked_add(self.monotonic_origin_ns))
                    .is_none_or(|t| t > MAX_NS)
            })
        {
            return Err("invalid plan origin, horizon or timeout/progress duration".into());
        }
        let bulk = self.workload == Workload::Bulk;
        if self.seed > MAX_NS
            || !text(&self.draw_algorithm)
            || !text(&self.phase_distribution)
            || !(if bulk {
                self.think_distribution.is_none()
            } else {
                self.think_distribution.as_deref().is_some_and(text)
            })
        {
            return Err("invalid plan draw metadata".into());
        }
        if self.objects.is_empty()
            || self.objects.iter().any(|(key, object)| {
                !ident(key)
                    || object.bytes == 0
                    || object.bytes > MAX_NS
                    || !digest(&object.sha256)
                    || !object.path.starts_with('/')
                    || !object
                        .path
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b"?#".contains(&b))
            })
        {
            return Err("invalid plan object catalog".into());
        }
        if self.session_count == 0 || self.session_count != self.sessions.len() {
            return Err("session_count must equal the nonempty session list length".into());
        }
        let mut ids = BTreeSet::new();
        for session in &self.sessions {
            if !ident(&session.session_id)
                || !ids.insert(&session.session_id)
                || self
                    .start_offset_ns
                    .checked_add(session.phase_ns)
                    .is_none_or(|first| first >= self.observation_end_offset_ns)
                || if bulk {
                    session.requests.len() != 1
                } else {
                    session.requests.len() < 2
                }
                || session.think_times_ns.len() + 1 != session.requests.len()
                || session.think_times_ns.iter().any(|&gap| {
                    self.observation_end_offset_ns
                        .checked_add(gap)
                        .and_then(|t| t.checked_add(self.monotonic_origin_ns))
                        .is_none_or(|t| t > MAX_NS)
                })
                || session
                    .requests
                    .iter()
                    .try_fold(0u64, |total, id| {
                        total
                            .checked_add(self.objects.get(id)?.bytes)
                            .filter(|&sum| sum <= MAX_NS)
                    })
                    .is_none()
            {
                return Err(format!(
                    "invalid or duplicate session {:?}",
                    session.session_id
                ));
            }
        }
        let session = self.sessions
            .iter()
            .find(|s| s.session_id == session_id)
            .ok_or_else(|| format!("session {session_id:?} not present in plan"))?;
        if self.workload == Workload::Pageload {
            self.validate_pages(session)?;
        } else if self.pages.is_some() || self.object_timeout_ns.is_some() || self.readiness_end_offset_ns.is_some() {
            return Err("page fields are only allowed on pageload plans".into());
        }
        Ok(session)
    }

    fn validate_pages(&self, session: &Session) -> Result<(), String> {
        let (Some(pages), Some(timeout), Some(stop)) = (&self.pages, self.object_timeout_ns, self.readiness_end_offset_ns) else {
            return Err("missing pageload fields".into());
        };
        let headroom = MAX_NS - self.monotonic_origin_ns - self.observation_end_offset_ns;
        if !(1..=headroom).contains(&stop) || !(1..=headroom).contains(&timeout) || self.progress_interval_ns > 2_000_000 {
            return Err("invalid page horizon, timeout or progress interval".into());
        }
        if self.session_count != 1 || session.session_id != "s0" || session.phase_ns != 0 || session.think_times_ns.iter().any(|&g| g != 0) {
            return Err("pageload needs one zero-phase, zero-gap s0".into());
        }
        if !(1..=7).contains(&pages.len()) {
            return Err("expected 1–7 pages".into());
        }
        let mut previous = None;
        let mut seen = BTreeSet::new();
        let mut ids = session.requests.iter();
        for (pi, page) in pages.iter().enumerate() {
            if page.page_id != format!("P{pi}") || page.start_offset_ns >= stop
                || previous.map_or(page.start_offset_ns != 0, |p| p >= page.start_offset_ns)
                || page.waves.len() != 3 {
                return Err("invalid page ID, start offset or wave count".into());
            }
            previous = Some(page.start_offset_ns);
            for (wi, wave) in page.waves.iter().enumerate() {
                let valid_barrier = if wi == 2 {
                    wave.barrier.as_ref().is_some_and(|b| b.after_wave == "W1" && b.types == ["css", "js"])
                } else {
                    wave.barrier.is_none()
                };
                if wave.wave != format!("W{wi}") || wave.objects.is_empty() || !valid_barrier
                    || (wi == 0 && (wave.objects.len() != 1 || wave.objects[0].kind != "html")) {
                    return Err("invalid page wave or dependency barrier".into());
                }
                for item in &wave.objects {
                    let oid = &item.object_id;
                    if ids.next() != Some(oid) || !seen.insert(oid)
                        || !matches!(item.kind.as_str(), "html" | "css" | "js" | "image" | "font" | "frame" | "other")
                        || self.objects.get(oid).is_none_or(|o| o.path != item.path || o.bytes != item.bytes || o.sha256 != item.sha256) {
                        return Err("page object mismatch or duplicate".into());
                    }
                }
            }
            if page.barrier_count() == 0 {
                return Err("empty W1 CSS/JS barrier".into());
            }
        }
        if ids.next().is_some() || seen.len() != self.objects.len() {
            return Err("page objects must match the session and catalog".into());
        }
        Ok(())
    }

    pub fn object_timeout(&self) -> u64 {
        self.object_timeout_ns.unwrap_or(self.request_timeout_ns)
    }
}

#[derive(Debug)]
pub struct Args {
    pub plan: PathBuf,
    pub session_id: String,
    pub peer: SocketAddr,
    pub bind: SocketAddr,
    pub server_name: String,
    pub ca: String,
    pub events: PathBuf,
}

fn dns_name(value: &str) -> bool {
    value.len() <= 253
        && value.parse::<IpAddr>().is_err()
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl Args {
    pub fn parse(argv: &[String]) -> Result<Self, String> {
        let mut options = BTreeMap::new();
        for pair in argv.chunks(2) {
            let [key, value] = pair else {
                return Err(format!("missing value for {}", pair[0]));
            };
            if !matches!(
                key.as_str(),
                "--plan"
                    | "--session-id"
                    | "--peer"
                    | "--server-name"
                    | "--tls-ca"
                    | "--events"
                    | "--bind-address"
            ) || options.insert(key.as_str(), value).is_some()
            {
                return Err(format!("unknown or duplicate option {key}"));
            }
        }
        let get = |key: &str| {
            options
                .get(key)
                .copied()
                .ok_or_else(|| format!("missing {key}"))
        };
        let peer: SocketAddr = get("--peer")?
            .parse()
            .map_err(|_| "peer must be a literal IP:port")?;
        if peer.port() == 0 || peer.ip().is_unspecified() || peer.ip().is_multicast() {
            return Err("peer must be a unicast endpoint with a nonzero port".into());
        }
        let bind = match options.get("--bind-address") {
            Some(ip) => ip
                .parse::<IpAddr>()
                .map_err(|_| "bind address must be a literal IP")?,
            None if peer.is_ipv4() => Ipv4Addr::UNSPECIFIED.into(),
            None => Ipv6Addr::UNSPECIFIED.into(),
        };
        if bind.is_ipv4() != peer.is_ipv4() {
            return Err("bind and peer address families do not match".into());
        }
        let server_name = get("--server-name")?;
        if !dns_name(server_name) {
            return Err("server-name must be a DNS certificate name".into());
        }
        Ok(Self {
            plan: get("--plan")?.into(),
            session_id: get("--session-id")?.clone(),
            peer,
            bind: SocketAddr::new(bind, 0),
            server_name: server_name.clone(),
            ca: get("--tls-ca")?.clone(),
            events: get("--events")?.into(),
        })
    }

    pub fn authority(&self) -> String {
        if self.peer.port() == 443 {
            self.server_name.clone()
        } else {
            format!("{}:{}", self.server_name, self.peer.port())
        }
    }
}

pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Linux guarantees support for CLOCK_MONOTONIC. This writes a valid timespec
    // through the pointer without retaining it or changing any clock settings.
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) },
        0
    );
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn example() -> serde_json::Value {
        json!({
            "identity": {"schema_version": 1, "campaign_id": "c", "config_sha256": "0".repeat(64), "run_id": "r", "attempt_id": "a"},
            "workload": "sparse", "session_count": 1, "monotonic_origin_ns": 10,
            "start_offset_ns": 25, "observation_end_offset_ns": 100, "connect_timeout_ns": 10,
            "request_timeout_ns": 10, "progress_interval_ns": 10, "seed": 42, "draw_algorithm": "v1",
            "phase_distribution": "fixed 2ns", "think_distribution": "fixed 0ns",
            "objects": {"x": {"path": "/x", "bytes": 1, "sha256": "a".repeat(64)}},
            "sessions": [{"session_id": "s0", "phase_ns": 2, "requests": ["x", "x"], "think_times_ns": [0]}],
        })
    }

    #[test]
    fn validates_shared_plan() {
        let plan: Plan = serde_json::from_value(example()).unwrap();
        assert!(plan.validate("s0", 12).is_ok());
        assert!(plan.validate("missing", 12).is_err());
        assert!(plan.validate("s0", 9).is_err());
        assert!(plan.validate("s0", 110).is_err());
    }

    #[test]
    fn rejects_invalid_draws_and_plan_links() {
        for (key, bad) in [
            ("seed", json!(u64::MAX)),
            ("session_count", json!(2)),
            ("progress_interval_ns", json!(25_000_001)),
            ("think_distribution", json!(null)),
            (
                "sessions",
                json!([{"session_id": "s0", "phase_ns": 2, "requests": ["x", "missing"], "think_times_ns": [0]}]),
            ),
        ] {
            let mut value = example();
            value[key] = bad;
            let plan: Plan = serde_json::from_value(value).unwrap();
            assert!(plan.validate("s0", 12).is_err(), "{key}");
        }
    }

    #[test]
    fn validates_pageload_barriers_and_flat_linkage() {
        let mut value = example();
        value["workload"] = json!("pageload");
        value["object_timeout_ns"] = json!(50);
        value["readiness_end_offset_ns"] = json!(60);
        let object = value["objects"]["x"].clone();
        value["objects"]["y"] = object.clone();
        value["objects"]["z"] = object.clone();
        value["sessions"][0] = json!({"session_id": "s0", "phase_ns": 0,
            "requests": ["x", "y", "z"], "think_times_ns": [0, 0]});
        let item = |id, kind| json!({"object_id": id, "type": kind,
            "path": object["path"], "bytes": object["bytes"], "sha256": object["sha256"]});
        value["pages"] = json!([{"page_id":"P0", "start_offset_ns":0, "waves":[
            {"wave":"W0", "objects":[item("x", "html")]},
            {"wave":"W1", "barrier":null, "objects":[item("y", "css")]},
            {"wave":"W2", "barrier":{"after_wave":"W1", "types":["css", "js"]}, "objects":[item("z", "font")]}
        ]}]);
        let plan: Plan = serde_json::from_value(value.clone()).unwrap();
        assert!(plan.validate("s0", 12).is_ok());
        assert_eq!(plan.object_timeout(), 50);
        for (pointer, bad) in [
            ("/pages/0/waves/2/barrier/after_wave", json!("W0")),
            ("/pages/0/waves/0/objects/0/bytes", json!(2)),
            ("/sessions/0/requests/1", json!("z")),
            ("/progress_interval_ns", json!(2_000_001)),
        ] {
            let mut invalid = value.clone();
            *invalid.pointer_mut(pointer).unwrap() = bad;
            assert!(serde_json::from_value::<Plan>(invalid).unwrap().validate("s0", 12).is_err(), "{pointer}");
        }
    }

    #[test]
    fn rejects_duplicate_unknown_and_missing_fields() {
        let value = example();
        let input = serde_json::to_string(&value).unwrap();
        let object = value["objects"]["x"].to_string();
        assert!(serde_json::from_str::<Plan>(&input.replace(
            &format!("\"x\":{object}"),
            &format!("\"x\":{object},\"x\":{object}")
        ))
        .is_err());
        assert!(serde_json::from_str::<Plan>(
            &input.replace("\"seed\":42", "\"seed\":42,\"seed\":43")
        )
        .is_err());
        assert!(serde_json::from_str::<Plan>(
            &input.replace("\"seed\":42", "\"extra\":42,\"seed\":42")
        )
        .is_err());
        assert!(serde_json::from_str::<Plan>(
            &input.replace(",\"think_distribution\":\"fixed 0ns\"", "")
        )
        .is_err());
    }
}
