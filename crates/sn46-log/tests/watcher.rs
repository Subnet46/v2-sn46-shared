//! Proves the lines this crate writes are read by sn46-watcher the way the declarations say.
//! The regexes and the rule matcher below are copied from `sn46-watcher/src/logs.rs` (e813db9).

use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use sn46_log::access::{Access, End};
use sn46_log::events::{ALL, ControlEvent, EpochEvent, ProxyEvent, RouterEvent};
use sn46_log::sink::Logger;
use sn46_log::trace::{AttemptMark, ProxyTimings, Stage, Trace};
use sn46_log::{Class, Detail, Event, Level, LogValue, Opt, catalogue, render};
use sn46_types::error::Failure;
use sn46_types::ids::{
    AttemptNo, CustomerId, Hotkey, Provider, RequestId, SlotId, SlotNo, UnixMillis,
};
use sn46_types::outcome::{AttemptFailure, FaultSide};
use sn46_types::units::{Amount, Units};

// ---- copied from the watcher
static TRACING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\S+\s+)?(TRACE|DEBUG|INFO|WARN|ERROR)\s+(?:([a-z_][a-z0-9_:]*):\s+)?(.*)$")
        .unwrap()
});
static FIELD_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s[a-z_][a-z0-9_.]*=").unwrap());
static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        .unwrap()
});
static SS58: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b5[1-9A-HJ-NP-Za-km-z]{47}\b").unwrap());
static IP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(:\d+)?\b|\[[0-9a-fA-F:]+\](:\d+)?").unwrap()
});
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(0x)?[0-9a-fA-F]{8,}\b").unwrap());
static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\d+(\.\d+)?").unwrap());
static QUOTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#""[^"]*"|'[^']*'"#).unwrap());

/// (level word, message, fields) as the watcher's `parse_text` splits a tracing line.
fn parse_text(raw: &str) -> (String, String, String) {
    let caps = TRACING.captures(raw.trim()).expect("a tracing-shaped line");
    let body = caps.get(3).map_or("", |m| m.as_str()).to_owned();
    match FIELD_START.find(&body) {
        Some(f) => (
            caps[1].to_owned(),
            body[..f.start()].trim_end().to_owned(),
            body[f.start()..].trim().to_owned(),
        ),
        None => (caps[1].to_owned(), body, String::new()),
    }
}

fn template(message: &str) -> String {
    let text: String = message.chars().take(300).collect();
    let text = UUID.replace_all(&text, "<uuid>");
    let text = SS58.replace_all(&text, "<hotkey>");
    let text = IP.replace_all(&text, "<ip>");
    let text = QUOTED.replace_all(&text, "<s>");
    let text = HEX.replace_all(&text, "<hex>");
    NUMBER.replace_all(&text, "<n>").into_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    #[serde(default)]
    rule: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    starts: Option<String>,
    contains: Option<String>,
    field: Option<String>,
    unit: Option<String>,
    level: Option<String>,
    class: String,
    severity: Option<String>,
    check: Option<String>,
    floor: Option<u32>,
}

/// First match wins, as in the watcher's `Catalogue::classify`.
fn classify<'a>(rules: &'a [RawRule], message: &str, fields: &str) -> Option<&'a RawRule> {
    rules.iter().find(|r| {
        r.starts.as_ref().is_none_or(|s| message.starts_with(s.as_str()))
            && r.contains.as_ref().is_none_or(|s| message.contains(s.as_str()))
            && r.field.as_ref().is_none_or(|f| fields.contains(f.as_str()))
    })
}

// ---- sample values
fn hk() -> Hotkey {
    "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY".parse().unwrap()
}
fn slot() -> SlotId {
    SlotId { hotkey: hk(), no: SlotNo::new(3).unwrap() }
}
fn rid() -> RequestId {
    RequestId::from_random(0x1234_5678_9abc_def0_1122_3344_5566_7788)
}
const AT: UnixMillis = UnixMillis::new(1_795_117_684_123);

fn trace() -> Trace {
    let mut t = Trace::default();
    for (s, at) in [
        (Stage::BodyRead, 180),
        (Stage::Authenticated, 195),
        (Stage::Parsed, 240),
        (Stage::Held, 1_900),
        (Stage::Routed, 1_950),
        (Stage::FirstByteOut, 432_100),
        (Stage::LastByteOut, 2_345_600),
    ] {
        t.mark(s, at);
    }
    t.mark(Stage::Held, 1_900); // stamping a stage again changes nothing: the first stamp wins
    t.events_out = 209;
    t.event_out(91_000);
    (t.slots_usable, t.slots_skipped, t.in_flight_at_start) = (8, 1, 412);
    t.attempt(AttemptMark {
        slot: slot(),
        provider: Provider::DeepInfra,
        started_micros: 1_960,
        headers_micros: None,
        ended_micros: 17_001_960,
        failure: Some(AttemptFailure::Timeout),
        reused_connection: true,
        hedge: false,
        proxy: None,
    });
    t.attempt(AttemptMark {
        slot: slot(),
        provider: Provider::CheaperInference,
        started_micros: 17_001_990,
        headers_micros: Some(17_400_000),
        ended_micros: 17_432_100,
        failure: None,
        reused_connection: false,
        hedge: true,
        proxy: Some(ProxyTimings {
            verified_micros: 120,
            connected_micros: 38_000,
            headers_micros: 390_000,
            first_token_micros: 429_000,
            provider_status: 200,
            reused_connection: false,
            ttft_ms: 429,
            tokens_per_sec: 88,
        }),
    });
    t
}

fn line(e: &impl Event) -> String {
    let mut s = String::new();
    render(AT, e, 0, &mut s);
    s
}

#[test]
fn a_line_is_what_the_watcher_expects() {
    let e = RouterEvent::SlotCooled {
        slot: slot(),
        provider: Provider::DeepInfra,
        secs: 7,
        why: AttemptFailure::Busy { retry_after_secs: Some(7) },
    };
    let l = line(&e);
    assert_eq!(
        l,
        "2026-11-19T19:48:04.123Z WARN sn46_router: slot cooled down event=SlotCooled slot=5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY#3 provider=deepinfra secs=7 why=busy:7"
    );
    let (level, message, fields) = parse_text(&l);
    assert_eq!((level.as_str(), message.as_str()), ("WARN", "slot cooled down"));
    assert!(fields.starts_with("event=SlotCooled slot="));
}

/// Issue 07: an attempt's upload ending early is one line with the claimed ids, the body bytes
/// read and the time since arrival; ids the header did not carry are `-`.
#[test]
fn an_attempt_ending_during_its_upload_is_one_line_with_its_bytes_and_time() {
    let ids = (Opt(Some(rid())), Opt(Some(AttemptNo::FIRST)), Opt(Some(SlotNo::new(3).unwrap())));
    let cancelled = ProxyEvent::AttemptCancelled {
        rid: ids.0,
        attempt: ids.1,
        slot: ids.2,
        stage: "upload",
        bytes: 1_048_576,
        elapsed_ms: 4_200,
    };
    let l = line(&cancelled);
    assert!(
        l.ends_with(&format!(
            "INFO sn46_proxy: attempt cancelled by the router event=AttemptCancelled rid={} \
             attempt=1 slot=3 stage=upload bytes=1048576 elapsed_ms=4200",
            rid()
        )),
        "{l}"
    );
    let timed_out = ProxyEvent::UploadTimedOut {
        rid: Opt(None),
        attempt: Opt(None),
        slot: Opt(None),
        bytes: 7,
        elapsed_ms: 60_000,
    };
    assert!(line(&timed_out).ends_with(
        "WARN sn46_proxy: attempt upload deadline passed event=UploadTimedOut rid=- attempt=- \
         slot=- bytes=7 elapsed_ms=60000"
    ));
    let failed = ProxyEvent::BodyReadFailed {
        rid: ids.0,
        attempt: ids.1,
        slot: ids.2,
        bytes: 0,
        elapsed_ms: 3,
        why: "connection_lost",
    };
    let (level, message, fields) = parse_text(&line(&failed));
    assert_eq!((level.as_str(), message.as_str()), ("WARN", "attempt body read failed"));
    assert!(fields.ends_with("bytes=0 elapsed_ms=3 why=connection_lost"), "{fields}");
}

#[test]
fn every_declared_event_is_well_formed_and_is_one_template() {
    let mut seen_names = std::collections::BTreeSet::new();
    let mut seen_messages = std::collections::BTreeSet::new();
    let mut n = 0;
    for (module, specs) in ALL {
        for spec in *specs {
            n += 1;
            catalogue::lint(spec)
                .unwrap_or_else(|why| panic!("{}::{}: {why}", spec.target, spec.name));
            assert!(
                seen_names.insert((module, spec.name)),
                "{} declared twice in {module}",
                spec.name
            );
            assert!(
                seen_messages.insert((module, spec.message)),
                "message {:?} used twice in {module}",
                spec.message
            );
            // the watcher groups by the masked message: a fixed message must survive masking
            // unchanged
            assert_eq!(template(spec.message), spec.message, "{}", spec.name);
            // and must not be cut short by something that looks like a field
            let (_, message, _) = parse_text(&format!(
                "2026-01-01T00:00:00.000Z {} {}: {} event={}",
                spec.level.word(),
                spec.target,
                spec.message,
                spec.name
            ));
            assert_eq!(message, spec.message);
        }
    }
    assert!(n >= 60, "{n} events");
}

#[test]
fn the_generated_catalogue_classifies_every_event_as_declared() {
    for module in sn46_log::events::MODULES.iter().copied() {
        let text = catalogue::toml(module, ALL);
        let file: RuleFile = toml::from_str(&text)
            .unwrap_or_else(|e| panic!("{module}: the watcher would not load this: {e}\n{text}"));
        for spec in ALL.iter().filter(|(m, _)| *m == module).flat_map(|(_, s)| s.iter()) {
            let fields = format!("event={} x=1", spec.name);
            let rule = classify(&file.rule, spec.message, &fields)
                .unwrap_or_else(|| panic!("{} is unlisted", spec.name));
            match spec.class {
                Class::Serious { check, .. } => assert_eq!(
                    (rule.class.as_str(), rule.check.as_deref()),
                    ("serious", Some(check)),
                    "{}",
                    spec.name
                ),
                Class::Routine { floor } => assert_eq!(
                    (rule.class.as_str(), rule.floor),
                    ("routine", Some(floor)),
                    "{}",
                    spec.name
                ),
                Class::Ignore => assert_eq!(rule.class, "ignore", "{}", spec.name),
            }
            assert!(rule.unit.is_none() && rule.level.is_none() && rule.contains.is_none());
            let _ = &rule.severity;
        }
        // a line that is not one of ours stays unlisted, so the watcher alerts on it once
        assert!(classify(&file.rule, "thread 'main' panicked at src/main.rs", "").is_none());
    }
}

/// The checked-in files the watcher deploys. Run with `UPDATE_CATALOGUE=1` to rewrite them after
/// changing events.
#[test]
fn catalogue_is_up_to_date() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../catalogue");
    for module in sn46_log::events::MODULES.iter().copied() {
        let want = catalogue::toml(module, ALL);
        let path = dir.join(format!("{module}.toml"));
        if std::env::var("UPDATE_CATALOGUE").is_ok() {
            std::fs::write(&path, &want).unwrap();
        }
        let have = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(have, want, "{} is stale: rerun with UPDATE_CATALOGUE=1", path.display());
    }
}

#[test]
fn field_values_are_single_tokens_and_outside_text_is_made_safe() {
    let token = |v: &dyn LogValue| {
        let mut s = String::new();
        v.write(&mut s);
        s
    };
    for t in [
        token(&slot()),
        token(&rid()),
        token(&Provider::Surplus),
        token(&AttemptNo::FIRST),
        token(&Opt::<u64>(None)),
        token(&"two words"),
        token(&FaultSide::Miner),
        token(&Amount::<sn46_types::units::MinerSide>::new(Units::new(15))),
    ] {
        assert!(!t.is_empty() && !t.contains(' ') && !t.contains('"'), "{t:?}");
    }
    assert_eq!(token(&"two words"), "two_words");
    assert_eq!(token(&rid()), "req_123456789abcdef01122334455667788");

    let d = |raw: &str| Detail::from_untrusted(raw).as_str().to_owned();
    assert_eq!(d("upstream said:\n  \"bad\" request\t!"), "upstream said: 'bad' request !");
    assert_eq!(
        d("Authorization: Bearer abc.def.ghi rejected"),
        "Authorization: [redacted] [redacted] rejected"
    );
    assert_eq!(d("key sk-proj-AbCdEf0123456789 is invalid"), "key [redacted] is invalid");
    assert_eq!(
        d("customer key sn46_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        "customer key [redacted]"
    );
    assert_eq!(d("token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.abc"), "[redacted]");
    assert_eq!(d("api_key: hunter2 was wrong"), "api_key: [redacted] was wrong");
    assert!(d(&"word ".repeat(500)).chars().count() <= 200);
    // Found by fuzzing: one odd character inside a long token must not make it look harmless, and
    // cutting the line at 200 characters must not expose a clean-looking prefix of it.
    let long = format!("lead {}%{} tail", "a1b2c3d4".repeat(20), "zz".repeat(40));
    assert_eq!(d(&long), "lead [redacted] tail");
    assert_eq!(
        d("url-encoded abc123%2Fdef456%2Fabcdefghijklmnopqrstuvwxyz0123456789 ok"),
        "url-encoded [redacted] ok"
    );
    // a detail is one quoted token on the line, so the watcher masks it whole and the template
    // stays stable
    let l = line(&RouterEvent::MoneyStoreFailed {
        op: "hold",
        detail: Detail::from_untrusted("connection to 10.0.0.5:5432 refused after 3 tries"),
    });
    let (_, message, fields) = parse_text(&l);
    assert_eq!(message, "money store failed");
    assert_eq!(template(&fields), "event=MoneyStoreFailed op=hold detail=<s>");
}

#[test]
fn the_access_line_keeps_the_relay_prefix_relay_usage_reads() {
    let a = Access {
        expected_cached: None,
        at: AT,
        status: 200,
        seconds: 2.3456,
        first_token: Some(0.4321),
        upstream_status: Some(200),
        bytes_in: 153,
        bytes_out: 9_001,
        customer: Some(CustomerId::new(1)),
        prompt: Some(120),
        completion: Some(8),
        route: "/v1/chat/completions",
        via: Some(Provider::CheaperInference),
        rid: rid(),
        attempts: 2,
        end: End::Completed,
        served: true,
        reason: None,
        slot: Some(slot()),
        cached: Some(100),
        charged: Some(Amount::new(Units::new(178_200))),
        owed: Some(Amount::new(Units::new(162_000))),
        counted_by: Some("provider"),
        reasoning: Some(0),
        our_prompt: Some(119),
        our_completion: Some(8),
        body_hash8: 0xdead_beef,
        stream: true,
        max_tokens: 64,
        funding: Some("cash"),
        build: "v2.0.1+abc1234",
        hedge: sn46_log::access::Hedge::HedgeWon,
        trace: trace(),
    };
    let mut l = String::new();
    a.line(&mut l);
    assert_eq!(
        l,
        "2026-11-19T19:48:04.123Z 200 2.346 ttfb=0.432 up=200 in=153 out=9001 k=1 pt=120 ct=8 \"POST /v1/chat/completions\" via=cheaperinference rid=req_123456789abcdef01122334455667788 copies=2 won=- end=completed served=1 hdr=0.432 reason=- slot=5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY#3 cached=100 charged=178200 owed=162000 counted=provider reasoning=0 our_pt=119 our_ct=8 body=deadbeef stream=1 max=64 funding=cash build=v2.0.1+abc1234 hedge=hedge exp_cached=- t_body=180 t_auth=195 t_parse=240 t_hold=1900 t_route=1950 t_first=432100 t_last=2345600 t_settle=- ev=210 gap=91000 usable=8 skipped=1 load=412 a1=5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY#3/deepinfra/1960/-/17001960/timeout/warm a2=5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY#3/cheaperinference/17001990/17400000/17432100/ok/cold/hedge/p:120:38000:390000:429000:200:cold:429:88"
    );
    // relay-usage's one regex: k, pt, ct and the request stay adjacent and in order
    let usage =
        Regex::new(r#" k=(\d+) pt=(\d*) ct=(\d*) "(\S+) (\S+)" via=(\S+) rid=(\S+)"#).unwrap();
    let c = usage.captures(&l).unwrap();
    assert_eq!((&c[1], &c[2], &c[3], &c[5]), ("1", "120", "8", "/v1/chat/completions"));
    // a refused request: empty counts, a reason label, nothing leaks
    let refused = Access {
        status: 429,
        first_token: None,
        upstream_status: None,
        prompt: None,
        completion: None,
        via: None,
        end: End::Refused,
        served: false,
        reason: Some(Failure::Overloaded(sn46_types::error::Overload::Customer)),
        slot: None,
        cached: None,
        charged: None,
        owed: None,
        counted_by: None,
        reasoning: None,
        our_prompt: None,
        our_completion: None,
        funding: None,
        hedge: sn46_log::access::Hedge::None,
        trace: Trace::default(),
        ..a
    };
    let mut l = String::new();
    refused.line(&mut l);
    assert!(l.contains(" ttfb=- up=- ") && l.contains(" pt= ct= ") && l.contains(" reason=overloaded_customer slot=- cached=- charged=- owed=- counted=- reasoning=- our_pt=- our_ct=- body=deadbeef stream=1 max=64 funding=- build=v2.0.1+abc1234 hedge=- exp_cached=- t_body=- t_auth=- t_parse=- t_hold=- t_route=- t_first=- t_last=- t_settle=- ev=0 gap=0 usable=0 skipped=0 load=0"), "{l}");
    assert!(l.ends_with("load=0"), "no attempts, no attempt fields: {l}");
}

#[derive(Clone, Default)]
struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for Capture {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_flood_of_one_event_is_throttled_to_a_count_and_nothing_blocks() {
    let cap = Capture::default();
    let (log, writer) = Logger::start(cap.clone(), Level::Info, 10_000).unwrap();
    let e = RouterEvent::NoCapacity { in_flight: 480, usable_slots: 8 };
    for _ in 0..5_000 {
        log.log(AT, &e); // limit is 5 a second
    }
    log.log(UnixMillis::new(AT.get() + 1_000), &e);
    log.log(AT, &RouterEvent::LedgerFlushed { events: 1, micros: 1, queued: 0 }); // DEBUG, below the minimum
    log.log(
        AT,
        &EpochEvent::DeadManRow {
            epoch: sn46_types::ids::EpochId::new(
                sn46_types::ids::Network::Finney,
                sn46_types::ids::Netuid::new(46),
                sn46_types::ids::Block::new(1),
                sn46_types::ids::Block::new(360),
            )
            .unwrap(),
            why: "signer silent",
        },
    );
    log.log(AT, &ControlEvent::AttestationFailed { hotkey: hk(), why: "key mismatch" });
    log.log(AT, &ProxyEvent::EnvelopeRefused { why: "replay" });
    drop(log);
    writer.join().unwrap();
    let text = String::from_utf8(cap.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.iter().filter(|l| l.contains("event=NoCapacity")).count(), 6);
    assert!(lines.iter().any(|l| l.ends_with("usable_slots=8 suppressed=4995")), "{text}");
    assert!(!text.contains("LedgerFlushed"));
    assert!(text.contains("ERROR sn46_signer: dead-man burn row submitted event=DeadManRow epoch=46-1-360 why=signer_silent"));
    assert_eq!(lines.len(), 9);
    assert!(
        std::mem::size_of::<Trace>() <= 512,
        "a trace is small enough to carry with every request"
    );
}

#[test]
fn a_full_queue_drops_and_counts_instead_of_blocking() {
    struct Stuck;
    impl std::io::Write for Stuck {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            std::thread::sleep(std::time::Duration::from_millis(300));
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (log, _writer) = Logger::start(Stuck, Level::Info, 4).unwrap();
    let started = std::time::Instant::now();
    for i in 0..200u64 {
        log.log(
            UnixMillis::new(AT.get() + i * 1_000),
            &RouterEvent::Listening { port: 1, slots: 1 },
        );
    }
    assert!(
        started.elapsed() < std::time::Duration::from_millis(100),
        "logging must not wait for the writer"
    );
    assert!(log.take_dropped() >= 190);
    assert_eq!(log.take_dropped(), 0);
}

#[test]
fn trace_attempts_are_kept_in_the_order_they_started() {
    // A hedge's race can end the later attempt first (ADR 0014): the line still lists a1 first.
    let mark = |started_micros, hedge| AttemptMark {
        slot: slot(),
        provider: Provider::DeepInfra,
        started_micros,
        headers_micros: None,
        ended_micros: 9_000_000,
        failure: None,
        reused_connection: false,
        hedge,
        proxy: None,
    };
    let mut t = Trace::default();
    t.attempt(mark(5_000_000, true));
    t.attempt(mark(1_000, false));
    let starts: Vec<u32> = t.attempts().map(|a| a.started_micros).collect();
    assert_eq!(starts, [1_000, 5_000_000]);
}
