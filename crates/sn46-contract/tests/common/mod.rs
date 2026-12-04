//! The fake proxy and the fake router. Only `sn46-types`, `sn46-log` and `sn46-hop` are used, and
//! bytes are exchanged in memory: what one side writes is exactly what the other reads.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use sn46_hop::accept::{Acceptor, Arrival, Refusal};
use sn46_hop::crypto::{Ed25519, sha256};
use sn46_hop::format::{
    Completion, CompletionStatus, CompletionsPage, CompletionsQuery, EnvelopeWord, FIRST, GroupNow,
    HopComment, HopUsage, Meta, Refused, hop_comment,
};
use sn46_hop::kit::{KIT_ROUTER, Kit, Seeds};
use sn46_hop::replay::{ReplayCache, ReplayConfig};
use sn46_hop::sse::{EVENT_BYTES_MAX, Splitter};
use sn46_log::trace::ProxyTimings;
use sn46_types::attest::{ENVELOPE_LEN, Envelope, Route};
use sn46_types::ids::{
    AttemptNo, CustomerId, Payee, Provider, ProxyIdentity, RateVersion, RequestId, SlotNo, Uid,
    UnixSecs,
};
use sn46_types::money::Funding;
use sn46_types::trust::SignedDelegation;
use sn46_types::upstream::Billing;

pub const NOW: UnixSecs = UnixSecs::new(1_800_000_000);
pub const BODY: &[u8] = br#"{"model":"deepseek-v4.1-flash-1017","messages":[]}"#;
pub const OWN_UID: Uid = Uid::new(4);

pub fn kit() -> Kit {
    Kit::new(&Seeds { root: [1; 32], issuer: [2; 32], router: [3; 32], control: [4; 32] }, NOW)
        .unwrap()
}

/// What the scripted provider behind a fake proxy does with the next attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    /// `tokens` events, then `[DONE]`, then the meta line in the given shape.
    Serve {
        tokens: u32,
        meta: MetaShape,
    },
    Busy,
    TooLarge,
    NoKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaShape {
    Good,
    Missing,
    Malformed,
}

/// One answer on the hop: a status and the body bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
}

/// What a router presents for one attempt.
#[derive(Debug, Clone, Copy)]
pub struct Sent {
    pub bytes: [u8; ENVELOPE_LEN],
    pub signature: [u8; 64],
    pub envelope: Envelope,
}

/// What every fake proxy serves with, as a real one fills it from the provider and group it used.
pub const SERVED_BY: sn46_types::ids::Provider = sn46_types::ids::Provider::Surplus;
pub const SERVED_GROUP: u16 = 7;

pub struct FakeProxy {
    pub identity: ProxyIdentity,
    pub acceptor: Acceptor,
    pub memory: Vec<Completion>,
    pub page_size: usize,
}

impl FakeProxy {
    pub fn new(kit: &Kit, boot: u8) -> Self {
        let cache = ReplayCache::new(ReplayConfig {
            memory_bytes: 1 << 16,
            lifetime_max_secs: 60,
            seed: u64::from(boot),
        })
        .unwrap();
        let identity = ProxyIdentity([boot; 32]);
        let acceptor = Acceptor::new(identity, Some(Payee::Uid(OWN_UID)), kit.root_public(), cache);
        Self { identity, acceptor, memory: Vec::new(), page_size: 2 }
    }

    /// Takes one attempt: checks the envelope, then plays the script.
    pub fn handle(
        &mut self,
        sent: &Sent,
        presented: (&SignedDelegation, &SignedDelegation),
        now: UnixSecs,
        script: Script,
    ) -> Answer {
        let body_sha256 = sha256(BODY);
        let arrival = Arrival {
            bytes: &sent.bytes,
            signature: &sent.signature,
            body_sha256: &body_sha256,
            issuer: presented.0,
            instance: presented.1,
        };
        let envelope = match self.acceptor.accept_arrival(arrival, now, &Ed25519) {
            Ok(envelope) => envelope,
            Err(refusal) => {
                return refused(Refused::Envelope { error: refusal.as_envelope_error().into() });
            }
        };
        match script {
            Script::Busy => {
                refused(Refused::Busy { group: GroupNow { id: 1, capacity: 4, in_flight: 4 } })
            }
            Script::TooLarge => refused(Refused::TooLarge { limit_bytes: 4_500_000 }),
            Script::NoKey => refused(Refused::NoKey { provider: Provider::Surplus }),
            Script::Serve { tokens, meta } => self.serve(&envelope, tokens, meta, now),
        }
    }

    fn serve(
        &mut self,
        envelope: &Envelope,
        tokens: u32,
        shape: MetaShape,
        now: UnixSecs,
    ) -> Answer {
        let mut body = FIRST.to_vec();
        for _ in 0..tokens {
            body.extend_from_slice(br#"data: {"choices":[{"delta":{"content":"hi"}}]}"#);
            body.extend_from_slice(b"\n\n");
        }
        body.extend_from_slice(b"data: [DONE]\n\n");
        let meta = good_meta(tokens);
        match shape {
            MetaShape::Good => body.extend_from_slice(&meta.to_line().unwrap()),
            MetaShape::Missing => {}
            MetaShape::Malformed => body.extend_from_slice(b": sn46-meta v1 {\"usage\":7}\n\n"),
        }
        self.remember(
            envelope,
            Some(meta.usage.unwrap()),
            u64::from(tokens),
            CompletionStatus::Complete,
            now,
        );
        Answer { status: 200, body }
    }

    /// The hop to the router broke after `streamed` output tokens: the provider call is cancelled
    /// and the attempt is remembered as `router_gone`.
    pub fn router_gone(&mut self, envelope: &Envelope, streamed: u64, now: UnixSecs) {
        self.remember(envelope, None, streamed, CompletionStatus::RouterGone, now);
    }

    fn remember(
        &mut self,
        envelope: &Envelope,
        usage: Option<HopUsage>,
        own_output: u64,
        status: CompletionStatus,
        now: UnixSecs,
    ) {
        self.memory.push(Completion {
            request: envelope.request,
            attempt: envelope.attempt,
            billing: envelope.billing,
            payee: envelope.payee,
            slot: envelope.slot,
            limit_tokens: envelope.limit_tokens,
            provider: SERVED_BY,
            group: SERVED_GROUP,
            usage,
            own_output,
            raw_model: Some("deepseek-ai/DeepSeek-V4.1-Flash".into()),
            status,
            timings: ProxyTimings::default(),
            finished_at_ms: u64::from(now.get()) * 1_000,
        });
    }

    /// `POST /v1/completions`.
    pub fn completions(
        &self,
        query: &[u8; sn46_hop::format::QUERY_LEN],
        signature: &[u8; 64],
        presented: (&SignedDelegation, &SignedDelegation),
        now: UnixSecs,
    ) -> Result<Vec<u8>, Refusal> {
        let q = self.acceptor.authorize_query(query, signature, presented, now)?;
        let mine: Vec<&Completion> = self
            .memory
            .iter()
            .filter(|c| c.billing.router == q.router && c.finished_at_ms >= q.since_ms)
            .collect();
        let start = q.after.map_or(0, |a| usize::try_from(a).unwrap());
        let page: Vec<Completion> =
            mine.iter().skip(start).take(self.page_size).map(|c| (*c).clone()).collect();
        let end = start + page.len();
        let next = (end < mine.len()).then_some(u64::try_from(end).unwrap());
        Ok(CompletionsPage { entries: page, next }.to_body().unwrap())
    }
}

fn refused(r: Refused) -> Answer {
    Answer { status: r.status(), body: r.to_body() }
}

pub fn good_meta(tokens: u32) -> Meta {
    Meta {
        usage: Some(HopUsage { prompt: 12, cached: 0, output: u64::from(tokens), reasoning: 0 }),
        raw_model: Some("deepseek-ai/DeepSeek-V4.1-Flash".into()),
        complete: true,
        finish: Some("stop".into()),
        timings: ProxyTimings { ttft_ms: 250, tokens_per_sec: 80, ..ProxyTimings::default() },
        group: GroupNow { id: 1, capacity: 4, in_flight: 1 },
    }
}

/// How the fake router reads one attempt's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Read {
    /// Full answer with the proxy's report.
    Served { tokens: u64, meta: Meta, first_seen: bool },
    /// Answer without a report: billed on our count (M5).
    ReportMissing { tokens: u64 },
    /// A report that does not parse: also no report, and the slot is flagged.
    ReportBroken { tokens: u64 },
    /// Refused before any provider call, and the router may try the next slot without using an
    /// attempt (R11).
    Spare,
    /// Refused: the attempt is used.
    Refused(Refused),
}

pub struct FakeRouter<'k> {
    pub kit: &'k Kit,
}

impl FakeRouter<'_> {
    pub fn presented(&self) -> (&SignedDelegation, &SignedDelegation) {
        (&self.kit.issuer, &self.kit.router)
    }

    pub fn send(&self, to: ProxyIdentity, request: u128, attempt: u8, hedge: bool) -> Sent {
        let envelope = Envelope {
            destination: to,
            route: Route::ChatCompletions,
            request: RequestId::from_random(request),
            attempt: AttemptNo::from_wire(attempt).unwrap(),
            slot: SlotNo::new(1).unwrap(),
            limit_tokens: 64,
            stream: true,
            hedge,
            body_sha256: sha256(BODY),
            expires_at: UnixSecs::new(NOW.get() + 30),
            payee: Payee::Uid(OWN_UID),
            billing: Billing {
                customer: CustomerId::new(7),
                rate: RateVersion::new(1),
                funding: Funding::Cash,
                router: KIT_ROUTER,
                prompt_bound: 40,
            },
        };
        let bytes = envelope.to_bytes();
        Sent { bytes, signature: self.kit.router_key.sign(&bytes), envelope }
    }

    pub fn read(&self, answer: &Answer) -> Read {
        if answer.status != 200 {
            return match Refused::from_body(&answer.body).unwrap() {
                Refused::Busy { .. } => Read::Spare,
                other => Read::Refused(other),
            };
        }
        let mut splitter = Splitter::new(EVENT_BYTES_MAX);
        let (mut tokens, mut meta, mut broken, mut first) = (0u64, None, false, false);
        splitter
            .feed(&answer.body, |event| match event.data {
                Some(data) => {
                    if matches!(
                        sn46_hop::classify::classify(data).signal,
                        sn46_hop::classify::Signal::Token
                            | sn46_hop::classify::Signal::TokenTerminal
                    ) {
                        tokens += 1;
                    }
                }
                None => match hop_comment(event.raw) {
                    Ok(Some(HopComment::First)) => first = true,
                    Ok(Some(HopComment::Meta(m))) => meta = Some(m),
                    Ok(None) => {}
                    Err(_) => broken = true,
                },
            })
            .unwrap();
        match (meta, broken) {
            (Some(meta), false) => Read::Served { tokens, meta, first_seen: first },
            (_, true) => Read::ReportBroken { tokens },
            (None, false) => Read::ReportMissing { tokens },
        }
    }

    /// Every remembered attempt of this router on `proxy`, page by page.
    pub fn recover(&self, proxy: &FakeProxy, since_ms: u64) -> Result<Vec<Completion>, Refusal> {
        let mut all = Vec::new();
        let mut after = None;
        loop {
            let q = CompletionsQuery {
                router: KIT_ROUTER,
                since_ms,
                after,
                destination: proxy.identity,
                expires_at: UnixSecs::new(NOW.get() + 30),
            }
            .to_bytes();
            let signature = self.kit.router_key.sign(&q);
            let page = CompletionsPage::from_body(&proxy.completions(
                &q,
                &signature,
                self.presented(),
                NOW,
            )?)
            .unwrap();
            all.extend(page.entries);
            match page.next {
                Some(next) => after = Some(next),
                None => return Ok(all),
            }
        }
    }
}

pub fn word(r: &Read) -> Option<EnvelopeWord> {
    match r {
        Read::Refused(Refused::Envelope { error }) => Some(*error),
        _ => None,
    }
}
