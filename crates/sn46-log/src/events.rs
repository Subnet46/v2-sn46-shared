//! The events each service can log. A starter set drawn from what the prototype needed to see; each
//! service adds to its own enum. `ALL` is what the catalogue is generated from.

use sn46_types::ids::{
    AttemptNo, Block, CustomerId, EpochId, Hotkey, Provider, ProxyIdentity, RequestId, SlotId, Uid,
};
use sn46_types::outcome::{AttemptFailure, FaultSide};
use sn46_types::units::{Charge, Owed};

use crate::{Class, Detail, EventSpec, Opt, Severity, events};

const fn serious(severity: Severity, check: &'static str) -> Class {
    Class::Serious { severity, check }
}
const fn routine(floor: u32) -> Class {
    Class::Routine { floor }
}

events! {
    /// The router's request path and slot table.
    pub enum RouterEvent in "sn46_router" {
        /// Process start: what is running and with which settings.
        Started {
            build: &'static str, pid: u32, config_hash: u64,
        } => Info, "router started", Class::Ignore, 1;
        /// Listening for customers.
        Listening { port: u16, slots: u32 } => Info, "router listening", Class::Ignore, 1;
        /// Every few seconds: alive, and how busy. The watcher alarms when these stop.
        Heartbeat {
            in_flight: u32, cap: u32, requests: u64, served: u64, refused: u64, not_served: u64,
            interrupted: u64, slots_live: u32, slots_usable: u32, miners_attested: u32,
            ledger_queue: u32, ledger_lag_ms: u32, log_dropped: u64, first_token_p50_ms: u32,
            first_token_p99_ms: u32,
        } => Info, "router heartbeat", Class::Ignore, 1;
        /// The slot table, registry or rate card changed.
        TableSwapped {
            what: &'static str, version: u64, entries: u32,
        } => Info, "table swapped", Class::Ignore, 5;
        /// A setting changed while running.
        ConfigChanged {
            key: &'static str, config_hash: u64,
        } => Info, "configuration changed", routine(20), 5;
        /// A request passed admission (debug: one per request).
        Admitted {
            rid: RequestId, customer: CustomerId, body_bytes: u64, max_tokens: u32, stream: bool,
        } => Debug, "request admitted", Class::Ignore, 2000;
        /// An attempt was sent to a slot (debug: one per attempt).
        AttemptStarted {
            rid: RequestId, attempt: AttemptNo, slot: SlotId, provider: Provider, warm: bool,
        } => Debug, "attempt started", Class::Ignore, 2000;
        /// A customer was cut off for reading too slowly.
        SlowReaderCut {
            rid: RequestId, customer: CustomerId, stalled_ms: u32,
        } => Warn, "slow reader disconnected", routine(30), 5;
        /// A stream went silent for longer than the alarm line but did not break.
        StreamStalled {
            rid: RequestId, slot: SlotId, provider: Provider, gap_ms: u32,
        } => Warn, "stream stalled", routine(60), 20;
        /// A customer's request was passed back as their own fault.
        ClientFault {
            rid: RequestId, provider: Provider, status: u16, detail: Detail,
        } => Info, "provider rejected the request as invalid", routine(300), 20;
        /// A request was refused for lack of credit.
        NoCredit {
            customer: CustomerId, needed: Charge, available: Charge,
        } => Info, "request refused for credit", routine(300), 5;
        /// A key that does not exist or is revoked was used.
        BadKey { why: &'static str } => Info, "request with a bad key", routine(600), 5;
        /// Holds nobody settled were returned after a restart.
        OrphanHoldsReleased {
            holds: u32, total: Charge,
        } => Warn, "orphan holds released", routine(5), 1;
        /// A panic was caught in a request task. The process goes on.
        TaskPanicked {
            rid: Opt<RequestId>, place: &'static str,
        } => Error, "request task panicked", serious(Severity::Critical, "task_panic"), 5;
        /// SIGTERM received: no new requests.
        Draining {
            in_flight: u32, deadline_secs: u32,
        } => Info, "router draining", Class::Ignore, 1;
        /// The drain deadline passed with streams still running; they are cut and settled as
        /// interrupted on our side.
        DrainCut {
            streams: u32,
        } => Warn,
            "drain deadline cut streams",
            serious(Severity::Warning, "deploy_cut_streams"),
            1;
        /// One attempt failed before output. The next slot is tried.
        AttemptFailed {
            rid: RequestId, attempt: AttemptNo, slot: SlotId, provider: Provider,
            why: AttemptFailure,
        } => Warn, "attempt failed before output", routine(120), 50;
        /// Every attempt failed: the customer got a refusal.
        NotServed {
            rid: RequestId, attempts: u8, last: AttemptFailure,
        } => Warn, "request not served", routine(30), 50;
        /// Output began, then the stream broke.
        Interrupted {
            rid: RequestId, slot: SlotId, provider: Provider, side: FaultSide,
            delivered_tokens: u64,
        } => Warn, "stream interrupted after output", routine(20), 50;
        /// A provider's rate limit, timeout or empty account took a slot out for a while.
        SlotCooled {
            slot: SlotId, provider: Provider, secs: u32, why: AttemptFailure,
        } => Warn, "slot cooled down", routine(60), 20;
        /// A slot answered again after failures.
        SlotRecovered {
            slot: SlotId, provider: Provider,
        } => Info, "slot recovered", Class::Ignore, 20;
        /// No usable slot had room.
        NoCapacity {
            in_flight: u32, usable_slots: u32,
        } => Warn, "no slot has capacity", routine(30), 5;
        /// The router's own cap or a customer's cap refused a request.
        Refused {
            customer: CustomerId, in_flight: u32, cap: u32, scope: &'static str,
        } => Info, "request refused at the cap", routine(600), 5;
        /// A provider ran thinking although it was forced off.
        WrongMode {
            rid: RequestId, slot: SlotId, provider: Provider, prompt_tokens: u64,
            expected_prompt_tokens: Opt<u64>, reasoning_tokens: u64,
        } => Error,
            "provider ran the wrong serving mode",
            serious(Severity::Warning, "wrong_serving_mode"),
            5;
        /// The provider's token count is outside the tolerance of ours.
        CountMismatch {
            rid: RequestId, slot: SlotId, provider: Provider, provider_prompt: u64,
            our_prompt: u64, provider_completion: u64, our_completion: u64,
        } => Warn, "provider token count differs from ours", routine(60), 5;
        /// The provider answered with a different model id than the one asked for.
        ModelMismatch {
            rid: RequestId, slot: SlotId, provider: Provider, reported: Detail,
        } => Error,
            "provider reported a different model",
            serious(Severity::Warning, "model_mismatch"),
            5;
        /// The hold was smaller than the price: the worst-case bound was wrong.
        HoldShortfall {
            rid: RequestId, provider: Provider, held: Charge, priced: Charge,
        } => Error,
            "hold was smaller than the charge",
            serious(Severity::Warning, "hold_shortfall"),
            5;
        /// A miner was paid with no customer charge behind it (the stream broke on our side).
        PaidByUs {
            rid: RequestId, slot: SlotId, owed: Owed,
        } => Warn, "miner paid at our cost", routine(10), 5;
        /// The money store refused or timed out.
        MoneyStoreFailed {
            op: &'static str, detail: Detail,
        } => Error, "money store failed", serious(Severity::Critical, "money_store"), 5;
        /// Settlements written, per flush.
        LedgerFlushed {
            events: u32, micros: u64, queued: u32,
        } => Debug, "ledger batch written", Class::Ignore, 1;
        /// Lines were dropped because the log queue was full.
        LogDropped {
            lines: u64,
        } => Error, "log lines dropped", serious(Severity::Warning, "log_dropped"), 1;
        // The request lifecycle, from the flow machine (G14).

        /// The customer went away before any output.
        CustomerGone {
            rid: RequestId, stage: &'static str,
        } => Info, "customer went away before output", routine(600), 50;
        /// The request ended while its hold was still being taken. The flow then asks the wallet
        /// to abandon the hold (`Action::AbandonHold`), which frees it at once.
        HoldAbandoned {
            rid: RequestId,
        } => Warn, "request ended while its hold was being taken", routine(5), 5;
        /// A hold arrived that this request could not use: wrong request, or a second one.
        StrayHold {
            rid: RequestId, held_for: RequestId,
        } => Error, "stray hold released", serious(Severity::Warning, "stray_hold"), 5;
        /// The provider's usage block was impossible; our own count was billed.
        ImpossibleUsage {
            rid: RequestId, slot: SlotId, provider: Provider, prompt: u64, cached: u64,
            completion: u64, reasoning: u64,
        } => Warn, "provider reported impossible token counts", routine(10), 5;
        /// A stream was reported complete although nothing reached the customer.
        EmptyAnswer {
            rid: RequestId, slot: SlotId, provider: Provider,
        } => Warn, "complete answer with no bytes", routine(10), 5;
        /// The upstream sent more before its first token than we hold back.
        PendingOverflow {
            rid: RequestId, slot: SlotId, provider: Provider, bytes: u64,
        } => Warn, "too much sent before the first token", routine(10), 5;
        /// A stream carried more bytes than any answer may: cut as the miner's fault.
        AnswerTooLong {
            rid: RequestId, slot: SlotId, provider: Provider, bytes: u64,
        } => Warn, "stream longer than any answer", routine(5), 5;
        /// The ledger had already settled this request id.
        SettledTwice {
            rid: RequestId,
        } => Error, "request id settled twice", serious(Severity::Critical, "settled_twice"), 5;
        /// The ledger's numbers differ from the ones computed here.
        SettleMismatch {
            rid: RequestId, computed_charged: u64, stored_charged: u64, computed_owed: u64,
            stored_owed: u64,
        } => Error,
            "settlement differs from the computed one",
            serious(Severity::Critical, "settle_mismatch"),
            5;
        /// The request ended before the wallet answered its settle or release.
        CloseUnconfirmed {
            rid: RequestId, op: &'static str,
        } => Warn, "request ended before the wallet answered", routine(5), 5;
        /// The whole answer reached the customer but no report followed: billed by our count.
        ReportMissing {
            rid: RequestId, slot: SlotId, provider: Provider,
        } => Warn, "answer delivered without a report", routine(20), 5;
    }
}

events! {
    /// Attestation and registration, on the control plane.
    pub enum ControlEvent in "sn46_router::control" {
        /// Every minute: the registry at a glance.
        ControlHeartbeat {
            miners: u32, attested: u32, slots_live: u32, slots_cooling: u32, slots_rejected: u32,
            oldest_attestation_secs: u64, collateral_age_secs: u64,
        } => Info, "control heartbeat", Class::Ignore, 1;
        /// A scheduled canary request ran.
        Canary {
            slot: SlotId, provider: Provider, ok: bool, first_token_ms: u32, prompt_tokens: u64,
            completion_tokens: u64,
        } => Info, "canary ran", Class::Ignore, 20;
        /// A canary failed.
        CanaryFailed {
            slot: SlotId, provider: Provider, why: &'static str,
        } => Warn, "canary failed", routine(20), 20;
        /// A miner's proxy passed attestation.
        Attested {
            hotkey: Hotkey, proxy: ProxyIdentity, tcb: &'static str, valid_secs: u64,
        } => Info, "proxy attested", Class::Ignore, 20;
        /// A proxy failed attestation. Its slots take no traffic.
        AttestationFailed {
            hotkey: Hotkey, why: &'static str,
        } => Warn, "proxy failed attestation", routine(20), 20;
        /// A proxy's TLS key changed: it restarted. It is attested again before any further use.
        IdentityChanged {
            hotkey: Hotkey, old: ProxyIdentity, new: Opt<ProxyIdentity>,
        } => Info, "proxy identity changed", routine(40), 20;
        /// Collateral for quote verification could not be refreshed.
        CollateralStale {
            age_secs: u64, detail: Detail,
        } => Error,
            "attestation collateral is stale",
            serious(Severity::Warning, "attestation_collateral"),
            1;
        /// A miner registered or re-registered.
        Registered {
            hotkey: Hotkey, uid: Uid, slots_live: u32, slots_rejected: u32,
        } => Info, "miner registered", Class::Ignore, 20;
        /// A registration was refused.
        RegistrationRefused {
            hotkey: Opt<Hotkey>, why: &'static str,
        } => Warn, "registration refused", routine(60), 20;
        /// A slot's probe failed; the miner is told why.
        SlotRejected {
            slot: SlotId, provider: Provider, why: &'static str,
        } => Info, "slot rejected at probe", routine(60), 20;
        /// A payee's hotkey belongs to the subnet owner's coldkey: the chain would burn its pay.
        PayeeOwnedByOwner {
            hotkey: Hotkey, uid: Uid,
        } => Error,
            "payee hotkey belongs to the owner coldkey",
            serious(Severity::Critical, "payee_ownership"),
            1;
    }
}

events! {
    /// The epoch job and the weight signer.
    pub enum EpochEvent in "sn46_signer" {
        /// Every minute: alive, and where the chain is.
        SignerHeartbeat {
            head: Block, finalized: Block, blocks_to_epoch: u32, holds_permit: bool,
            ours_permille: u32, last_set_age_blocks: u32, mode: &'static str,
        } => Info, "signer heartbeat", Class::Ignore, 1;
        /// This process took the epoch job.
        Claimed { epoch: EpochId, token: u64 } => Info, "epoch claimed", Class::Ignore, 1;
        /// The row about to be submitted.
        RowBuilt {
            epoch: EpochId, payees: u32, burn_weight: u16, pool_units: u64, total_claim: Owed,
            carried: Owed,
        } => Info, "weight row built", Class::Ignore, 1;
        /// A transaction was sent.
        Submitted {
            epoch: EpochId, call: &'static str, nonce: u64,
        } => Info, "transaction submitted", Class::Ignore, 5;
        /// What the chain paid one miner.
        Credited {
            epoch: EpochId, hotkey: Hotkey, credited_units: u64, balance_after: Owed,
        } => Info, "miner credited", Class::Ignore, 300;
        /// The chain's consensus mode or emission split is not what the last epoch saw.
        ChainSettingChanged {
            what: &'static str,
        } => Error, "chain setting changed", serious(Severity::Critical, "chain_setting"), 1;
        /// An epoch was closed into a summary.
        Closed {
            epoch: EpochId, miners: u32, total_claim: Owed, pool_units: u64,
        } => Info, "epoch closed", Class::Ignore, 1;
        /// The row landed on chain.
        WeightsSet {
            epoch: EpochId, block: Block, payees: u32, burn_weight: u16,
        } => Info, "weights set", Class::Ignore, 1;
        /// A pre-submission check failed: nothing was submitted.
        CheckFailed {
            epoch: EpochId, check: &'static str,
        } => Error, "pre-submit check failed", serious(Severity::Critical, "weights_check"), 1;
        /// The submission was not included or its reveal did not appear.
        NotLanded {
            epoch: EpochId, detail: Detail,
        } => Error, "weights did not land", serious(Severity::Critical, "weights_landed"), 1;
        /// The burn row was submitted because the inputs could not be trusted or the main signer
        /// was silent.
        DeadManRow {
            epoch: EpochId, why: &'static str,
        } => Error, "dead-man burn row submitted", serious(Severity::Critical, "dead_man_row"), 1;
        /// Our stake lead over the next validator is below the alarm line.
        StakeMarginLow {
            ours_permille: u32, next_permille: u32,
        } => Error, "stake margin is low", serious(Severity::Critical, "stake_margin"), 1;
        /// What the chain credited differs from what the row predicted by more than rounding.
        CreditMismatch {
            epoch: EpochId, hotkey: Hotkey, expected_units: u64, credited_units: u64,
        } => Error,
            "credited emission differs from the row",
            serious(Severity::Warning, "credit_mismatch"),
            5;
        /// The chain node did not answer.
        ChainUnavailable { detail: Detail } => Warn, "chain unavailable", routine(20), 1;
    }
}

events! {
    /// The miner proxy. It never logs a request body, a response body or a key.
    pub enum ProxyEvent in "sn46_proxy" {
        /// Process start, inside the enclave.
        Started { identity: ProxyIdentity, slots: u32 } => Info, "proxy started", Class::Ignore, 1;
        /// Every minute. Reaches us through the router, which asks each proxy for it.
        ProxyHeartbeat {
            in_flight: u32, served: u64, refused: u64, provider_errors: u64, replay_cache: u32,
            uptime_secs: u64,
        } => Info, "proxy heartbeat", Class::Ignore, 1;
        /// A request did not carry a valid envelope.
        EnvelopeRefused { why: &'static str } => Warn, "envelope refused", routine(30), 5;
        /// A provider refused the slot's key or its account has no credit.
        KeyRefused {
            slot: u16, provider: Provider, status: u16,
        } => Error, "provider refused the key", serious(Severity::Warning, "provider_key"), 1;
        /// A provider answered with an error status.
        ProviderError {
            slot: u16, provider: Provider, status: u16, detail: Detail,
        } => Warn, "provider error", routine(120), 20;
        /// The provider's stream ended without a terminal event.
        ProviderCut {
            slot: u16, provider: Provider, events: u32,
        } => Warn, "provider stream cut", routine(60), 20;
    }
}

/// Every event of every service, by the watcher module that reads it.
pub const ALL: &[(&str, &[EventSpec])] = &[
    ("router", RouterEvent::SPECS),
    ("router", ControlEvent::SPECS),
    ("signer", EpochEvent::SPECS),
    ("proxy", ProxyEvent::SPECS),
];
