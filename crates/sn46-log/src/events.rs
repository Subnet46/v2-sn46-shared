//! The events each service can log. A starter set drawn from what the prototype needed to see; each
//! service adds to its own enum. `ALL` is what the catalogue is generated from.

use sn46_types::ids::{
    AttemptNo, Block, CustomerId, EpochId, Hotkey, Model, Provider, ProxyIdentity, RequestId,
    RouterInstance, SlotId, SlotNo, Uid,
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
        /// A proxy's slot did not fit the table (`SLOTS_MAX`, or a duplicate id): it takes no
        /// traffic until the table has room.
        SlotRefused {
            slot: SlotId, provider: Provider,
        } => Error, "slot refused by the table", routine(1), 5;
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
        /// A slot's first tokens came late too often: it is tried after the healthy slots and
        /// keeps no conversation until `secs` have passed.
        SlotDegraded {
            slot: SlotId, provider: Provider, late: u32, samples: u32, secs: u32,
        } => Warn, "slot degraded", routine(60), 20;
        /// The reading speed measured for a provider on a model moved by a tenth or more:
        /// which prompts it is expected to answer in time follows it.
        SpreadMoved {
            provider: Provider, model: Model, before: u32, tokens_per_ms: u32,
        } => Info, "provider reading speed moved", Class::Ignore, 20;
        /// A provider's first tokens came late too often for a model: the router lets it carry
        /// `limit` requests, on every miner's keys together, and more as it keeps up.
        ProviderLimited {
            provider: Provider, model: Model, before: Opt<u32>, limit: u32, late: u32, samples: u32,
        } => Warn, "provider limited", routine(60), 20;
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
        /// A stream ran past the longest a stream may (O11: 15 minutes): cut as the miner's.
        StreamTooLong {
            rid: RequestId, slot: SlotId, provider: Provider, secs: u32,
        } => Warn, "stream longer than the longest allowed", routine(5), 5;
        /// After output began, an event that could not be read and carried no text was dropped
        /// and counted against the slot (C1).
        UnreadableDropped {
            rid: RequestId, slot: SlotId, provider: Provider,
        } => Warn, "unreadable event dropped", routine(20), 20;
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
        // Hedges, recovery, the control snapshot and the canary build (P0, P1).
        /// A second attempt was sent while the first had produced nothing (ADR 0014).
        HedgeFired {
            rid: RequestId, slot: SlotId, provider: Provider, after_ms: u32,
        } => Info, "hedge sent", routine(600), 50;
        /// A hedge's losing attempt; its prompt is paid by us.
        HedgeLost {
            rid: RequestId, slot: SlotId, provider: Provider, owed: Owed,
        } => Info, "hedge lost and paid by us", routine(600), 50;
        /// A settlement lost in a router crash was rebuilt from a proxy's completion memory.
        SettlementRecovered {
            rid: RequestId, attempt: AttemptNo, provider: Provider, owed: Owed,
        } => Warn, "settlement recovered from a proxy", routine(5), 20;
        /// The control snapshot is older than the alarm line; the last one is still used.
        SnapshotStale {
            version: u64, age_secs: u64,
        } => Error, "control snapshot is stale", serious(Severity::Warning, "snapshot_stale"), 1;
        /// A newer control snapshot was verified and swapped in.
        SnapshotApplied {
            version: u64, proxies: u32,
        } => Info, "control snapshot applied", Class::Ignore, 5;
        /// A proxy was attested and took our chain and snapshot: its slots may take traffic.
        ProxyAttached {
            hotkey: Hotkey, tcb: &'static str,
        } => Info, "proxy attached", Class::Ignore, 20;
        /// A proxy could not be reached, attested or given our chain: its slots take no traffic
        /// until it is attached again.
        ProxyDetached {
            endpoint_hash: u64, why: &'static str,
        } => Warn, "proxy detached", routine(20), 20;
        /// This router's delegation ends soon and has not been renewed.
        DelegationExpiring {
            instance: RouterInstance, secs_left: u64,
        } => Error,
            "router delegation expires soon",
            serious(Severity::Warning, "delegation_expiry"),
            1;
        /// A debug assertion failed in the canary build: the request failed, the process goes on.
        CanaryAssert {
            place: &'static str, line: u32,
        } => Error,
            "assertion failed in the canary build",
            serious(Severity::Critical, "canary_assert"),
            5;
    }
}

events! {
    /// Attestation and registration, on the control plane.
    pub enum ControlEvent in "sn46_control" {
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
        /// A miner deregistered, by command or on chain. Its dust is written off.
        ProxyDeregistered {
            hotkey: Hotkey, why: &'static str,
        } => Info, "miner deregistered", routine(60), 20;
        /// One canary failure on a slot.
        CanaryFlagged {
            slot: SlotId, provider: Provider,
        } => Warn, "slot flagged by a canary", routine(20), 20;
        /// Three canary failures in a row: the slot is excluded in the snapshot.
        SlotExcluded {
            hotkey: Hotkey, provider: Provider,
        } => Warn, "slot excluded after canary failures", routine(10), 20;
        /// A passing canary put an excluded slot back.
        SlotRestored {
            hotkey: Hotkey, provider: Provider,
        } => Info, "slot restored after a passing canary", Class::Ignore, 20;
        /// The issuer's delegation from the root ends soon: Niki must sign a new one.
        IssuerExpiring {
            secs_left: u64,
        } => Error,
            "issuer delegation expires soon",
            serious(Severity::Critical, "issuer_expiry"),
            1;
        /// A new snapshot was signed and published.
        SnapshotPublished {
            version: u64, proxies: u32,
        } => Info, "snapshot published", Class::Ignore, 5;
        /// A payee's hotkey belongs to the subnet owner's coldkey: the chain would burn its pay.
        PayeeOwnedByOwner {
            hotkey: Hotkey, uid: Uid,
        } => Error,
            "payee hotkey belongs to the owner coldkey",
            serious(Severity::Critical, "payee_ownership"),
            1;
        /// The price check read a model's catalogue prices: how many cost rows it changed.
        PricesRead {
            model: Model, providers: u32, changed: u32,
        } => Info, "provider prices read", Class::Ignore, 5;
        /// A provider's catalogue could not be read or held no usable price, or the card with
        /// the prices read could not be loaded (no provider): the rows stay as they are.
        PriceReadFailed {
            provider: Opt<Provider>, model: Opt<Model>, why: &'static str,
        } => Error,
            "provider price read failed",
            serious(Severity::Warning, "price_read"),
            5;
        /// A cost-plus card's cost row moved to the catalogue price (`held`: a move past the step
        /// limit, loaded once it held for several checks). Units per token type.
        CostRowLoaded {
            model: Model, version: u32, provider: Provider, token: &'static str, from: u64,
            to: u64, held: bool,
        } => Info, "cost row loaded", routine(40), 20;
        /// A catalogue price that needs Niki: past the step limit (`step`, row kept, `token` the
        /// token type), past the customer price with the top bonus at the traffic mix (`gate`,
        /// row kept), or past a reference rate (`gate_reference`, nothing loaded); for both gates
        /// `token` is `blend`, `from` the allowed blend and `to` the cost's.
        CostRowFlagged {
            model: Model, provider: Provider, token: &'static str, from: u64, to: u64,
            why: &'static str,
        } => Error,
            "provider price needs a look",
            serious(Severity::Warning, "price_move"),
            20;
        /// An epoch boundary's watermark and work set were recorded (ADR 0026). `epoch` is the
        /// boundary's key, `late` the missed boundaries recorded with it, `backfilled` the work
        /// sets built for watermarks that had none.
        BoundaryRecorded {
            epoch: u64, to_seq: u64, late: u32, backfilled: u32,
        } => Info, "epoch boundary recorded", Class::Ignore, 5;
        /// A boundary could not be recorded (`why`: `chain`, `ledger`, `backlog`, `order`,
        /// `cut`): validators burn while it lasts.
        BoundaryFailed {
            why: &'static str, detail: Detail,
        } => Error,
            "epoch boundary not recorded",
            serious(Severity::Critical, "epoch_boundary"),
            5;
        /// A validator bound its signer and auditor keys to its hotkey.
        ValidatorBound {
            hotkey: Hotkey, generation: u64,
        } => Info, "validator keys bound", routine(20), 20;
        /// The ledger endpoint refused a request (`why`: `unsigned`, `time`, `no binding`,
        /// `signature`, `permit`, `no metagraph`, `role`, `rate`, `route`, `body`, `generation`,
        /// `ledger`).
        LedgerRequestRefused {
            hotkey: Opt<Hotkey>, why: &'static str,
        } => Warn, "ledger endpoint refused a request", routine(60), 20;
        /// The card carrying a price check's cost rows was not loaded (`why`: `superseded`,
        /// `proposed`, `missing_cost`, `gate`, `store`): the rows stay as they are.
        CostRowLoadRefused {
            model: Model, why: &'static str,
        } => Warn,
            "a cost row's card was not loaded",
            serious(Severity::Warning, "price_read"),
            5;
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
        /// At start: how strictly the chain client checks the node's metadata. `strict` in
        /// release; `localnet` only on a test chain whose build changes defaults.
        ChainChecks { mode: &'static str } => Info, "chain checks mode", Class::Ignore, 1;
        /// The burn row went back on chain after a failure (ADR 0009).
        BurnRowRestored {
            epoch: EpochId, why: &'static str,
        } => Error, "burn row restored", serious(Severity::Warning, "burn_restored"), 1;
        /// The row read back from the chain is not the row that was sent.
        ReadBackMismatch {
            epoch: EpochId,
        } => Error,
            "row read back differs from the row sent",
            serious(Severity::Critical, "read_back"),
            1;
        /// A carried balance below one weight step was written off (P2).
        DustWrittenOff {
            epoch: EpochId, hotkey: Hotkey, amount: Owed, why: &'static str,
        } => Info, "dust written off", routine(600), 50;
        /// The chain credited more than was claimed, beyond the alarm line.
        ExcessCredit {
            epoch: EpochId, permille: u32,
        } => Error,
            "chain credited more than claimed",
            serious(Severity::Warning, "excess_credit"),
            1;
        /// The burn-only watchdog is alive and sees the primary.
        SecondSubmitterHeartbeat {
            head: Block, primary_seen_blocks_ago: u32,
        } => Info, "watchdog heartbeat", Class::Ignore, 1;
        /// An epoch's watermark was recorded at close.
        WatermarkRecorded {
            epoch: EpochId, to_seq: u64,
        } => Info, "epoch watermark recorded", Class::Ignore, 1;
        /// Settling a paid epoch against the chain's credits failed, for a reason other than
        /// the node not answering (`ChainUnavailable`): its payout lines are not stored and the
        /// next close waits for them. Retried every tick. `why` is one word of the signer's
        /// closed set, here and in the three events below.
        SettleFailed {
            epoch: EpochId, why: &'static str, detail: Detail,
        } => Error, "epoch settle failed", serious(Severity::Warning, "epoch_settle"), 1;
        /// Closing an epoch into a summary failed: no row can be built for it, the burn row
        /// goes instead and the next close covers its work. Retried every tick.
        CloseFailed {
            epoch: EpochId, why: &'static str, detail: Detail,
        } => Error, "epoch close failed", serious(Severity::Critical, "epoch_close"), 1;
        /// The signer has no signed ok for a summary: the auditor refused it, did not answer or
        /// answered something unreadable. The burn row stays (ADR 0009).
        AuditFailed {
            epoch: EpochId, why: &'static str, detail: Detail,
        } => Error, "summary audit not passed", serious(Severity::Critical, "epoch_audit"), 1;
        /// An audited row could not be sent, before any question of it landing (`NotLanded`).
        SendFailed {
            epoch: EpochId, why: &'static str, detail: Detail,
        } => Error, "weight row send failed", serious(Severity::Critical, "weights_send"), 1;
        /// A close is due and waits for something that is not a failure yet (the epoch's
        /// watermark, a price quote): one line a tick, so the floor is five minutes of ticks.
        CloseWaiting {
            epoch: EpochId, why: &'static str,
        } => Info, "epoch close waiting", routine(150), 1;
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
        /// The completion memory was full and dropped its oldest entries.
        CompletionEvicted {
            entries: u64,
        } => Warn, "completion memory evicted entries", routine(5), 1;
        /// Keys found to share one provider limit were merged into one group.
        GroupLearned {
            provider: Provider, group: u16, keys: u32,
        } => Info, "keys merged into one group", routine(60), 5;
        /// A group's learned capacity for one model changed: `reason` is `refused` (a 429), `slow`
        /// (a first token past the provider-with-room bound) or `grew`.
        GroupCapacityChanged {
            provider: Provider, model: Model, group: u16, before: u32, capacity: u32,
            in_flight: u32, reason: &'static str,
        } => Info, "group capacity changed", Class::Ignore, 20;
        /// A newer revocation list was accepted.
        RevocationApplied {
            version: u64, keys: u32,
        } => Info, "revocation list applied", Class::Ignore, 1;
        /// A key's account has under 30 minutes of credit left at its recent spend (ADR 0027,
        /// balance awareness). At 10 minutes the proxy stops choosing it and routers stop sending
        /// its group new work. The miner tops it up.
        RunwayLow {
            provider: Provider, group: u16, runway_secs: u32,
        } => Warn, "key account runway low", routine(300), 5;
        /// A provider's balance endpoint did not answer usably; the key's runway is unknown until
        /// it does, and the key is treated as it was before balance awareness.
        BalanceUnread {
            provider: Provider, group: u16, status: u16,
        } => Warn, "key balance unread", routine(600), 5;
        /// A key was closed for a while after a refusal.
        KeyClosed {
            provider: Provider, group: u16, status: u16, for_secs: u32,
        } => Warn, "provider key closed", routine(30), 5;
        // An attempt that ends before or while the proxy reads its body or sends its answer
        // (issue 07). The ids are what the envelope header claims: the body is read before the
        // envelope can be verified, so they correlate with the router's lines and prove nothing.
        // `bytes` is the attempt body read so far; `elapsed_ms` counts from the request's arrival.

        /// The body did not arrive whole within the upload deadline.
        UploadTimedOut {
            rid: Opt<RequestId>, attempt: Opt<AttemptNo>, slot: Opt<SlotNo>, bytes: u64,
            elapsed_ms: u32,
        } => Warn, "attempt upload deadline passed", routine(30), 20;
        /// Reading the body failed: too large, the stream reset with an error, the connection
        /// lost, or a protocol error.
        BodyReadFailed {
            rid: Opt<RequestId>, attempt: Opt<AttemptNo>, slot: Opt<SlotNo>, bytes: u64,
            elapsed_ms: u32, why: &'static str,
        } => Warn, "attempt body read failed", routine(60), 20;
        /// The router cancelled the attempt (reset its stream, or its connection went):
        /// `stage` is `budget` (waiting for its share of the body memory), `upload`, `provider`
        /// (before the provider answered) or `answer`. A lost hedge ends this way, so it is
        /// routine traffic.
        AttemptCancelled {
            rid: Opt<RequestId>, attempt: Opt<AttemptNo>, slot: Opt<SlotNo>,
            stage: &'static str, bytes: u64, elapsed_ms: u32,
        } => Info, "attempt cancelled by the router", Class::Ignore, 50;
    }
}

events! {
    /// The independent auditor of epoch summaries.
    pub enum AuditEvent in "sn46_audit" {
        /// A summary was recomputed and matched; the ok was signed.
        AuditOk { epoch: EpochId, lines: u32 } => Info, "summary audited ok", Class::Ignore, 1;
        /// A summary did not match what the auditor recomputed. The burn row stays.
        AuditFail {
            epoch: EpochId, why: &'static str,
        } => Error, "summary failed its audit", serious(Severity::Critical, "audit_fail"), 1;
    }
}

events! {
    /// The ledger's sweeper, replay and reconciliation.
    pub enum LedgerEvent in "sn46_ledger" {
        /// A dead router's lease waits for its spool to be replayed.
        LeaseStranded {
            router: RouterInstance, customer: CustomerId, amount: Charge,
        } => Error,
            "lease stranded on a dead router",
            serious(Severity::Warning, "lease_stranded"),
            5;
        /// A dead router's leases were reclaimed after its spool was replayed.
        SweepReclaimed {
            router: RouterInstance, leases: u32, amount: Charge,
        } => Info, "dead router leases reclaimed", routine(60), 5;
        /// A wallet does not equal what its deposits and settlements add up to.
        ReconcileMismatch {
            customer: CustomerId, stored: u64, computed: u64,
        } => Error, "wallet differs from its journal", serious(Severity::Critical, "reconcile"), 5;
    }
}

events! {
    /// The validator's updater and the miner's autoupdate (ADR 0024).
    pub enum UpdateEvent in "sn46_updater" {
        /// A newer signed release was installed and its health check passed.
        UpdateInstalled {
            component: &'static str, from: u32, to: u32,
        } => Info, "update installed", Class::Ignore, 1;
        /// The new release failed its health checks, or was revoked: back to the previous one.
        UpdateRolledBack {
            component: &'static str, from: u32, to: u32, why: &'static str,
        } => Warn, "update rolled back", serious(Severity::Warning, "update_rolled_back"), 1;
        /// A release was not taken: bad signature or digest, a dev record, a failed download.
        UpdateRefused {
            component: &'static str, version: u32, why: &'static str,
        } => Warn, "update refused", serious(Severity::Warning, "update_refused"), 5;
        /// A newer release waits for a safe moment (the signer is closing or submitting).
        UpdateDeferred {
            component: &'static str, to: u32, why: &'static str,
        } => Info, "update deferred", Class::Ignore, 60;
    }
}

/// Every event of every service, by the watcher module that reads it.
pub const ALL: &[(&str, &[EventSpec])] = &[
    ("router", RouterEvent::SPECS),
    ("control", ControlEvent::SPECS),
    ("signer", EpochEvent::SPECS),
    ("proxy", ProxyEvent::SPECS),
    ("audit", AuditEvent::SPECS),
    ("ledger", LedgerEvent::SPECS),
    ("updater", UpdateEvent::SPECS),
];

/// The watcher modules, one catalogue file each.
pub const MODULES: &[&str] =
    &["router", "control", "signer", "proxy", "audit", "ledger", "updater"];
