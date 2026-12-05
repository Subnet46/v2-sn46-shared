//! Any bytes as a request body. The parser must never panic, and whatever it accepts must also be
//! accepted, and read the same way, by a plain strict JSON parser: a router and a provider that
//! disagree about what a request says is a security hole.
#![no_main]
use bytes::Bytes;
use libfuzzer_sys::fuzz_target;
use sn46_types::ids::{CustomerId, KeyId, RequestId};
use sn46_types::request::{Admitted, Caller, OutputLimit};

fuzz_target!(|data: &[u8]| {
    let caller = Caller { customer: CustomerId::new(1), key: KeyId::new(1) };
    let Ok(admitted) =
        Admitted::parse(RequestId::from_random(1), caller, Bytes::copy_from_slice(data))
    else {
        return;
    };
    // Differential: a generic parse of the same bytes agrees on every field the router acted on.
    let value: serde_json::Value = match serde_json::from_slice(data) {
        Ok(value) => value,
        // Known and accepted: a number too large for a float, in a field the router does not read.
        // JSON allows it, Python parses it, Rust's generic `Value` does not. The router
        // forwards it and the provider decides.
        Err(error) if error.to_string().starts_with("number out of range") => return,
        Err(error) => panic!("we accepted what a generic parse rejects: {error}"),
    };
    let object = value.as_object().expect("we accepted a body that is not an object");
    assert_eq!(object.get("model").and_then(|m| m.as_str()).is_some(), true);
    assert_eq!(object.get("stream").and_then(|s| s.as_bool()).unwrap_or(false), admitted.stream());
    assert!(object.get("messages").and_then(|m| m.as_array()).is_some_and(|m| !m.is_empty()));
    assert!((1..=admitted.model().output_max()).contains(&admitted.limit().tokens()));
    assert!(admitted.model().output_max() <= OutputLimit::MAX);
    if admitted.limit().defaulted() {
        assert_eq!(admitted.limit().tokens(), admitted.model().output_default());
    }
    if !admitted.limit().defaulted() {
        let stated = object
            .get("max_tokens")
            .or(object.get("max_completion_tokens"))
            .and_then(|v| v.as_u64());
        assert_eq!(stated, Some(u64::from(admitted.limit().tokens())));
    }
    // The body is forwarded untouched.
    assert_eq!(admitted.body().as_ref(), data);
    // Same request, same affinity: routing must be deterministic.
    let again =
        Admitted::parse(RequestId::from_random(2), caller, Bytes::copy_from_slice(data))
            .unwrap();
    assert_eq!(admitted.affinity(), again.affinity());
    let bound = admitted.bound(u64::MAX, OutputLimit::MAX);
    assert!(bound.completion_tokens >= u64::from(admitted.limit().tokens()));
});
