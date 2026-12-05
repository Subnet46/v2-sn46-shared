//! Any bytes as each JSON body of the hop and as a completion query: never a panic, and what
//! parses writes back to something that parses to the same value.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_hop::format::{CompletionsPage, CompletionsQuery, QUERY_LEN, Refused, State};

fuzz_target!(|data: &[u8]| {
    if let Ok(r) = Refused::from_body(data) {
        assert_eq!(Refused::from_body(&r.to_body()), Ok(r));
    }
    if let Ok(s) = State::from_body(data) {
        assert_eq!(State::from_body(&s.to_body().expect("checked state writes")), Ok(s));
    }
    if let Ok(p) = CompletionsPage::from_body(data) {
        assert_eq!(CompletionsPage::from_body(&p.to_body().expect("checked page writes")), Ok(p));
    }
    if let Ok(b) = <&[u8; QUERY_LEN]>::try_from(data.get(..QUERY_LEN).unwrap_or(&[])) {
        if let Ok(q) = CompletionsQuery::from_bytes(b) {
            assert_eq!(&q.to_bytes(), b, "one spelling");
        }
    }
});
