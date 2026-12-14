//! Two bytes of status and any bytes as the head of a proxy's answer. Reading never panics. A
//! head that reads writes back, in the new form, to bytes that read as the same head: a new form
//! round-trips, and an old form keeps its meaning written anew. An old form reads to what the
//! router made of it before `head.rs` (its `refusal` and `full_numbers`, transcribed in the hop's
//! tests), and no body reads as both an old form and a new one.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_hop::format::Refused;
use sn46_hop::head::{HEAD_BYTES_MAX, Head};

#[path = "../../crates/sn46-hop/tests/common/mod.rs"]
mod common;
use common::old_router::{Today, old_full_numbers, old_refusal, reads};

fuzz_target!(|data: &[u8]| {
    let Some((status, body)) = data.split_first_chunk::<2>() else { return };
    let status = u16::from_be_bytes(*status);
    let read = Head::from_response(status, body);
    if let Ok(head) = &read {
        let (http, written) = head.to_response();
        assert!(written.len() <= HEAD_BYTES_MAX);
        assert_eq!(Head::from_response(http, &written).as_ref(), Ok(head));
        assert!(Head::from_legacy(http, &written).is_err(), "a new form is no old form");
    }
    let legacy = Head::from_legacy(status, body);
    let was = old_refusal(status, body);
    assert_eq!(reads(&legacy), was);
    let Ok(head) = legacy else { return };
    assert_eq!(read.as_ref(), Ok(&head), "an old form is read as the old form");
    if let Ok(Refused::Busy { group }) = Refused::from_body(body) {
        for sent_to in [group.id, group.id.wrapping_add(1)] {
            let old = (was == Today::Full).then(|| old_full_numbers(sent_to, group)).flatten();
            assert_eq!(head.full_for(sent_to).map(|g| (g.capacity, g.in_flight)), old);
        }
    }
});
