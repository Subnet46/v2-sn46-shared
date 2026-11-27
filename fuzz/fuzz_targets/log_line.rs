//! Any outside text as a log detail. The line stays one line, the secret-shaped words are gone, and
//! the watcher would still see exactly one message with the event's fixed text.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_log::events::RouterEvent;
use sn46_log::{Detail, render};
use sn46_types::ids::UnixMillis;

fuzz_target!(|input: (&str, u64)| {
    let (raw, at) = input;
    let detail = Detail::from_untrusted(raw);
    assert!(detail.as_str().chars().count() <= 200);
    assert!(!detail.as_str().contains('"') && !detail.as_str().chars().any(char::is_control));
    let event = RouterEvent::MoneyStoreFailed { op: "hold", detail };
    let mut line = String::new();
    render(UnixMillis::new(at % 4_102_444_800_000), &event, 0, &mut line);
    assert!(!line.contains('\n'));
    let after = line.split_once(" sn46_router: ").expect("the target is on the line").1;
    assert!(after.starts_with("money store failed event=MoneyStoreFailed op=hold detail=\""));
    assert!(after.ends_with('"'));
    assert_eq!(
        after.matches('"').count(),
        2,
        "one quoted value, so the watcher masks it whole: {line}"
    );
});
