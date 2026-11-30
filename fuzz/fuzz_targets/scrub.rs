//! Any provider text. What may be shown to a customer never carries a provider's name, a link, a
//! line break or more than the size limit, and the error body it lands in is always valid JSON.
#![no_main]
use libfuzzer_sys::fuzz_target;
use sn46_types::error::{ClientFault, ClientFaultKind, Failure, SCRUBBED_MAX_CHARS, Scrubbed};
use sn46_types::ids::Model;

fuzz_target!(|input: (&str, &str)| {
    let (raw, upstream_model) = input;
    let scrubbed = Scrubbed::from_provider(raw, Model::DeepSeekV41Flash, upstream_model);
    let text = scrubbed.as_str().to_owned();
    let text = text.as_str();
    assert!(!text.is_empty());
    assert!(text.chars().count() <= SCRUBBED_MAX_CHARS);
    assert!(!text.chars().any(char::is_control));
    let lower = text.replace(Model::DeepSeekV41Flash.public_id(), " ").to_ascii_lowercase();
    for hidden in [
        "deepinfra",
        "cheaperinference",
        "surplus",
        "runware",
        "openrouter",
        "bittensor",
        "sn46",
        "://",
    ] {
        assert!(!lower.contains(hidden), "{hidden:?} leaked: {text:?} from {raw:?}");
    }
    // Scrubbing something already scrubbed changes nothing more that matters: still clean.
    let twice = Scrubbed::from_provider(text, Model::DeepSeekV41Flash, "");
    assert!(twice.as_str().chars().count() <= SCRUBBED_MAX_CHARS);
    let public = Failure::Client(ClientFault { kind: ClientFaultKind::Other, message: scrubbed })
        .public()
        .expect("a client fault is told to the customer");
    let json = public.to_json();
    let parsed: serde_json::Value =
        serde_json::from_str(&json).expect("the error body is valid JSON");
    assert_eq!(parsed["error"]["message"].as_str(), Some(text));
});
