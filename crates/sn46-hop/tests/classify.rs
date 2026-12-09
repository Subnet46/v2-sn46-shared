//! The classifier's corner cases, one named test each. The table in
//! `campaigns/v2-prototype-20261126/corner-cases-wire.md` points here.

use sn46_hop::classify::{Signal, UsageError, UsageSeen, Verdict, classify};
use sn46_types::units::TokenCounts;

fn signal(data: &str) -> Signal {
    let verdict = classify(data.as_bytes());
    assert!(!verdict.unreadable, "{data}");
    verdict.signal
}

fn unreadable(data: &[u8]) -> Verdict<'_> {
    let verdict = classify(data);
    assert!(verdict.unreadable, "{}", String::from_utf8_lossy(data));
    assert_eq!(verdict.signal, Signal::Other);
    assert_eq!(verdict.usage, UsageSeen::Absent, "nothing is read from data that cannot be read");
    assert!(verdict.model.is_none());
    verdict
}

fn usage(object: &str) -> Result<(u64, u64, u64, u64), UsageError> {
    let data = format!(r#"{{"choices":[],"usage":{object}}}"#);
    let verdict = classify(data.as_bytes());
    assert_eq!(verdict.signal, Signal::Terminal, "{data}");
    let UsageSeen::Object(counts) = verdict.usage else { panic!("{data}: {:?}", verdict.usage) };
    counts.map(|t| (t.prompt(), t.cached(), t.completion(), t.reasoning()))
}

#[test]
fn tokens_terminals_errors_and_the_rest() {
    assert_eq!(signal(r#"{"choices":[{"delta":{"content":"Hi"}}]}"#), Signal::Token);
    assert_eq!(signal(r#"{"choices":[{"delta":{"reasoning_content":"Let"}}]}"#), Signal::Token);
    assert_eq!(signal(r#"{"choices":[{"delta":{"reasoning":"Let"}}]}"#), Signal::Token);
    assert_eq!(signal(r#"{"choices":[{"delta":{},"finish_reason":"length"}]}"#), Signal::Terminal);
    let both = r#"{"choices":[{"delta":{"content":"x"},"finish_reason":"stop"}]}"#;
    assert_eq!(signal(both), Signal::TokenTerminal);
    assert_eq!(signal(r#"{"error":{"message":"boom"}}"#), Signal::Error);
    assert_eq!(signal("[DONE]"), Signal::Done);
    assert_eq!(signal(r#"{"choices":[{"delta":{"role":"assistant"}}]}"#), Signal::Other);
    assert_eq!(signal("{}"), Signal::Other);
}

#[test]
fn a_finish_reason_is_told_apart_from_usage_alone() {
    let finished = |data: &str| classify(data.as_bytes()).finished;
    assert!(finished(r#"{"choices":[{"delta":{},"finish_reason":"stop"}]}"#));
    assert!(
        finished(r#"{"choices":[{"delta":{"content":"x"},"finish_reason":""}]}"#),
        "an empty one counts, as in v1"
    );
    assert!(!finished(r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#));
    assert!(!finished(r#"{"choices":[{"delta":{},"finish_reason":null}]}"#));
    assert!(!finished("[DONE]"));
    assert!(finished(r#"{"error":{"message":"x"},"choices":[{"finish_reason":"error"}]}"#));
}

#[test]
fn null_and_empty_fields_are_not_tokens() {
    let role = r#"{"id":"x","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}],"usage":null}"#;
    assert_eq!(signal(role), Signal::Other);
    let nulls = r#"{"choices":[{"delta":{"content":null,"reasoning_content":null,"tool_calls":null},"finish_reason":null}]}"#;
    assert_eq!(signal(nulls), Signal::Other);
    assert_eq!(signal(r#"{"choices":[{"delta":null}]}"#), Signal::Other);
    assert_eq!(signal(r#"{"error":null,"choices":[]}"#), Signal::Other);
}

#[test]
fn key_names_inside_content_text_are_text() {
    for text in [
        r#"\"finish_reason\":\"stop\""#,
        r#"\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":2},\"error\":{}"#,
        r#"[DONE]"#,
        r#"data: [DONE]\n\n"#,
        r#"a\\"#,
    ] {
        let data =
            format!(r#"{{"choices":[{{"delta":{{"content":"{text}"}},"finish_reason":null}}]}}"#);
        let verdict = classify(data.as_bytes());
        assert_eq!((verdict.signal, verdict.usage), (Signal::Token, UsageSeen::Absent), "{text}");
    }
}

#[test]
fn done_with_and_without_surrounding_space() {
    assert_eq!(signal("[DONE]"), Signal::Done);
    assert_eq!(signal("  [DONE] \t"), Signal::Done);
    // Anything else that merely contains it is not the end marker.
    unreadable(b"[DONE] x");
    unreadable(b"\"[DONE]\"");
    unreadable(b"[done]");
    unreadable(b"[ DONE ]");
}

#[test]
fn two_json_objects_in_one_event_are_unreadable() {
    let first = r#"{"choices":[{"delta":{"content":"hi"}}]}"#;
    let second = r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
    unreadable(format!("{first}\n{second}").as_bytes());
    unreadable(format!("{first}{second}").as_bytes());
    unreadable(format!("{first} [DONE]").as_bytes());
}

#[test]
fn empty_choices_with_usage_is_terminal() {
    let data = r#"{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}"#;
    assert_eq!(signal(data), Signal::Terminal);
    assert_eq!(usage(r#"{"prompt_tokens":3,"completion_tokens":2}"#), Ok((3, 0, 2, 0)));
}

#[test]
fn usage_that_is_not_an_object_is_terminal_without_counts() {
    for (value, wanted) in
        [("0", UsageSeen::NotAnObject), ("[]", UsageSeen::NotAnObject), ("null", UsageSeen::Absent)]
    {
        let data = format!(r#"{{"choices":[],"usage":{value}}}"#);
        let verdict = classify(data.as_bytes());
        assert_eq!(verdict.usage, wanted, "{value}");
        assert_eq!(verdict.signal == Signal::Terminal, value != "null", "{value}");
    }
}

#[test]
fn cached_tokens_in_both_spellings() {
    let standard = r#"{"prompt_tokens":2790,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":2560}}"#;
    assert_eq!(usage(standard), Ok((2790, 2560, 5, 0)));
    let vendor = r#"{"prompt_tokens":2790,"completion_tokens":5,"prompt_cache_hit_tokens":2560,"prompt_cache_miss_tokens":230}"#;
    assert_eq!(usage(vendor), Ok((2790, 2560, 5, 0)));
    let both = r#"{"prompt_tokens":2790,"completion_tokens":5,"prompt_cache_hit_tokens":2560,"prompt_tokens_details":{"cached_tokens":2560}}"#;
    assert_eq!(usage(both), Ok((2790, 2560, 5, 0)));
    let null_standard = r#"{"prompt_tokens":9,"completion_tokens":5,"prompt_cache_hit_tokens":4,"prompt_tokens_details":{"cached_tokens":null}}"#;
    assert_eq!(usage(null_standard), Ok((9, 4, 5, 0)));
    let null_details = r#"{"prompt_tokens":9,"completion_tokens":5,"prompt_tokens_details":null,"completion_tokens_details":null}"#;
    assert_eq!(usage(null_details), Ok((9, 0, 5, 0)));
}

#[test]
fn cached_spellings_that_disagree_are_an_error_value() {
    let object = r#"{"prompt_tokens":9,"completion_tokens":5,"prompt_cache_hit_tokens":4,"prompt_tokens_details":{"cached_tokens":0}}"#;
    assert_eq!(usage(object), Err(UsageError::CachedDisagree { standard: 0, vendor: 4 }));
}

#[test]
fn reasoning_tokens_are_read() {
    let object = r#"{"prompt_tokens":38,"completion_tokens":19,"completion_tokens_details":{"reasoning_tokens":16}}"#;
    assert_eq!(usage(object), Ok((38, 0, 19, 16)));
}

#[test]
fn impossible_counts_are_an_error_value_not_clamped() {
    let cached_above_prompt = r#"{"prompt_tokens":10,"completion_tokens":8,"prompt_tokens_details":{"cached_tokens":11}}"#;
    let counts = TokenCounts { prompt: 10, cached: 11, completion: 8, reasoning: 0 };
    assert_eq!(usage(cached_above_prompt), Err(UsageError::Impossible(counts)));
    let reasoning_above_completion = r#"{"prompt_tokens":10,"completion_tokens":8,"completion_tokens_details":{"reasoning_tokens":9}}"#;
    let counts = TokenCounts { prompt: 10, cached: 0, completion: 8, reasoning: 9 };
    assert_eq!(usage(reasoning_above_completion), Err(UsageError::Impossible(counts)));
    let vendor_above = r#"{"prompt_tokens":1,"completion_tokens":1,"prompt_cache_hit_tokens":2}"#;
    assert!(matches!(usage(vendor_above), Err(UsageError::Impossible(_))));
}

#[test]
fn negative_fractional_huge_and_quoted_counts_are_not_counts() {
    for bad in [
        "-1",
        "-0",
        "1.0",
        "1.5",
        "1e2",
        "1E0",
        "18446744073709551616",
        "\"5\"",
        "true",
        "[5]",
        "{}",
    ] {
        let object = format!(r#"{{"prompt_tokens":{bad},"completion_tokens":8}}"#);
        assert_eq!(usage(&object), Err(UsageError::NotACount), "{bad}");
        let nested = format!(
            r#"{{"prompt_tokens":9,"completion_tokens":8,"prompt_tokens_details":{{"cached_tokens":{bad}}}}}"#
        );
        assert_eq!(usage(&nested), Err(UsageError::NotACount), "{bad}");
    }
    let details_not_object =
        r#"{"prompt_tokens":9,"completion_tokens":8,"prompt_tokens_details":7}"#;
    assert_eq!(usage(details_not_object), Err(UsageError::NotACount));
    // The largest count a u64 holds is a count.
    let max = r#"{"prompt_tokens":18446744073709551615,"completion_tokens":0}"#;
    assert_eq!(usage(max), Ok((u64::MAX, 0, 0, 0)));
}

#[test]
fn usage_without_both_main_counts_is_missing() {
    assert_eq!(usage("{}"), Err(UsageError::Missing));
    assert_eq!(usage(r#"{"prompt_tokens":5}"#), Err(UsageError::Missing));
    assert_eq!(usage(r#"{"prompt_tokens":5,"completion_tokens":null}"#), Err(UsageError::Missing));
    assert_eq!(usage(r#"{"total_tokens":5}"#), Err(UsageError::Missing));
}

#[test]
fn a_count_given_twice_in_one_usage_object_is_an_error_value() {
    // A first-wins reader bills 5, a last-wins reader 6.
    let object = r#"{"prompt_tokens":5,"completion_tokens":1,"prompt_tokens":6}"#;
    assert_eq!(usage(object), Err(UsageError::Duplicate));
    let details = r#"{"prompt_tokens":5,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":1},"prompt_tokens_details":{"cached_tokens":2}}"#;
    assert_eq!(usage(details), Err(UsageError::Duplicate));
    let inner = r#"{"prompt_tokens":5,"completion_tokens":1,"prompt_tokens_details":{"cached_tokens":1,"cached_tokens":2}}"#;
    assert_eq!(usage(inner), Err(UsageError::Duplicate));
    let escaped = r#"{"prompt_tokens":5,"completion_tokens":1,"\u0070rompt_tokens":6}"#;
    assert_eq!(usage(escaped), Err(UsageError::Duplicate));
}

#[test]
fn two_usage_members_in_one_event_are_unreadable() {
    unreadable(br#"{"usage":{"prompt_tokens":1,"completion_tokens":1},"usage":{"prompt_tokens":2,"completion_tokens":2}}"#);
    unreadable(br#"{"usage":null,"usage":{"prompt_tokens":2,"completion_tokens":2}}"#);
}

#[test]
fn usage_nested_elsewhere_is_not_usage() {
    let data = r#"{"choices":[{"delta":{"content":"hi"}}],"x":{"usage":{"prompt_tokens":1,"completion_tokens":1}}}"#;
    let verdict = classify(data.as_bytes());
    assert_eq!((verdict.signal, verdict.usage), (Signal::Token, UsageSeen::Absent));
    let in_choice = r#"{"choices":[{"delta":{"content":"hi"},"usage":{"prompt_tokens":1,"completion_tokens":1}}]}"#;
    assert_eq!(classify(in_choice.as_bytes()).usage, UsageSeen::Absent);
}

#[test]
fn a_provider_error_inside_a_200_stream_wins_over_everything() {
    let with_token = r#"{"error":{"message":"overloaded"},"choices":[{"delta":{"content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
    let verdict = classify(with_token.as_bytes());
    assert_eq!(verdict.signal, Signal::Error);
    assert!(matches!(verdict.usage, UsageSeen::Object(Ok(_))), "what was read is still reported");
    assert_eq!(signal(r#"{"error":"a bare string"}"#), Signal::Error);
    assert_eq!(signal(r#"{"error":false,"choices":[]}"#), Signal::Error);
    assert_eq!(signal(r#"{"error":0}"#), Signal::Error);
    // Nested or textual, it is no error.
    let nested = r#"{"choices":[{"delta":{"content":"hi"}}],"meta":{"error":{"code":1}}}"#;
    assert_eq!(signal(nested), Signal::Token);
    unreadable(br#"{"error":{"message":"x"},"error":null}"#);
}

#[test]
fn tool_call_deltas_are_tokens() {
    let call = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"f","arguments":""}}]}}]}"#;
    let verdict = classify(call.as_bytes());
    assert_eq!(verdict.signal, Signal::Token);
    assert_eq!(verdict.tool_calls_bytes, 84);
    assert_eq!((verdict.visible_bytes, verdict.reasoning_bytes), (0, 0));
    assert_eq!(signal(r#"{"choices":[{"delta":{"tool_calls":[]}}]}"#), Signal::Other);
    assert_eq!(signal("{\"choices\":[{\"delta\":{\"tool_calls\":[ \n ]}}]}"), Signal::Other);
    assert_eq!(signal(r#"{"choices":[{"delta":{"tool_calls":[null]}}]}"#), Signal::Token);
    unreadable(br#"{"choices":[{"delta":{"tool_calls":{}}}]}"#);
}

#[test]
fn a_model_key_inside_text_or_a_tool_argument_is_not_the_model() {
    let data = r#"{"choices":[{"delta":{"content":"\"model\":\"in-text\"","model":"in-delta","tool_calls":[{"function":{"arguments":"{\"model\":\"in-args\"}"}}]}}],"x":{"model":"nested"},"model":"real"}"#;
    let verdict = classify(data.as_bytes());
    assert_eq!(verdict.model.map(|m| m.as_written()), Some(&b"real"[..]));
    let none = r#"{"choices":[{"delta":{"model":"in-delta"}}]}"#;
    assert!(classify(none.as_bytes()).model.is_none());
}

#[test]
fn the_first_top_level_model_string_is_the_model() {
    let verdict = classify(br#"{"model":null,"model":7,"model":"first","model":"second"}"#);
    assert!(!verdict.unreadable, "v1 does not refuse a second model either");
    assert!(verdict.model.unwrap().is("first"));
    // An escaped key is the same key; an escaped slash is the same id.
    let verdict = classify(br#"{"\u006dodel":"accounts\/fireworks\/models\/x"}"#);
    let model = verdict.model.unwrap();
    assert!(model.is("accounts/fireworks/models/x"));
    assert_eq!(model.as_written(), br"accounts\/fireworks\/models\/x");
    assert!(!model.is("accounts/fireworks/models/y"));
    assert!(!model.is("accounts/fireworks/models/"));
}

#[test]
fn a_known_key_given_twice_is_unreadable() {
    for data in [
        r#"{"choices":[{"delta":{"content":"","content":"hi"}}]}"#,
        r#"{"choices":[{"delta":{"content":"hi","\u0063ontent":""}}]}"#,
        r#"{"choices":[{"delta":{"content":"hi"},"delta":{}}]}"#,
        r#"{"choices":[{"finish_reason":null,"finish_reason":"stop"}]}"#,
        r#"{"choices":[],"choices":[{"delta":{"content":"hi"}}]}"#,
        r#"{"choices":[{"delta":{"tool_calls":null,"tool_calls":[1]}}]}"#,
        r#"{"choices":[{"delta":{"reasoning":"a","reasoning":"b"}}]}"#,
    ] {
        unreadable(data.as_bytes());
    }
    // A key the schema does not name may repeat: nothing is read from it.
    assert_eq!(
        signal(r#"{"x":1,"x":2,"choices":[{"delta":{"content":"hi","role":1,"role":2}}]}"#),
        Signal::Token
    );
}

#[test]
fn escaped_keys_are_the_same_keys() {
    assert_eq!(signal(r#"{"choices":[{"delta":{"\u0063ontent":"hi"}}]}"#), Signal::Token);
    assert_eq!(signal(r#"{"\u0065rror":{"message":"x"}}"#), Signal::Error);
    assert_eq!(
        signal(r#"{"\u0063hoices":[{"\u0064elta":{},"finish\u005freason":"stop"}]}"#),
        Signal::Terminal
    );
}

#[test]
fn keys_that_differ_by_case_are_other_keys() {
    assert_eq!(signal(r#"{"Choices":[{"delta":{"content":"hi"}}]}"#), Signal::Other);
    assert_eq!(signal(r#"{"choices":[{"Delta":{"content":"hi"}}]}"#), Signal::Other);
    assert_eq!(signal(r#"{"choices":[{"delta":{"Content":"hi"}}]}"#), Signal::Other);
    assert_eq!(signal(r#"{"Error":{"message":"x"}}"#), Signal::Other);
}

#[test]
fn a_key_with_an_escaped_quote_does_not_end_early() {
    assert_eq!(signal(r#"{"x\"error":1,"choices":[{"delta":{"content":"hi"}}]}"#), Signal::Token);
    assert_eq!(signal(r#"{"x\\":1,"error":{"message":"boom"}}"#), Signal::Error);
    assert_eq!(signal(r#"{"a\":{\"error\":1}":2}"#), Signal::Other);
}

#[test]
fn keys_in_the_wrong_place_do_not_count() {
    assert_eq!(
        signal(r#"{"finish_reason":"stop","choices":[{"delta":{"content":"hi"}}]}"#),
        Signal::Token
    );
    assert_eq!(
        signal(
            r#"{"choices":[{"delta":{"role":"assistant"},"reasoning_details":[{"content":"x"}]}]}"#
        ),
        Signal::Other
    );
    assert_eq!(signal(r#"{"choices":[{"message":{"content":"x"}}]}"#), Signal::Other);
    assert_eq!(signal(r#"{"delta":{"content":"x"}}"#), Signal::Other);
    assert_eq!(signal(r#"{"choices":[{"delta":{"finish_reason":"stop"}}]}"#), Signal::Other);
}

#[test]
fn wrong_types_are_unreadable() {
    for data in [
        r#"{"choices":[{"delta":{"content":5}}]}"#,
        r#"{"choices":[{"delta":{"content":["hi"]}}]}"#,
        r#"{"choices":[{"delta":{"content":"hi"},"finish_reason":1}]}"#,
        r#"{"choices":[{"delta":"hi"}]}"#,
        r#"{"choices":null}"#,
        r#"{"choices":{}}"#,
        r#"{"choices":["hi"]}"#,
        r#"{"choices":[null]}"#,
        r#""a string""#,
        "5",
        "null",
        "[]",
    ] {
        unreadable(data.as_bytes());
    }
}

#[test]
fn broken_json_is_unreadable() {
    for data in [
        &br#"{"choices":[{"delta":{"content":"hi"}"#[..],
        br#"{"choices":[{"delta":{"content":"hi"}}]} x"#,
        br#"{"created":01,"choices":[{"delta":{"content":"hi"}}]}"#,
        b"{\"choices\":[{\"delta\":{\"content\":\"a\tb\"}}]}",
        b"{\"choices\":[{\"delta\":{\"content\":\"a\0b\"}}]}",
        br#"{"choices":[{"delta":{"content":"\ud800"}}]}"#,
        br#"{"choices":[{"delta":{"content":"hi"}}],}"#,
        br#"{"choices":[{"delta":{"content":"hi"}},]}"#,
        br#"{'choices':[]}"#,
        br#"{"choices":[] /* comment */}"#,
        b"\xEF\xBB\xBF{\"choices\":[]}",
        b"",
        b"   ",
        b"not json",
    ] {
        unreadable(data);
    }
}

#[test]
fn spaced_and_pretty_printed_json_reads_the_same() {
    let spaced =
        r#"{ "choices" : [ { "delta" : { "content" : "hi" } , "finish_reason" : "stop" } ] }"#;
    assert_eq!(signal(spaced), Signal::TokenTerminal);
    let pretty = "{\n  \"choices\": [\n    {\n      \"delta\": {\r\n\t\"content\": \"hi\"\n      }\n    }\n  ]\n}";
    assert_eq!(signal(pretty), Signal::Token);
}

#[test]
fn odd_numbers_in_fields_nobody_reads_pass() {
    let data = r#"{"created":1e999,"x":-0,"y":12345678901234567890123,"z":0.1e-7,"choices":[{"delta":{"content":"hi"}}]}"#;
    assert_eq!(signal(data), Signal::Token);
}

#[test]
fn text_lengths_count_decoded_utf8_bytes_once() {
    let data = "{\"choices\":[{\"delta\":{\"content\":\"h\u{e9}llo \u{1F600}\",\"reasoning_content\":\"abc\",\"reasoning\":\"abc\"}}]}";
    let verdict = classify(data.as_bytes());
    assert_eq!(
        (verdict.visible_bytes, verdict.reasoning_bytes),
        (11, 3),
        "both reasoning spellings carry one text"
    );
    let escaped = r#"{"choices":[{"delta":{"content":"a\n\"\u00e9\ud83d\ude00\\"}}]}"#;
    assert_eq!(
        classify(escaped.as_bytes()).visible_bytes,
        10,
        "escapes count as what they decode to"
    );
    let alias_only = r#"{"choices":[{"delta":{"reasoning":"abcd"}}]}"#;
    assert_eq!(classify(alias_only.as_bytes()).reasoning_bytes, 4);
    assert_eq!(classify(alias_only.as_bytes()).reasoning_content_bytes, 0);
    let null_main = r#"{"choices":[{"delta":{"reasoning_content":null,"reasoning":"abcd"}}]}"#;
    assert_eq!(classify(null_main.as_bytes()).reasoning_bytes, 4);
    assert_eq!(
        classify(null_main.as_bytes()).reasoning_content_bytes,
        0,
        "only the alias had text"
    );
    assert_eq!(classify(data.as_bytes()).reasoning_content_bytes, 3);
    let two_choices =
        r#"{"choices":[{"delta":{"content":"ab"}},{"delta":{"content":"cde","reasoning":"f"}}]}"#;
    let verdict = classify(two_choices.as_bytes());
    assert_eq!((verdict.visible_bytes, verdict.reasoning_bytes), (5, 1));
}

#[test]
fn nesting_is_bounded_in_fields_nobody_reads() {
    let nested = |levels: usize| {
        format!(
            r#"{{"x":{}{},"choices":[{{"delta":{{"content":"hi"}}}}]}}"#,
            "[".repeat(levels),
            "]".repeat(levels)
        )
    };
    assert_eq!(signal(&nested(63)), Signal::Token);
    unreadable(nested(64).as_bytes());
    unreadable(nested(100_000).as_bytes());
    // Inside a delta four levels are already open.
    let in_delta = |levels: usize| {
        format!(
            r#"{{"choices":[{{"delta":{{"content":"hi","x":{}{}}}}}]}}"#,
            "[".repeat(levels),
            "]".repeat(levels)
        )
    };
    assert_eq!(signal(&in_delta(60)), Signal::Token);
    unreadable(in_delta(61).as_bytes());
}

#[test]
fn invalid_utf8_anywhere_is_unreadable() {
    unreadable(b"{\"id\":\"\xff\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}");
    unreadable(b"{\"choices\":[{\"delta\":{\"content\":\"\xe2\x82\"}}]}");
    unreadable(b"{\"\xc0\xaf\":1}");
}

#[test]
fn an_array_in_place_of_a_struct_is_unreadable() {
    // serde's derive would read these by position (v1 says Token for each).
    unreadable(br#"[[[{"content":"hi"},null]],null,null]"#);
    unreadable(br#"{"choices":[[{"content":"hi"},"stop"]]}"#);
    unreadable(br#"{"choices":[{"delta":["hi"]}]}"#);
}

#[test]
fn a_non_streaming_body_reads_as_terminal_with_usage() {
    let body = r#"{"id":"x","object":"chat.completion","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"OK"},"finish_reason":"stop"}],"usage":{"prompt_tokens":6,"completion_tokens":2}}"#;
    let verdict = classify(body.as_bytes());
    assert_eq!(verdict.signal, Signal::Terminal);
    assert_eq!(verdict.visible_bytes, 2, "its text is measured for our own count");
    assert_eq!(verdict.own_tokens(), 1);
    assert!(matches!(verdict.usage, UsageSeen::Object(Ok(_))));
}

#[test]
fn only_json_whitespace_is_trimmed_around_the_data() {
    // A form feed is ASCII whitespace but not JSON whitespace: no JSON parser reads `\x0c{..}`.
    unreadable(b"\x0c{\"choices\":[{\"delta\":{\"content\":\"Hi\"}}]}");
    unreadable(b"{\"choices\":[]}\x0c");
    assert_eq!(signal(" \t\r\n{\"error\":{}}\n "), Signal::Error);
    assert_eq!(signal("\n[DONE]\r\n"), Signal::Done);
}

/// Records what a cleaner would be told, for the editor hooks.
#[derive(Default)]
struct Recorder {
    strip: Vec<(sn46_hop::classify::Scope, &'static str)>,
    cuts: Vec<std::ops::Range<usize>>,
    objects: Vec<std::ops::Range<usize>>,
    reasons: Vec<std::ops::Range<usize>>,
}

impl sn46_hop::classify::Editor for Recorder {
    fn strips(&self, scope: sn46_hop::classify::Scope, key: &[u8]) -> bool {
        self.strip.iter().any(|(s, k)| *s == scope && k.as_bytes() == key)
    }
    fn model(&mut self, _: std::ops::Range<usize>) {}
    fn id(&mut self, _: std::ops::Range<usize>) {}
    fn cut(&mut self, span: std::ops::Range<usize>) {
        self.cuts.push(span);
    }
    fn object(&mut self, value: std::ops::Range<usize>) {
        self.objects.push(value);
    }
    fn finish_reason(&mut self, value: std::ops::Range<usize>) {
        self.reasons.push(value);
    }
}

fn cut_text(data: &str, cuts: &[std::ops::Range<usize>]) -> String {
    let mut out = String::new();
    let mut done = 0;
    for cut in cuts {
        out.push_str(&data[done..cut.start]);
        done = cut.end;
    }
    out.push_str(&data[done..]);
    out
}

#[test]
fn a_message_that_is_neither_object_nor_null_is_unreadable() {
    unreadable(br#"{"choices":[{"message":"hi"}]}"#);
    unreadable(br#"{"choices":[{"message":[1]}]}"#);
    unreadable(br#"{"choices":[{"message":3}]}"#);
    assert_eq!(
        signal(r#"{"choices":[{"message":null,"finish_reason":"stop"}]}"#),
        Signal::Terminal
    );
}

#[test]
fn usage_details_and_tool_calls_offer_their_members_to_the_editor() {
    use sn46_hop::classify::{Scope, read};
    let data = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"f"},"x_vendor":1},7]}}],"usage":{"prompt_tokens":3,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":1,"audio_tokens":0}}}"#;
    let mut editor = Recorder {
        strip: vec![(Scope::ToolCall, "x_vendor"), (Scope::UsageDetails, "audio_tokens")],
        ..Recorder::default()
    };
    let (verdict, offset) = read(data.as_bytes(), &mut editor);
    assert_eq!(offset, 0);
    assert_eq!(verdict.signal, Signal::TokenTerminal);
    let UsageSeen::Object(Ok(tokens)) = verdict.usage else { panic!("{:?}", verdict.usage) };
    assert_eq!(tokens.cached(), 1, "a cut details member still counts");
    let cleaned = cut_text(data, &editor.cuts);
    assert!(!cleaned.contains("x_vendor") && !cleaned.contains("audio_tokens"), "{cleaned}");
    assert!(cleaned.contains(r#""function":{"name":"f"}}"#), "{cleaned}");
    serde_json::from_str::<serde_json::Value>(&cleaned).expect("still JSON");
}

#[test]
fn no_edit_is_offered_inside_a_member_that_is_cut_whole() {
    use sn46_hop::classify::{Scope, read};
    let data = r#"{"choices":[{"delta":{"tool_calls":[{"x_vendor":1}]}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"prompt_tokens_details":{"audio_tokens":0}}}"#;
    let mut editor = Recorder {
        strip: vec![
            (Scope::Delta, "tool_calls"),
            (Scope::ToolCall, "x_vendor"),
            (Scope::Usage, "prompt_tokens_details"),
            (Scope::UsageDetails, "audio_tokens"),
        ],
        ..Recorder::default()
    };
    read(data.as_bytes(), &mut editor);
    assert_eq!(editor.cuts.len(), 2, "only the two outer members: {:?}", editor.cuts);
    serde_json::from_str::<serde_json::Value>(&cut_text(data, &editor.cuts)).expect("still JSON");
}

#[test]
fn the_object_and_finish_reason_values_are_offered_to_the_editor() {
    use sn46_hop::classify::read;
    let data = r#"{"object":"x.chunk","choices":[{"finish_reason":"eos"},{"finish_reason":null}]}"#;
    let mut editor = Recorder::default();
    read(data.as_bytes(), &mut editor);
    let texts: Vec<&str> = editor.objects.iter().map(|r| &data[r.clone()]).collect();
    assert_eq!(texts, [r#""x.chunk""#]);
    let reasons: Vec<&str> = editor.reasons.iter().map(|r| &data[r.clone()]).collect();
    assert_eq!(reasons, [r#""eos""#], "a null reason is not offered");
}

#[test]
fn a_second_details_object_is_offered_to_the_editor_too() {
    use sn46_hop::classify::{Scope, read};
    let data = r#"{"usage":{"prompt_tokens":1,"completion_tokens":1,"prompt_tokens_details":{"x":1},"prompt_tokens_details":{"x":2}}}"#;
    let mut editor = Recorder { strip: vec![(Scope::UsageDetails, "x")], ..Recorder::default() };
    let (verdict, _) = read(data.as_bytes(), &mut editor);
    assert_eq!(verdict.usage, UsageSeen::Object(Err(UsageError::Duplicate)));
    assert_eq!(editor.cuts.len(), 2, "both details objects: {:?}", editor.cuts);
}

#[test]
fn refusal_text_is_measured_but_is_no_token() {
    let verdict = classify(br#"{"choices":[{"delta":{"refusal":"I can\u00e9t"}}]}"#);
    assert_eq!(
        (verdict.signal, verdict.refusal_bytes),
        (Signal::Other, 8),
        "an escaped e-acute is 2 bytes"
    );
    assert_eq!(verdict.own_tokens(), 2, "refusal text sent is output in our estimate");
    let twice = classify(br#"{"choices":[{"delta":{"refusal":"ab","refusal":"c"}}]}"#);
    assert_eq!(
        twice.refusal_bytes, 1,
        "a repeated key counts its last value, as a client reads it"
    );
    let then_null = classify(br#"{"choices":[{"delta":{"refusal":"abcd","refusal":null}}]}"#);
    assert_eq!(then_null.refusal_bytes, 0, "a last null leaves no refusal text");
    assert_eq!(classify(br#"{"choices":[{"delta":{"refusal":null}}]}"#).refusal_bytes, 0);
}

#[test]
fn our_own_count_is_a_token_per_four_bytes_and_one_at_least() {
    let one = r#"{"choices":[{"delta":{"content":"hi"}}]}"#;
    assert_eq!(classify(one.as_bytes()).own_tokens(), 1);
    // A provider that packs many tokens into one event.
    let packed =
        r#"{"choices":[{"delta":{"content":"The quick brown fox jumps over the lazy dog."}}]}"#;
    assert_eq!(classify(packed.as_bytes()).own_tokens(), 11);
    // Chinese, written raw or escaped: 3 bytes a character.
    let raw = "{\"choices\":[{\"delta\":{\"content\":\"\u{4e2d}\u{6587}\u{5b57}\u{7b26}\"}}]}";
    let escaped = r#"{"choices":[{"delta":{"content":"中文字符"}}]}"#;
    assert_eq!(classify(raw.as_bytes()).own_tokens(), 3);
    assert_eq!(classify(escaped.as_bytes()).own_tokens(), 3);
    let reasoning = r#"{"choices":[{"delta":{"reasoning_content":"abcdefgh","content":"ijkl"}}]}"#;
    let verdict = classify(reasoning.as_bytes());
    assert_eq!(verdict.own_tokens(), 3);
    assert_eq!(verdict.tokens_in(verdict.visible_bytes), 1, "the parts the caller adds up");
    let usage_only = r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}"#;
    assert_eq!(classify(usage_only.as_bytes()).own_tokens(), 0);
}

#[test]
fn tool_calls_count_their_generated_text_not_the_json_around_it() {
    // Codex gate 2: arguments streamed a byte at a time repeat ~40 bytes of JSON each.
    let fragment =
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"x"}}]}}]}"#;
    let verdict = classify(fragment.as_bytes());
    assert_eq!((verdict.tool_text_bytes, verdict.own_tokens()), (1, 1));
    assert!(verdict.tool_calls_bytes > 40, "the array is still measured for the cut");
    let named = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Paris\"}","x_vendor":"a long vendor value"}}]}}]}"#;
    assert_eq!(classify(named.as_bytes()).tool_text_bytes, 11 + 16, "name and decoded arguments");
}

#[test]
fn a_non_streaming_message_is_measured_but_not_classified() {
    let body = r#"{"choices":[{"index":0,"message":{"role":"assistant","content":"abcdefgh","reasoning_content":"ijkl","tool_calls":[{"id":"c","type":"function","function":{"name":"f","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}"#;
    let verdict = classify(body.as_bytes());
    assert_eq!(verdict.signal, Signal::Terminal, "no token is read from a message");
    assert_eq!((verdict.visible_bytes, verdict.reasoning_bytes), (8, 4));
    assert!(verdict.tool_calls_bytes > 0);
    let empty =
        r#"{"choices":[{"message":{"content":null,"tool_calls":[]},"finish_reason":"stop"}]}"#;
    let verdict = classify(empty.as_bytes());
    assert_eq!((verdict.visible_bytes, verdict.tool_calls_bytes, verdict.own_tokens()), (0, 0, 0));
    // A non-streamed refusal is output too (Codex gate 2).
    let refusal = r#"{"choices":[{"message":{"content":null,"refusal":"abcdefgh"}}]}"#;
    let verdict = classify(refusal.as_bytes());
    assert_eq!((verdict.refusal_bytes, verdict.own_tokens()), (8, 2));
    // A repeated message: the last counts, as a last-value reader sees it (Codex gate 3).
    let twice = r#"{"choices":[{"message":{"content":"abcdefgh"},"message":{"content":""}}]}"#;
    assert_eq!(classify(twice.as_bytes()).own_tokens(), 0);
    let then_null = r#"{"choices":[{"message":{"content":"abcdefgh"},"message":null}]}"#;
    assert_eq!(classify(then_null.as_bytes()).visible_bytes, 0);
    let two_choices =
        r#"{"choices":[{"message":{"content":"abcd"}},{"message":{"content":"efgh"}}]}"#;
    assert_eq!(classify(two_choices.as_bytes()).visible_bytes, 8, "each choice's message counts");
    // A repeated key's last value counts, tool calls included (Codex gate 1).
    let repeated = r#"{"choices":[{"message":{"tool_calls":[{"id":"c"}],"tool_calls":[]}}]}"#;
    assert_eq!(classify(repeated.as_bytes()).tool_calls_bytes, 0);
}
