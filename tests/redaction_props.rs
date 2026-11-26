//! Property tests: streaming redaction must equal whole-text redaction for *any*
//! chunking, including cuts through the middle of an e-mail, a card number or a CPF.

use llm_relay::config::PiiKind;
use llm_relay::redact::Redactor;
use proptest::prelude::*;

const PII: &[&str] = &[
    "ana.silva@example.com",
    "joao+tag@mail.example.co.uk",
    "4111 1111 1111 1111",
    "4111-1111-1111-1111",
    "5500005555555559",
    "529.982.247-25",
    "52998224725",
    "123-45-6789",
    "192.168.10.255",
    "+55 11 91234-5678",
    "(11) 91234-5678",
    "415-555-2671",
];

const FILLER: &[&str] = &[
    "hello",
    "world",
    " ",
    "  ",
    "\n",
    ", ",
    ". ",
    "-",
    " - ",
    "42",
    "7",
    "2026-11-25",
    "a.b",
    "x@",
    "@",
    "e-mail:",
    "call",
    "(",
    ")",
    "+",
    "1111",
    " 22 ",
    "é",
    "ü",
    "…",
    "9",
    "..",
    "4111 1111",
];

fn text_strategy() -> impl Strategy<Value = String> {
    let piece = prop_oneof![
        3 => proptest::sample::select(FILLER),
        1 => proptest::sample::select(PII),
    ];
    proptest::collection::vec(piece, 0..40).prop_map(|parts| parts.concat())
}

/// Splits `text` at the given (sorted, deduplicated, char-aligned) offsets.
fn split(text: &str, cuts: &[usize]) -> Vec<String> {
    let mut points: Vec<usize> = cuts
        .iter()
        .map(|c| {
            let mut i = c % (text.len() + 1);
            while !text.is_char_boundary(i) {
                i += 1;
            }
            i
        })
        .collect();
    points.sort_unstable();
    points.dedup();
    let mut out = Vec::new();
    let mut at = 0;
    for p in points {
        out.push(text[at..p].to_owned());
        at = p;
    }
    out.push(text[at..].to_owned());
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    #[test]
    fn streaming_equals_batch_for_any_chunking(
        text in text_strategy(),
        cuts in proptest::collection::vec(0usize..2000, 0..12),
    ) {
        let redactor = Redactor::new(&PiiKind::ALL);
        let (expected, expected_count) = redactor.redact(&text);
        let mut stream = redactor.stream();
        let mut got = String::new();
        for chunk in split(&text, &cuts) {
            got.push_str(&stream.push(&chunk));
        }
        got.push_str(&stream.finish());
        prop_assert_eq!(got, expected);
        prop_assert_eq!(stream.redactions(), expected_count);
    }

    #[test]
    fn byte_at_a_time_streaming_equals_batch(text in text_strategy()) {
        let redactor = Redactor::new(&PiiKind::ALL);
        let mut stream = redactor.stream();
        let mut got = String::new();
        let mut buf = [0u8; 4];
        for c in text.chars() {
            got.push_str(&stream.push(c.encode_utf8(&mut buf)));
        }
        got.push_str(&stream.finish());
        prop_assert_eq!(got, redactor.redact(&text).0);
    }

    #[test]
    fn redacted_output_never_contains_a_known_pii_sample(
        before in "[a-z ]{0,20}",
        after in "[a-z ]{0,20}",
        pick in 0..PII.len(),
        cuts in proptest::collection::vec(0usize..200, 0..6),
    ) {
        let sample = PII[pick];
        let text = format!("{before} {sample} {after}");
        let redactor = Redactor::new(&PiiKind::ALL);
        let mut stream = redactor.stream();
        let mut got = String::new();
        for chunk in split(&text, &cuts) {
            got.push_str(&stream.push(&chunk));
        }
        got.push_str(&stream.finish());
        prop_assert!(!got.contains(sample), "leaked {sample:?} in {got:?}");
        prop_assert!(got.contains("[REDACTED:"));
    }
}
