//! PII redaction for whole texts and for token streams.
//!
//! Detection is deliberately *context-free*: whether a span is PII depends only on the
//! characters of the span, never on its neighbours. That property is what makes
//! streaming redaction sound. [`StreamRedactor`] may cut the stream anywhere it likes
//! as long as it never cuts through something that could still become (or stop being)
//! a match, and then the output is byte-for-byte what [`Redactor::redact`] would have
//! produced for the concatenated text. The property test in `tests/redaction_props.rs`
//! checks exactly that for arbitrary chunkings.
//!
//! Every PII shape is made of "run" characters (digits and ` ()+-.`) or is a single
//! whitespace-free word (e-mail addresses). The streamer therefore holds back (a) the
//! trailing word and (b) the trailing run, and releases everything before them.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::config::PiiKind;

/// Most bytes ever withheld while waiting for a possible match to complete. A single
/// run or word longer than this is flushed early and cannot be matched across the cut.
pub const MAX_HOLD_BYTES: usize = 512;

static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,3}\.[A-Za-z]{2,24}",
    )
    .expect("static email regex")
});
static PHONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:\+\d{1,3}[ \-]?)?(?:\(\d{2,3}\)[ \-]?|\d{2,3}[ \-]?)\d{4,5}[ \-]?\d{4}|(?:\+1[ \-]?)?\(?\d{3}\)?[ \-]\d{3}[ \-]\d{4}",
    )
    .expect("static phone regex")
});
static CPF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}").expect("static cpf regex"));
static SSN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d{3}-\d{2}-\d{4}").expect("static ssn regex"));
static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\d{1,3}(?:\.\d{1,3}){3}").expect("static ipv4 regex"));

/// A detected PII span (byte offsets into the scanned text).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: PiiKind,
}

/// Redacts a configurable set of PII kinds.
#[derive(Debug, Clone)]
pub struct Redactor {
    kinds: HashSet<PiiKind>,
}

impl Redactor {
    pub fn new(kinds: &[PiiKind]) -> Self {
        Self {
            kinds: kinds.iter().copied().collect(),
        }
    }

    fn enabled(&self, kind: PiiKind) -> bool {
        self.kinds.contains(&kind)
    }

    /// Finds non-overlapping PII spans, earliest first; on a tie the longest wins.
    pub fn find_spans(&self, text: &str) -> Vec<Span> {
        let mut spans = Vec::new();
        if self.enabled(PiiKind::Email) {
            collect(&EMAIL, text, PiiKind::Email, |_| true, &mut spans);
        }
        if self.enabled(PiiKind::CreditCard) {
            find_cards(text, &mut spans);
        }
        if self.enabled(PiiKind::Cpf) {
            collect(&CPF, text, PiiKind::Cpf, valid_cpf, &mut spans);
        }
        if self.enabled(PiiKind::Ssn) {
            collect(&SSN, text, PiiKind::Ssn, valid_ssn, &mut spans);
        }
        if self.enabled(PiiKind::Phone) {
            collect(&PHONE, text, PiiKind::Phone, |_| true, &mut spans);
        }
        if self.enabled(PiiKind::Ipv4) {
            collect(&IPV4, text, PiiKind::Ipv4, valid_ipv4, &mut spans);
        }
        spans.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
        let mut kept: Vec<Span> = Vec::with_capacity(spans.len());
        for s in spans {
            if kept.last().is_none_or(|last| s.start >= last.end) {
                kept.push(s);
            }
        }
        kept
    }

    /// Returns the redacted text and the number of spans replaced.
    pub fn redact(&self, text: &str) -> (String, usize) {
        let spans = self.find_spans(text);
        let mut out = String::with_capacity(text.len());
        let mut at = 0;
        for s in &spans {
            out.push_str(&text[at..s.start]);
            out.push_str(&placeholder(s.kind));
            at = s.end;
        }
        out.push_str(&text[at..]);
        (out, spans.len())
    }

    /// Starts an incremental redactor for one text stream.
    pub fn stream(&self) -> StreamRedactor {
        StreamRedactor {
            redactor: self.clone(),
            pending: String::new(),
            redactions: 0,
        }
    }
}

fn placeholder(kind: PiiKind) -> String {
    format!("[REDACTED:{}]", kind.label())
}

fn collect(
    re: &Regex,
    text: &str,
    kind: PiiKind,
    valid: impl Fn(&str) -> bool,
    out: &mut Vec<Span>,
) {
    for m in re.find_iter(text) {
        if valid(m.as_str()) {
            out.push(Span {
                start: m.start(),
                end: m.end(),
                kind,
            });
        }
    }
}

fn digits_of(s: &str) -> Vec<u32> {
    s.chars().filter_map(|c| c.to_digit(10)).collect()
}

fn luhn(digits: &[u8]) -> bool {
    let sum: u32 = digits
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &d)| {
            let d = u32::from(d);
            if i % 2 == 1 {
                let x = d * 2;
                if x > 9 { x - 9 } else { x }
            } else {
                d
            }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// Payment card numbers: 13-19 digits, optionally grouped by single spaces or dashes,
/// passing the Luhn check. Longest valid window starting at the leftmost digit wins.
fn find_cards(text: &str, out: &mut Vec<Span>) {
    let bytes = text.as_bytes();
    let digits: Vec<(usize, u8)> = bytes
        .iter()
        .enumerate()
        .filter(|(_, b)| b.is_ascii_digit())
        .map(|(i, b)| (i, b - b'0'))
        .collect();
    let linked = |a: usize, b: usize| {
        let gap = digits[b].0 - digits[a].0;
        gap == 1 || (gap == 2 && matches!(bytes[digits[a].0 + 1], b' ' | b'-'))
    };
    let mut i = 0;
    while i < digits.len() {
        let mut max = 1;
        while i + max < digits.len() && max < 19 && linked(i + max - 1, i + max) {
            max += 1;
        }
        let hit = (13..=max).rev().find(|&len| {
            let window: Vec<u8> = digits[i..i + len].iter().map(|d| d.1).collect();
            luhn(&window)
        });
        match hit {
            Some(len) => {
                out.push(Span {
                    start: digits[i].0,
                    end: digits[i + len - 1].0 + 1,
                    kind: PiiKind::CreditCard,
                });
                i += len;
            }
            None => i += 1,
        }
    }
}

/// Brazilian CPF: 11 digits with two mod-11 check digits; repeated digits are invalid.
fn valid_cpf(candidate: &str) -> bool {
    let d = digits_of(candidate);
    if d.len() != 11 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let check = |n: usize| {
        let sum: u32 = d[..n]
            .iter()
            .enumerate()
            .map(|(i, &x)| x * (n as u32 + 1 - i as u32))
            .sum();
        (sum * 10 % 11) % 10
    };
    check(9) == d[9] && check(10) == d[10]
}

/// US SSN: excludes the never-issued 000, 666 and 9xx areas, group 00 and serial 0000.
fn valid_ssn(candidate: &str) -> bool {
    let parts: Vec<&str> = candidate.split('-').collect();
    let [area, group, serial] = parts.as_slice() else {
        return false;
    };
    !(*area == "000"
        || *area == "666"
        || area.starts_with('9')
        || *group == "00"
        || *serial == "0000")
}

fn valid_ipv4(candidate: &str) -> bool {
    candidate
        .split('.')
        .all(|octet| octet.parse::<u16>().is_ok_and(|n| n <= 255))
}

/// Characters that can occur inside a numeric PII span.
fn is_run_char(c: char) -> bool {
    c.is_ascii_digit() || matches!(c, ' ' | '(' | ')' | '+' | '-' | '.')
}

/// Incremental redaction over a stream of text deltas.
///
/// Output lags the input by at most the trailing word or numeric run; [`finish`]
/// releases whatever is still held.
///
/// [`finish`]: StreamRedactor::finish
#[derive(Debug, Clone)]
pub struct StreamRedactor {
    redactor: Redactor,
    pending: String,
    redactions: usize,
}

impl StreamRedactor {
    /// Feeds a chunk and returns the text that is now safe to release.
    pub fn push(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let cut = self.safe_cut();
        if cut == 0 {
            return String::new();
        }
        let rest = self.pending.split_off(cut);
        let ready = std::mem::replace(&mut self.pending, rest);
        let (out, n) = self.redactor.redact(&ready);
        self.redactions += n;
        out
    }

    /// Flushes the held tail at end of stream.
    pub fn finish(&mut self) -> String {
        let ready = std::mem::take(&mut self.pending);
        let (out, n) = self.redactor.redact(&ready);
        self.redactions += n;
        out
    }

    /// Spans replaced so far (excluding anything still held).
    pub fn redactions(&self) -> usize {
        self.redactions
    }

    /// Largest prefix that no future input can change.
    fn safe_cut(&self) -> usize {
        let s = &self.pending;
        // Start of the trailing whitespace-free word (e-mail candidates live inside one).
        let mut cut = s
            .char_indices()
            .rev()
            .take_while(|(_, c)| !c.is_whitespace())
            .last()
            .map_or(s.len(), |(i, _)| i);
        // Never cut inside a numeric run. At the very end the next character is unknown
        // and may continue the run, so it counts as part of it.
        let next_in_run = s[cut..].chars().next().is_none_or(is_run_char);
        if next_in_run {
            while let Some(prev) = s[..cut].chars().next_back() {
                if !is_run_char(prev) {
                    break;
                }
                cut -= prev.len_utf8();
            }
        }
        if s.len() - cut > MAX_HOLD_BYTES {
            cut = s.len() - MAX_HOLD_BYTES;
            while !s.is_char_boundary(cut) {
                cut += 1;
            }
        }
        cut
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Redactor {
        Redactor::new(&PiiKind::ALL)
    }

    fn redact(text: &str) -> String {
        all().redact(text).0
    }

    #[test]
    fn redacts_each_kind() {
        assert_eq!(
            redact("mail ana.silva+x@example.co.uk now"),
            "mail [REDACTED:EMAIL] now"
        );
        assert_eq!(
            redact("card 4111 1111 1111 1111 ok"),
            "card [REDACTED:CARD] ok"
        );
        assert_eq!(redact("card 4111-1111-1111-1111."), "card [REDACTED:CARD].");
        assert_eq!(redact("cpf 529.982.247-25 fim"), "cpf [REDACTED:CPF] fim");
        assert_eq!(redact("cpf 52998224725"), "cpf [REDACTED:CPF]");
        assert_eq!(redact("ssn 123-45-6789"), "ssn [REDACTED:SSN]");
        assert_eq!(redact("ip 192.168.10.255 up"), "ip [REDACTED:IP] up");
        assert_eq!(
            redact("tel +55 11 91234-5678 ok"),
            "tel [REDACTED:PHONE] ok"
        );
        assert_eq!(redact("tel (11) 91234-5678"), "tel [REDACTED:PHONE]");
        assert_eq!(redact("us 415-555-2671"), "us [REDACTED:PHONE]");
    }

    #[test]
    fn leaves_lookalikes_alone() {
        let text = "order 1234567890123456 date 2026-11-25 ip 999.1.1.1 ssn 000-12-3456 cpf 111.111.111-11";
        let (out, n) = all().redact(text);
        // the 16-digit order number fails Luhn but is long enough to look like a phone
        assert!(out.contains("2026-11-25"));
        assert!(out.contains("999.1.1.1"));
        assert!(out.contains("000-12-3456"));
        assert!(out.contains("111.111.111-11"));
        assert!(n <= 1, "{out}");
    }

    #[test]
    fn counts_and_respects_enabled_kinds() {
        let only_email = Redactor::new(&[PiiKind::Email]);
        let (out, n) = only_email.redact("a@b.io 4111 1111 1111 1111");
        assert_eq!(n, 1);
        assert_eq!(out, "[REDACTED:EMAIL] 4111 1111 1111 1111");
        assert_eq!(Redactor::new(&[]).redact("a@b.io").1, 0);
    }

    #[test]
    fn longest_overlapping_span_wins() {
        // 16 Luhn-valid digits also look like a 13-digit phone prefix; the card must win.
        assert_eq!(redact("4111111111111111"), "[REDACTED:CARD]");
    }

    #[test]
    fn utf8_text_is_preserved() {
        assert_eq!(
            redact("olá, ana@example.com — até já"),
            "olá, [REDACTED:EMAIL] — até já"
        );
    }

    fn stream_all(chunks: &[&str]) -> (String, usize) {
        let mut s = all().stream();
        let mut out = String::new();
        for c in chunks {
            out.push_str(&s.push(c));
        }
        out.push_str(&s.finish());
        (out, s.redactions())
    }

    #[test]
    fn redacts_pii_split_across_chunks() {
        let (out, n) = stream_all(&[
            "write to ana",
            "@exam",
            "ple.com please, card 4111 ",
            "1111 11",
            "11 1111 bye",
        ]);
        assert_eq!(
            out,
            "write to [REDACTED:EMAIL] please, card [REDACTED:CARD] bye"
        );
        assert_eq!(n, 2);
    }

    #[test]
    fn plain_text_streams_with_one_word_lag() {
        let mut s = all().stream();
        assert_eq!(s.push("Hello"), "");
        assert_eq!(s.push(" wor"), "Hello ");
        assert_eq!(s.push("ld"), "");
        assert_eq!(s.finish(), "world");
        assert_eq!(s.redactions(), 0);
    }

    #[test]
    fn never_cuts_a_number_that_a_word_continues() {
        // Batch sees 16 digits followed by a letter; so must the stream.
        let text = "4111 1111 1111 1111a";
        let (out, _) = stream_all(&["4111 1111 1111 ", "1111a"]);
        assert_eq!(out, redact(text));
    }

    #[test]
    fn oversized_runs_are_flushed_instead_of_buffered_forever() {
        let mut s = all().stream();
        let big = "9".repeat(MAX_HOLD_BYTES * 3);
        let released = s.push(&big);
        assert!(released.len() >= MAX_HOLD_BYTES * 2);
        assert!(s.pending.len() <= MAX_HOLD_BYTES);
    }

    #[test]
    fn cpf_and_luhn_helpers() {
        assert!(valid_cpf("529.982.247-25"));
        assert!(!valid_cpf("529.982.247-24"));
        assert!(!valid_cpf("12345"));
        assert!(luhn(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]));
        assert!(!luhn(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2]));
        assert!(valid_ssn("123-45-6789"));
        assert!(!valid_ssn("900-45-6789"));
        assert!(!valid_ssn("123-00-6789"));
        assert!(!valid_ssn("123-45-0000"));
        assert!(valid_ipv4("10.0.0.1") && !valid_ipv4("256.0.0.1"));
    }
}
