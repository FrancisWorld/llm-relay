//! Token estimation.
//!
//! The gateway never ships a model-specific tokenizer. When an upstream does not
//! report usage (or the client disconnects mid-stream) we fall back to the common
//! "about four characters per token" rule. Budgets reserve against this estimate and
//! are corrected to the real figure whenever the provider reports one.

use crate::types::Message;

/// Fixed per-message framing overhead, mirroring how chat formats wrap each turn.
const PER_MESSAGE_OVERHEAD: u64 = 4;

/// Estimates the token count of a piece of text (never zero for non-empty input).
pub fn estimate_text(text: &str) -> u64 {
    let chars = text.chars().count() as u64;
    chars.div_ceil(4)
}

/// Estimates the prompt token count of a conversation.
pub fn estimate_messages(messages: &[Message]) -> u64 {
    messages
        .iter()
        .map(|m| estimate_text(&m.content) + PER_MESSAGE_OVERHEAD)
        .sum::<u64>()
        + 2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Role;

    #[test]
    fn empty_text_costs_nothing_and_short_text_rounds_up() {
        assert_eq!(estimate_text(""), 0);
        assert_eq!(estimate_text("a"), 1);
        assert_eq!(estimate_text("abcd"), 1);
        assert_eq!(estimate_text("abcde"), 2);
    }

    #[test]
    fn counts_characters_not_bytes() {
        assert_eq!(estimate_text("ééééé"), 2);
    }

    #[test]
    fn messages_include_framing_overhead() {
        let msgs = vec![Message {
            role: Role::User,
            content: "abcdefgh".into(),
        }];
        assert_eq!(estimate_messages(&msgs), 2 + 4 + 2);
    }
}
