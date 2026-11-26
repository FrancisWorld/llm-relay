//! Incremental Server-Sent-Events decoder.
//!
//! Network chunks split events at arbitrary byte offsets, including inside multi-byte
//! UTF-8 characters, so decoding only happens once a full event (terminated by a blank
//! line) has been buffered.

/// Accumulates bytes and yields the `data` payload of each complete event.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buf: Vec<u8>,
}

impl SseDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Feeds bytes; returns the payloads of every event completed by them.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some((end, sep)) = find_event_end(&self.buf) {
            let event: Vec<u8> = self.buf.drain(..end + sep).take(end).collect();
            if let Some(data) = parse_event(&String::from_utf8_lossy(&event)) {
                out.push(data);
            }
        }
        out
    }
}

/// Position of the first blank line and the length of that separator.
fn find_event_end(buf: &[u8]) -> Option<(usize, usize)> {
    (0..buf.len()).find_map(|i| {
        if buf[i..].starts_with(b"\n\n") {
            Some((i, 2))
        } else if buf[i..].starts_with(b"\r\n\r\n") {
            Some((i, 4))
        } else {
            None
        }
    })
}

fn parse_event(event: &str) -> Option<String> {
    let mut data: Vec<&str> = Vec::new();
    for line in event.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if data.is_empty() {
        None
    } else {
        Some(data.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_events_split_at_any_byte() {
        let wire = "data: {\"a\":1}\n\ndata: {\"b\":\"é\"}\r\n\r\n: comment\n\ndata: [DONE]\n\n";
        for split in 0..wire.len() {
            let (a, b) = wire.as_bytes().split_at(split);
            let mut d = SseDecoder::new();
            let mut got = d.push(a);
            got.extend(d.push(b));
            assert_eq!(
                got,
                vec!["{\"a\":1}", "{\"b\":\"é\"}", "[DONE]"],
                "split at {split}"
            );
        }
    }

    #[test]
    fn joins_multiline_data_and_ignores_other_fields() {
        let mut d = SseDecoder::new();
        let got = d.push(b"event: x\nid: 7\ndata:one\ndata: two\n\n");
        assert_eq!(got, vec!["one\ntwo"]);
    }

    #[test]
    fn incomplete_event_stays_buffered() {
        let mut d = SseDecoder::new();
        assert!(d.push(b"data: partial").is_empty());
        assert_eq!(d.push(b"\n\n"), vec!["partial"]);
    }
}
