//! Cost accounting from a user-supplied price file.
//!
//! The gateway ships no prices: they change, differ per contract, and guessing them
//! would be worse than reporting nothing. Costs are kept as integer micro-USD
//! (1 USD = 1_000_000) so sums never drift the way floats do.
//!
//! ```toml
//! # prices.toml – USD per one million tokens
//! [models."mock-echo"]
//! input_per_million = 0.50
//! output_per_million = 1.50
//!
//! [models."primary/some-model"]   # "<provider>/<upstream model>" wins over the bare name
//! input_per_million = 3.00
//! output_per_million = 15.00
//! ```

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::Deserialize;

use crate::config::ConfigError;
use crate::types::Usage;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PriceFile {
    #[serde(default)]
    models: HashMap<String, RawPrice>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrice {
    input_per_million: f64,
    output_per_million: f64,
}

/// Micro-USD per million tokens, for input and output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Price {
    input: u64,
    output: u64,
}

/// Resolved prices, keyed by `provider/model` or bare upstream model name.
#[derive(Debug, Clone, Default)]
pub struct PriceTable {
    prices: HashMap<String, Price>,
}

impl PriceTable {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text, path)
    }

    pub fn from_toml(text: &str, origin: &Path) -> Result<Self, ConfigError> {
        let file: PriceFile = toml::from_str(text).map_err(|e| ConfigError::Parse {
            path: origin.to_owned(),
            message: e.to_string(),
        })?;
        let mut prices = HashMap::new();
        for (name, raw) in file.models {
            let valid = |v: f64| v.is_finite() && v >= 0.0;
            if !valid(raw.input_per_million) || !valid(raw.output_per_million) {
                return Err(ConfigError::Invalid(format!(
                    "price for `{name}` must be a finite, non-negative number"
                )));
            }
            let micro = |usd: f64| (usd * 1_000_000.0).round() as u64;
            prices.insert(
                name,
                Price {
                    input: micro(raw.input_per_million),
                    output: micro(raw.output_per_million),
                },
            );
        }
        Ok(Self { prices })
    }

    pub fn len(&self) -> usize {
        self.prices.len()
    }

    pub fn is_empty(&self) -> bool {
        self.prices.is_empty()
    }

    fn lookup(&self, provider: &str, model: &str) -> Option<Price> {
        self.prices
            .get(&format!("{provider}/{model}"))
            .or_else(|| self.prices.get(model))
            .copied()
    }

    /// Cost of `usage` in micro-USD, rounded up to the next micro-dollar per direction.
    /// `None` means no price is configured for this provider/model.
    pub fn cost_micro_usd(&self, provider: &str, model: &str, usage: Usage) -> Option<u64> {
        let price = self.lookup(provider, model)?;
        let part = |tokens: u64, rate: u64| {
            let n = u128::from(tokens) * u128::from(rate);
            u64::try_from(n.div_ceil(1_000_000)).unwrap_or(u64::MAX)
        };
        Some(
            part(usage.prompt_tokens, price.input)
                .saturating_add(part(usage.completion_tokens, price.output)),
        )
    }
}

/// Formats micro-USD as a decimal dollar string, e.g. `1234` -> `0.001234`.
pub fn format_usd(micro: u64) -> String {
    format!("{}.{:06}", micro / 1_000_000, micro % 1_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> PriceTable {
        PriceTable::from_toml(
            r#"
[models."m"]
input_per_million = 0.5
output_per_million = 1.5
[models."p/m"]
input_per_million = 10
output_per_million = 20
"#,
            Path::new("prices.toml"),
        )
        .unwrap()
    }

    #[test]
    fn computes_exact_integer_costs() {
        let t = table();
        // bare name: 0.5 USD/M -> 500_000 micro per million tokens
        let cost = t
            .cost_micro_usd("other", "m", Usage::new(1_000_000, 1_000_000))
            .unwrap();
        assert_eq!(cost, 500_000 + 1_500_000);
    }

    #[test]
    fn provider_qualified_price_wins() {
        let t = table();
        let cost = t
            .cost_micro_usd("p", "m", Usage::new(1_000_000, 0))
            .unwrap();
        assert_eq!(cost, 10_000_000);
    }

    #[test]
    fn rounds_up_small_usages() {
        let t = table();
        assert_eq!(t.cost_micro_usd("other", "m", Usage::new(1, 0)), Some(1));
        assert_eq!(t.cost_micro_usd("other", "m", Usage::new(0, 0)), Some(0));
    }

    #[test]
    fn unknown_model_has_no_price() {
        assert_eq!(table().cost_micro_usd("p", "zzz", Usage::new(5, 5)), None);
        assert!(PriceTable::default().is_empty());
        assert_eq!(table().len(), 2);
    }

    #[test]
    fn rejects_invalid_files() {
        let neg = "[models.x]\ninput_per_million=-1\noutput_per_million=1";
        assert!(PriceTable::from_toml(neg, Path::new("p")).is_err());
        assert!(PriceTable::from_toml("models = 3", Path::new("p")).is_err());
        assert!(PriceTable::load(Path::new("/no/such/prices.toml")).is_err());
    }

    #[test]
    fn formats_dollars() {
        assert_eq!(format_usd(1234), "0.001234");
        assert_eq!(format_usd(2_500_000), "2.500000");
    }
}
