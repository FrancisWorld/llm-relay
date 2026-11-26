//! Provider adapters.
//!
//! Everything upstream-specific lives behind [`Provider`]. Adapters translate the
//! gateway's normalised [`ChatRequest`] into their wire format and translate replies
//! back into [`Completion`]s or a stream of [`StreamEvent`]s. They do **not** retry,
//! fail over or hedge; the router does that uniformly for every adapter.

pub mod mock;
pub mod openai;
pub mod sse;

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use futures::Stream;

use crate::config::{Config, ProviderKind};
use crate::error::ProviderError;
use crate::types::{ChatRequest, FinishReason, Usage};

/// A finished, non-streamed completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completion {
    pub text: String,
    pub finish_reason: FinishReason,
    /// `None` when the upstream reports no usage; the gateway then estimates.
    pub usage: Option<Usage>,
}

/// One normalised streaming event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Delta(String),
    Done {
        finish_reason: FinishReason,
        usage: Option<Usage>,
    },
}

pub type EventStream = Pin<Box<dyn Stream<Item = Result<StreamEvent, ProviderError>> + Send>>;

#[async_trait]
pub trait Provider: Send + Sync {
    fn name(&self) -> &str;

    async fn complete(&self, req: &ChatRequest) -> Result<Completion, ProviderError>;

    /// Opens a stream. Returns once the upstream has accepted the request; events are
    /// produced lazily as the caller polls, so a slow consumer slows the upstream read.
    async fn stream(&self, req: &ChatRequest) -> Result<EventStream, ProviderError>;
}

pub type ProviderMap = HashMap<String, Arc<dyn Provider>>;

/// Builds the configured providers. `overrides` replace same-named providers; tests and
/// embedders use this to inject their own adapters.
pub fn build_providers(
    config: &Config,
    overrides: &ProviderMap,
) -> Result<ProviderMap, anyhow::Error> {
    let mut map = ProviderMap::new();
    for p in &config.providers {
        let provider: Arc<dyn Provider> = match &p.kind {
            ProviderKind::Mock {
                latency_ms,
                token_delay_ms,
                slow_ms,
            } => Arc::new(mock::MockProvider::new(
                p.name.clone(),
                mock::MockOptions {
                    latency: std::time::Duration::from_millis(*latency_ms),
                    token_delay: std::time::Duration::from_millis(*token_delay_ms),
                    slow: std::time::Duration::from_millis(*slow_ms),
                },
            )),
            ProviderKind::OpenaiCompatible {
                base_url,
                api_key_env,
                timeout_secs,
                allow_private_upstreams,
            } => {
                let api_key = match api_key_env {
                    Some(var) => Some(std::env::var(var).map_err(|_| {
                        anyhow::anyhow!(
                            "provider `{}`: environment variable {var} is not set",
                            p.name
                        )
                    })?),
                    None => None,
                };
                Arc::new(openai::OpenAiProvider::new(
                    p.name.clone(),
                    base_url,
                    api_key,
                    std::time::Duration::from_secs(*timeout_secs),
                    *allow_private_upstreams,
                )?)
            }
        };
        map.insert(p.name.clone(), provider);
    }
    for (name, provider) in overrides {
        map.insert(name.clone(), Arc::clone(provider));
    }
    Ok(map)
}
