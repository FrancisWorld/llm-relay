//! Error types: provider-level failures and the client-facing API error.

use std::time::Duration;

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

/// A failure reported by (or while talking to) an upstream provider.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum ProviderError {
    #[error("upstream timed out")]
    Timeout,
    #[error("could not reach upstream: {0}")]
    Connect(&'static str),
    /// Only the status code is kept. Upstream bodies can echo prompts, so they are
    /// never captured, logged or persisted.
    #[error("upstream returned status {status}")]
    Status {
        status: u16,
        retry_after: Option<Duration>,
    },
    #[error("upstream protocol error: {0}")]
    Protocol(&'static str),
    #[error("circuit breaker for provider `{0}` is open")]
    CircuitOpen(String),
}

impl ProviderError {
    /// Worth trying the same route again: transient network trouble, rate limiting,
    /// request timeouts and 5xx responses.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout | Self::Connect(_) | Self::Protocol(_) => true,
            Self::CircuitOpen(_) => false,
            Self::Status { status, .. } => matches!(*status, 408 | 425 | 429 | 500..=599),
        }
    }

    /// The request itself is at fault, so no other provider will do better and the
    /// provider's health is not in question (400, 404, 413, 422).
    pub fn is_client_fault(&self) -> bool {
        matches!(
            self,
            Self::Status {
                status: 400 | 404 | 413 | 422,
                ..
            }
        )
    }

    /// Upstream-provided hint on when to come back.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Status { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    /// What may be persisted or logged about this failure: the label, plus the status
    /// code for HTTP errors. Never upstream-provided text.
    pub fn audit_detail(&self) -> String {
        match self {
            Self::Status { status, .. } => format!("upstream status {status}"),
            other => format!("upstream {}", other.label()),
        }
    }

    /// Short stable label for metrics and the audit log.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Connect(_) => "connect",
            Self::Status { status: 429, .. } => "rate_limited",
            Self::Status {
                status: 500..=599, ..
            } => "server_error",
            Self::Status { .. } => "client_error",
            Self::Protocol(_) => "protocol",
            Self::CircuitOpen(_) => "circuit_open",
        }
    }
}

/// An error rendered to the client in the OpenAI error envelope.
#[derive(Debug, Clone, Error)]
#[error("{status}: {code}: {message}")]
pub struct ApiError {
    pub status: StatusCode,
    pub kind: &'static str,
    pub code: &'static str,
    pub message: String,
    pub retry_after: Option<Duration>,
}

impl ApiError {
    fn new(status: StatusCode, kind: &'static str, code: &'static str, message: String) -> Self {
        Self {
            status,
            kind,
            code,
            message,
            retry_after: None,
        }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "invalid_request",
            message.into(),
        )
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication_error",
            "invalid_api_key",
            message.into(),
        )
    }

    pub fn forbidden(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "permission_error",
            code,
            message.into(),
        )
    }

    pub fn not_found(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::NOT_FOUND,
            "invalid_request_error",
            code,
            message.into(),
        )
    }

    pub fn rate_limited(retry_after: Duration) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_error",
            "rate_limit_exceeded",
            "request rate limit exceeded for this tenant".into(),
        );
        e.retry_after = Some(retry_after);
        e
    }

    pub fn budget_exceeded(retry_after: Duration, message: String) -> Self {
        let mut e = Self::new(
            StatusCode::TOO_MANY_REQUESTS,
            "insufficient_quota",
            "token_budget_exceeded",
            message,
        );
        e.retry_after = Some(retry_after);
        e
    }

    pub fn injection_blocked(score: u32) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
            "prompt_injection_detected",
            format!("request rejected by the prompt-injection heuristics (score {score})"),
        )
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal_error",
            message.into(),
        )
    }

    /// Maps the final upstream failure of a routed request.
    pub fn upstream(err: &ProviderError) -> Self {
        if matches!(err, ProviderError::CircuitOpen(_)) {
            return Self::unavailable("every provider for this model is temporarily unavailable");
        }
        let (status, code) = match err {
            ProviderError::Timeout => (StatusCode::GATEWAY_TIMEOUT, "upstream_timeout"),
            ProviderError::Status {
                status: 400 | 404 | 413 | 422,
                ..
            } => (StatusCode::BAD_GATEWAY, "upstream_rejected_request"),
            _ => (StatusCode::BAD_GATEWAY, "upstream_error"),
        };
        // Upstream bodies and addresses are logged, never echoed to clients.
        let message = match err {
            ProviderError::Timeout => "the upstream provider timed out".to_owned(),
            ProviderError::Connect(_) => "the upstream provider is unreachable".to_owned(),
            ProviderError::Status { status, .. } => {
                format!("the upstream provider returned status {status}")
            }
            ProviderError::Protocol(_) => {
                "the upstream provider sent an invalid response".to_owned()
            }
            ProviderError::CircuitOpen(_) => unreachable!("handled above"),
        };
        Self::new(status, "upstream_error", code, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream_error",
            "all_providers_unavailable",
            message.into(),
        )
    }

    /// Coarse outcome label shared by metrics and the audit log.
    pub fn outcome(&self) -> &'static str {
        match self.code {
            "rate_limit_exceeded" => "rate_limited",
            "token_budget_exceeded" => "budget_exceeded",
            "prompt_injection_detected" => "injection_blocked",
            "invalid_request" | "model_not_found" | "model_not_allowed" => "invalid_request",
            "upstream_timeout"
            | "upstream_error"
            | "upstream_rejected_request"
            | "all_providers_unavailable" => "upstream_error",
            "invalid_api_key" => "unauthorized",
            _ => "error",
        }
    }

    /// Body used both for HTTP errors and for in-stream SSE error events.
    pub fn body(&self) -> serde_json::Value {
        json!({ "error": { "message": self.message, "type": self.kind, "code": self.code } })
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(self.body())).into_response();
        if let Some(wait) = self.retry_after {
            let secs = wait.as_secs().max(1);
            if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
                response.headers_mut().insert(header::RETRY_AFTER, v);
            }
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(code: u16) -> ProviderError {
        ProviderError::Status {
            status: code,
            retry_after: None,
        }
    }

    #[test]
    fn classifies_errors() {
        assert!(ProviderError::Timeout.is_retryable());
        assert!(status(503).is_retryable());
        assert!(status(429).is_retryable());
        assert!(!status(401).is_retryable());
        assert!(status(422).is_client_fault());
        assert!(!status(500).is_client_fault());
        assert!(!status(401).is_client_fault());
        assert_eq!(status(429).label(), "rate_limited");
        assert_eq!(status(502).label(), "server_error");
        assert_eq!(status(401).label(), "client_error");
        assert_eq!(ProviderError::Protocol("x").label(), "protocol");
        assert_eq!(ProviderError::Connect("x").label(), "connect");
        assert_eq!(ProviderError::Timeout.label(), "timeout");
    }

    #[test]
    fn retry_after_is_exposed() {
        let e = ProviderError::Status {
            status: 429,
            retry_after: Some(Duration::from_secs(3)),
        };
        assert_eq!(e.retry_after(), Some(Duration::from_secs(3)));
        assert_eq!(ProviderError::Timeout.retry_after(), None);
    }

    #[test]
    fn upstream_mapping() {
        assert_eq!(
            ApiError::upstream(&ProviderError::Timeout).status,
            StatusCode::GATEWAY_TIMEOUT
        );
        assert_eq!(ApiError::upstream(&status(500)).code, "upstream_error");
        assert_eq!(
            ApiError::upstream(&status(400)).code,
            "upstream_rejected_request"
        );
        let open = ApiError::upstream(&ProviderError::CircuitOpen("p".into()));
        assert_eq!(open.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            ProviderError::CircuitOpen("p".into()).label(),
            "circuit_open"
        );
        assert!(!ProviderError::CircuitOpen("p".into()).is_retryable());
    }

    #[test]
    fn outcome_labels() {
        assert_eq!(
            ApiError::rate_limited(Duration::from_secs(1)).outcome(),
            "rate_limited"
        );
        assert_eq!(
            ApiError::budget_exceeded(Duration::from_secs(1), String::new()).outcome(),
            "budget_exceeded"
        );
        assert_eq!(
            ApiError::injection_blocked(9).outcome(),
            "injection_blocked"
        );
        assert_eq!(ApiError::invalid("x").outcome(), "invalid_request");
        assert_eq!(
            ApiError::not_found("model_not_found", "x").outcome(),
            "invalid_request"
        );
        assert_eq!(
            ApiError::upstream(&ProviderError::Timeout).outcome(),
            "upstream_error"
        );
        assert_eq!(ApiError::unauthorized("x").outcome(), "unauthorized");
        assert_eq!(ApiError::internal("x").outcome(), "error");
    }

    #[test]
    fn renders_retry_after_header() {
        let response = ApiError::rate_limited(Duration::from_millis(1500)).into_response();
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "1");
        let response = ApiError::invalid("x").into_response();
        assert!(response.headers().get(header::RETRY_AFTER).is_none());
    }

    #[test]
    fn body_uses_the_openai_envelope() {
        let body = ApiError::forbidden("model_not_allowed", "nope").body();
        assert_eq!(body["error"]["code"], "model_not_allowed");
        assert_eq!(body["error"]["type"], "permission_error");
    }
}
