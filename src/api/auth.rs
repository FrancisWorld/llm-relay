//! Bearer-token authentication.
//!
//! Tenants and the admin identify themselves with an API key that is never stored:
//! the config holds its SHA-256 digest. The presented key is hashed and looked up, so
//! there is no byte-by-byte comparison of secrets to leak timing, and a config file
//! (or a leaked backup of it) does not reveal a usable credential.

use std::sync::Arc;

use http::HeaderMap;
use http::header::AUTHORIZATION;

use crate::config::TenantConfig;
use crate::error::ApiError;
use crate::gateway::Snapshot;
use crate::hashing::sha256_hex;

/// The token of an `Authorization: Bearer <token>` header.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.trim().is_empty()).then(|| token.trim())
}

pub fn authenticate(
    snapshot: &Snapshot,
    headers: &HeaderMap,
) -> Result<Arc<TenantConfig>, ApiError> {
    let token = bearer(headers).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
    snapshot
        .tenants_by_key
        .get(&sha256_hex(token.as_bytes()))
        .cloned()
        .ok_or_else(|| ApiError::unauthorized("invalid API key"))
}

pub fn require_admin(snapshot: &Snapshot, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(expected) = snapshot.config.server.admin_key_sha256.as_deref() else {
        return Err(ApiError::forbidden(
            "admin_disabled",
            "admin endpoints are disabled",
        ));
    };
    let token = bearer(headers).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
    if constant_time_eq(
        sha256_hex(token.as_bytes()).as_bytes(),
        expected.to_ascii_lowercase().as_bytes(),
    ) {
        Ok(())
    } else {
        Err(ApiError::unauthorized("invalid admin key"))
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn parses_bearer_tokens() {
        assert_eq!(bearer(&headers("Bearer abc")), Some("abc"));
        assert_eq!(bearer(&headers("bearer   abc ")), Some("abc"));
        assert_eq!(bearer(&headers("Basic abc")), None);
        assert_eq!(bearer(&headers("Bearer ")), None);
        assert_eq!(bearer(&HeaderMap::new()), None);
    }

    #[test]
    fn constant_time_comparison() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
