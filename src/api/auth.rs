//! Bearer-token authentication.
//!
//! Tenants and the admin identify themselves with an API key that is never stored. The
//! config holds `HMAC-SHA256(pepper, key)`, where the pepper is a server-side secret
//! supplied through `RELAY_KEY_PEPPER` and never written to the config file. A leaked
//! config therefore cannot be brute-forced offline, and the same key hashes differently
//! under a different pepper. Verification recomputes the HMAC and compares it against
//! every configured digest in constant time.

use std::sync::Arc;

use http::HeaderMap;
use http::header::AUTHORIZATION;

use crate::config::TenantConfig;
use crate::error::ApiError;
use crate::gateway::Snapshot;
use crate::hashing::{constant_time_eq, hmac_sha256_hex};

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
    let presented = hmac_sha256_hex(&snapshot.pepper, token.as_bytes());
    // Compare against every tenant without stopping at a match, so timing does not
    // reveal which (or whether any) tenant matched.
    let mut found = None;
    for (digest, tenant) in &snapshot.tenant_keys {
        if constant_time_eq(presented.as_bytes(), digest.as_bytes()) {
            found = Some(Arc::clone(tenant));
        }
    }
    found.ok_or_else(|| ApiError::unauthorized("invalid API key"))
}

pub fn require_admin(snapshot: &Snapshot, headers: &HeaderMap) -> Result<(), ApiError> {
    let Some(expected) = snapshot.config.server.admin_key_hmac.as_deref() else {
        return Err(ApiError::forbidden(
            "admin_disabled",
            "admin endpoints are disabled",
        ));
    };
    let token = bearer(headers).ok_or_else(|| ApiError::unauthorized("missing bearer token"))?;
    let presented = hmac_sha256_hex(&snapshot.pepper, token.as_bytes());
    if constant_time_eq(
        presented.as_bytes(),
        expected.to_ascii_lowercase().as_bytes(),
    ) {
        Ok(())
    } else {
        Err(ApiError::unauthorized("invalid admin key"))
    }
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
}
