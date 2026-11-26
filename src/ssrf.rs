//! Outbound-address policy for upstream providers (an SSRF boundary).
//!
//! Provider base URLs come from configuration, which an operator controls, but a
//! gateway that forwards to arbitrary hosts is one bad config (or one redirect) away
//! from reaching cloud metadata endpoints and internal services. Three layers:
//!
//! 1. **Static check** ([`check_url`]) at config load: the scheme must be http(s) and an
//!    IP-literal or well-known internal host name must not be loopback, private,
//!    link-local (which includes `169.254.169.254`), CGNAT, multicast or unspecified.
//! 2. **Resolution-time check** ([`SafeResolver`]): every address a host name resolves
//!    to is filtered, so a public-looking name that points at an internal address
//!    (including DNS rebinding) cannot connect.
//! 3. **No redirects**: the HTTP client never follows them, so a compliant upstream
//!    cannot bounce a request to an internal address.
//!
//! `allow_private_upstreams = true` on a provider turns layers 1 and 2 off. Local
//! development, the compose demo and the wiremock tests need that; production configs
//! should not.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

/// Whether connecting to `ip` could reach something that is not the public internet.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6),
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT 100.64.0.0/10
        || o[0] == 0
}

fn forbidden_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return forbidden_v4(v4);
    }
    let seg0 = ip.segments()[0];
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // unique local fc00::/7 (covers fd00:ec2::254)
        || (seg0 & 0xffc0) == 0xfe80 // link-local fe80::/10
}

fn forbidden_host_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".internal")
        || h.ends_with(".local")
}

/// Validates a provider base URL. `Err` carries a reason suitable for a config error.
pub fn check_url(raw: &str, allow_private: bool) -> Result<(), String> {
    let url = reqwest::Url::parse(raw).map_err(|e| format!("not a valid URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("base_url must be http(s)".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("base_url must not embed credentials".into());
    }
    if allow_private {
        return Ok(());
    }
    match url.host() {
        None => Err("base_url has no host".into()),
        Some(url::Host::Ipv4(ip)) if forbidden_v4(ip) => Err(refusal(&ip.to_string())),
        Some(url::Host::Ipv6(ip)) if forbidden_v6(ip) => Err(refusal(&ip.to_string())),
        Some(url::Host::Domain(name)) if forbidden_host_name(name) => Err(refusal(name)),
        Some(_) => Ok(()),
    }
}

fn refusal(host: &str) -> String {
    format!(
        "upstream host `{host}` is loopback, private, link-local or internal; \
         set allow_private_upstreams = true to permit it"
    )
}

/// Keeps only the addresses a provider is allowed to connect to.
pub fn filter_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
    allow_private: bool,
) -> Vec<SocketAddr> {
    addrs
        .into_iter()
        .filter(|a| allow_private || !is_forbidden_ip(a.ip()))
        .collect()
}

/// DNS resolver that refuses to hand out internal addresses.
#[derive(Debug, Clone, Copy)]
pub struct SafeResolver {
    pub allow_private: bool,
}

impl Resolve for SafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let allow_private = self.allow_private;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let allowed = filter_addrs(resolved, allow_private);
            if allowed.is_empty() {
                return Err(format!("`{host}` resolves only to disallowed addresses").into());
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_addresses() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.10",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00:ec2::254",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
        ] {
            assert!(is_forbidden_ip(ip(bad)), "{bad} must be forbidden");
        }
        for good in [
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1111",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_forbidden_ip(ip(good)), "{good} must be allowed");
        }
    }

    #[test]
    fn urls_are_checked_statically() {
        for bad in [
            "http://127.0.0.1:9999/v1",
            "http://localhost:11434/v1",
            "http://LOCALHOST./v1",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]:8080",
            "http://10.0.0.5",
            "http://metadata.google.internal/computeMetadata/v1",
            "http://printer.local/",
            "http://[fd00:ec2::254]/",
        ] {
            assert!(check_url(bad, false).is_err(), "{bad}");
            assert!(
                check_url(bad, true).is_ok(),
                "{bad} with allow_private_upstreams"
            );
        }
        assert!(check_url("https://api.example.com/v1", false).is_ok());
        assert!(check_url("http://8.8.8.8:8080", false).is_ok());
        assert!(check_url("ftp://example.com", true).is_err());
        assert!(check_url("https://user:pw@example.com", true).is_err());
        assert!(check_url("not a url", true).is_err());
    }

    #[test]
    fn resolved_addresses_are_filtered() {
        let addrs = ["127.0.0.1:0", "8.8.8.8:0", "169.254.169.254:0", "[::1]:0"]
            .map(|s| s.parse::<SocketAddr>().unwrap());
        assert_eq!(
            filter_addrs(addrs, false),
            vec!["8.8.8.8:0".parse().unwrap()]
        );
        assert_eq!(filter_addrs(addrs, true).len(), 4);
    }

    #[tokio::test]
    async fn resolver_rejects_names_that_only_resolve_to_internal_addresses() {
        let strict = SafeResolver {
            allow_private: false,
        };
        // "localhost" resolves to loopback on every platform CI uses.
        let err = strict
            .resolve("localhost".parse().unwrap())
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("disallowed"), "{err}");
        let lax = SafeResolver {
            allow_private: true,
        };
        assert!(
            lax.resolve("localhost".parse().unwrap())
                .await
                .unwrap()
                .next()
                .is_some()
        );
    }
}
