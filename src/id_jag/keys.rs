//! Trusted issuers' signing keys: found through their metadata, fetched only from public hosts
//! over HTTPS without following redirects, and cached.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use laravel::http::client::{self, reqwest};
use laravel::time::SignedDuration;
use serde_json::Value;
use url::{Host, Url};

use super::jws::Jwk;
use super::settings::{JwtBearerIdJagConfig, TrustedIssuer};

/// How soon an issuer's keys may be fetched again for an ID-JAG signed by a key they lack, so
/// made-up key IDs can't become a stream of requests to the issuer. In seconds.
const REFETCH_AFTER: i64 = 60;

/// How long a fetch may take.
const TIMEOUT: SignedDuration = SignedDuration::from_secs(5);

/// Every trusted issuer's keys, by issuer identifier. A service in the container while ID-JAGs
/// are accepted.
#[derive(Debug, Default)]
pub(crate) struct IdJagKeys {
    sets: Mutex<HashMap<String, Cached>>,
    /// Lets one request at a time fetch keys.
    fetching: tokio::sync::Mutex<()>,
}

#[derive(Clone, Debug)]
struct Cached {
    keys: Arc<Vec<Jwk>>,
    /// When they were fetched, in seconds since the epoch, by the application's clock.
    fetched_at: i64,
}

/// Why a key couldn't be found.
#[derive(Debug)]
pub(crate) enum KeyProblem {
    /// The keys couldn't be fetched.
    Jwks(String),
    /// The keys have no key for the token.
    Kid(String),
}

impl IdJagKeys {
    /// The key with this `kid`, or without one, the set's only key. A missing key fetches the
    /// keys again, at most once a minute.
    pub(crate) async fn key(
        &self,
        trusted: &TrustedIssuer,
        kid: Option<&str>,
        config: &JwtBearerIdJagConfig,
    ) -> Result<Jwk, KeyProblem> {
        let now = laravel::now().timestamp().as_second();
        let cached = self.cached(&trusted.issuer);
        if let Some(cached) = &cached {
            let age = now - cached.fetched_at;
            if age < config.jwks_cache_ttl.as_secs() {
                if let Some(key) = pick(&cached.keys, kid) {
                    return Ok(key.clone());
                }
                if age < REFETCH_AFTER {
                    return Err(unknown_key(kid));
                }
            }
        }

        let _fetching = self.fetching.lock().await;
        if let Some(latest) = self.cached(&trusted.issuer)
            && cached
                .as_ref()
                .is_none_or(|cached| !Arc::ptr_eq(&cached.keys, &latest.keys))
        {
            // Another request fetched the keys while this one waited.
            return pick(&latest.keys, kid).cloned().ok_or_else(|| unknown_key(kid));
        }
        let keys = Arc::new(fetch_keys(trusted, config).await.map_err(KeyProblem::Jwks)?);
        self.sets.lock().unwrap_or_else(PoisonError::into_inner).insert(
            trusted.issuer.clone(),
            Cached {
                keys: Arc::clone(&keys),
                fetched_at: now,
            },
        );
        pick(&keys, kid).cloned().ok_or_else(|| unknown_key(kid))
    }

    fn cached(&self, issuer: &str) -> Option<Cached> {
        self.sets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(issuer)
            .cloned()
    }
}

/// The key named `kid`. Without one, the key is only unambiguous when the set holds exactly one.
fn pick<'a>(keys: &'a [Jwk], kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(kid) => keys.iter().find(|key| key.kid.as_deref() == Some(kid)),
        None if keys.len() == 1 => keys.first(),
        None => None,
    }
}

fn unknown_key(kid: Option<&str>) -> KeyProblem {
    KeyProblem::Kid(match kid {
        Some(kid) => format!("the issuer has no key \"{kid}\""),
        None => "the assertion has no kid and the issuer has more than one key".to_owned(),
    })
}

/// The issuer's keys, from its `jwks_uri` or its metadata. A key that doesn't parse is kept by
/// its `kid`, so an ID-JAG naming it is refused for its key rather than for naming none.
pub(crate) async fn fetch_keys(trusted: &TrustedIssuer, config: &JwtBearerIdJagConfig) -> Result<Vec<Jwk>, String> {
    let uri = match &trusted.jwks_uri {
        Some(uri) => uri.clone(),
        None => discover_jwks_uri(trusted, config).await?,
    };
    let set = fetch_json(&uri, config)
        .await
        .map_err(|error| format!("couldn't read the keys at {uri}: {error}"))?;
    let Some(Value::Array(keys)) = set.get("keys") else {
        return Err(format!("the key set at {uri} has no keys"));
    };
    Ok(keys
        .iter()
        .map(|key| {
            serde_json::from_value(key.clone()).unwrap_or_else(|_| Jwk {
                kid: key.get("kid").and_then(Value::as_str).map(str::to_owned),
                ..Jwk::default()
            })
        })
        .collect())
}

/// The issuer's `jwks_uri`, from its authorization server metadata (RFC 8414), or failing that
/// its OpenID Connect discovery document. A document naming another issuer isn't the issuer's,
/// whoever serves it (RFC 8414 §3.3, OpenID Connect Discovery §4.3).
async fn discover_jwks_uri(trusted: &TrustedIssuer, config: &JwtBearerIdJagConfig) -> Result<String, String> {
    let mut problems = Vec::new();
    for url in metadata_urls(&trusted.issuer)? {
        match fetch_json(&url, config).await {
            Ok(metadata) if metadata.get("issuer").and_then(Value::as_str) != Some(trusted.issuer.as_str()) => {
                problems.push(format!("{url} names another issuer"));
            }
            Ok(metadata) => match metadata.get("jwks_uri").and_then(Value::as_str) {
                Some(uri) if !uri.is_empty() => return Ok(uri.to_owned()),
                _ => problems.push(format!("{url} has no jwks_uri")),
            },
            Err(error) => problems.push(format!("{url}: {error}")),
        }
    }
    Err(format!("found no metadata with a jwks_uri: {}", problems.join("; ")))
}

/// `{origin}/.well-known/oauth-authorization-server{path}`, where RFC 8414 §3.1 puts the
/// well-known segment, then `{issuer}/.well-known/openid-configuration`.
pub(crate) fn metadata_urls(issuer: &str) -> Result<[String; 2], String> {
    let url = Url::parse(issuer).map_err(|error| format!("the issuer isn't a URL: {error}"))?;
    let origin = url.origin().ascii_serialization();
    let path = url.path().trim_end_matches('/');
    Ok([
        format!("{origin}/.well-known/oauth-authorization-server{path}"),
        format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/')),
    ])
}

/// Fetch `url`, which must answer HTTP 200 with a JSON object.
async fn fetch_json(url: &str, config: &JwtBearerIdJagConfig) -> Result<Value, String> {
    let parsed = Url::parse(url).map_err(|_| format!("\"{url}\" isn't a URL"))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!("\"{url}\" isn't a URL"));
    }
    let allow_private = config.allow_private_hosts;
    if !allow_private {
        check_public_url(&parsed)?;
    }
    let response = client::get(url)
        .accept_json()
        .timeout(TIMEOUT)
        .configure_transport(move |transport| {
            let transport = transport.redirect(reqwest::redirect::Policy::none()).no_proxy();
            if allow_private {
                transport
            } else {
                transport.dns_resolver(Arc::new(PublicOnly))
            }
        })
        .await
        .map_err(|error| error.to_string())?;
    if response.status() != 200 {
        return Err(format!("{url} answered HTTP {}", response.status().as_u16()));
    }
    response
        .json::<Value>()
        .map_err(|error| error.to_string())
        .and_then(|value| {
            value
                .is_object()
                .then_some(value)
                .ok_or_else(|| format!("{url} didn't answer with a JSON object"))
        })
}

/// Refuse a URL that isn't `https`, or names a private address or `localhost`. A name is checked
/// again when it resolves, by [`PublicOnly`].
pub(crate) fn check_public_url(url: &Url) -> Result<(), String> {
    if url.scheme() != "https" {
        return Err(format!("{url} isn't https"));
    }
    let private = match url.host() {
        Some(Host::Ipv4(ip)) => !crate::backchannel::public(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => !crate::backchannel::public(IpAddr::V6(ip)),
        Some(Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.').to_ascii_lowercase();
            domain == "localhost" || domain.ends_with(".localhost")
        }
        None => true,
    };
    if private {
        return Err(format!("{url} is a private address"));
    }
    Ok(())
}

/// Resolves names to public addresses only. The connection uses the addresses checked here, so a
/// name can't resolve to a public address for the check and a private one for the connection.
struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if addresses.is_empty()
                || addresses
                    .iter()
                    .any(|address| !crate::backchannel::public(address.ip()))
            {
                return Err(format!("{host} resolves to an address that isn't public").into());
            }
            let addresses: reqwest::dns::Addrs = Box::new(addresses.into_iter());
            Ok(addresses)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_is_found_at_the_path_inserted_url_first() {
        assert_eq!(
            metadata_urls("https://identity.example.com/issuers/org-1").unwrap(),
            [
                "https://identity.example.com/.well-known/oauth-authorization-server/issuers/org-1",
                "https://identity.example.com/issuers/org-1/.well-known/openid-configuration",
            ]
        );
    }

    #[test]
    fn only_public_https_urls_are_fetched() {
        assert_eq!(
            check_public_url(&Url::parse("https://id.example.com/jwks").unwrap()),
            Ok(())
        );
        for url in [
            "http://id.example.com/jwks",
            "https://localhost/jwks",
            "https://api.localhost/jwks",
            "https://127.0.0.1/jwks",
            "https://10.1.2.3/jwks",
            "https://169.254.169.254/latest",
            "https://[::1]/jwks",
            "https://[fd00::1]/jwks",
            "https://[::ffff:192.168.0.1]/jwks",
        ] {
            assert!(
                check_public_url(&Url::parse(url).unwrap()).is_err(),
                "{url} should be refused"
            );
        }
    }
}
