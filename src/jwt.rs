//! Signing with Passport's key: the key's ID, the key set, ID tokens, and logout tokens.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passport::Keys;
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

/// The key's ID in ID tokens and logout tokens: its JWK thumbprint
/// ([RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638)), as the PHP package names it.
#[must_use]
pub fn kid(keys: &Keys) -> String {
    let jwks = keys.jwks();
    let key = &jwks["keys"][0];
    thumbprint(
        key["n"].as_str().unwrap_or_default(),
        key["e"].as_str().unwrap_or_default(),
    )
}

/// The JWK thumbprint of an RSA key's modulus and exponent, as base64url.
fn thumbprint(n: &str, e: &str) -> String {
    // The required members only, in lexicographic order, without whitespace.
    let input = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(input.as_bytes()))
}

/// The key set clients check ID tokens with: Passport's key under its thumbprint, which ID tokens
/// name, and under the `kid` Passport's access tokens name, so one key set checks both.
#[must_use]
pub fn jwks(keys: &Keys) -> Value {
    let passport = keys.jwks();
    let mut entries: Vec<Value> = Vec::new();
    if let Some(key) = passport["keys"].get(0) {
        let mut oidc = key.clone();
        oidc["kid"] = json!(kid(keys));
        entries.push(oidc);
        if key["kid"] != entries[0]["kid"] {
            entries.push(key.clone());
        }
    }
    json!({ "keys": entries })
}

/// Sign `claims` with Passport's key, naming the key by its thumbprint, with `typ` in the header.
pub(crate) fn sign(keys: &Keys, typ: &str, claims: &Value) -> laravel::Result<String> {
    let mut header = Map::new();
    header.insert("typ".to_owned(), json!(typ));
    header.insert("kid".to_owned(), json!(kid(keys)));
    keys.sign_with_header(&header, claims)
}

/// An access token's `at_hash`: the left half of its SHA-256 digest, as base64url (OpenID
/// Connect Core [§3.1.3.6](https://openid.net/specs/openid-connect-core-1_0.html#CodeIDToken)).
#[must_use]
pub fn at_hash(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
}

/// A random identifier, such as a logout token's `jti`: 16 random bytes as hex.
pub(crate) fn random_id() -> String {
    random_hex(16)
}

/// `bytes` random bytes as hex, such as an ID-JAG's 40-character `jti`.
pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).expect("the operating system couldn't provide random bytes");
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thumbprints_follow_rfc_7638() {
        // The example key from RFC 7638, section 3.1.
        let n = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";
        let e = "AQAB";

        assert_eq!(thumbprint(n, e), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn at_hash_is_the_left_half_of_the_digest() {
        // The first 16 bytes of the token's SHA-256 digest, as base64url without padding.
        assert_eq!(
            at_hash("jHkWEdUXMU1BwAsC4vtUsZwnNhjWJYmPdqUL"),
            "cioK7z3KcYee6EVgElHCJA"
        );
    }

    #[test]
    fn random_ids_are_unique() {
        assert_ne!(random_id(), random_id());
        assert_eq!(random_id().len(), 32);
    }
}
