//! Signed JWTs (JWS compact serialization) from trusted issuers, and the JSON Web Keys that verify
//! them: RSA and the P-256 and P-384 curves. `none` and HMAC are never accepted: the first proves
//! nothing, and the second would make a shared secret a signing key.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Map, Value};

/// The algorithms an ID-JAG may be signed with, as openid-connect allows.
pub(crate) const ALGORITHMS: [&str; 5] = ["RS256", "RS384", "RS512", "ES256", "ES384"];

/// A signed JWT, decoded but not yet verified.
#[derive(Debug)]
pub(crate) struct Jws<'a> {
    pub header: Header,
    pub claims: Map<String, Value>,
    signing_input: &'a str,
    signature: Vec<u8>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct Header {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
}

impl<'a> Jws<'a> {
    pub(crate) fn decode(token: &'a str) -> Result<Self, String> {
        let mut parts = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("isn't a signed JWT".into());
        };
        let header: Header = json(header).ok_or("has an unreadable header")?;
        let Some(Value::Object(claims)) = json(payload) else {
            return Err("has unreadable claims".into());
        };
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| "has an unreadable signature")?;

        Ok(Self {
            header,
            claims,
            signing_input: &token[..token.rfind('.').unwrap_or(token.len())],
            signature,
        })
    }

    /// Check the signature with `key`.
    pub(crate) fn verify(&self, key: &Jwk) -> Result<(), String> {
        let message = self.signing_input.as_bytes();
        let verified = match self.header.alg.as_str() {
            "RS256" => verify_rsa::<sha2::Sha256>(key, message, &self.signature),
            "RS384" => verify_rsa::<sha2::Sha384>(key, message, &self.signature),
            "RS512" => verify_rsa::<sha2::Sha512>(key, message, &self.signature),
            "ES256" => verify_p256(key, message, &self.signature),
            "ES384" => verify_p384(key, message, &self.signature),
            alg => return Err(format!("is signed with `{alg}`, which isn't accepted")),
        };
        if verified {
            Ok(())
        } else {
            Err("has an invalid signature".into())
        }
    }
}

fn json<T: serde::de::DeserializeOwned>(segment: &str) -> Option<T> {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).ok()?).ok()
}

/// A public JSON Web Key, RSA or EC. Every member is optional, so a key that doesn't parse as
/// one the issuer may sign with is still found by its `kid`, and refused for what's wrong with
/// it rather than for being missing.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct Jwk {
    #[serde(default)]
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    #[serde(rename = "use")]
    pub usage: Option<String>,
    pub key_ops: Option<Vec<String>>,
    pub n: Option<String>,
    pub e: Option<String>,
    pub crv: Option<String>,
    pub x: Option<String>,
    pub y: Option<String>,
}

impl Jwk {
    fn part(value: Option<&String>) -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(value?).ok()
    }
}

/// Check that `key` may verify a token signed with `alg`: its type, curve, and size fit, and
/// nothing about it says otherwise.
pub(crate) fn check_key(key: &Jwk, alg: &str) -> Result<(), String> {
    if key.usage.as_deref().is_some_and(|usage| usage != "sig") {
        return Err("the key isn't for signatures".into());
    }
    if key
        .key_ops
        .as_ref()
        .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return Err("the key's key_ops don't include verify".into());
    }
    if let Some(own) = key.alg.as_deref()
        && own != alg
    {
        return Err(format!("the key is for `{own}`, not `{alg}`"));
    }
    match alg {
        "RS256" | "RS384" | "RS512" => check_rsa(key),
        "ES256" => check_ec(key, "P-256", 32),
        "ES384" => check_ec(key, "P-384", 48),
        _ => Err(format!("`{alg}` isn't supported")),
    }
}

fn check_rsa(key: &Jwk) -> Result<(), String> {
    if key.kty != "RSA" {
        return Err(format!("an RSA algorithm needs an RSA key, not `{}`", key.kty));
    }
    let n = decode(key.n.as_deref(), "n")?;
    let e = decode(key.e.as_deref(), "e")?;
    let n = trim_leading_zeros(&n);
    let e = trim_leading_zeros(&e);
    let bits = n
        .first()
        .map_or(0, |first| (n.len() - 1) * 8 + (8 - first.leading_zeros() as usize));
    if bits < 2048 {
        return Err(format!("the RSA key has {bits} bits, fewer than 2048"));
    }
    if e.last().is_none_or(|last| last % 2 == 0) || (e.len() == 1 && e[0] < 3) {
        return Err("the RSA exponent isn't odd and at least 3".into());
    }
    Ok(())
}

fn check_ec(key: &Jwk, curve: &str, size: usize) -> Result<(), String> {
    if key.kty != "EC" {
        return Err(format!("an EC algorithm needs an EC key, not `{}`", key.kty));
    }
    if key.crv.as_deref() != Some(curve) {
        return Err(format!(
            "the algorithm needs a {curve} key, not `{}`",
            key.crv.as_deref().unwrap_or("none")
        ));
    }
    let x = decode(key.x.as_deref(), "x")?;
    let y = decode(key.y.as_deref(), "y")?;
    if x.len() != size || y.len() != size {
        return Err(format!("the {curve} coordinates aren't {size} bytes"));
    }
    let point = [&[0x04], x.as_slice(), y.as_slice()].concat();
    let on_curve = if size == 32 {
        p256::PublicKey::from_sec1_bytes(&point).is_ok()
    } else {
        p384::PublicKey::from_sec1_bytes(&point).is_ok()
    };
    if !on_curve {
        return Err(format!("the point isn't on the {curve} curve"));
    }
    Ok(())
}

fn decode(value: Option<&str>, name: &str) -> Result<Vec<u8>, String> {
    let value = value.ok_or_else(|| format!("the key has no `{name}`"))?;
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| format!("the key's `{name}` isn't base64url"))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    &bytes[start..]
}

fn verify_rsa<D>(key: &Jwk, message: &[u8], signature: &[u8]) -> bool
where
    D: sha2::Digest + sha2::digest::const_oid::AssociatedOid,
{
    use rsa::BoxedUint;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;

    let (Some(n), Some(e)) = (Jwk::part(key.n.as_ref()), Jwk::part(key.e.as_ref())) else {
        return false;
    };
    let Ok(public) = rsa::PublicKey::new(
        BoxedUint::from_be_slice_vartime(&n),
        BoxedUint::from_be_slice_vartime(&e),
    ) else {
        return false;
    };
    let Ok(signature) = Signature::try_from(signature) else {
        return false;
    };
    VerifyingKey::<D>::new(public).verify(message, &signature).is_ok()
}

fn ec_point(key: &Jwk) -> Option<Vec<u8>> {
    let (x, y) = (Jwk::part(key.x.as_ref())?, Jwk::part(key.y.as_ref())?);
    Some([&[0x04], x.as_slice(), y.as_slice()].concat())
}

fn verify_p256(key: &Jwk, message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};

    let Some(point) = ec_point(key).filter(|_| key.crv.as_deref() == Some("P-256")) else {
        return false;
    };
    let (Ok(public), Ok(signature)) = (VerifyingKey::from_sec1_bytes(&point), Signature::from_slice(signature)) else {
        return false;
    };
    public.verify(message, &signature).is_ok()
}

fn verify_p384(key: &Jwk, message: &[u8], signature: &[u8]) -> bool {
    use p384::ecdsa::signature::Verifier;
    use p384::ecdsa::{Signature, VerifyingKey};

    let Some(point) = ec_point(key).filter(|_| key.crv.as_deref() == Some("P-384")) else {
        return false;
    };
    let (Ok(public), Ok(signature)) = (VerifyingKey::from_sec1_bytes(&point), Signature::from_slice(signature)) else {
        return false;
    };
    public.verify(message, &signature).is_ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The public keys from RFC 7517 appendix A.1.
    fn rfc_ec() -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
            "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
            "use": "enc",
            "kid": "1",
        })
    }

    fn rfc_rsa() -> Value {
        json!({
            "kty": "RSA",
            "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            "e": "AQAB",
            "alg": "RS256",
            "kid": "2011-04-29",
        })
    }

    fn with(mut value: Value, changes: Value) -> Jwk {
        for (name, change) in changes.as_object().unwrap() {
            if change.is_null() {
                value.as_object_mut().unwrap().remove(name);
            } else {
                value[name] = change.clone();
            }
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn the_rfc_7517_keys_are_accepted() {
        assert_eq!(check_key(&with(rfc_ec(), json!({ "use": "sig" })), "ES256"), Ok(()));
        assert_eq!(check_key(&with(rfc_rsa(), json!({})), "RS256"), Ok(()));
    }

    #[test]
    fn keys_that_dont_fit_fail_closed() {
        let (ec, rsa) = (rfc_ec(), rfc_rsa());
        for (key, alg, expected) in [
            (with(ec.clone(), json!({})), "ES256", "isn't for signatures"),
            (
                with(ec.clone(), json!({ "use": null, "kty": "RSA" })),
                "ES256",
                "needs an EC key",
            ),
            (with(rsa.clone(), json!({ "kty": "EC" })), "RS256", "needs an RSA key"),
            (with(ec.clone(), json!({ "use": null, "y": null })), "ES256", "no `y`"),
            (
                with(ec.clone(), json!({ "use": null, "crv": "P-384" })),
                "ES256",
                "P-256 key",
            ),
            (with(ec.clone(), json!({ "use": null })), "ES384", "P-384 key"),
            (
                with(
                    ec.clone(),
                    json!({ "use": null, "x": URL_SAFE_NO_PAD.encode([1u8; 32]) }),
                ),
                "ES256",
                "isn't on the P-256 curve",
            ),
            (
                with(rsa.clone(), json!({ "n": URL_SAFE_NO_PAD.encode([0xffu8; 128]) })),
                "RS256",
                "1024 bits",
            ),
            (with(rsa.clone(), json!({ "e": "Ag" })), "RS256", "exponent"),
            (with(rsa.clone(), json!({})), "RS384", "is for `RS256`"),
            (with(rsa.clone(), json!({ "key_ops": ["sign"] })), "RS256", "key_ops"),
            (with(rsa, json!({})), "HS256", "is for `RS256`"),
            (with(ec, json!({ "use": null })), "none", "isn't supported"),
        ] {
            let problem = check_key(&key, alg).unwrap_err();
            assert!(problem.contains(expected), "expected {expected:?}, got {problem:?}");
        }
    }

    #[test]
    fn an_es384_signature_verifies() {
        use p384::ecdsa::signature::Signer;
        use p384::ecdsa::{Signature, SigningKey};

        let signing = SigningKey::from_slice(&[7u8; 48]).unwrap();
        let point = signing.verifying_key().to_sec1_point(false);
        let key = Jwk {
            kty: "EC".into(),
            crv: Some("P-384".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&point.as_bytes()[1..49])),
            y: Some(URL_SAFE_NO_PAD.encode(&point.as_bytes()[49..97])),
            ..Jwk::default()
        };
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"ES384"}"#),
            URL_SAFE_NO_PAD.encode(r#"{"sub":"a"}"#)
        );
        let signature: Signature = signing.sign(input.as_bytes());
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()));

        assert_eq!(check_key(&key, "ES384"), Ok(()));
        assert_eq!(Jws::decode(&token).unwrap().verify(&key), Ok(()));
        let mut flipped = signature.to_bytes().to_vec();
        flipped[0] ^= 1;
        let tampered = format!("{input}.{}", URL_SAFE_NO_PAD.encode(flipped));
        assert!(Jws::decode(&tampered).unwrap().verify(&key).is_err());
    }
}
