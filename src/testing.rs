//! Helpers for an application's tests, with the `testing` feature: read the ID tokens and logout
//! tokens it issues, checked as a client would check them.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use passport::Keys;
use serde_json::Value;

/// The claims of an ID token this application issued, after checking its signature, its `kid`
/// and `typ`, and its issuer.
///
/// # Panics
///
/// Panics when any of those checks fails, failing the test.
pub async fn id_token_claims(token: &str) -> Value {
    checked(token, "JWT").await
}

/// The claims of a logout token this application issued, checked as [`id_token_claims`] does.
///
/// # Panics
///
/// Panics when a check fails, failing the test.
pub async fn logout_token_claims(token: &str) -> Value {
    checked(token, "logout+jwt").await
}

async fn checked(token: &str, typ: &str) -> Value {
    let keys = laravel::resolve::<Keys>().await.expect("Passport's keys load");
    let claims = keys
        .verify_signature(token)
        .expect("the token is signed with Passport's key");
    let header: Value = URL_SAFE_NO_PAD
        .decode(token.split('.').next().unwrap_or_default())
        .ok()
        .and_then(|header| serde_json::from_slice(&header).ok())
        .expect("the token has a header");
    assert_eq!(
        header["kid"],
        crate::jwt::kid(&keys),
        "the token names the key by its thumbprint"
    );
    assert_eq!(header["typ"], typ);
    assert_eq!(claims["iss"], crate::issuer(), "the token names this issuer");
    claims
}
