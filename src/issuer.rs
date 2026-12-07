//! The one name this server goes by.
//!
//! Every check that crosses a trust boundary compares issuers exactly: a client checks an ID
//! token's `iss` against discovery's `issuer`, the end session endpoint checks an
//! `id_token_hint`'s against the one it signs with, and a client checks a logout token's the
//! same way. Derived from each request, a server behind a TLS-terminating proxy would say
//! `http://` to some and `https://` to others, and single sign-on would quietly stop working. So
//! it's one value, Passport's: `PASSPORT_ISSUER`, or `OIDC_ISSUER`, or `APP_URL`.

/// The issuer, without a trailing slash.
#[must_use]
pub fn issuer() -> String {
    let config = laravel::config();
    config
        .section::<passport::PassportConfig>()
        .issuer
        .clone()
        .filter(|issuer| !issuer.is_empty())
        .unwrap_or_else(|| config.app.url.clone())
        .trim_end_matches('/')
        .to_owned()
}
