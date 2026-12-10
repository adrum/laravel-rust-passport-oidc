//! What the OP session holds for OpenID Connect: its `sid`, and when and how its user signed in.

use laravel::session::Session;
use serde::{Deserialize, Serialize};

/// Where the session keeps its `sid`.
pub(crate) const SID: &str = "oidc.sid";

/// Where the session keeps when and how its user signed in.
pub(crate) const AUTH_TIME: &str = "oidc.auth_time";

/// Where the session keeps the `acr_values` of the authorization request that sent the user to
/// sign in again, for [`requested_acr`].
pub(crate) const REQUESTED_ACR: &str = "oidc.requested_acr";

/// The `sid` of the session, made the first time it's asked for.
///
/// It isn't the session's ID: that's the session cookie, and a `sid` travels in ID tokens that
/// clients store and log. Nor is it derived from it, since signing in regenerates the session's
/// ID, and the `sid` an earlier ID token carries must still match. The session's data survives
/// that, so the `sid` lasts exactly as long as the session.
#[must_use]
pub fn session_id(session: &Session) -> String {
    if let Some(sid) = existing_session_id(session) {
        return sid;
    }
    let sid = crate::jwt::random_id();
    session.put(SID, &sid);
    sid
}

/// The session's `sid`, if one was made.
#[must_use]
pub fn existing_session_id(session: &Session) -> Option<String> {
    session.get::<String>(SID).filter(|sid| !sid.is_empty())
}

/// When and how a session's user signed in.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SignedIn {
    pub user_id: i64,
    /// When, in seconds since the epoch.
    pub at: i64,
    /// The methods they signed in with, for `amr`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// The assurance level the sign-in reached, for `acr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// Whether this server didn't see the sign-in, such as one by a remember cookie, which starts
    /// a session without its record: `at` is then when it first saw the session, which `max_age`
    /// can't trust.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub estimated: bool,
}

/// Record that `user_id` signed in now, for ID tokens' `auth_time`. Call it from the
/// application's login handler, after the user signs in:
///
/// ```ignore
/// auth.attempt(&form.email, &form.password).await?;
/// passport_oidc::record_login(request.session()?, user.id);
/// ```
///
/// Without it, `auth_time` is when the authorization endpoint first saw the user signed in to
/// this session, which is later than when they signed in. [`record_login_with`] records how they
/// signed in too.
pub fn record_login(session: &Session, user_id: i64) {
    record_login_with(session, user_id, None, &[]);
}

/// Record that `user_id` signed in now, for ID tokens' `auth_time`, with the methods they used,
/// for `amr` ([RFC 8176](https://www.rfc-editor.org/rfc/rfc8176) names them, such as `pwd`,
/// `otp`, `mfa`, and `hwk`), and the assurance level the sign-in reached, if any, for `acr`, such
/// as one a relying party's `acr_values` asks for:
///
/// ```ignore
/// auth.attempt(&form.email, &form.password).await?;
/// passport_oidc::record_login_with(request.session()?, user.id, Some("urn:example:mfa"), &["pwd", "otp", "mfa"]);
/// ```
pub fn record_login_with(session: &Session, user_id: i64, acr: Option<&str>, amr: &[&str]) {
    session.put(
        AUTH_TIME,
        SignedIn {
            user_id,
            at: laravel::now().timestamp().as_second(),
            amr: amr.iter().map(|method| (*method).to_owned()).collect(),
            acr: acr.filter(|acr| !acr.is_empty()).map(str::to_owned),
            estimated: false,
        },
    );
    session.forget(REQUESTED_ACR);
}

/// When and how `user_id` signed in to this session. Without a record, it's now, as far as this
/// server can tell, which it records as an estimate.
pub(crate) fn signed_in(session: &Session, user_id: i64) -> SignedIn {
    match session.get::<SignedIn>(AUTH_TIME) {
        Some(signed_in) if signed_in.user_id == user_id => signed_in,
        _ => {
            let signed_in = SignedIn {
                user_id,
                at: laravel::now().timestamp().as_second(),
                amr: Vec::new(),
                acr: None,
                estimated: true,
            };
            session.put(AUTH_TIME, signed_in.clone());
            signed_in
        }
    }
}

/// The `acr_values` of the authorization request that sent the user to sign in again, for the
/// login page to ask for a stronger sign-in, such as a second factor. Empty once they sign in
/// with [`record_login_with`], or when no request asked.
#[must_use]
pub fn requested_acr(session: &Session) -> Vec<String> {
    session.get::<Vec<String>>(REQUESTED_ACR).unwrap_or_default()
}
