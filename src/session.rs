//! What the OP session holds for OpenID Connect: its `sid`, and when its user signed in.

use laravel::session::Session;
use serde::{Deserialize, Serialize};

/// Where the session keeps its `sid`.
const SID: &str = "oidc.sid";

/// Where the session keeps when its user signed in.
const AUTH_TIME: &str = "oidc.auth_time";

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

#[derive(Serialize, Deserialize)]
struct SignedIn {
    user_id: i64,
    at: i64,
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
/// this session, which is later than when they signed in.
pub fn record_login(session: &Session, user_id: i64) {
    session.put(
        AUTH_TIME,
        SignedIn {
            user_id,
            at: laravel::now().timestamp().as_second(),
        },
    );
}

/// When `user_id` signed in to this session, in seconds since the epoch.
pub(crate) fn auth_time(session: &Session, user_id: i64) -> i64 {
    match session.get::<SignedIn>(AUTH_TIME) {
        Some(signed_in) if signed_in.user_id == user_id => signed_in.at,
        _ => {
            record_login(session, user_id);
            laravel::now().timestamp().as_second()
        }
    }
}
