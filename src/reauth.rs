//! Honoring an authorization request's `max_age` and `acr_values`
//! ([OpenID Connect Core §3.1.2.1](https://openid.net/specs/openid-connect-core-1_0.html#AuthRequest)).

use std::collections::HashMap;
use std::marker::PhantomData;

use laravel::auth::Auth;
use laravel::axum::extract::FromRequestParts as _;
use laravel::http::{Method, Middleware, Next, Redirect, Request, Response};
use passport::{Client, PassportConfig};

use crate::OpenIdUser;
use crate::session::{AUTH_TIME, REQUESTED_ACR};

/// Where the session keeps when, and which, user was last sent to sign in again, so a sign-in
/// since then isn't asked for again.
const REAUTHENTICATE_AT: &str = "oidc.reauthenticate_at";

/// Who was sent to sign in again, and when.
#[derive(serde::Serialize, serde::Deserialize)]
struct SentToSignIn {
    user_id: i64,
    at: i64,
}

/// Marks a request [`Reauthenticate`] saw, so an authorization request asking for `max_age` or
/// `acr_values` fails without it rather than being answered without them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Reauthenticating;

/// Web middleware that honors an authorization request's `max_age` and `acr_values`, for the
/// application's user model `U`. [`OpenIdConnect`](crate::OpenIdConnect) adds it to the `web`
/// group, after the session starts.
///
/// A signed-in user who authenticated longer than `max_age` seconds ago, or with an `acr` other
/// than one `acr_values` names, is signed out and sent to the login page, which returns them to
/// the request once they sign in. Their session's `sid` carries over, so relying parties aren't
/// told of a logout. Since `acr_values` only asks, a user is sent once: whatever `acr` they sign
/// in with then is used. The login page can read [`requested_acr`](crate::requested_acr) to step
/// up. With `prompt=none`, a user whose sign-in is too old gets `login_required` instead.
///
/// Without it, such as after `middleware.web(|web| { web.remove::<Reauthenticate<User>>(); })`,
/// an authorization request with `max_age` or `acr_values` fails, rather than being answered
/// without them.
pub struct Reauthenticate<U>(PhantomData<fn() -> U>);

impl<U> Reauthenticate<U> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Clone for Reauthenticate<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U> std::fmt::Debug for Reauthenticate<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Reauthenticate")
    }
}

impl<U: OpenIdUser> Middleware for Reauthenticate<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        request.extensions_mut().insert(Reauthenticating);
        if request.method() != Method::GET || request.path().trim_end_matches('/') != "/oauth/authorize" {
            return Ok(next.run(request).await);
        }
        let query: HashMap<String, String> =
            url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        let max_age = query
            .get("max_age")
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|seconds| *seconds >= 0);
        let acr_values: Vec<String> = query
            .get("acr_values")
            .map(|values| values.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        if max_age.is_none() && acr_values.is_empty() {
            return Ok(next.run(request).await);
        }

        // `Auth` comes from the request's parts, which a middleware reaches by taking the
        // request apart.
        let (mut parts, body) = request.into_http().into_parts();
        let auth = Auth::<U>::from_request_parts(&mut parts, &()).await?;
        let request = Request::from_http(laravel::axum::http::Request::from_parts(parts, body));
        let (Some(user_id), Ok(session)) = (auth.id().await?, request.session()) else {
            return Ok(next.run(request).await);
        };

        let now = laravel::now().timestamp().as_second();
        if let Some(sent) = session.pull::<SentToSignIn>(REAUTHENTICATE_AT) {
            // The `sid` carried over for the same user signing in again. Someone else gets one of
            // their own.
            if sent.user_id != user_id {
                session.forget(crate::session::SID);
            }
            // They were signed out and are signed in again, so this is that sign-in, even if the
            // login page didn't record it.
            let mut signed_in = crate::session::signed_in(session, user_id);
            if signed_in.at < sent.at || signed_in.estimated {
                signed_in.at = signed_in.at.max(now);
                signed_in.estimated = false;
                session.put(AUTH_TIME, signed_in);
            }
            session.forget(REQUESTED_ACR);
            return Ok(next.run(request).await);
        }
        let signed_in = crate::session::signed_in(session, user_id);
        // A sign-in this server didn't see, such as by a remember cookie, is as old as `max_age`
        // can't trust.
        let stale = max_age.is_some_and(|max_age| signed_in.estimated || now - signed_in.at > max_age);
        let weak = !acr_values.is_empty() && !signed_in.acr.as_ref().is_some_and(|acr| acr_values.contains(acr));
        if !stale && !weak {
            return Ok(next.run(request).await);
        }
        // Only a request from a live client to a redirect URI it registered may sign the user
        // out, or any page could do it with a link. Passport refuses the others.
        let Some((client, redirect)) = registered_redirect(&query).await? else {
            return Ok(next.run(request).await);
        };
        if query
            .get("prompt")
            .is_some_and(|prompt| prompt.split_whitespace().any(|value| value == "none"))
        {
            if !stale {
                // `acr_values` only asks, and the user can't be asked to sign in.
                return Ok(next.run(request).await);
            }
            return login_required(&request, &query, &client, redirect);
        }

        // Signing out empties the session, so what OpenID Connect keeps there is put back: the
        // same user signing in again keeps the session's `sid`.
        let session_id = crate::session::existing_session_id(session);
        auth.logout().await?;
        if let Some(session_id) = session_id {
            session.put(crate::session::SID, session_id);
        }
        session.put(AUTH_TIME, signed_in);
        session.put(REAUTHENTICATE_AT, SentToSignIn { user_id, at: now });
        if !acr_values.is_empty() {
            session.put(REQUESTED_ACR, acr_values);
        }
        // Signed out, the user is sent to the login page and back, as Passport does for
        // `prompt=login`.
        Ok(next.run(request).await)
    }
}

/// The live client of the authorization request, and where its answer goes: the redirect URI it
/// names, or the client's only one when it names none, if the client registered it.
async fn registered_redirect(query: &HashMap<String, String>) -> laravel::Result<Option<(Client, url::Url)>> {
    let Some(client) = Client::find_active(query.get("client_id").map(String::as_str).unwrap_or_default()).await?
    else {
        return Ok(None);
    };
    let redirect = match query.get("redirect_uri").filter(|uri| !uri.is_empty()) {
        Some(uri) => uri.clone(),
        None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
        None => return Ok(None),
    };
    if !client.redirect_uris.contains(&redirect) {
        return Ok(None);
    }
    Ok(url::Url::parse(&redirect).ok().map(|url| (client, url)))
}

/// Redirect to the client with `login_required`.
fn login_required(
    request: &Request,
    query: &HashMap<String, String>,
    client: &Client,
    mut url: url::Url,
) -> laravel::Result<Response> {
    // As Passport does, a registered client may redirect only to a page when anyone could have
    // registered a client that redirects anywhere.
    let anywhere = laravel::config()
        .section::<PassportConfig>()
        .registration
        .redirect_domains
        .iter()
        .any(|domain| domain == "*");
    if client.registered && anywhere {
        return Err(laravel::abort_with(400, "The user must sign in again."));
    }
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("error", "login_required");
        pairs.append_pair("error_description", "The user must sign in again.");
        if let Some(state) = query.get("state").filter(|state| !state.is_empty()) {
            pairs.append_pair("state", state);
        }
        pairs.append_pair("iss", &crate::issuer());
    }
    if request.header("x-inertia").is_some() {
        return Ok(Response::new(laravel::inertia::location(url.as_str())?));
    }
    Ok(Response::new(Redirect::to(url.to_string())))
}

#[cfg(test)]
mod tests {
    use crate::session::SignedIn;

    #[test]
    fn the_session_record_reads_without_methods() {
        // Recorded before amr and acr were.
        let record: SignedIn = serde_json::from_str(r#"{"user_id":1,"at":5}"#).unwrap();

        assert!(record.amr.is_empty());
        assert_eq!(record.acr, None);
    }
}
