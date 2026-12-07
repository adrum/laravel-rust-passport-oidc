//! The end session endpoint of
//! [OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html),
//! at `/oauth/logout` unless configured elsewhere.
//!
//! It always ends the user's session here: that's what they came for, and nothing in the request
//! can be trusted to decide otherwise. The request's parameters decide only where the browser
//! goes next, and only to a URI the client registered.

use laravel::auth::Auth;
use laravel::http::{Redirect, Request, Response};
use laravel::inertia::{self, props};
use laravel::session::Session;
use passport::{Client, Keys};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq as _;

use crate::OpenIdUser;
use crate::config::{Confirm, config};

/// Where a logout waiting for the user's confirmation is parked.
const PARKED: &str = "oidc.logout_confirmation";

/// The logout request's parameters, as the client sends them.
#[laravel::input]
#[derive(Default)]
pub struct LogoutInput {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    client_id: Option<String>,
    /// The one-time token the confirmation page posts back.
    confirmation: Option<String>,
}

impl LogoutInput {
    /// The parameters of a `GET`, from its query string.
    fn from_query(request: &Request) -> Self {
        let mut query: std::collections::HashMap<String, String> =
            url::form_urlencoded::parse(request.uri().query().unwrap_or_default().as_bytes())
                .into_owned()
                .collect();
        Self {
            id_token_hint: query.remove("id_token_hint"),
            post_logout_redirect_uri: query.remove("post_logout_redirect_uri"),
            state: query.remove("state"),
            client_id: query.remove("client_id"),
            confirmation: query.remove("confirmation"),
        }
    }
}

/// The logout request's parameters, parked in the session while the user confirms.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LogoutRequest {
    id_token_hint: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    client_id: Option<String>,
}

fn present(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.is_empty())
}

#[derive(Serialize, Deserialize)]
struct Parked {
    token: String,
    request: LogoutRequest,
}

/// What a verified `id_token_hint` says.
struct Hint {
    /// The client it was issued to.
    client_id: String,
    /// The user it was issued for.
    subject: Option<String>,
}

/// `GET` and `POST` on the end session endpoint.
pub async fn logout<U: OpenIdUser>(auth: Auth<U>, request: Request) -> laravel::Result<Response> {
    let settings = config().end_session;
    let session = request.session()?;
    let input = if request.method() == laravel::http::Method::GET {
        LogoutInput::from_query(&request)
    } else {
        request.parse().unwrap_or_default()
    };
    let confirmed = take_confirmed(session, present(input.confirmation).as_deref());
    let parameters = confirmed.clone().unwrap_or(LogoutRequest {
        id_token_hint: present(input.id_token_hint),
        post_logout_redirect_uri: present(input.post_logout_redirect_uri),
        state: present(input.state),
        client_id: present(input.client_id),
    });

    // Verified first, since whether to ask depends on what it says.
    let keys = laravel::resolve::<Keys>().await?;
    let hint = parameters
        .id_token_hint
        .as_deref()
        .and_then(|hint| verify_hint(&keys, hint));
    let client_id = requesting_client(&parameters, hint.as_ref(), settings.require_id_token_hint);

    if confirmed.is_none() && must_confirm(&auth, settings.confirm, hint.as_ref()).await? {
        return confirmation_page(session, parameters, client_id).await;
    }

    crate::logout(&auth, session).await?;

    let redirect = match (&parameters.post_logout_redirect_uri, &client_id) {
        (Some(uri), Some(client_id)) if crate::clients::post_logout_redirect_registered(client_id, uri).await? => {
            Some(uri.clone())
        }
        (Some(_), Some(client_id)) => {
            tracing::warn!(
                client_id,
                "End session: post_logout_redirect_uri isn't registered for the client."
            );
            None
        }
        (Some(_), None) => {
            tracing::warn!("End session: post_logout_redirect_uri given, but no client could be identified.");
            None
        }
        (None, _) => None,
    };
    let Some(uri) = redirect else {
        return Ok(Response::new(Redirect::to(settings.default_redirect)));
    };
    let uri = match &parameters.state {
        Some(state) => with_state(&uri, state),
        None => uri,
    };
    if request.header("x-inertia").is_some() {
        return Ok(Response::new(inertia::location(&uri)?));
    }
    Ok(Response::new(Redirect::to(uri)))
}

/// `uri` with `state` added to its query.
fn with_state(uri: &str, state: &str) -> String {
    let Ok(mut url) = url::Url::parse(uri) else {
        return uri.to_owned();
    };
    url.query_pairs_mut().append_pair("state", state);
    url.to_string()
}

/// The claims of an `id_token_hint` this server signed, for its issuer, naming one client.
///
/// Its expiry isn't checked: by the time a user logs out their ID token has usually expired, and
/// what it proves here, which client is asking, the signature alone establishes.
fn verify_hint(keys: &Keys, hint: &str) -> Option<Hint> {
    let Some(claims) = keys.verify_signature(hint) else {
        tracing::debug!("End session: the id_token_hint isn't signed by this server.");
        return None;
    };
    let issuer = crate::issuer();
    if claims.get("iss").and_then(Value::as_str) != Some(issuer.as_str()) {
        // Likelier a scheme mismatch behind a proxy than an attack: pin PASSPORT_ISSUER.
        tracing::warn!(
            expected = issuer,
            actual = ?claims.get("iss"),
            "End session: the id_token_hint's issuer doesn't match."
        );
        return None;
    }
    // More than one audience leaves the client ambiguous, so it's refused rather than guessed.
    let client_id = match claims.get("aud") {
        Some(Value::String(audience)) if !audience.is_empty() => audience.clone(),
        Some(Value::Array(audiences)) if audiences.len() == 1 => audiences[0].as_str()?.to_owned(),
        _ => {
            tracing::warn!("End session: the id_token_hint has no single audience.");
            return None;
        }
    };
    let subject = match claims.get("sub") {
        Some(Value::String(subject)) => Some(subject.clone()),
        Some(Value::Number(subject)) => Some(subject.to_string()),
        _ => None,
    };
    Some(Hint { client_id, subject })
}

/// The client the logout request comes from, if it can be told.
fn requesting_client(parameters: &LogoutRequest, hint: Option<&Hint>, require_hint: bool) -> Option<String> {
    if let Some(hint) = hint {
        return Some(hint.client_id.clone());
    }
    // A hint that didn't verify names nobody: falling back to `client_id` would let a forged
    // hint pass as a request without one.
    if parameters.id_token_hint.is_some() || require_hint {
        return None;
    }
    // Anyone can name any client, so this only reaches URIs that client registered.
    parameters.client_id.clone()
}

/// Whether the user must confirm before their session ends. §2: the OP "MUST ask the End-User
/// this question if an id_token_hint was not provided or if the supplied ID Token does not
/// belong to the current OP session with the RP and/or currently logged in End-User". Without
/// asking, any page could sign users out with `<img src=".../oauth/logout">`.
async fn must_confirm<U: OpenIdUser>(auth: &Auth<U>, mode: Confirm, hint: Option<&Hint>) -> laravel::Result<bool> {
    if mode == Confirm::Never {
        return Ok(false);
    }
    // Nothing to confirm without a session to end, which also keeps crawlers off the page.
    let Some(user_id) = auth.id().await? else {
        return Ok(false);
    };
    if mode == Confirm::Always {
        return Ok(true);
    }
    let Some(subject) = hint.and_then(|hint| hint.subject.as_deref()) else {
        return Ok(true);
    };
    Ok(!bool::from(subject.as_bytes().ct_eq(user_id.to_string().as_bytes())))
}

/// Park the request and ask the user, with the Inertia page `oauth/logout`.
async fn confirmation_page(
    session: &Session,
    mut parameters: LogoutRequest,
    client_id: Option<String>,
) -> laravel::Result<Response> {
    let token = laravel::str::random(64);
    // The page shows the client this server identified, not one the request merely named.
    parameters.client_id.clone_from(&client_id);
    session.put(
        PARKED,
        Parked {
            token: token.clone(),
            request: parameters,
        },
    );
    let client = match client_id {
        Some(id) => Client::find_active(&id).await?,
        None => None,
    };
    let settings = config().end_session;
    Ok(Response::new(inertia::render(
        "oauth/logout",
        props! {
            "client" => client.map(|client| json!({ "id": client.id.to_string(), "name": client.name })),
            "confirmation" => token,
            "logoutUrl" => laravel::url::to(&settings.path),
            "cancelUrl" => settings.default_redirect,
        },
    )))
}

/// The parked request, if `submitted` is its confirmation token. The parameters come from the
/// session, not the form, so a changed form can't swap in another `post_logout_redirect_uri`
/// after the user saw the page.
fn take_confirmed(session: &Session, submitted: Option<&str>) -> Option<LogoutRequest> {
    let submitted = submitted?;
    // Taken whether or not it matches, so a wrong guess can't be retried.
    let parked: Parked = session.pull(PARKED)?;
    bool::from(parked.token.as_bytes().ct_eq(submitted.as_bytes())).then_some(parked.request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_is_added_to_the_redirect() {
        assert_eq!(
            with_state("https://rp.test/bye?x=1", "a b"),
            "https://rp.test/bye?x=1&state=a+b"
        );
    }

    #[test]
    fn a_client_id_alone_names_the_client_only_when_allowed() {
        let request = LogoutRequest {
            client_id: Some("c".to_owned()),
            ..LogoutRequest::default()
        };

        assert_eq!(requesting_client(&request, None, true), None);
        assert_eq!(requesting_client(&request, None, false).as_deref(), Some("c"));

        let forged = LogoutRequest {
            id_token_hint: Some("forged".to_owned()),
            ..request
        };
        assert_eq!(requesting_client(&forged, None, false), None);
    }
}
