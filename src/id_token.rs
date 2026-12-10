//! ID tokens: Passport's token endpoint answers a grant with the `openid` scope with an
//! `id_token` beside the access token, for the authorization code, refresh token, device code,
//! and password grants. The authorization code carries what only the authorization request
//! knows: the client's `nonce`, the session's `sid`, and when and how the user signed in.

use std::marker::PhantomData;

use passport::extension::{Authorization, BoxFuture, Extension, Fields, IssuedToken};
use passport::{Client, Keys};
use serde_json::{Value, json};

use crate::OpenIdUser;
use crate::config::config;

/// The scope that asks for an ID token.
pub const OPENID: &str = "openid";

/// Passport's extension for ID tokens, for the user model `U`.
pub(crate) struct IdTokens<U>(PhantomData<fn() -> U>);

impl<U> IdTokens<U> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U: OpenIdUser> Extension for IdTokens<U> {
    fn authorization<'a>(&'a self, authorization: &'a Authorization<'a>) -> BoxFuture<'a, laravel::Result<Fields>> {
        Box::pin(async move {
            let mut fields = Fields::new();
            if !authorization.scopes.iter().any(|scope| scope == OPENID) {
                return Ok(fields);
            }
            // Answered without them, a request asking for a fresh or strong sign-in would get an
            // ID token for whatever sign-in the user had.
            if (authorization.param("max_age").is_some() || authorization.param("acr_values").is_some())
                && authorization
                    .request
                    .extension::<crate::reauth::Reauthenticating>()
                    .is_none()
            {
                return Err(laravel::Error::msg(
                    "An authorization request asked for max_age or acr_values, which need the Reauthenticate middleware in the web group.",
                ));
            }
            if let Some(nonce) = authorization.param("nonce") {
                fields.insert("nonce".to_owned(), json!(nonce));
            }
            // This is the only request with the user's session: the token request comes from the
            // client, without one, so what the ID token says about the session is caught here.
            if let Ok(session) = authorization.request.session() {
                let signed_in = crate::session::signed_in(session, authorization.user_id);
                fields.insert("auth_time".to_owned(), json!(signed_in.at));
                if !signed_in.amr.is_empty() {
                    fields.insert("amr".to_owned(), json!(signed_in.amr));
                }
                if let Some(acr) = signed_in.acr {
                    fields.insert("acr".to_owned(), json!(acr));
                }
                // Only with back-channel logout, which is what a `sid` is for.
                if config().backchannel_logout.enabled {
                    fields.insert("sid".to_owned(), json!(crate::session::session_id(session)));
                }
            }
            Ok(fields)
        })
    }

    fn token_response<'a>(&'a self, issued: &'a IssuedToken<'a>) -> BoxFuture<'a, laravel::Result<Fields>> {
        Box::pin(async move {
            let mut fields = Fields::new();
            let Some(user_id) = issued.user_id else {
                return Ok(fields);
            };
            if !issued.scopes.iter().any(|scope| scope == OPENID) {
                return Ok(fields);
            }
            let Some(user) = U::find_oauth_user(user_id).await? else {
                return Ok(fields);
            };
            // A refreshed ID token says when and how the user first signed in (OpenID Connect
            // Core §12.2), as the one it replaces did, though not its nonce or sid.
            let mut refreshed = Fields::new();
            let authorization = match crate::sign_ins::refreshed() {
                Some(sign_in) if issued.grant_type == "refresh_token" => {
                    refreshed.insert("auth_time".to_owned(), json!(sign_in.auth_time));
                    if !sign_in.amr.is_empty() {
                        refreshed.insert("amr".to_owned(), json!(sign_in.amr));
                    }
                    if let Some(acr) = sign_in.acr {
                        refreshed.insert("acr".to_owned(), json!(acr));
                    }
                    &refreshed
                }
                _ => issued.authorization,
            };
            let id_token = id_token(&user, user_id, issued, authorization).await?;
            fields.insert("id_token".to_owned(), json!(id_token));
            Ok(fields)
        })
    }
}

/// The ID token for `user` that goes with `issued`.
async fn id_token<U: OpenIdUser>(
    user: &U,
    user_id: i64,
    issued: &IssuedToken<'_>,
    authorization: &Fields,
) -> laravel::Result<String> {
    sign_id_token(
        user,
        user_id,
        issued.client,
        issued.scopes,
        Some(issued.access_token),
        authorization,
        issued.keys,
    )
    .await
}

/// An ID token for `user`, the user `user_id`, for the client `client`, with the claims `scopes`
/// release, as the token endpoint would sign it for a refresh: without a `nonce`, `sid`,
/// `auth_time`, `amr`, `acr`, or `at_hash`. It skips every grant's checks: it's for tests, such
/// as an `id_token_hint` for the end session endpoint or a `subject_token` for the token exchange,
/// and for trusted code.
///
/// # Errors
///
/// Fails when the user's claims, the claim sets, or Passport's keys do.
pub async fn issue_id_token<U: OpenIdUser>(
    client: &Client,
    user: &U,
    scopes: impl IntoIterator<Item = impl Into<String>>,
) -> laravel::Result<String> {
    let keys = laravel::resolve::<Keys>().await?;
    let scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
    sign_id_token(user, user.auth_id(), client, &scopes, None, &Fields::new(), &keys).await
}

async fn sign_id_token<U: OpenIdUser>(
    user: &U,
    user_id: i64,
    client: &Client,
    scopes: &[String],
    access_token: Option<&str>,
    authorization: &Fields,
    keys: &Keys,
) -> laravel::Result<String> {
    let settings = config();
    let client_id = client.id.to_string();
    let now = laravel::now().timestamp().as_second();

    let mut claims = serde_json::Map::new();
    if settings.claims_in_id_token {
        claims = crate::claim_extractor()?.extract(scopes, &user.claims().await?);
    }
    // After the user's claims, so none of them can stand in for these.
    for (name, value) in [
        ("iss", json!(crate::issuer())),
        ("sub", json!(user_id.to_string())),
        ("aud", json!(client_id)),
        ("azp", json!(client_id)),
        ("iat", json!(now)),
        ("exp", json!(now + settings.id_token_lifetime.as_secs())),
    ] {
        claims.insert(name.to_owned(), value);
    }
    match access_token {
        Some(access_token) => claims.insert("at_hash".to_owned(), json!(crate::jwt::at_hash(access_token))),
        None => claims.remove("at_hash"),
    };
    for name in ["nonce", "auth_time", "amr", "acr"] {
        match authorization.get(name) {
            Some(value) if !value.is_null() => {
                claims.insert(name.to_owned(), value.clone());
            }
            _ => {
                claims.remove(name);
            }
        }
    }
    claims.remove("sid");
    // A refreshed ID token carries no `sid`: the session it named may be long over.
    if let Some(Value::String(sid)) = authorization.get("sid")
        && settings.backchannel_logout.enabled
    {
        claims.insert("sid".to_owned(), json!(sid));
        // Recorded now, when the client holds an ID token for the session. A client that never
        // exchanged its code has nothing to log out of.
        crate::backchannel::remember(sid, &client_id).await?;
    }
    crate::jwt::sign(keys, "JWT", &Value::Object(claims))
}
