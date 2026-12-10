//! Issuing ID-JAGs: a client exchanges an ID token this provider issued it for an ID-JAG
//! addressed to another authorization server, which trusts this provider, so the client gets an
//! access token there for the same user without the user signing in again.

use std::any::Any;
use std::fmt;
use std::future::Future;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::Request;
use laravel::time::SignedDuration;
use passport::extension::BoxFuture;
use passport::{Client, Keys};
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::{ID_JAG_TYPE, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN};
use crate::config::config;
use crate::token_endpoint::{
    Answer, GRANT_TYPE_TOKEN_EXCHANGE, OAuthError, TokenForm, authenticate_client, present, scopes_of,
};
use crate::{Claims, OpenIdUser};

/// The claims the exchange sets itself, which a policy's extra claims can't replace: the
/// registered ones, and those the other authorization server decides on.
const RESERVED_CLAIMS: [&str; 13] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "client_id",
    "resource",
    "scope",
    "auth_time",
    "amr",
    "acr",
];

/// Copied from the ID token, when it has them, so the other authorization server can apply its
/// own rules to how the user signed in.
const AUTHENTICATION_CLAIMS: [&str; 3] = ["auth_time", "amr", "acr"];

/// A token exchange request for an ID-JAG, once everything the provider checks on its own has
/// been: the client authenticated and may use the grant, and the ID token is one this provider
/// issued to it about a user who may still connect it.
pub struct IdJagRequest {
    pub client: Client,
    /// The user the ID token is about.
    pub user_id: i64,
    user: Arc<dyn Any + Send + Sync>,
    /// The ID token's claims.
    pub subject_token: Map<String, Value>,
    /// The other authorization server's issuer.
    pub audience: String,
    /// The resource at that server, if the request names one.
    pub resource: Option<String>,
    /// The scopes asked for at that server.
    pub scopes: Vec<String>,
}

impl IdJagRequest {
    /// The user, as the application's user model `U`.
    #[must_use]
    pub fn user<U: 'static>(&self) -> Option<&U> {
        self.user.downcast_ref()
    }
}

impl fmt::Debug for IdJagRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdJagRequest")
            .field("client", &self.client.id)
            .field("user_id", &self.user_id)
            .field("audience", &self.audience)
            .field("resource", &self.resource)
            .field("scopes", &self.scopes)
            .finish_non_exhaustive()
    }
}

/// What an [`IdJagPolicy`] decided.
#[derive(Clone, Debug)]
pub enum IdJagDecision {
    /// Issue the ID-JAG.
    Allow(IdJagGrant),
    /// Refuse with an OAuth error: `invalid_target` for an audience or resource the client may
    /// not reach, `invalid_scope` for scopes it may not have there, `invalid_grant` when the user
    /// may not, and `unauthorized_client` when the client may not use the grant at all. Any other
    /// error is a server error.
    Deny { error: String, description: Option<String> },
}

/// What an allowed ID-JAG says.
#[derive(Clone, Debug, Default)]
pub struct IdJagGrant {
    /// The client's ID at the other authorization server, the ID-JAG's `client_id`.
    pub target_client_id: String,
    /// The scopes granted, at most those asked for. With none asked for, they're what the other
    /// server should grant the client.
    pub scopes: Vec<String>,
    /// How long the ID-JAG lasts, at most the configured maximum, which `None` means.
    pub ttl: Option<SignedDuration>,
    /// Added to the ID-JAG, such as `email` and `email_verified`. They can't replace the claims
    /// the exchange sets.
    pub extra_claims: Claims,
}

impl IdJagDecision {
    /// Allow the exchange, for the client `target_client_id` at the other authorization server,
    /// with `scopes`, lasting `ttl`, with `extra_claims`.
    #[must_use]
    pub fn allow(
        target_client_id: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
        ttl: Option<SignedDuration>,
        extra_claims: Claims,
    ) -> Self {
        Self::Allow(IdJagGrant {
            target_client_id: target_client_id.into(),
            scopes: scopes.into_iter().map(Into::into).collect(),
            ttl,
            extra_claims,
        })
    }

    /// Refuse the exchange with the OAuth error `error`, such as `invalid_target`.
    #[must_use]
    pub fn deny(error: impl Into<String>, description: Option<&str>) -> Self {
        Self::Deny {
            error: error.into(),
            description: description.map(str::to_owned),
        }
    }
}

type Decide = dyn Fn(IdJagRequest) -> BoxFuture<'static, laravel::Result<IdJagDecision>> + Send + Sync;

/// Decides whether a client may have an ID-JAG for another authorization server, and what it
/// says. An error fails the request with a server error; a refusal is
/// [`IdJagDecision::Deny`].
///
/// ```ignore
/// config.section_mut::<passport_oidc::OidcConfig>().token_exchange.id_jag.policy =
///     Some(passport_oidc::IdJagPolicy::new(|request| async move {
///         let user = request.user::<User>().expect("a user");
///         Ok(passport_oidc::IdJagDecision::allow("hub", request.scopes.clone(), None,
///             passport_oidc::Claims::new().with("email", &user.email)))
///     }));
/// ```
#[derive(Clone)]
pub struct IdJagPolicy(Arc<Decide>);

impl IdJagPolicy {
    /// The policy `decide`.
    pub fn new<F, Fut>(decide: F) -> Self
    where
        F: Fn(IdJagRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<IdJagDecision>> + Send + 'static,
    {
        Self(Arc::new(move |request| Box::pin(decide(request))))
    }
}

impl fmt::Debug for IdJagPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IdJagPolicy")
    }
}

/// Dispatched for each ID-JAG issued. None is stored, so it's the only record of one, such as for
/// an audit log.
#[derive(Clone, Debug, Serialize)]
pub struct IdJagIssued {
    pub client_id: String,
    pub user_id: i64,
    pub audience: String,
    pub target_client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    pub scopes: Vec<String>,
    pub jti: String,
    pub expires_in: i64,
}

/// Trade an ID token this provider issued the client for an ID-JAG addressed to another
/// authorization server.
pub(crate) async fn exchange<U: OpenIdUser>(request: &Request, form: &TokenForm) -> Answer {
    let settings = config().token_exchange.id_jag;

    // Checked before the client authenticates, so a request for another kind of exchange is told
    // plainly that this provider doesn't do it.
    for (name, value, want) in [
        ("requested_token_type", &form.requested_token_type, TOKEN_TYPE_ID_JAG),
        ("subject_token_type", &form.subject_token_type, TOKEN_TYPE_ID_TOKEN),
    ] {
        match present(value.as_ref()) {
            None => {
                return Ok(Err(OAuthError::bad_request(
                    "invalid_request",
                    format!("The {name} parameter is required."),
                )));
            }
            Some(got) if got != want => {
                return Ok(Err(OAuthError::bad_request(
                    "invalid_request",
                    format!("Only {want} is supported for {name}."),
                )));
            }
            Some(_) => {}
        }
    }
    let Some(subject_token) = present(form.subject_token.as_ref()) else {
        return Ok(Err(OAuthError::bad_request(
            "invalid_request",
            "The subject_token parameter is required.",
        )));
    };
    let Some(audience) = present(form.audience.as_ref()) else {
        return Ok(Err(OAuthError::bad_request(
            "invalid_request",
            "The audience parameter is required.",
        )));
    };
    let resource = present(form.resource.as_ref()).map(str::to_owned);
    let requested = scopes_of(form.scope.as_deref().unwrap_or_default());

    let client = match authenticate_client(request, form).await? {
        Ok(client) => client,
        Err(error) => return Ok(Err(error)),
    };
    if !client.has_grant_type(GRANT_TYPE_TOKEN_EXCHANGE) {
        return Ok(Err(OAuthError::bad_request(
            "unauthorized_client",
            "The client may not use this grant type.",
        )));
    }
    if settings.require_confidential_client && !client.confidential() {
        return Ok(Err(OAuthError::bad_request(
            "unauthorized_client",
            "Only confidential clients may request an ID-JAG.",
        )));
    }

    // The ID token must have been issued to the client presenting it, or any client holding
    // another's could turn it into an assertion of its own.
    let keys = laravel::resolve::<Keys>().await?;
    let client_id = client.id.to_string();
    let Some(claims) = verify_subject_token(&keys, subject_token, &client_id, settings.leeway) else {
        return Ok(Err(OAuthError::bad_request(
            "invalid_grant",
            "The subject_token is invalid.",
        )));
    };
    let Some((sub, user_id)) = claims
        .get("sub")
        .and_then(Value::as_str)
        .and_then(|sub| Some((sub.to_owned(), sub.parse::<i64>().ok()?)))
    else {
        return Ok(Err(OAuthError::bad_request(
            "invalid_grant",
            "The subject_token has no subject.",
        )));
    };
    // A user who was deleted, or may no longer connect the client, since the ID token was issued
    // has no grant left to exchange.
    let Some(user) = U::find_oauth_user(user_id).await? else {
        return Ok(Err(OAuthError::bad_request(
            "invalid_grant",
            "The subject_token's subject isn't a known user.",
        )));
    };
    if !user.may_connect(&client) {
        return Ok(Err(OAuthError::bad_request(
            "invalid_grant",
            "The user may not connect this client.",
        )));
    }

    let Some(policy) = settings.policy.clone() else {
        return Err(laravel::Error::msg(
            "Issuing ID-JAGs needs a policy in OidcConfig::token_exchange.id_jag.",
        ));
    };
    let decision = (policy.0)(IdJagRequest {
        client: client.clone(),
        user_id,
        user: Arc::new(user),
        subject_token: claims.clone(),
        audience: audience.to_owned(),
        resource: resource.clone(),
        scopes: requested.clone(),
    })
    .await?;
    let grant = match decision {
        IdJagDecision::Allow(grant) => grant,
        IdJagDecision::Deny { error, description } => return refusal(&error, description).map(Err),
    };
    if grant.target_client_id.is_empty() {
        return Err(laravel::Error::msg(
            "The ID-JAG policy allowed an exchange without the client's ID at the target.",
        ));
    }

    let granted = scopes_of(&grant.scopes.join(" "));
    // A policy may narrow what was asked for, never widen it.
    if !requested.is_empty() {
        let extra: Vec<&str> = granted
            .iter()
            .filter(|scope| !requested.contains(scope))
            .map(String::as_str)
            .collect();
        if !extra.is_empty() {
            return Ok(Err(OAuthError::bad_request(
                "invalid_scope",
                format!("The scope {} wasn't requested.", extra.join(" ")),
            )));
        }
    }
    let ttl = match grant.ttl {
        Some(ttl) if ttl.is_positive() => ttl.min(settings.max_ttl),
        _ => settings.max_ttl,
    };
    let expires_in = ttl.as_secs().max(1);

    let jti = crate::jwt::random_hex(20);
    let now = laravel::now().timestamp().as_second();
    let mut assertion = json!({
        "iss": crate::issuer(),
        "sub": sub,
        "aud": audience,
        "client_id": grant.target_client_id,
        "jti": jti,
        "iat": now,
        "exp": now + expires_in,
    });
    if let Some(resource) = &resource {
        assertion["resource"] = json!(resource);
    }
    if !granted.is_empty() {
        assertion["scope"] = json!(granted.join(" "));
    }
    for name in AUTHENTICATION_CLAIMS {
        if let Some(value) = claims.get(name) {
            assertion[name] = value.clone();
        }
    }
    for (name, value) in grant.extra_claims.into_map() {
        if RESERVED_CLAIMS.contains(&name.as_str()) {
            return Err(laravel::Error::msg(format!(
                "The ID-JAG policy may not set the reserved claim \"{name}\"."
            )));
        }
        assertion[name] = value;
    }
    let signed = crate::jwt::sign(&keys, ID_JAG_TYPE, &assertion)?;

    laravel::event::dispatch(IdJagIssued {
        client_id,
        user_id,
        audience: audience.to_owned(),
        target_client_id: grant.target_client_id,
        resource,
        scopes: granted.clone(),
        jti,
        expires_in,
    })
    .await?;

    // The ID-JAG isn't an access token for anything, so its `token_type` is `N_A` (RFC 8693
    // §2.2.1).
    let mut answer = Map::new();
    answer.insert("access_token".to_owned(), json!(signed));
    answer.insert("issued_token_type".to_owned(), json!(TOKEN_TYPE_ID_JAG));
    answer.insert("token_type".to_owned(), json!("N_A"));
    answer.insert("expires_in".to_owned(), json!(expires_in));
    // RFC 8693 §2.2.1: `scope` is required when it differs from what was requested.
    if granted != requested {
        answer.insert("scope".to_owned(), json!(granted.join(" ")));
    }
    Ok(Ok(answer))
}

/// The claims of an ID token this provider issued to `client_id`, if it's current, give or take
/// `leeway`. An ID token's header is a plain JWT's, unlike a logout token's or an ID-JAG's, and
/// its `azp` is its client, unlike an access token, which has none.
fn verify_subject_token(
    keys: &Keys,
    token: &str,
    client_id: &str,
    leeway: SignedDuration,
) -> Option<Map<String, Value>> {
    let header: Value = URL_SAFE_NO_PAD
        .decode(token.split('.').next()?)
        .ok()
        .and_then(|header| serde_json::from_slice(&header).ok())?;
    if header.get("typ").and_then(Value::as_str) != Some("JWT") {
        return None;
    }
    let Value::Object(claims) = keys.verify_signature(token)? else {
        return None;
    };
    if claims.get("iss").and_then(Value::as_str) != Some(crate::issuer().as_str())
        || claims.get("azp").and_then(Value::as_str) != Some(client_id)
    {
        return None;
    }
    let audiences: Vec<&str> = match claims.get("aud") {
        Some(Value::String(audience)) => vec![audience.as_str()],
        Some(Value::Array(audiences)) => audiences.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&client_id) {
        return None;
    }
    let now = laravel::now().timestamp().as_second();
    let slack = leeway.as_secs();
    let expires = claims.get("exp").and_then(Value::as_i64)?;
    if now > expires + slack {
        return None;
    }
    for name in ["iat", "nbf"] {
        if claims
            .get(name)
            .and_then(Value::as_i64)
            .is_some_and(|at| at > now + slack)
        {
            return None;
        }
    }
    Some(claims)
}

/// The OAuth error a policy refused with.
fn refusal(error: &str, description: Option<String>) -> laravel::Result<OAuthError> {
    let (code, fallback) = match error {
        "" | "invalid_target" => (
            "invalid_target",
            "The audience or resource isn't one this client may reach.",
        ),
        "invalid_scope" => ("invalid_scope", "The requested scope is invalid."),
        "invalid_grant" => ("invalid_grant", "The user may not have an ID-JAG for this audience."),
        "unauthorized_client" => (
            "unauthorized_client",
            "The client may not request an ID-JAG for this audience.",
        ),
        other => {
            return Err(laravel::Error::msg(format!(
                "The ID-JAG policy refused with \"{other}\": use invalid_target, invalid_scope, invalid_grant, or unauthorized_client."
            )));
        }
    };
    let description = description.filter(|description| !description.is_empty());
    Ok(OAuthError::bad_request(
        code,
        description.unwrap_or_else(|| fallback.to_owned()),
    ))
}
