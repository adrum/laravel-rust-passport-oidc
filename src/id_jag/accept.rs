//! Accepting ID-JAGs in the JWT bearer grant ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)):
//! a client presents an ID-JAG a trusted enterprise IdP issued it, and gets a Passport access
//! token for the user, bound to one resource, without the user signing in again.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::Request;
use laravel::model::create;
use passport::extension::{BoxFuture, Extension as _, Fields, IssuedToken};
use passport::models::{AccessToken, JsonText, RefreshToken};
use passport::{AccessTokenCreated, Client, Keys, PassportConfig, RefreshTokenCreated};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use super::ID_JAG_TYPE;
use super::jws::{ALGORITHMS, Jws, check_key};
use super::keys::{IdJagKeys, KeyProblem};
use super::settings::{IdJagSubject, JwtBearerIdJagConfig, TrustedIssuer};
use crate::OpenIdUser;
use crate::config::config;
use crate::id_token::IdTokens;
use crate::token_endpoint::{Answer, OAuthError, TokenForm, authenticate_client, present, scopes_of};

/// The JWT bearer grant type an ID-JAG is presented in, which a client must hold to present one.
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The grant profile an authorization server that accepts ID-JAGs advertises in
/// `authorization_grant_profiles_supported`.
pub const GRANT_PROFILE_ID_JAG: &str = "urn:ietf:params:oauth:grant-profile:id-jag";

/// The claims every ID-JAG must have.
const REQUIRED_CLAIMS: [&str; 7] = ["iss", "sub", "aud", "client_id", "jti", "exp", "iat"];

/// A verified ID-JAG.
#[derive(Clone, Debug)]
pub struct IdJag {
    /// The trusted issuer that signed it.
    pub issuer: TrustedIssuer,
    /// Its `sub`.
    pub subject: String,
    pub client_id: String,
    pub jti: String,
    /// Its `exp`, in seconds since the epoch.
    pub expires_at: i64,
    /// Its `resource` claim's values.
    pub resources: Vec<String>,
    /// Its `scope` claim's values.
    pub scopes: Vec<String>,
    /// All of its claims.
    pub claims: Map<String, Value>,
}

/// Why an ID-JAG was refused. `reason` is the code openid-connect, openid-connect-go, and
/// openid-connect-rust log for the same refusal: `malformed`, `typ`, `alg`, `iss`, `cnf`, `kid`,
/// `jwks`, `jwk`, `signature`, `claims`, `aud`, `exp`, `iat`, `nbf`, `lifetime`, `client_id`,
/// `resource`, or `scope`. A replayed ID-JAG is logged as `replay`. Report the reason to the log
/// only: telling a client which check failed tells it which to work on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdJagError {
    pub reason: &'static str,
    pub message: String,
}

impl fmt::Display for IdJagError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ID-JAG refused ({}): {}", self.reason, self.message)
    }
}

impl std::error::Error for IdJagError {}

fn refuse(reason: &'static str, message: impl Into<String>) -> IdJagError {
    IdJagError {
        reason,
        message: message.into(),
    }
}

/// Check an ID-JAG that `client_id`, which has authenticated, presented. It doesn't spend the
/// ID-JAG's `jti`, which the JWT bearer grant does last, once it issues a token.
///
/// # Errors
///
/// Fails while ID-JAGs aren't accepted, and when the container does.
pub async fn verify_id_jag(assertion: &str, client_id: &str) -> laravel::Result<Result<IdJag, IdJagError>> {
    let settings = config().jwt_bearer.id_jag;
    if !settings.enabled {
        return Err(laravel::Error::msg(
            "ID-JAGs aren't accepted: set OIDC_JWT_BEARER_ID_JAG_ENABLED.",
        ));
    }
    let keys = laravel::resolve::<IdJagKeys>().await?;
    Ok(verify(&keys, &settings, assertion, client_id).await)
}

/// The `aud` an ID-JAG must name: the configured one, or else the provider's issuer.
fn audience(settings: &JwtBearerIdJagConfig) -> String {
    settings.audience.clone().unwrap_or_else(crate::issuer)
}

/// The checks of draft-ietf-oauth-identity-assertion-authz-grant §4.4, in openid-connect's order.
pub(crate) async fn verify(
    keys: &IdJagKeys,
    settings: &JwtBearerIdJagConfig,
    assertion: &str,
    client_id: &str,
) -> Result<IdJag, IdJagError> {
    let jws = Jws::decode(assertion).map_err(|problem| refuse("malformed", format!("the assertion {problem}")))?;
    if jws.header.typ.as_deref() != Some(ID_JAG_TYPE) {
        return Err(refuse("typ", format!("the assertion's typ isn't {ID_JAG_TYPE}")));
    }
    let alg = jws.header.alg.as_str();
    if !settings.algorithms.iter().any(|allowed| allowed == alg) || !ALGORITHMS.contains(&alg) {
        return Err(refuse(
            "alg",
            format!("the assertion is signed with \"{alg}\", which isn't allowed"),
        ));
    }
    let claims = &jws.claims;
    let iss = text(claims, "iss").unwrap_or_default();
    let Some(trusted) = settings.trusted_issuer(iss) else {
        return Err(refuse("iss", format!("the issuer \"{iss}\" isn't trusted")));
    };
    // A `cnf` claim binds the ID-JAG to a key the client must prove it holds. Without checking
    // that proof, accepting it would make it a plain bearer token again, so it's refused.
    if claims.contains_key("cnf") {
        return Err(refuse("cnf", "sender-constrained ID-JAGs aren't supported"));
    }

    let key = keys
        .key(trusted, jws.header.kid.as_deref(), settings)
        .await
        .map_err(|problem| match problem {
            KeyProblem::Jwks(detail) => refuse("jwks", format!("the issuer's keys couldn't be fetched: {detail}")),
            KeyProblem::Kid(detail) => refuse("kid", detail),
        })?;
    check_key(&key, alg).map_err(|problem| refuse("jwk", problem))?;
    jws.verify(&key)
        .map_err(|problem| refuse("signature", format!("the assertion {problem}")))?;

    if let Some(claim) = REQUIRED_CLAIMS.iter().find(|claim| !claims.contains_key(**claim)) {
        return Err(refuse("claims", format!("the assertion has no {claim} claim")));
    }
    // A string, or an array of exactly one, naming this server. More than one would make the
    // ID-JAG usable at another server too.
    let aud = match claims.get("aud") {
        Some(Value::String(aud)) => Some(aud.as_str()),
        Some(Value::Array(list)) if list.len() == 1 => list[0].as_str(),
        _ => None,
    };
    if aud != Some(audience(settings).as_str()) {
        return Err(refuse(
            "aud",
            "the assertion's audience isn't this authorization server",
        ));
    }
    check_times(claims, settings)?;
    let asserted = claims.get("client_id").and_then(Value::as_str).unwrap_or_default();
    if !bool::from(asserted.as_bytes().ct_eq(client_id.as_bytes())) || asserted.is_empty() {
        return Err(refuse("client_id", "the assertion was issued to another client"));
    }
    let (Some(subject), Some(jti)) = (text(claims, "sub"), text(claims, "jti")) else {
        return Err(refuse("claims", "the assertion's sub or jti is empty"));
    };
    let resources = match claims.get("resource") {
        None => Vec::new(),
        Some(Value::String(resource)) if !resource.is_empty() => vec![resource.clone()],
        Some(Value::Array(values))
            if values
                .iter()
                .all(|value| value.as_str().is_some_and(|value| !value.is_empty())) =>
        {
            values.iter().filter_map(Value::as_str).map(str::to_owned).collect()
        }
        Some(_) => return Err(refuse("resource", "the assertion's resource claim is malformed")),
    };
    let scopes = match claims.get("scope") {
        None => Vec::new(),
        Some(Value::String(scope)) => scopes_of(scope),
        Some(_) => return Err(refuse("scope", "the assertion's scope claim isn't a string")),
    };

    Ok(IdJag {
        issuer: trusted.clone(),
        subject: subject.to_owned(),
        client_id: client_id.to_owned(),
        jti: jti.to_owned(),
        expires_at: claims.get("exp").and_then(Value::as_i64).unwrap_or_default(),
        resources,
        scopes,
        claims: jws.claims.clone(),
    })
}

fn check_times(claims: &Map<String, Value>, settings: &JwtBearerIdJagConfig) -> Result<(), IdJagError> {
    let (Some(issued), Some(expires)) = (
        claims.get("iat").and_then(Value::as_i64),
        claims.get("exp").and_then(Value::as_i64),
    ) else {
        return Err(refuse("claims", "the assertion's iat or exp isn't a time"));
    };
    let now = laravel::now().timestamp().as_second();
    let leeway = settings.leeway.as_secs();
    if expires <= now.saturating_sub(leeway) {
        return Err(refuse("exp", "the assertion has expired"));
    }
    if issued > now.saturating_add(leeway) {
        return Err(refuse("iat", "the assertion was issued in the future"));
    }
    match claims.get("nbf") {
        None => {}
        Some(nbf) if nbf.as_i64().is_some_and(|nbf| nbf <= now.saturating_add(leeway)) => {}
        Some(_) => return Err(refuse("nbf", "the assertion isn't valid yet")),
    }
    if expires.saturating_sub(issued) > settings.max_lifetime.as_secs() {
        return Err(refuse("lifetime", "the assertion is valid for longer than allowed"));
    }
    Ok(())
}

fn text<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    claims.get(name)?.as_str().filter(|value| !value.is_empty())
}

/// Whether the user the resolver found may connect the client.
pub(crate) type MayConnect = dyn Fn(i64) -> BoxFuture<'static, laravel::Result<bool>> + Send + Sync;

/// A JWT bearer token request presenting an ID-JAG, from a client that has authenticated.
pub(crate) struct BearerRequest<'a> {
    pub assertion: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub resource: Option<&'a str>,
    pub client_id: &'a str,
    /// Whether the client authenticated with a secret.
    pub confidential: bool,
    /// The scopes this server grants, or any when `None`.
    pub allowed_scopes: Option<&'a [String]>,
    /// Whether the user may connect the client, or every user may when `None`.
    pub may_connect: Option<&'a MayConnect>,
}

/// What the access token for an accepted ID-JAG is for.
#[derive(Debug)]
pub(crate) struct BearerGrant {
    pub user_id: i64,
    /// The one resource the token is for.
    pub resource: String,
    /// Empty for the server's default scopes.
    pub scopes: Vec<String>,
}

/// Decide a JWT bearer token request presenting an ID-JAG: verify the ID-JAG, check that the
/// client may use it, settle the token's resource and scopes, find the user, and spend the
/// ID-JAG's `jti`. A refusal is `invalid_request`, `unauthorized_client`, `invalid_grant` for
/// anything wrong with the ID-JAG (whose reason is only logged), `access_denied` for a valid
/// ID-JAG whose client or user isn't served here, `invalid_target`, or `invalid_scope`.
pub(crate) async fn grant(
    keys: &IdJagKeys,
    settings: &JwtBearerIdJagConfig,
    request: BearerRequest<'_>,
) -> laravel::Result<Result<BearerGrant, OAuthError>> {
    let invalid_assertion = || OAuthError::bad_request("invalid_grant", "The assertion is invalid.");
    let Some(assertion) = request.assertion.filter(|assertion| !assertion.is_empty()) else {
        return Ok(Err(OAuthError::bad_request(
            "invalid_request",
            "The request has no assertion.",
        )));
    };
    if settings.require_confidential_client && !request.confidential {
        return Ok(Err(OAuthError::bad_request(
            "unauthorized_client",
            "Only confidential clients may present an ID-JAG.",
        )));
    }

    let id_jag = match verify(keys, settings, assertion, request.client_id).await {
        Ok(id_jag) => id_jag,
        Err(refused) => {
            tracing::info!(
                reason = refused.reason,
                client_id = request.client_id,
                "Refused an ID-JAG: {}",
                refused.message
            );
            return Ok(Err(invalid_assertion()));
        }
    };

    // A valid ID-JAG for a client or user this server won't serve is access_denied, which a new
    // ID-JAG won't cure.
    if !id_jag.issuer.allows_client(request.client_id) {
        return Ok(Err(OAuthError::bad_request(
            "access_denied",
            "This client may not use ID-JAGs from this issuer.",
        )));
    }
    let resource = match resource(&id_jag, request.resource, settings) {
        Ok(resource) => resource,
        Err(error) => return Ok(Err(error)),
    };
    let mut scopes = id_jag.scopes.clone();
    let requested = scopes_of(request.scope.unwrap_or_default());
    if !requested.is_empty() {
        if let Some(scope) = requested.iter().find(|scope| !id_jag.scopes.contains(scope)) {
            return Ok(Err(OAuthError::bad_request(
                "invalid_scope",
                format!("The scope {scope} wasn't granted by the ID-JAG."),
            )));
        }
        scopes = requested;
    }
    if let Some(allowed) = request.allowed_scopes
        && let Some(scope) = scopes.iter().find(|scope| !allowed.contains(scope))
    {
        return Ok(Err(OAuthError::bad_request(
            "invalid_scope",
            format!("The scope {scope} isn't one this server grants."),
        )));
    }

    let Some(resolver) = settings.subject_resolver.clone() else {
        return Err(laravel::Error::msg(
            "Accepting ID-JAGs needs a subject resolver in OidcConfig::jwt_bearer.id_jag.",
        ));
    };
    let mut user_id = (resolver.0)(subject_of(&id_jag)).await?;
    if let (Some(id), Some(may_connect)) = (user_id, request.may_connect)
        && !may_connect(id).await?
    {
        user_id = None;
    }
    let Some(user_id) = user_id else {
        return Ok(Err(OAuthError::bad_request(
            "access_denied",
            "The user isn't known to this server.",
        )));
    };

    // Last, so every refusal above leaves the ID-JAG usable for a corrected request. The `jti` is
    // kept until the ID-JAG expires past the leeway.
    let key = format!(
        "oidc:id-jag:jti:{}:{}",
        digest(&id_jag.issuer.issuer),
        digest(&id_jag.jti)
    );
    let now = laravel::now().timestamp().as_second();
    let ttl = (id_jag.expires_at + settings.leeway.as_secs() - now).max(1);
    let first = laravel::cache::add(&key, true, laravel::time::ToSpan::seconds(ttl))
        .await
        .map_err(|error| laravel::Error::msg(format!("The ID-JAG couldn't be checked for replays: {error}")))?;
    if !first {
        tracing::warn!(
            reason = "replay",
            issuer = id_jag.issuer.issuer,
            client_id = request.client_id,
            "Refused a replayed ID-JAG."
        );
        return Ok(Err(invalid_assertion()));
    }

    Ok(Ok(BearerGrant {
        user_id,
        resource,
        scopes,
    }))
}

/// The one resource the token will be for: the ID-JAG's, which the request may repeat but not
/// change, else the request's, else the default.
fn resource(id_jag: &IdJag, requested: Option<&str>, settings: &JwtBearerIdJagConfig) -> Result<String, OAuthError> {
    let target = |description: &'static str| OAuthError::bad_request("invalid_target", description);
    if id_jag.resources.len() > 1 {
        return Err(target("Only one resource may be requested."));
    }
    let requested = requested.filter(|resource| !resource.is_empty());
    let asserted = id_jag.resources.first().map(String::as_str);
    if let (Some(asserted), Some(requested)) = (asserted, requested)
        && asserted != requested
    {
        return Err(target("The resource doesn't match the assertion."));
    }
    match asserted.or(requested).or(settings.default_resource.as_deref()) {
        Some(resource) if settings.resources.iter().any(|served| served == resource) => Ok(resource.to_owned()),
        _ => Err(target("The resource isn't one this server serves.")),
    }
}

/// Who `id_jag` is for, as the resolver sees it.
fn subject_of(id_jag: &IdJag) -> IdJagSubject {
    let subject = match id_jag.claims.get(&id_jag.issuer.subject_claim) {
        Some(Value::String(subject)) if !subject.is_empty() => Some(subject.clone()),
        Some(Value::Number(number)) => number.as_i64().map(|number| number.to_string()),
        _ => None,
    };
    let email = text(&id_jag.claims, "email").map(str::to_owned);
    // A JSON true and nothing else: "true", 1, and a missing claim are all unverified.
    let verified = id_jag.claims.get("email_verified") == Some(&Value::Bool(true));
    IdJagSubject {
        email_fallback_allowed: id_jag.issuer.allow_email_fallback
            && email.is_some()
            && (verified || id_jag.issuer.trust_unverified_email),
        issuer: id_jag.issuer.clone(),
        subject,
        email,
        client_id: id_jag.client_id.clone(),
        claims: id_jag.claims.clone(),
    }
}

fn digest(value: &str) -> String {
    URL_SAFE_NO_PAD.encode(&Sha256::digest(value.as_bytes())[..16])
}

/// Answer a JWT bearer token request presenting an ID-JAG with a Passport access token for the
/// user, bound to one resource.
pub(crate) async fn bearer<U: OpenIdUser>(request: &Request, form: &TokenForm) -> Answer {
    let client = match authenticate_client(request, form).await? {
        Ok(client) => client,
        Err(error) => return Ok(Err(error)),
    };
    if !client.has_grant_type(GRANT_TYPE_JWT_BEARER) {
        return Ok(Err(OAuthError::bad_request(
            "unauthorized_client",
            "The client may not use this grant type.",
        )));
    }

    let passport = laravel::config().section::<PassportConfig>().clone();
    let allowed: Vec<String> = passport.scopes.iter().map(|scope| scope.id.clone()).collect();
    let connecting = client.clone();
    let may_connect = move |user_id: i64| -> BoxFuture<'static, laravel::Result<bool>> {
        let client = connecting.clone();
        Box::pin(async move {
            Ok(U::find_oauth_user(user_id)
                .await?
                .is_some_and(|user| user.may_connect(&client)))
        })
    };
    let keys = laravel::resolve::<IdJagKeys>().await?;
    let client_id = client.id.to_string();
    let decided = grant(
        &keys,
        &config().jwt_bearer.id_jag,
        BearerRequest {
            assertion: present(form.assertion.as_ref()),
            scope: present(form.scope.as_ref()),
            resource: present(form.resource.as_ref()),
            client_id: &client_id,
            confidential: client.confidential(),
            allowed_scopes: Some(&allowed),
            may_connect: Some(&may_connect),
        },
    )
    .await?;
    match decided {
        Ok(decided) => issue_access_token::<U>(&client, decided, &passport).await.map(Ok),
        Err(error) => Ok(Err(error)),
    }
}

/// Make the access token for an accepted ID-JAG, as Passport makes its own, with the grant's
/// resource as its `aud`, so Passport's guard accepts it only on that resource's routes.
async fn issue_access_token<U: OpenIdUser>(
    client: &Client,
    decided: BearerGrant,
    passport: &PassportConfig,
) -> laravel::Result<Map<String, Value>> {
    let keys = laravel::resolve::<Keys>().await?;
    let scopes = if decided.scopes.is_empty() {
        passport.default_scopes.clone()
    } else {
        decided.scopes
    };
    let now = laravel::now().timestamp();
    let expires_at = now
        .checked_add(passport.access_token_lifetime)
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    // 40 random bytes as hex, as Passport makes a record's identifier.
    let id = crate::jwt::random_hex(40);
    let user_id = decided.user_id;
    create!(AccessToken {
        id: id.clone(),
        user_id: Some(user_id),
        client_id: client.id,
        name: None::<String>,
        scopes: JsonText(scopes.clone()),
        resource: Some(decided.resource.clone()),
        revoked: false,
        expires_at: expires_at,
    })
    .await?;
    laravel::event::dispatch(AccessTokenCreated {
        token_id: id.clone(),
        user_id: Some(user_id),
        client_id: client.id,
    })
    .await?;
    let signed = keys.sign_with_header(
        &Map::new(),
        &json!({
            "iss": crate::issuer(),
            "aud": decided.resource,
            "client_id": client.id.to_string(),
            "jti": id,
            "sub": user_id.to_string(),
            "iat": now.as_second(),
            "nbf": now.as_second(),
            "exp": expires_at.as_second(),
            "scopes": scopes,
        }),
    )?;
    let expires_in = expires_at.as_second() - now.as_second();

    let mut answer = Map::new();
    answer.insert("token_type".to_owned(), json!("Bearer"));
    answer.insert("expires_in".to_owned(), json!(expires_in));
    answer.insert("access_token".to_owned(), json!(signed));
    answer.insert("scope".to_owned(), json!(scopes.join(" ")));
    if config().jwt_bearer.id_jag.issue_refresh_token {
        answer.insert("refresh_token".to_owned(), json!(refresh_token(&id, passport).await?));
    }

    // The ID token for openid, as Passport's grants get one.
    let fields = IdTokens::<U>::new()
        .token_response(&IssuedToken {
            grant_type: GRANT_TYPE_JWT_BEARER,
            client,
            user_id: Some(user_id),
            scopes: &scopes,
            access_token: &signed,
            expires_in,
            authorization: &Fields::new(),
            keys: &keys,
        })
        .await?;
    for (name, value) in fields {
        answer.entry(name).or_insert(value);
    }
    Ok(answer)
}

/// A refresh token for the access token `access_token_id`. Passport seals the refresh tokens it
/// issues with a key only it holds, so this is a random secret kept as its SHA-256 hash, which
/// Passport's refresh token grant also accepts, and answers with a token of its own. A refreshed
/// token keeps the resource.
async fn refresh_token(access_token_id: &str, passport: &PassportConfig) -> laravel::Result<String> {
    let token = laravel::str::random(64);
    let id: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let expires_at = laravel::now()
        .timestamp()
        .checked_add(passport.refresh_token_lifetime)
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    create!(RefreshToken {
        id: id.clone(),
        access_token_id: access_token_id.to_owned(),
        revoked: false,
        expires_at: expires_at,
    })
    .await?;
    laravel::event::dispatch(RefreshTokenCreated {
        refresh_token_id: id,
        access_token_id: access_token_id.to_owned(),
    })
    .await?;
    Ok(token)
}
