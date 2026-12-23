//! The ID-JAG grants at Passport's token endpoint: the token exchange that issues them and the JWT
//! bearer grant that accepts them. It also follows each grant's sign-in through its refreshes. Passport has no way to add grant types, so
//! global middleware answers `POST /oauth/token` for the token exchange and JWT bearer grant
//! types while they're on, and passes every other request on to Passport, which keeps answering
//! every other grant type. It also answers Passport's authorization server metadata, so the
//! metadata names the grants.

use std::borrow::Cow;
use std::marker::PhantomData;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use laravel::http::{Json, Method, Middleware, Next, Request, Response, StatusCode};
use passport::Client;
use serde_json::{Map, Value, json};

use crate::OpenIdUser;
use crate::config::config;

/// The token exchange grant type ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)),
/// which a client must hold to ask for an ID-JAG.
pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// An OAuth error response ([RFC 6749 §5.2](https://datatracker.ietf.org/doc/html/rfc6749#section-5.2)).
#[derive(Debug)]
pub(crate) struct OAuthError {
    status: StatusCode,
    pub(crate) code: &'static str,
    description: Cow<'static, str>,
    /// Whether to ask for HTTP Basic credentials, when the client sent them.
    basic: bool,
}

impl OAuthError {
    pub(crate) fn bad_request(code: &'static str, description: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code,
            description: description.into(),
            basic: false,
        }
    }

    pub(crate) fn response(self) -> Response {
        let response = no_store(
            Response::new(Json(
                json!({ "error": self.code, "error_description": self.description }),
            ))
            .with_status(self.status),
        );
        if self.basic {
            return response.with_header("www-authenticate", "Basic realm=\"oauth\"");
        }
        response
    }
}

/// What a grant answers: the token response's fields, or an OAuth error. An `Err` of the outer
/// result is a server error.
pub(crate) type Answer = laravel::Result<Result<Map<String, Value>, OAuthError>>;

pub(crate) fn no_store(response: Response) -> Response {
    response
        .with_header("cache-control", "no-store")
        .with_header("pragma", "no-cache")
}

/// A token request's parameters, as the ID-JAG grants read them.
#[laravel::input]
#[derive(Default)]
pub(crate) struct TokenForm {
    pub grant_type: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
    pub refresh_token: Option<String>,
    // The token exchange's.
    pub requested_token_type: Option<String>,
    pub subject_token: Option<String>,
    pub subject_token_type: Option<String>,
    pub audience: Option<String>,
    // The JWT bearer grant's.
    pub assertion: Option<String>,
}

/// A parameter, unless it's empty.
pub(crate) fn present(value: Option<&String>) -> Option<&str> {
    value.map(String::as_str).filter(|value| !value.is_empty())
}

/// The global middleware for the ID-JAG grants, for the user model `U`.
pub(crate) struct TokenEndpoint<U>(PhantomData<fn() -> U>);

impl<U> TokenEndpoint<U> {
    pub(crate) const fn new() -> Self {
        Self(PhantomData)
    }
}

impl<U> Clone for TokenEndpoint<U> {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl<U> std::fmt::Debug for TokenEndpoint<U> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenEndpoint")
    }
}

impl<U: OpenIdUser> Middleware for TokenEndpoint<U> {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let path = request.path().trim_end_matches('/').to_owned();
        let method = request.method().clone();
        if method == Method::POST && path == "/oauth/token" && is_form(&request) {
            // Read here and replayed to Passport, which reads every other grant's in full.
            request.load_input().await?;
            let form: TokenForm = request.parse().unwrap_or_default();
            let settings = config();
            let answer = match form.grant_type.as_deref() {
                Some(GRANT_TYPE_TOKEN_EXCHANGE) if settings.token_exchange.id_jag.enabled => {
                    crate::id_jag::exchange::<U>(&request, &form).await?
                }
                Some(crate::id_jag::GRANT_TYPE_JWT_BEARER) if settings.jwt_bearer.id_jag.enabled => {
                    crate::id_jag::bearer::<U>(&request, &form).await?
                }
                _ => return crate::sign_ins::around(request, &form, next).await,
            };
            return Ok(match answer {
                Ok(fields) => no_store(Response::new(Json(Value::Object(fields)))),
                Err(error) => error.response(),
            });
        }
        if (method == Method::GET || method == Method::HEAD)
            && (path == "/.well-known/oauth-authorization-server"
                || path.starts_with("/.well-known/oauth-authorization-server/"))
        {
            return Ok(Response::new(Json(authorization_server_metadata())));
        }
        Ok(next.run(request).await)
    }
}

fn is_form(request: &Request) -> bool {
    request
        .header("content-type")
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"))
}

/// Passport's authorization server metadata
/// ([RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414)), with this package's key set, and
/// the ID-JAG grants that are on, as `/.well-known/oauth-authorization-server` and discovery serve it.
#[must_use]
pub fn authorization_server_metadata() -> Value {
    let settings = config();
    let mut metadata = passport::authorization_server_metadata();
    // Passport's key set names its key by Passport's `kid` alone. ID tokens and ID-JAGs name it by
    // its thumbprint, which only this package's key set adds, and an authorization server that
    // accepts ID-JAGs finds the issuer's keys through this metadata first.
    if settings.jwks {
        metadata["jwks_uri"] = json!(laravel::url::to("/oauth/jwks"));
    }
    if settings.token_exchange.id_jag.enabled {
        if let Some(grants) = metadata["grant_types_supported"].as_array_mut() {
            grants.push(json!(GRANT_TYPE_TOKEN_EXCHANGE));
        }
        // So clients can tell this provider issues ID-JAGs
        // (draft-ietf-oauth-identity-assertion-authz-grant §7.1).
        metadata["identity_chaining_requested_token_types_supported"] = json!([crate::id_jag::TOKEN_TYPE_ID_JAG]);
    }
    if settings.jwt_bearer.id_jag.enabled {
        if let Some(grants) = metadata["grant_types_supported"].as_array_mut() {
            grants.push(json!(crate::id_jag::GRANT_TYPE_JWT_BEARER));
        }
        // Advertising the profile requires listing the grant type too (§7.2).
        metadata["authorization_grant_profiles_supported"] = json!([crate::id_jag::GRANT_PROFILE_ID_JAG]);
    }
    metadata
}

/// The client the request authenticates as, as Passport's token endpoint does: by HTTP Basic, by
/// `client_secret` in the body, or, for a public client, by `client_id` alone. Failed secrets
/// count against Passport's limit, under the same key, so failures here and at Passport's grants
/// count together.
pub(crate) async fn authenticate_client(
    request: &Request,
    form: &TokenForm,
) -> laravel::Result<Result<Client, OAuthError>> {
    let basic = request
        .header("authorization")
        .and_then(|header| header.strip_prefix("Basic "))
        .and_then(|encoded| STANDARD.decode(encoded.trim()).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok())
        .and_then(|decoded| {
            let (id, secret) = decoded.split_once(':')?;
            Some((form_decode(id), form_decode(secret)))
        });
    let used_basic = basic.is_some();
    let invalid = || OAuthError {
        status: StatusCode::UNAUTHORIZED,
        code: "invalid_client",
        description: "Client authentication failed.".into(),
        basic: used_basic,
    };
    let (id, secret) = match basic {
        Some((id, secret)) => (Some(id), Some(secret)),
        None => (form.client_id.clone(), form.client_secret.clone()),
    };

    let Some(id) = id.filter(|id| !id.is_empty()) else {
        return Ok(Err(invalid()));
    };
    let Some(client) = Client::find_active(&id).await? else {
        return Ok(Err(invalid()));
    };
    let Some(hash) = &client.secret else {
        return Ok(Ok(client));
    };

    let key = format!("passport.client-auth:{}:{}", client.id, request.ip_network());
    if laravel::rate_limit::check(&key, FAILED_CLIENT_AUTH_LIMIT)
        .await?
        .is_err()
    {
        return Ok(Err(OAuthError {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "invalid_client",
            description: "Too many failed attempts. Try again in a minute.".into(),
            basic: used_basic,
        }));
    }
    let presented = secret.unwrap_or_default();
    if presented.is_empty() || !laravel::hash::check(&presented, hash).await {
        laravel::rate_limit::hit(&key, FAILED_CLIENT_AUTH_LIMIT).await?;
        return Ok(Err(invalid()));
    }
    Ok(Ok(client))
}

/// Passport's: how many wrong secrets a client may get from one IPv4 address or IPv6 `/64`.
const FAILED_CLIENT_AUTH_LIMIT: laravel::rate_limit::Limit = laravel::rate_limit::Limit::per_minute(10);

/// HTTP Basic credentials are form-encoded first ([RFC 6749 §2.3.1](https://datatracker.ietf.org/doc/html/rfc6749#section-2.3.1)).
fn form_decode(value: &str) -> String {
    url::form_urlencoded::parse(format!("v={value}").as_bytes())
        .next()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

/// A scope parameter's scopes, without repeats, in order.
pub(crate) fn scopes_of(scope: &str) -> Vec<String> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in scope.split_whitespace() {
        if !scopes.iter().any(|seen| seen == scope) {
            scopes.push(scope.to_owned());
        }
    }
    scopes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_credentials_are_form_decoded() {
        assert_eq!(form_decode("a%3Ab+c"), "a:b c");
    }

    #[test]
    fn scopes_are_split_without_repeats() {
        assert_eq!(scopes_of(" read  write read "), ["read", "write"]);
        assert!(scopes_of("").is_empty());
    }
}
