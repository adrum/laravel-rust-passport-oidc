//! `GET` and `POST /oauth/userinfo`
//! ([OpenID Connect Core §5.3](https://openid.net/specs/openid-connect-core-1_0.html#UserInfo)):
//! the claims about the user an access token with the `openid` scope may see.

use laravel::http::{Json, Request, Response, StatusCode};
use serde_json::{Value, json};

use crate::OpenIdUser;
use crate::id_token::OPENID;

/// `GET` and `POST /oauth/userinfo`, with the access token in the `Authorization: Bearer`
/// header. The answer has `sub` and the claims the token's scopes release.
pub async fn show<U: OpenIdUser>(request: Request) -> laravel::Result<Response> {
    // The API cookie of the application's own JavaScript has no client to answer to.
    let Some(token) = passport::token(&request).await?.filter(|token| !token.transient) else {
        return Ok(bearer_error(StatusCode::UNAUTHORIZED, "invalid_token"));
    };
    let Some(user_id) = token.user_id else {
        return Ok(bearer_error(StatusCode::UNAUTHORIZED, "invalid_token"));
    };
    if !token.scopes.iter().any(|scope| scope == OPENID) {
        return Ok(bearer_error(StatusCode::FORBIDDEN, "insufficient_scope"));
    }
    let Some(user) = U::find_oauth_user(user_id).await? else {
        return Ok(bearer_error(StatusCode::UNAUTHORIZED, "invalid_token"));
    };

    let mut claims = crate::claim_extractor()?.extract(&token.scopes, &user.claims().await?);
    claims.insert("sub".to_owned(), json!(user_id.to_string()));
    Ok(Response::new(Json(Value::Object(claims)))
        .with_header("cache-control", "no-store")
        .with_header("pragma", "no-cache"))
}

/// A bearer token error ([RFC 6750 §3](https://datatracker.ietf.org/doc/html/rfc6750#section-3)).
fn bearer_error(status: StatusCode, error: &str) -> Response {
    let mut challenge = format!("Bearer error=\"{error}\"");
    if error == "insufficient_scope" {
        challenge.push_str(&format!(", scope=\"{OPENID}\""));
    }
    Response::new(Json(json!({ "error": error })))
        .with_status(status)
        .with_header("www-authenticate", challenge)
}
