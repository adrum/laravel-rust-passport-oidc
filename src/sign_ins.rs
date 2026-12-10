//! When and how the user signed in for each grant, so its refreshed ID tokens say so too, as
//! OpenID Connect Core [§12.2](https://openid.net/specs/openid-connect-core-1_0.html#RefreshTokenResponse)
//! asks, and an ID-JAG exchanged for one carries it on.
//!
//! Passport seals its refresh tokens with a key only it holds, and its extension hooks don't see
//! the refresh request, so the token endpoint's middleware follows the grant instead: it keeps
//! the sign-in in `oidc_sign_ins` by the latest access token and the SHA-256 of its refresh token,
//! finds it again by the refresh token a request presents, and lends it to the ID token's
//! extension while Passport answers.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db::{self, col, values};
use laravel::http::{Next, Request, Response};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

use crate::token_endpoint::TokenForm;

/// The table of grants' sign-ins.
pub const TABLE: &str = "oidc_sign_ins";

/// The largest token response read back.
const MAX_RESPONSE: usize = 1 << 20;

/// When and how the user signed in for a grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignIn {
    pub auth_time: i64,
    pub amr: Vec<String>,
    pub acr: Option<String>,
}

impl SignIn {
    /// The sign-in an ID token's claims say, if they say when.
    fn of(claims: &Map<String, Value>) -> Option<Self> {
        Some(Self {
            auth_time: claims.get("auth_time")?.as_i64()?,
            amr: claims
                .get("amr")
                .and_then(Value::as_array)
                .map(|methods| methods.iter().filter_map(Value::as_str).map(str::to_owned).collect())
                .unwrap_or_default(),
            acr: claims.get("acr").and_then(Value::as_str).map(str::to_owned),
        })
    }
}

tokio::task_local! {
    /// The sign-in of the grant a refresh token request continues, while Passport answers it.
    static REFRESHED: Option<SignIn>;
}

/// The sign-in of the grant the refresh Passport is answering continues, if any.
pub(crate) fn refreshed() -> Option<SignIn> {
    REFRESHED.try_with(Clone::clone).ok().flatten()
}

#[derive(db::FromRow)]
struct Row {
    id: String,
    auth_time: i64,
    amr: Option<String>,
    acr: Option<String>,
}

/// Pass an authorization code or refresh token request on to Passport, lending a refresh the
/// sign-in of the grant it continues, and keep the sign-in behind the tokens Passport issues.
pub(crate) async fn around(request: Request, form: &TokenForm, next: Next) -> laravel::Result<Response> {
    let presented = match form.grant_type.as_deref() {
        Some("refresh_token") => form.refresh_token.as_deref().filter(|token| !token.is_empty()),
        Some("authorization_code") => None,
        _ => return Ok(next.run(request).await),
    };
    let prior = match presented {
        Some(token) => find(&digest(token)).await?,
        None => None,
    };
    let lent = prior.as_ref().map(|(_, sign_in)| sign_in.clone());
    let response = REFRESHED.scope(lent, next.run(request)).await;
    keep(response, prior).await
}

/// Record the sign-in behind a successful token response that has an ID token and a refresh
/// token: the one a refresh continued, or else the one its ID token says.
async fn keep(response: Response, prior: Option<(String, SignIn)>) -> laravel::Result<Response> {
    let (parts, body) = response.into_http().into_parts();
    let bytes = laravel::axum::body::to_bytes(body, MAX_RESPONSE)
        .await
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    let rebuilt = || {
        Response::from_http(laravel::axum::http::Response::from_parts(
            parts.clone(),
            bytes.clone().into(),
        ))
    };
    if !parts.status.is_success() {
        return Ok(rebuilt());
    }
    let Ok(Value::Object(answer)) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(rebuilt());
    };
    let text = |name: &str| answer.get(name).and_then(Value::as_str);
    let (Some(id_token), Some(refresh_token), Some(access_token)) =
        (text("id_token"), text("refresh_token"), text("access_token"))
    else {
        return Ok(rebuilt());
    };
    // These were just signed here, so their claims are read without checking them again.
    let sign_in = match &prior {
        Some((_, sign_in)) => Some(sign_in.clone()),
        None => claims(id_token).as_ref().and_then(SignIn::of),
    };
    let access_token_id = claims(access_token).and_then(|claims| claims.get("jti")?.as_str().map(str::to_owned));
    if let (Some(sign_in), Some(access_token_id)) = (sign_in, access_token_id) {
        db::table(TABLE)
            .insert(values! {
                id: access_token_id,
                refresh_token: digest(refresh_token),
                auth_time: sign_in.auth_time,
                amr: (!sign_in.amr.is_empty()).then(|| serde_json::to_string(&sign_in.amr)).transpose()?,
                acr: sign_in.acr,
            })
            .await?;
    }
    // The refresh token it was found by is spent.
    if let Some((id, _)) = prior {
        db::table(TABLE).filter(col("id").eq(id)).delete().await?;
    }
    Ok(rebuilt())
}

/// The sign-in kept for the refresh token whose digest is `refresh_token`, and its row's ID.
async fn find(refresh_token: &str) -> laravel::Result<Option<(String, SignIn)>> {
    let row: Option<Row> = db::table(TABLE)
        .select(["id", "auth_time", "amr", "acr"])
        .filter(col("refresh_token").eq(refresh_token))
        .first()
        .await?;
    Ok(row.map(|row| {
        let amr = row
            .amr
            .as_deref()
            .and_then(|amr| serde_json::from_str(amr).ok())
            .unwrap_or_default();
        (
            row.id,
            SignIn {
                auth_time: row.auth_time,
                amr,
                acr: row.acr.filter(|acr| !acr.is_empty()),
            },
        )
    }))
}

/// Delete the sign-ins of grants whose access tokens Passport has purged, returning how many.
pub(crate) async fn prune() -> laravel::Result<u64> {
    db::table(TABLE)
        .filter(col("id").is_not_in(db::table("oauth_access_tokens").select(["id"])))
        .delete()
        .await
}

/// A JWT's claims, unchecked.
fn claims(token: &str) -> Option<Map<String, Value>> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    match serde_json::from_slice(&payload).ok()? {
        Value::Object(claims) => Some(claims),
        _ => None,
    }
}

/// A refresh token as it's kept: its SHA-256, as hex.
fn digest(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_sign_in_comes_from_an_id_tokens_claims() {
        let claims = json!({ "auth_time": 5, "amr": ["pwd", "otp"], "acr": "urn:example:mfa" });

        assert_eq!(
            SignIn::of(claims.as_object().unwrap()),
            Some(SignIn {
                auth_time: 5,
                amr: vec!["pwd".to_owned(), "otp".to_owned()],
                acr: Some("urn:example:mfa".to_owned()),
            })
        );
        assert_eq!(SignIn::of(json!({ "amr": ["pwd"] }).as_object().unwrap()), None);
    }
}
