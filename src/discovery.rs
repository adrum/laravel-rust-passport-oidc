//! Discovery: the OpenID Provider metadata
//! ([OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)),
//! Passport's authorization server metadata with OpenID Connect's added, and the ID-JAG grants
//! that are on, and the key set ID tokens are checked with.

use laravel::container::Inject;
use laravel::http::Json;
use passport::Keys;
use serde_json::{Value, json};

use crate::config::config;

/// The OpenID Provider metadata served at `/.well-known/openid-configuration`.
#[must_use]
pub fn openid_configuration() -> Value {
    let settings = config();
    let url = |path: &str| laravel::url::to(path);
    let mut metadata = crate::authorization_server_metadata();

    metadata["issuer"] = json!(crate::issuer());
    if settings.jwks {
        metadata["jwks_uri"] = json!(url("/oauth/jwks"));
    }
    if settings.userinfo {
        metadata["userinfo_endpoint"] = json!(url("/oauth/userinfo"));
    }
    if settings.end_session.enabled {
        metadata["end_session_endpoint"] = json!(url(&settings.end_session.path));
    }
    metadata["subject_types_supported"] = json!(["public"]);
    metadata["id_token_signing_alg_values_supported"] = json!(["RS256"]);
    metadata["claims_supported"] = json!(claims_supported());
    // The defaults for these are true, which would promise what isn't supported.
    metadata["request_uri_parameter_supported"] = json!(false);
    metadata["claims_parameter_supported"] = json!(false);
    metadata["request_parameter_supported"] = json!(false);
    if settings.backchannel_logout.enabled {
        metadata["backchannel_logout_supported"] = json!(true);
        // Promised together, since every logout token this server sends carries `sid`.
        metadata["backchannel_logout_session_supported"] = json!(true);
    }
    metadata
}

/// The claims ID tokens and userinfo may carry.
fn claims_supported() -> Vec<String> {
    let mut claims: Vec<String> = [
        "sub",
        "iss",
        "aud",
        "exp",
        "iat",
        "auth_time",
        "nonce",
        "azp",
        "at_hash",
        "amr",
        "acr",
    ]
    .map(str::to_owned)
    .to_vec();
    if config().backchannel_logout.enabled {
        claims.push("sid".to_owned());
    }
    if let Ok(extractor) = crate::claim_extractor() {
        claims.extend(extractor.claim_names().into_iter().map(str::to_owned));
    }
    claims
}

/// `GET /.well-known/openid-configuration`
pub async fn show() -> Json<Value> {
    Json(openid_configuration())
}

/// `GET /oauth/jwks`
pub async fn jwks(keys: Inject<Keys>) -> Json<Value> {
    Json(crate::jwt::jwks(&keys))
}
