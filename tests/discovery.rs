mod support;

use laravel::testing::prelude::*;
use support::*;

#[tokio::test]
async fn discovery_merges_openid_connect_into_passports_metadata() {
    let app = app();

    let response = app.get("/.well-known/openid-configuration").await;

    response.assert_ok();
    let metadata = response.json();
    assert_eq!(metadata["issuer"], "http://localhost");
    assert_eq!(metadata["authorization_endpoint"], "http://localhost/oauth/authorize");
    assert_eq!(metadata["token_endpoint"], "http://localhost/oauth/token");
    assert_eq!(metadata["revocation_endpoint"], "http://localhost/oauth/revoke");
    assert_eq!(metadata["jwks_uri"], "http://localhost/oauth/jwks");
    assert_eq!(metadata["userinfo_endpoint"], "http://localhost/oauth/userinfo");
    assert_eq!(
        metadata["device_authorization_endpoint"],
        "http://localhost/oauth/device/code"
    );
    assert_eq!(metadata["subject_types_supported"], json!(["public"]));
    assert_eq!(metadata["id_token_signing_alg_values_supported"], json!(["RS256"]));
    assert_eq!(metadata["response_types_supported"], json!(["code"]));
    assert_eq!(metadata["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(metadata["request_uri_parameter_supported"], false);
    let scopes = metadata["scopes_supported"].as_array().unwrap();
    for scope in ["openid", "profile", "email", "address", "phone", "mcp:use"] {
        assert!(scopes.contains(&json!(scope)), "{scope} is supported");
    }
    let grants = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grants.contains(&json!(passport::DEVICE_CODE)));
    assert!(grants.contains(&json!("refresh_token")));
    let claims = metadata["claims_supported"].as_array().unwrap();
    for claim in [
        "sub",
        "nonce",
        "auth_time",
        "at_hash",
        "email",
        "address",
        "phone_number",
    ] {
        assert!(claims.contains(&json!(claim)), "{claim} is supported");
    }
    assert!(
        metadata.get("end_session_endpoint").is_none(),
        "logout is off by default"
    );
    assert!(metadata.get("backchannel_logout_supported").is_none());
    assert!(!claims.contains(&json!("sid")));
}

#[tokio::test]
async fn discovery_names_logout_when_it_is_on() {
    let app = app_with_env(&[
        ("OIDC_END_SESSION", "true"),
        ("OIDC_END_SESSION_PATH", "/sign-out"),
        ("OIDC_BACKCHANNEL_LOGOUT", "true"),
    ]);

    let metadata = app.get("/.well-known/openid-configuration").await.json();

    assert_eq!(metadata["end_session_endpoint"], "http://localhost/sign-out");
    assert_eq!(metadata["backchannel_logout_supported"], true);
    assert_eq!(metadata["backchannel_logout_session_supported"], true);
    assert!(metadata["claims_supported"].as_array().unwrap().contains(&json!("sid")));
}

#[tokio::test]
async fn the_issuer_is_passports() {
    let app = app_with_env(&[("PASSPORT_ISSUER", "https://id.example.com/")]);

    let metadata = app.get("/.well-known/openid-configuration").await.json();

    assert_eq!(metadata["issuer"], "https://id.example.com");
    let rfc8414 = app.get("/.well-known/oauth-authorization-server").await.json();
    assert_eq!(rfc8414["issuer"], metadata["issuer"]);
}

#[tokio::test]
async fn oidc_issuer_sets_the_issuer_when_passports_is_unset() {
    let app = app_with_env(&[("OIDC_ISSUER", "https://sso.example.com")]);
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let metadata = app.get("/.well-known/openid-configuration").await.json();
    let (tokens, _) = connect(&app, &taylor, &client, "openid", None).await;

    assert_eq!(metadata["issuer"], "https://sso.example.com");
    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["iss"], "https://sso.example.com");
    let access = verified_claims(&app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(access["iss"], "https://sso.example.com", "access tokens agree");
}

#[tokio::test]
async fn the_jwks_names_the_key_by_its_thumbprint_and_by_passports_kid() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid", None).await;

    let jwks = app.get("/oauth/jwks").await;

    jwks.assert_ok();
    let keys = jwks.json()["keys"].as_array().unwrap().clone();
    assert_eq!(keys.len(), 2);
    for key in &keys {
        assert_eq!(key["kty"], "RSA");
        assert_eq!(key["alg"], "RS256");
        assert_eq!(key["use"], "sig");
    }
    let id_token = tokens["id_token"].as_str().unwrap();
    let access_token = tokens["access_token"].as_str().unwrap();
    assert_eq!(header(id_token)["kid"], keys[0]["kid"]);
    assert_eq!(header(access_token)["kid"], keys[1]["kid"]);
    verified_claims(&app, id_token).await;
    verified_claims(&app, access_token).await;
}

#[tokio::test]
async fn routes_can_be_turned_off() {
    let app = app_with_env(&[
        ("OIDC_DISCOVERY", "false"),
        ("OIDC_JWKS", "false"),
        ("OIDC_USERINFO", "false"),
    ]);

    app.get("/.well-known/openid-configuration").await.assert_not_found();
    app.get("/oauth/jwks").await.assert_not_found();
    app.get("/oauth/userinfo").await.assert_not_found();
}

#[tokio::test]
async fn a_claim_set_for_an_unregistered_scope_stops_the_application() {
    let app = app_with(|config| {
        config
            .section_mut::<passport_oidc::OidcConfig>()
            .claim_sets
            .push(passport_oidc::ClaimSet::new("company", ["company_name"]));
    });

    let error = app.boot().await.expect_err("boot fails");

    assert!(error.to_string().contains("company"), "{error}");
}

#[tokio::test]
async fn the_authorization_server_metadata_names_the_key_set_id_tokens_are_signed_with() {
    let app = app();

    let metadata = app.get("/.well-known/oauth-authorization-server").await.json();

    assert_eq!(metadata["jwks_uri"], "http://localhost/oauth/jwks");
    let keys = app.get("/oauth/jwks").await.json();
    let kid = app
        .scope(async || laravel::resolve::<passport::Keys>().await)
        .await
        .map(|keys| passport_oidc::jwt::kid(&keys))
        .unwrap();
    assert!(
        keys["keys"].as_array().unwrap().iter().any(|key| key["kid"] == kid),
        "the ID token key is in it"
    );
}
