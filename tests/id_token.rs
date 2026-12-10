mod support;

use laravel::testing::prelude::*;
use passport_oidc::{ClaimSet, OidcConfig};
use support::*;

#[tokio::test]
async fn the_authorization_code_grant_answers_openid_with_an_id_token() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid", Some("n-0S6_WzA2Mj")).await;

    let id_token = tokens["id_token"].as_str().expect("the response has an ID token");
    let claims = verified_claims(&app, id_token).await;
    assert_eq!(claims["iss"], "http://localhost");
    assert_eq!(claims["sub"], taylor.id.to_string());
    assert_eq!(claims["aud"], client.0);
    assert_eq!(claims["azp"], client.0);
    assert_eq!(claims["nonce"], "n-0S6_WzA2Mj");
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        3600,
        "ID tokens last an hour"
    );
    let auth_time = claims["auth_time"].as_i64().expect("auth_time is set");
    assert!(auth_time <= claims["iat"].as_i64().unwrap());
    assert_eq!(
        claims["at_hash"],
        passport_oidc::jwt::at_hash(tokens["access_token"].as_str().unwrap())
    );
    assert!(claims.get("sid").is_none(), "sid comes only with back-channel logout");
    assert_eq!(header(id_token)["typ"], "JWT");

    app.scope(async || {
        let checked = passport_oidc::testing::id_token_claims(id_token).await;
        assert_eq!(checked["sub"], taylor.id.to_string());
    })
    .await;
}

#[tokio::test]
async fn without_a_nonce_the_id_token_has_none() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(claims.get("nonce").is_none());
}

#[tokio::test]
async fn without_the_openid_scope_there_is_no_id_token() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "email", Some("ignored")).await;

    assert!(tokens.get("id_token").is_none());
    assert!(tokens["access_token"].is_string());
}

#[tokio::test]
async fn scopes_release_their_claims_and_no_others() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid email", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["email"], "taylor@example.com");
    assert_eq!(claims["email_verified"], true);
    assert!(claims.get("name").is_none(), "name needs the profile scope");
    assert!(claims.get("phone_number").is_none());
    assert!(
        claims.get("company_name").is_none(),
        "custom claims need their own scope"
    );
    assert_eq!(
        claims["iss"], "http://localhost",
        "user claims can't replace the issuer"
    );
    assert_eq!(
        claims["sub"],
        taylor.id.to_string(),
        "user claims can't replace the subject"
    );
}

#[tokio::test]
async fn every_standard_scope_releases_its_claims() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid profile email address phone", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["name"], "Taylor Otwell");
    assert_eq!(claims["nickname"], "Tay");
    assert_eq!(claims["phone_number"], "+1 555 0100");
    assert_eq!(claims["address"]["formatted"], "1 Main St, Little Rock, AR");
    assert_eq!(tokens["scope"], "openid profile email address phone");
}

#[tokio::test]
async fn custom_claim_sets_release_custom_claims() {
    let app = app_with(|config| {
        config
            .section_mut::<passport::PassportConfig>()
            .scopes
            .push(passport::Scope::new("company", "Your company"));
        config
            .section_mut::<OidcConfig>()
            .claim_sets
            .push(ClaimSet::new("company", ["company_name"]));
    });
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid company", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["company_name"], "Laravel");
    assert!(claims.get("email").is_none());
}

#[tokio::test]
async fn an_openid_claim_set_releases_to_every_id_token_and_userinfo() {
    let app = app_with(|config| {
        config
            .section_mut::<OidcConfig>()
            .claim_sets
            .push(ClaimSet::new("openid", ["company_name", "sub"]));
    });
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["company_name"], "Laravel");
    assert_eq!(
        claims["sub"],
        taylor.id.to_string(),
        "an openid claim set can't replace sub"
    );
    assert!(claims.get("email").is_none(), "openid alone releases no email");
    let userinfo = app
        .get("/oauth/userinfo")
        .token(tokens["access_token"].as_str().unwrap())
        .await;
    userinfo.assert_ok();
    assert_eq!(userinfo.json()["company_name"], "Laravel");
    assert_eq!(userinfo.json()["sub"], taylor.id.to_string());
}

#[tokio::test]
async fn claims_can_be_left_to_userinfo() {
    let app = app_with_env(&[("OIDC_ID_TOKEN_CLAIMS", "false"), ("OIDC_ID_TOKEN_MINUTES", "5")]);
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid email", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(claims.get("email").is_none());
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 300);
}

#[tokio::test]
async fn a_refresh_gets_a_new_id_token_without_the_sessions_details() {
    let app = app_with_env(&[("OIDC_BACKCHANNEL_LOGOUT", "true")]);
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid email", Some("abc")).await;
    let first = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(first["sid"].is_string());

    let refreshed = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "client_id": client.0,
            "client_secret": client.1,
            "refresh_token": tokens["refresh_token"],
        }))
        .await;

    refreshed.assert_ok();
    let refreshed = refreshed.json();
    let claims = verified_claims(&app, refreshed["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["sub"], taylor.id.to_string());
    assert_eq!(claims["email"], "taylor@example.com");
    assert_eq!(
        claims["at_hash"],
        passport_oidc::jwt::at_hash(refreshed["access_token"].as_str().unwrap())
    );
    // §12.2: no nonce. And no sid, since the session it would name may be long gone.
    for gone in ["nonce", "sid"] {
        assert!(claims.get(gone).is_none(), "a refreshed ID token has no {gone}");
    }
    assert_eq!(
        claims["auth_time"], first["auth_time"],
        "but the original sign-in's auth_time"
    );
}

#[tokio::test]
async fn a_refreshed_id_token_says_when_and_how_the_user_first_signed_in() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, Some("urn:example:mfa"), &["pwd", "otp"]).await;
    let (code, _) = authorize(&app, &browser, &client.0, "openid", None).await;
    let mut tokens = exchange(&app, &client.0, &client.1, &code).await.json();
    let first = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;

    // §12.2: the original sign-in, through every refresh.
    for _ in 0..2 {
        app.travel(1.hours());
        let refreshed = refresh(&app, &client, tokens["refresh_token"].as_str().unwrap()).await;
        refreshed.assert_ok();
        tokens = refreshed.json();
        let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
        assert_eq!(claims["auth_time"], first["auth_time"]);
        assert_eq!(claims["amr"], json!(["pwd", "otp"]));
        assert_eq!(claims["acr"], "urn:example:mfa");
    }
    assert_eq!(sign_ins(&app).await, 1, "a spent refresh token's sign-in goes");

    // Once Passport purges the grant's tokens, so does oidc:prune-sign-ins.
    app.scope(async || passport::models::AccessToken::query().delete().await)
        .await
        .unwrap();
    app.command("oidc:prune-sign-ins").await.assert_successful();
    assert_eq!(sign_ins(&app).await, 0);
}

async fn sign_ins(app: &Application) -> u64 {
    app.scope(async || laravel::db::table("oidc_sign_ins").count().await)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_refresh_that_drops_openid_gets_no_id_token() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid email", None).await;

    let refreshed = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "client_id": client.0,
            "client_secret": client.1,
            "refresh_token": tokens["refresh_token"],
            "scope": "email",
        }))
        .await;

    refreshed.assert_ok();
    assert!(refreshed.json().get("id_token").is_none());
}

#[tokio::test]
async fn client_credentials_tokens_act_for_no_user_so_have_no_id_token() {
    let app = app();
    taylor(&app).await;
    let new = app
        .scope(async || passport::clients::create_client_credentials_client("Service").await)
        .await
        .unwrap();

    let response = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "client_credentials",
            "client_id": new.client.id.to_string(),
            "client_secret": new.plain_secret.unwrap(),
            "scope": "openid",
        }))
        .await;

    response.assert_ok();
    assert!(response.json().get("id_token").is_none());
}

#[tokio::test]
async fn sign_in_time_comes_from_the_login_when_recorded() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    app.freeze_second();
    let signed_in = app.scope(async || laravel::now().timestamp().as_second()).await;
    let browser = app.post(format!("/test/recorded-login/{}", taylor.id)).await;
    browser.assert_ok();
    app.travel(10.minutes());

    let (code, _) = authorize(&app, &browser, &client.0, "openid", None).await;
    let tokens = exchange(&app, &client.0, &client.1, &code).await.json();

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["auth_time"], signed_in);
    assert_eq!(claims["iat"], signed_in + 600);
}

#[tokio::test]
async fn trusted_code_can_issue_an_id_token_as_a_refresh_would() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let token = app
        .scope(async || {
            let client = passport::Client::find_active(&client.0)
                .await?
                .expect("the client exists");
            passport_oidc::issue_id_token(&client, &taylor, ["openid", "email"]).await
        })
        .await
        .unwrap();

    let claims = verified_claims(&app, &token).await;
    assert_eq!(claims["sub"], taylor.id.to_string());
    assert_eq!(claims["aud"], client.0);
    assert_eq!(claims["azp"], client.0);
    assert_eq!(claims["email"], "taylor@example.com");
    for absent in ["nonce", "sid", "auth_time", "amr", "acr", "at_hash"] {
        assert!(claims.get(absent).is_none(), "no {absent}");
    }
}
