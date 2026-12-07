mod support;

use laravel::testing::prelude::*;
use support::*;

#[tokio::test]
async fn userinfo_answers_with_the_claims_the_tokens_scopes_release() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid profile", None).await;
    let token = tokens["access_token"].as_str().unwrap();

    let response = app.get("/oauth/userinfo").token(token).await;

    response.assert_ok().assert_header("cache-control", "no-store");
    assert_eq!(
        response.json(),
        json!({ "sub": taylor.id.to_string(), "name": "Taylor Otwell", "nickname": "Tay" })
    );
}

#[tokio::test]
async fn userinfo_answers_posts_too() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid email phone", None).await;

    let response = app
        .post("/oauth/userinfo")
        .token(tokens["access_token"].as_str().unwrap())
        .await;

    response.assert_ok();
    let claims = response.json();
    assert_eq!(claims["email"], "taylor@example.com");
    assert_eq!(claims["phone_number"], "+1 555 0100");
    assert!(claims.get("name").is_none());
    assert_eq!(claims["sub"], taylor.id.to_string(), "user claims can't replace sub");
}

#[tokio::test]
async fn userinfo_matches_the_id_tokens_subject() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid email", None).await;

    let userinfo = app
        .get("/oauth/userinfo")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .json();

    let id_token = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(userinfo["sub"], id_token["sub"]);
    assert_eq!(userinfo["email"], id_token["email"]);
}

#[tokio::test]
async fn userinfo_needs_a_live_token() {
    let app = app();
    taylor(&app).await;

    app.get("/oauth/userinfo")
        .await
        .assert_unauthorized()
        .assert_header("www-authenticate", "Bearer error=\"invalid_token\"");
    app.get("/oauth/userinfo")
        .token("not-a-token")
        .await
        .assert_unauthorized();
}

#[tokio::test]
async fn userinfo_needs_the_openid_scope() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "email", None).await;

    app.get("/oauth/userinfo")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .assert_forbidden()
        .assert_header(
            "www-authenticate",
            "Bearer error=\"insufficient_scope\", scope=\"openid\"",
        );
}

#[tokio::test]
async fn revoked_tokens_get_nothing() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid email", None).await;
    let token = tokens["access_token"].as_str().unwrap();

    app.post("/oauth/revoke")
        .form(json!({ "token": token, "client_id": client.0, "client_secret": client.1 }))
        .await
        .assert_ok();

    app.get("/oauth/userinfo").token(token).await.assert_unauthorized();
}

#[tokio::test]
async fn client_credentials_tokens_have_no_user() {
    let app = app();
    taylor(&app).await;
    let new = app
        .scope(async || passport::clients::create_client_credentials_client("Service").await)
        .await
        .unwrap();
    let token = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "client_credentials",
            "client_id": new.client.id.to_string(),
            "client_secret": new.plain_secret.unwrap(),
            "scope": "openid",
        }))
        .await
        .json();

    app.get("/oauth/userinfo")
        .token(token["access_token"].as_str().unwrap())
        .await
        .assert_unauthorized();
}
