//! ID tokens from Passport's other grants with users: the device code and password grants.

mod support;

use laravel::model::update;
use laravel::testing::prelude::*;
use passport::models::DeviceCode;
use support::*;

#[tokio::test]
async fn a_device_gets_an_id_token_once_its_user_approves() {
    let app = app();
    let taylor = taylor(&app).await;
    let device = app
        .scope(async || passport::clients::create_device_client("TV", false).await)
        .await
        .unwrap();
    let client_id = device.client.id.to_string();
    let started = app
        .post("/oauth/device/code")
        .form(json!({ "client_id": client_id, "scope": "openid email" }))
        .await
        .json();
    let user_code = started["user_code"].as_str().unwrap();
    let screen = app
        .get(format!("/oauth/device/authorize?user_code={}", encode(user_code)))
        .header("x-inertia", "true")
        .acting_as(&taylor)
        .await;
    screen.assert_ok();
    let auth_token = screen.json()["props"]["authToken"].as_str().unwrap().to_owned();
    app.post("/oauth/device/authorize")
        .acting_as(&taylor)
        .with_cookies_from(&screen)
        .form(json!({ "auth_token": auth_token }))
        .await;
    app.scope(async || update!(DeviceCode::query() { last_polled_at: None::<laravel::time::Timestamp> }).await)
        .await
        .unwrap();

    let tokens = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": passport::DEVICE_CODE,
            "client_id": client_id,
            "device_code": started["device_code"],
        }))
        .await;

    tokens.assert_ok();
    let tokens = tokens.json();
    let claims = verified_claims(&app, tokens["id_token"].as_str().expect("an ID token")).await;
    assert_eq!(claims["sub"], taylor.id.to_string());
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["email"], "taylor@example.com");
    assert_eq!(
        claims["at_hash"],
        passport_oidc::jwt::at_hash(tokens["access_token"].as_str().unwrap())
    );
    // The device never visited the authorization endpoint.
    for absent in ["nonce", "sid", "auth_time"] {
        assert!(claims.get(absent).is_none(), "no {absent}");
    }
}

#[tokio::test]
async fn the_password_grant_gets_an_id_token_too() {
    let app = app_with_env(&[("PASSPORT_PASSWORD_GRANT", "true")]);
    let taylor = taylor(&app).await;
    app.scope(async || {
        update!(User::query().filter(User::id.eq(taylor.id)) {
            password: Some(laravel::hash::make("secret").await?),
        })
        .await
    })
    .await
    .unwrap();
    let client = app
        .scope(async || passport::clients::create_password_client("CLI", false).await)
        .await
        .unwrap();

    let tokens = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "password",
            "client_id": client.client.id.to_string(),
            "username": "taylor@example.com",
            "password": "secret",
            "scope": "openid profile",
        }))
        .await;

    tokens.assert_ok();
    let claims = verified_claims(&app, tokens.json()["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["name"], "Taylor Otwell");
}
