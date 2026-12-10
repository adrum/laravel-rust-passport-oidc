//! How the user signed in, in `amr` and `acr`, and authorization requests' `max_age` and
//! `acr_values`.

mod support;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use support::*;

/// Approve `url` as the signed-in browser and exchange the code, returning the ID token's claims
/// and the response whose cookies carry the session on.
async fn code_flow(
    app: &Application,
    browser: &TestResponse,
    client: &(String, String),
    url: &str,
) -> (Value, TestResponse) {
    let response = app.get(url).with_cookies_from(browser).await;
    let code = redirect_param(&response, "code").expect("the redirect carries a code");
    let tokens = exchange(app, &client.0, &client.1, &code).await;
    tokens.assert_ok();
    let claims = verified_claims(app, tokens.json()["id_token"].as_str().unwrap()).await;
    (claims, response)
}

fn with_params(url: String, params: &str) -> String {
    format!("{url}&{params}")
}

/// Whether the response sends the browser to the login page.
fn sent_to_log_in(response: &TestResponse) -> bool {
    response.status() == 302
        && response
            .header("location")
            .is_some_and(|location| location.ends_with("/login"))
}

async fn whoami(app: &Application, browser: &TestResponse) -> String {
    app.get("/test/whoami").with_cookies_from(browser).await.text()
}

#[tokio::test]
async fn id_tokens_say_how_the_user_signed_in() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, Some("urn:example:mfa"), &["pwd", "otp", "mfa"]).await;

    let (claims, _) = code_flow(&app, &browser, &client, &authorize_url(&client.0, "openid", None)).await;

    assert_eq!(claims["amr"], json!(["pwd", "otp", "mfa"]));
    assert_eq!(claims["acr"], "urn:example:mfa");
    let metadata = app.get("/.well-known/openid-configuration").await.json();
    let supported = metadata["claims_supported"].as_array().unwrap();
    assert!(supported.contains(&json!("amr")) && supported.contains(&json!("acr")));
}

#[tokio::test]
async fn id_tokens_without_methods_have_no_amr() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;

    let (tokens, _) = connect(&app, &taylor, &client, "openid", None).await;

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(claims.get("amr").is_none());
    assert!(claims.get("acr").is_none());
}

#[tokio::test]
async fn an_old_sign_in_is_asked_for_again_past_max_age() {
    let app = app_with_env(&[("OIDC_BACKCHANNEL_LOGOUT", "true")]);
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, None, &["pwd"]).await;
    let (first, browser) = code_flow(&app, &browser, &client, &authorize_url(&client.0, "openid", None)).await;

    // Within max_age, the user goes straight on.
    let url = with_params(authorize_url(&client.0, "openid", None), "max_age=600");
    let (fresh, browser) = code_flow(&app, &browser, &client, &url).await;
    assert_eq!(fresh["auth_time"], first["auth_time"]);

    app.travel(15.minutes());
    let response = app.get(&url).with_cookies_from(&browser).await;
    assert!(sent_to_log_in(&response), "an old sign-in wasn't sent to log in");
    assert_eq!(whoami(&app, &response).await, "Hello, guest");

    let browser = sign_in_with(&app, &taylor, Some(&response), None, &["pwd", "otp"]).await;
    let (again, _) = code_flow(&app, &browser, &client, &url).await;
    assert!(again["auth_time"].as_i64() > first["auth_time"].as_i64());
    assert_eq!(again["sid"], first["sid"], "signing in again keeps the sid");
    assert_eq!(again["amr"], json!(["pwd", "otp"]));
}

#[tokio::test]
async fn max_age_zero_asks_for_a_sign_in_once() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, None, &[]).await;
    app.travel(1.seconds());

    let url = with_params(authorize_url(&client.0, "openid", None), "max_age=0");
    let response = app.get(&url).with_cookies_from(&browser).await;
    assert!(sent_to_log_in(&response), "max_age=0 wasn't sent to log in");

    // A login page that doesn't record the sign-in still counts as it, rather than sending the
    // user round again.
    let browser = app
        .post(format!("/test/login/{}", taylor.id))
        .with_cookies_from(&response)
        .await;
    browser.assert_ok();
    app.travel(1.seconds());
    code_flow(&app, &browser, &client, &url).await;
}

#[tokio::test]
async fn an_old_sign_in_with_prompt_none_is_login_required() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, None, &["pwd"]).await;
    app.travel(1.hours());

    let url = with_params(authorize_url(&client.0, "openid", None), "max_age=60&prompt=none");
    let response = app.get(url).with_cookies_from(&browser).await;

    assert_eq!(redirect_param(&response, "error").as_deref(), Some("login_required"));
    assert_eq!(redirect_param(&response, "state").as_deref(), Some("xyz"));
    assert_eq!(redirect_param(&response, "iss").as_deref(), Some("http://localhost"));
    assert!(response.header("location").unwrap().starts_with(REDIRECT_URI));
    assert_eq!(whoami(&app, &response).await, "Hello, Taylor Otwell");
}

#[tokio::test]
async fn acr_values_ask_for_a_stronger_sign_in_once() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, Some("urn:example:pwd"), &["pwd"]).await;

    let url = with_params(
        authorize_url(&client.0, "openid", None),
        "acr_values=urn%3Aexample%3Amfa+urn%3Aexample%3Ahwk",
    );
    let response = app.get(&url).with_cookies_from(&browser).await;
    assert!(sent_to_log_in(&response), "a weaker acr wasn't sent to log in");
    let requested = app.get("/test/requested-acr").with_cookies_from(&response).await.json();
    assert_eq!(requested, json!(["urn:example:mfa", "urn:example:hwk"]));

    // Asked once, whatever acr the user signs in with then is used.
    let browser = sign_in_with(&app, &taylor, Some(&response), Some("urn:example:pwd"), &["pwd"]).await;
    let requested = app.get("/test/requested-acr").with_cookies_from(&browser).await.json();
    assert_eq!(requested, json!([]));
    let (claims, browser) = code_flow(&app, &browser, &client, &url).await;
    assert_eq!(claims["acr"], "urn:example:pwd");

    // One that's met goes straight on.
    let browser = sign_in_with(&app, &taylor, Some(&browser), Some("urn:example:mfa"), &["pwd", "otp"]).await;
    let (claims, _) = code_flow(&app, &browser, &client, &url).await;
    assert_eq!(claims["acr"], "urn:example:mfa");
}

#[tokio::test]
async fn max_age_needs_reauthenticate() {
    let app = app_without_reauthenticate();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in(&app, &taylor).await;

    let url = with_params(authorize_url(&client.0, "openid", None), "max_age=60");
    app.get(url).with_cookies_from(&browser).await.assert_status(500);

    // Without it, nothing needs it.
    let (code, _) = authorize(&app, &browser, &client.0, "openid", None).await;
    assert!(!code.is_empty());
}

#[tokio::test]
async fn someone_else_signing_in_after_being_asked_again_gets_a_new_sid() {
    let app = app_with_env(&[("OIDC_BACKCHANNEL_LOGOUT", "true")]);
    let taylor = taylor(&app).await;
    let abigail = app
        .scope(async || {
            laravel::model::create!(User {
                name: "Abigail Otwell",
                email: "abigail@example.com",
                email_verified_at: None::<laravel::time::Timestamp>,
                password: None::<laravel::hash::PasswordHash>,
            })
            .await
        })
        .await
        .unwrap();
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, None, &["pwd"]).await;
    let (first, browser) = code_flow(&app, &browser, &client, &authorize_url(&client.0, "openid", None)).await;
    app.travel(15.minutes());

    let url = with_params(authorize_url(&client.0, "openid", None), "max_age=600");
    let response = app.get(&url).with_cookies_from(&browser).await;
    assert!(sent_to_log_in(&response));
    let browser = sign_in_with(&app, &abigail, Some(&response), None, &["pwd"]).await;
    let (again, _) = code_flow(&app, &browser, &client, &url).await;

    assert_eq!(again["sub"], abigail.id.to_string());
    assert_ne!(again["sid"], first["sid"]);
}

#[tokio::test]
async fn a_sign_in_the_provider_didnt_see_doesnt_meet_max_age() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let browser = sign_in_with(&app, &taylor, None, None, &["pwd"]).await;
    let forget = async |browser: &TestResponse| {
        let response = app.post("/test/forget-sign-in").with_cookies_from(browser).await;
        response.assert_ok();
        response
    };

    // Without max_age, the session is taken as it is.
    let browser = forget(&browser).await;
    let (_, browser) = code_flow(&app, &browser, &client, &authorize_url(&client.0, "openid", None)).await;

    // With it, when this server first saw the session isn't a sign-in, as with a remember cookie.
    let browser = forget(&browser).await;
    let url = with_params(authorize_url(&client.0, "openid", None), "max_age=3600");
    let response = app.get(&url).with_cookies_from(&browser).await;
    assert!(
        sent_to_log_in(&response),
        "a sign-in this server didn't see met max_age"
    );
    let browser = sign_in_with(&app, &taylor, Some(&response), None, &["pwd"]).await;
    code_flow(&app, &browser, &client, &url).await;
}

#[tokio::test]
async fn only_a_real_authorization_request_signs_the_user_out() {
    let app = app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    let mut browser = sign_in_with(&app, &taylor, None, None, &["pwd"]).await;
    app.travel(1.hours());
    let elsewhere = authorize_url(&client.0, "openid", None)
        .replace(&encode(REDIRECT_URI), &encode("https://evil.example.com/callback"));

    for (name, url) in [
        (
            "an unknown client",
            with_params(
                authorize_url("9f3c0000-0000-0000-0000-000000000000", "openid", None),
                "max_age=0",
            ),
        ),
        (
            "a malformed client",
            with_params(authorize_url("bogus", "openid", None), "max_age=0"),
        ),
        ("an unregistered redirect", with_params(elsewhere, "max_age=0")),
        (
            "an unknown client's acr",
            with_params(authorize_url("bogus", "openid", None), "acr_values=urn%3Aexample%3Amfa"),
        ),
        (
            "prompt=none, unknown client",
            with_params(authorize_url("bogus", "openid", None), "max_age=0&prompt=none"),
        ),
    ] {
        browser = app.get(url).with_cookies_from(&browser).await;
        assert_eq!(
            whoami(&app, &browser).await,
            "Hello, Taylor Otwell",
            "{name} signed the user out"
        );
    }
}
