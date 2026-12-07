//! RP-initiated logout: the end session endpoint.

mod support;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use support::*;

fn logout_app() -> Application {
    app_with_env(&[("OIDC_END_SESSION", "true")])
}

/// Sign Taylor in to a client, returning the client, its ID token, and the browser.
async fn signed_in_to_client(app: &Application, taylor: &User) -> ((String, String), String, TestResponse) {
    let client = client(app, "Relying Party").await;
    register_logout(app, &client.0, None).await;
    let (tokens, browser) = connect(app, taylor, &client, "openid", None).await;
    (client, tokens["id_token"].as_str().unwrap().to_owned(), browser)
}

fn logout_url(params: &[(&str, &str)]) -> String {
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    format!("/oauth/logout?{query}")
}

/// Whether the browser is still signed in, by whether authorizing sends it to log in.
async fn signed_in(app: &Application, browser: &TestResponse, client_id: &str) -> bool {
    let response = app
        .get(authorize_url(client_id, "openid", None))
        .with_cookies_from(browser)
        .await;
    !response.header("location").unwrap_or_default().ends_with("/login")
}

#[tokio::test]
async fn the_end_session_endpoint_is_off_by_default() {
    let app = app();

    app.get("/oauth/logout").await.assert_not_found();
}

#[tokio::test]
async fn a_verified_hint_logs_out_and_returns_to_the_registered_uri_with_state() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, id_token, browser) = signed_in_to_client(&app, &taylor).await;
    assert!(signed_in(&app, &browser, &client.0).await);

    let response = app
        .get(logout_url(&[
            ("id_token_hint", &id_token),
            ("post_logout_redirect_uri", POST_LOGOUT_URI),
            ("state", "af0ifjsldkj"),
        ]))
        .with_cookies_from(&browser)
        .await;

    response.assert_redirect_to(format!("{POST_LOGOUT_URI}?state=af0ifjsldkj"));
    assert!(!signed_in(&app, &response, &client.0).await, "the session ended");
}

#[tokio::test]
async fn an_expired_hint_still_names_the_client() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (_, id_token, browser) = signed_in_to_client(&app, &taylor).await;
    app.travel(3.hours());

    app.get(logout_url(&[
        ("id_token_hint", &id_token),
        ("post_logout_redirect_uri", POST_LOGOUT_URI),
    ]))
    .with_cookies_from(&browser)
    .await
    .assert_redirect_to(POST_LOGOUT_URI);
}

#[tokio::test]
async fn the_endpoint_answers_posts_without_a_csrf_token() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, id_token, browser) = signed_in_to_client(&app, &taylor).await;

    let response = app
        .post("/oauth/logout")
        .with_cookies_from(&browser)
        .form(json!({ "id_token_hint": id_token, "post_logout_redirect_uri": POST_LOGOUT_URI }))
        .await;

    response.assert_redirect_to(POST_LOGOUT_URI);
    assert!(!signed_in(&app, &response, &client.0).await);
}

#[tokio::test]
async fn an_unregistered_uri_falls_back_to_the_default_redirect() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, id_token, browser) = signed_in_to_client(&app, &taylor).await;

    for uri in [
        "https://evil.example.com/",
        "https://rp.example.com/signed-out/more",
        "https://rp.example.com/signed-ou",
    ] {
        app.get(logout_url(&[
            ("id_token_hint", &id_token),
            ("post_logout_redirect_uri", uri),
        ]))
        .with_cookies_from(&browser)
        .await
        .assert_redirect_to("/");
    }
    assert!(
        !signed_in(&app, &browser, &client.0).await,
        "the logout happened anyway"
    );
}

#[tokio::test]
async fn a_forged_hint_names_no_client() {
    let app = app_with_env(&[
        ("OIDC_END_SESSION", "true"),
        ("OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT", "false"),
        ("OIDC_END_SESSION_CONFIRM", "never"),
    ]);
    let taylor = taylor(&app).await;
    let (client, id_token, browser) = signed_in_to_client(&app, &taylor).await;
    let (head, rest) = id_token.split_once('.').unwrap();
    let forged = format!("{head}.{}", rest.replacen(|_: char| true, "x", 1));

    // A forged hint isn't downgraded to the bare client_id beside it.
    app.get(logout_url(&[
        ("id_token_hint", &forged),
        ("client_id", &client.0),
        ("post_logout_redirect_uri", POST_LOGOUT_URI),
    ]))
    .with_cookies_from(&browser)
    .await
    .assert_redirect_to("/");
}

#[tokio::test]
async fn a_hint_from_another_issuer_is_refused() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, _, browser) = signed_in_to_client(&app, &taylor).await;
    let foreign = app
        .scope(async || {
            let keys = laravel::resolve::<passport::Keys>().await.unwrap();
            keys.sign_with_header(
                &serde_json::Map::new(),
                &json!({ "iss": "https://elsewhere.example.com", "aud": client.0, "sub": taylor.id.to_string() }),
            )
            .unwrap()
        })
        .await;

    let response = app
        .get(logout_url(&[
            ("id_token_hint", &foreign),
            ("post_logout_redirect_uri", POST_LOGOUT_URI),
        ]))
        .header("x-inertia", "true")
        .with_cookies_from(&browser)
        .await;

    // Unverified, so the user is asked, and the page names no client.
    response.assert_ok();
    assert_eq!(response.json()["component"], "oauth/logout");
    assert_eq!(response.json()["props"]["client"], Value::Null);
}

#[tokio::test]
async fn a_client_id_alone_is_trusted_only_when_allowed() {
    let app = app_with_env(&[
        ("OIDC_END_SESSION", "true"),
        ("OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT", "false"),
        ("OIDC_END_SESSION_CONFIRM", "never"),
    ]);
    let taylor = taylor(&app).await;
    let (client, _, browser) = signed_in_to_client(&app, &taylor).await;

    app.get(logout_url(&[
        ("client_id", &client.0),
        ("post_logout_redirect_uri", POST_LOGOUT_URI),
    ]))
    .with_cookies_from(&browser)
    .await
    .assert_redirect_to(POST_LOGOUT_URI);
}

#[tokio::test]
async fn a_client_id_alone_is_not_enough_by_default() {
    let app = app_with_env(&[("OIDC_END_SESSION", "true"), ("OIDC_END_SESSION_CONFIRM", "never")]);
    let taylor = taylor(&app).await;
    let (client, _, browser) = signed_in_to_client(&app, &taylor).await;

    app.get(logout_url(&[
        ("client_id", &client.0),
        ("post_logout_redirect_uri", POST_LOGOUT_URI),
    ]))
    .with_cookies_from(&browser)
    .await
    .assert_redirect_to("/");
}

#[tokio::test]
async fn without_a_hint_the_user_confirms_first() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, _, browser) = signed_in_to_client(&app, &taylor).await;

    let page = app
        .get("/oauth/logout")
        .header("x-inertia", "true")
        .with_cookies_from(&browser)
        .await;

    page.assert_ok();
    let props = page.json()["props"].clone();
    assert_eq!(page.json()["component"], "oauth/logout");
    assert_eq!(props["logoutUrl"], "http://localhost/oauth/logout");
    assert_eq!(props["cancelUrl"], "/");
    assert!(signed_in(&app, &page, &client.0).await, "nothing happened yet");

    let confirmed = app
        .post("/oauth/logout")
        .with_cookies_from(&page)
        .form(json!({ "confirmation": props["confirmation"] }))
        .await;

    confirmed.assert_redirect_to("/");
    assert!(!signed_in(&app, &confirmed, &client.0).await);
}

#[tokio::test]
async fn a_hint_for_someone_else_needs_confirmation_and_the_parked_request_wins() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, id_token, _) = signed_in_to_client(&app, &taylor).await;
    let other = app
        .scope(async || {
            laravel::model::create!(User {
                name: "Abigail",
                email: "abigail@example.com",
                password: None::<laravel::hash::PasswordHash>,
            })
            .await
        })
        .await
        .unwrap();
    let browser = sign_in(&app, &other).await;

    let page = app
        .get(logout_url(&[
            ("id_token_hint", &id_token),
            ("post_logout_redirect_uri", POST_LOGOUT_URI),
        ]))
        .header("x-inertia", "true")
        .with_cookies_from(&browser)
        .await;

    page.assert_ok();
    let props = page.json()["props"].clone();
    assert_eq!(props["client"]["id"], client.0, "the verified client is shown");
    assert_eq!(props["client"]["name"], "Relying Party");

    // A changed form can't swap the redirect the user was shown.
    app.post("/oauth/logout")
        .with_cookies_from(&page)
        .form(json!({
            "confirmation": props["confirmation"],
            "post_logout_redirect_uri": "https://evil.example.com/",
        }))
        .await
        .assert_redirect_to(POST_LOGOUT_URI);
}

#[tokio::test]
async fn a_wrong_confirmation_spends_the_parked_request() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (client, _, browser) = signed_in_to_client(&app, &taylor).await;
    let page = app
        .get("/oauth/logout")
        .header("x-inertia", "true")
        .with_cookies_from(&browser)
        .await;
    let token = page.json()["props"]["confirmation"].as_str().unwrap().to_owned();

    let guessed = app
        .post("/oauth/logout")
        .header("x-inertia", "true")
        .with_cookies_from(&page)
        .form(json!({ "confirmation": "wrong" }))
        .await;
    guessed.assert_ok();
    assert_eq!(guessed.json()["component"], "oauth/logout", "asked again");
    assert!(signed_in(&app, &guessed, &client.0).await);

    let stale = app
        .post("/oauth/logout")
        .header("x-inertia", "true")
        .with_cookies_from(&page)
        .form(json!({ "confirmation": token }))
        .await;
    assert_eq!(stale.json()["component"], "oauth/logout", "the old token is spent");
}

#[tokio::test]
async fn always_confirming_asks_even_with_a_verified_hint() {
    let app = app_with_env(&[("OIDC_END_SESSION", "true"), ("OIDC_END_SESSION_CONFIRM", "always")]);
    let taylor = taylor(&app).await;
    let (_, id_token, browser) = signed_in_to_client(&app, &taylor).await;

    let page = app
        .get(logout_url(&[("id_token_hint", &id_token)]))
        .header("x-inertia", "true")
        .with_cookies_from(&browser)
        .await;

    page.assert_ok();
    assert_eq!(page.json()["component"], "oauth/logout");
}

#[tokio::test]
async fn guests_are_not_asked() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let (_, id_token, _) = signed_in_to_client(&app, &taylor).await;

    app.get(logout_url(&[
        ("id_token_hint", &id_token),
        ("post_logout_redirect_uri", POST_LOGOUT_URI),
    ]))
    .await
    .assert_redirect_to(POST_LOGOUT_URI);
}

#[tokio::test]
async fn the_whole_flow_signs_in_reads_userinfo_and_signs_out() {
    let app = logout_app();
    let taylor = taylor(&app).await;
    let client = client(&app, "Relying Party").await;
    register_logout(&app, &client.0, None).await;

    let browser = sign_in(&app, &taylor).await;
    let (code, browser) = authorize(&app, &browser, &client.0, "openid profile email", Some("nonce-1")).await;
    let tokens = exchange(&app, &client.0, &client.1, &code).await.json();
    let id_token = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id_token["nonce"], "nonce-1");

    let userinfo = app
        .get("/oauth/userinfo")
        .token(tokens["access_token"].as_str().unwrap())
        .await
        .json();
    assert_eq!(userinfo["sub"], id_token["sub"]);
    assert_eq!(userinfo["name"], "Taylor Otwell");

    let signed_out = app
        .get(logout_url(&[
            ("id_token_hint", tokens["id_token"].as_str().unwrap()),
            ("post_logout_redirect_uri", POST_LOGOUT_URI),
            ("state", "done"),
        ]))
        .with_cookies_from(&browser)
        .await;
    signed_out.assert_redirect_to(format!("{POST_LOGOUT_URI}?state=done"));
    assert!(!signed_in(&app, &signed_out, &client.0).await);
}
