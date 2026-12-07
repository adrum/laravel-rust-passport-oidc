//! Back-channel logout: logout tokens posted to each client that shared the session, here to a
//! relying party's endpoint on a local port.

mod support;

use laravel::queue;
use laravel::testing::prelude::*;
use passport_oidc::SendLogoutToken;
use support::*;

/// An application with logout on, which may post to local addresses.
fn backchannel_app() -> Application {
    app_with_env(&[
        ("OIDC_END_SESSION", "true"),
        ("OIDC_BACKCHANNEL_LOGOUT", "true"),
        ("OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS", "true"),
    ])
}

/// A client whose logout tokens go to `receiver`.
async fn rp(app: &Application, name: &str, receiver: Option<&Receiver>) -> (String, String) {
    let client = client(app, name).await;
    register_logout(app, &client.0, receiver.map(|receiver| receiver.uri.as_str())).await;
    client
}

async fn sessions_clients(app: &Application, sid: &str) -> Vec<String> {
    let sid = sid.to_owned();
    app.scope(async move || passport_oidc::clients_for(&sid).await)
        .await
        .unwrap()
}

#[tokio::test]
async fn logging_out_posts_a_logout_token_to_each_client_in_the_session() {
    let app = backchannel_app();
    let taylor = taylor(&app).await;
    let first = Receiver::start(200).await;
    let second = Receiver::start(200).await;
    let uninvolved = Receiver::start(200).await;
    let client_a = rp(&app, "First", Some(&first)).await;
    let client_b = rp(&app, "Second", Some(&second)).await;
    rp(&app, "Uninvolved", Some(&uninvolved)).await;
    let api_only = rp(&app, "API", None).await;

    let browser = sign_in(&app, &taylor).await;
    let mut id_tokens = Vec::new();
    let mut browser_now = browser;
    for client in [&client_a, &client_b, &api_only] {
        let (code, next) = authorize(&app, &browser_now, &client.0, "openid", None).await;
        browser_now = next;
        let tokens = exchange(&app, &client.0, &client.1, &code).await.json();
        id_tokens.push(verified_claims(&app, tokens["id_token"].as_str().unwrap()).await);
    }
    let sid = id_tokens[0]["sid"].as_str().expect("ID tokens carry sid").to_owned();
    assert!(
        id_tokens.iter().all(|claims| claims["sid"] == sid),
        "one session, one sid"
    );
    let mut recorded = sessions_clients(&app, &sid).await;
    recorded.sort();
    let mut expected = vec![client_a.0.clone(), client_b.0.clone(), api_only.0.clone()];
    expected.sort();
    assert_eq!(recorded, expected);

    let hint = app
        .scope(async || {
            let keys = laravel::resolve::<passport::Keys>().await.unwrap();
            keys.sign_with_header(
                &serde_json::Map::from_iter([("kid".to_owned(), json!(passport_oidc::jwt::kid(&keys)))]),
                &json!({ "iss": "http://localhost", "aud": client_a.0, "sub": taylor.id.to_string() }),
            )
            .unwrap()
        })
        .await;
    app.get(format!("/oauth/logout?id_token_hint={hint}"))
        .with_cookies_from(&browser_now)
        .await
        .assert_redirect_to("/");

    assert!(
        uninvolved.received().is_empty(),
        "a client outside the session hears nothing"
    );
    for (receiver, client) in [(&first, &client_a), (&second, &client_b)] {
        let received = receiver.received();
        assert_eq!(received.len(), 1);
        let request = &received[0];
        assert_eq!(request.cache_control.as_deref(), Some("no-cache, no-store"));
        assert!(
            request
                .content_type
                .as_deref()
                .unwrap()
                .starts_with("application/x-www-form-urlencoded")
        );
        let token = request.logout_token.as_deref().expect("the body has a logout_token");
        let claims = verified_claims(&app, token).await;
        assert_eq!(header(token)["typ"], "logout+jwt");
        assert_eq!(claims["iss"], "http://localhost");
        assert_eq!(claims["aud"], client.0);
        assert_eq!(claims["sid"], sid);
        assert_eq!(claims["sub"], taylor.id.to_string());
        assert_eq!(claims["events"], json!({ passport_oidc::LOGOUT_EVENT: {} }));
        assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 120);
        assert_eq!(claims["jti"].as_str().unwrap().len(), 32);
        assert!(claims.get("nonce").is_none(), "a logout token never has a nonce");
        app.scope(async || {
            passport_oidc::testing::logout_token_claims(token).await;
        })
        .await;
    }
    assert!(
        sessions_clients(&app, &sid).await.is_empty(),
        "the session's record is gone"
    );
}

#[tokio::test]
async fn the_applications_own_logout_tells_clients_too() {
    let app = backchannel_app();
    let taylor = taylor(&app).await;
    let receiver = Receiver::start(204).await;
    let client = rp(&app, "Relying Party", Some(&receiver)).await;
    let (tokens, browser) = connect(&app, &taylor, &client, "openid", None).await;

    app.post("/test/logout").with_cookies_from(&browser).await.assert_ok();

    let received = receiver.received();
    assert_eq!(received.len(), 1);
    let claims = verified_claims(&app, received[0].logout_token.as_deref().unwrap()).await;
    let id_token = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["sid"], id_token["sid"]);
}

#[tokio::test]
async fn a_client_that_fails_does_not_fail_the_logout() {
    let app = backchannel_app();
    let taylor = taylor(&app).await;
    let down = Receiver::start(500).await;
    let up = Receiver::start(200).await;
    let failing = rp(&app, "Down", Some(&down)).await;
    let working = rp(&app, "Up", Some(&up)).await;
    let browser = sign_in(&app, &taylor).await;
    let (code, browser) = authorize(&app, &browser, &failing.0, "openid", None).await;
    exchange(&app, &failing.0, &failing.1, &code).await.assert_ok();
    let (code, browser) = authorize(&app, &browser, &working.0, "openid", None).await;
    exchange(&app, &working.0, &working.1, &code).await.assert_ok();

    app.post("/test/logout").with_cookies_from(&browser).await.assert_ok();

    assert!(!down.received().is_empty());
    assert_eq!(up.received().len(), 1, "the other client still hears");
}

#[tokio::test]
async fn a_rejected_delivery_fails_the_job_so_the_queue_retries_it() {
    let app = backchannel_app();
    let down = Receiver::start(503).await;
    let up = Receiver::start(200).await;

    let failed = app
        .scope(async || {
            SendLogoutToken {
                uri: down.uri.clone(),
                logout_token: "token".to_owned(),
                client_id: "client".to_owned(),
            }
            .dispatch_sync()
            .await
        })
        .await;
    let delivered = app
        .scope(async || {
            SendLogoutToken {
                uri: up.uri.clone(),
                logout_token: "token".to_owned(),
                client_id: "client".to_owned(),
            }
            .dispatch_sync()
            .await
        })
        .await;

    let error = failed.expect_err("a 503 fails the attempt");
    assert!(error.to_string().contains("503"), "{error}");
    delivered.unwrap();
    assert_eq!(up.received()[0].logout_token.as_deref(), Some("token"));
}

#[tokio::test]
async fn logout_tokens_go_on_the_configured_queue() {
    let app = app_with_env(&[
        ("OIDC_BACKCHANNEL_LOGOUT", "true"),
        ("OIDC_BACKCHANNEL_LOGOUT_QUEUE", "logouts"),
        ("OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL", "300"),
        ("OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT", "false"),
    ]);
    let taylor = taylor(&app).await;
    let client = rp(&app, "Relying Party", None).await;
    register_logout(&app, &client.0, Some("https://rp.example.com/backchannel")).await;
    let (_, browser) = connect(&app, &taylor, &client, "openid", None).await;
    let queue = app.scope(async || queue::fake()).await;

    app.post("/test/logout").with_cookies_from(&browser).await.assert_ok();

    let pushed = queue.pushed::<SendLogoutToken>();
    assert_eq!(pushed.len(), 1);
    assert_eq!(pushed[0].queue(), "logouts");
    let job = pushed[0].job();
    assert_eq!(job.uri, "https://rp.example.com/backchannel");
    assert_eq!(job.client_id, client.0);
    let claims = verified_claims(&app, &job.logout_token).await;
    assert!(claims.get("sub").is_none(), "the subject can be left out");
    assert!(claims["sid"].is_string());
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 300);
}

#[tokio::test]
async fn http_and_private_logout_uris_are_refused_outside_local_development() {
    let app = app_with_env(&[("OIDC_BACKCHANNEL_LOGOUT", "true")]);
    let taylor = taylor(&app).await;
    let receiver = Receiver::start(200).await;
    let plain = rp(&app, "Plain", Some(&receiver)).await;
    let (_, browser) = connect(&app, &taylor, &plain, "openid", None).await;
    let queue = app.scope(async || queue::fake()).await;

    app.post("/test/logout").with_cookies_from(&browser).await.assert_ok();

    queue.assert_nothing_pushed();

    // An https URI on a private address is refused when the job runs, without retrying.
    let delivered = app
        .scope(async || {
            SendLogoutToken {
                uri: "https://127.0.0.1:9/backchannel".to_owned(),
                logout_token: "token".to_owned(),
                client_id: plain.0.clone(),
            }
            .dispatch_sync()
            .await
        })
        .await;
    delivered.unwrap();
    assert!(receiver.received().is_empty());
}

#[tokio::test]
async fn without_back_channel_logout_there_is_no_sid_and_nothing_is_sent() {
    let app = app_with_env(&[("OIDC_END_SESSION", "true")]);
    let taylor = taylor(&app).await;
    let receiver = Receiver::start(200).await;
    let client = rp(&app, "Relying Party", Some(&receiver)).await;
    let (tokens, browser) = connect(&app, &taylor, &client, "openid", None).await;

    app.post("/test/logout").with_cookies_from(&browser).await.assert_ok();

    let claims = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(claims.get("sid").is_none());
    assert!(receiver.received().is_empty());
}

#[tokio::test]
async fn stale_session_records_are_pruned() {
    let app = backchannel_app();
    let taylor = taylor(&app).await;
    let client = rp(&app, "Relying Party", None).await;
    let (tokens, _) = connect(&app, &taylor, &client, "openid", None).await;
    let sid = verified_claims(&app, tokens["id_token"].as_str().unwrap()).await["sid"]
        .as_str()
        .unwrap()
        .to_owned();

    app.command_args(["oidc:prune-session-clients"])
        .await
        .assert_successful();
    assert_eq!(
        sessions_clients(&app, &sid).await,
        std::slice::from_ref(&client.0),
        "a live session keeps its record"
    );

    app.travel(5.hours());
    app.command_args(["oidc:prune-session-clients"])
        .await
        .assert_successful();
    assert!(sessions_clients(&app, &sid).await.is_empty());
}
