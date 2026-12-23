//! Issuing ID-JAGs through the token exchange grant.

mod support;

use std::sync::{Arc, Mutex};

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::SignedDuration;
use passport_oidc::{
    Claims, GRANT_TYPE_TOKEN_EXCHANGE, ID_JAG_TYPE, IdJagDecision, IdJagIssued, IdJagPolicy, OidcConfig,
    TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN,
};
use support::*;

const AUDIENCE: &str = "https://as.example.com";
const RESOURCE: &str = "https://as.example.com/mcp";

/// Allows every exchange for the client `hub-at-target`, with the scopes asked for, for two
/// minutes, adding the user's email.
fn policy() -> IdJagPolicy {
    IdJagPolicy::new(|request| async move {
        let email = request.user::<User>().expect("the user is a User").email.clone();
        Ok(IdJagDecision::allow(
            "hub-at-target",
            request.scopes.clone(),
            Some(SignedDuration::from_mins(2)),
            Claims::new().with("email", email).with("email_verified", true),
        ))
    })
}

fn issuing_app(policy: IdJagPolicy) -> Application {
    issuing_app_with(policy, |_| {})
}

fn issuing_app_with(policy: IdJagPolicy, change: impl FnOnce(&mut OidcConfig) + 'static) -> Application {
    app_with(move |config| {
        let settings = config.section_mut::<OidcConfig>();
        settings.token_exchange.id_jag.enabled = true;
        settings.token_exchange.id_jag.policy = Some(policy);
        change(settings);
    })
}

/// A client that may exchange ID tokens, confidential unless `public`.
async fn hub(app: &Application, public: bool) -> (String, String) {
    grant_client(
        app,
        "Hub",
        public,
        &["authorization_code", "refresh_token", GRANT_TYPE_TOKEN_EXCHANGE],
    )
    .await
}

/// An ID token for `user` from the client, through the code flow, and the token response.
async fn id_token(app: &Application, user: &User, client: &(String, String)) -> (String, Value) {
    let (tokens, _) = connect(app, user, client, "openid", None).await;
    (tokens["id_token"].as_str().expect("an ID token").to_owned(), tokens)
}

/// A token exchange request, with `changes` set or, for `None`, removed.
fn exchange_form(subject_token: &str, changes: &[(&str, Option<&str>)]) -> Value {
    let mut form = json!({
        "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
        "requested_token_type": TOKEN_TYPE_ID_JAG,
        "subject_token": subject_token,
        "subject_token_type": TOKEN_TYPE_ID_TOKEN,
        "audience": AUDIENCE,
        "resource": RESOURCE,
        "scope": "mcp:read mcp:write",
    });
    for (name, value) in changes {
        match value {
            Some(value) => form[*name] = json!(value),
            None => {
                form.as_object_mut().unwrap().remove(*name);
            }
        }
    }
    form
}

/// Post a token exchange request as the client, with its secret in HTTP Basic unless it's public.
async fn exchange_id_token(app: &Application, client: &(String, String), mut form: Value) -> TestResponse {
    if client.1.is_empty() {
        form["client_id"] = json!(client.0);
        return app.post("/oauth/token").form(form).await;
    }
    app.post("/oauth/token")
        .header("authorization", basic(client))
        .form(form)
        .await
}

/// An ID-JAG's claims, after checking its signature and header.
async fn id_jag_claims(app: &Application, token: &str) -> Value {
    let header = header(token);
    assert_eq!(header["typ"], ID_JAG_TYPE);
    assert_eq!(header["alg"], "RS256");
    let keys = app
        .scope(async || laravel::resolve::<passport::Keys>().await)
        .await
        .unwrap();
    assert_eq!(header["kid"], passport_oidc::jwt::kid(&keys), "signed as ID tokens are");
    verified_claims(app, token).await
}

#[tokio::test]
async fn an_id_token_is_exchanged_for_an_id_jag() {
    let app = issuing_app(policy());
    let events = app.scope(async || laravel::event::fake().only::<IdJagIssued>()).await;
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;

    let response = exchange_id_token(&app, &hub, exchange_form(&token, &[])).await;

    response.assert_ok().assert_header("cache-control", "no-store");
    let answer = response.json();
    assert_eq!(answer["issued_token_type"], TOKEN_TYPE_ID_JAG);
    assert_eq!(answer["token_type"], "N_A");
    assert_eq!(answer["expires_in"], 120);
    assert!(answer.get("scope").is_none(), "the scope granted as asked isn't echoed");

    let claims = id_jag_claims(&app, answer["access_token"].as_str().unwrap()).await;
    assert_eq!(claims["iss"], "http://localhost");
    assert_eq!(claims["sub"], taylor.id.to_string());
    assert_eq!(claims["aud"], AUDIENCE);
    assert_eq!(claims["client_id"], "hub-at-target");
    assert_eq!(claims["resource"], RESOURCE);
    assert_eq!(claims["scope"], "mcp:read mcp:write");
    assert_eq!(claims["email"], "taylor@example.com");
    assert_eq!(claims["email_verified"], true);
    assert!(claims["auth_time"].is_i64(), "carried from the ID token");
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 120);
    let jti = claims["jti"].as_str().unwrap();
    assert_eq!(jti.len(), 40);

    let issued = events.dispatched::<IdJagIssued>();
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].jti, jti);
    assert_eq!(issued[0].user_id, taylor.id);
    assert_eq!(issued[0].client_id, hub.0);
    assert_eq!(issued[0].target_client_id, "hub-at-target");
    assert_eq!(issued[0].scopes, ["mcp:read", "mcp:write"]);
}

#[tokio::test]
async fn an_id_jag_carries_how_the_user_signed_in() {
    let app = issuing_app(policy());
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let browser = sign_in_with(&app, &taylor, None, Some("urn:example:mfa"), &["pwd", "otp"]).await;
    let (code, _) = authorize(&app, &browser, &hub.0, "openid", None).await;
    let tokens = exchange(&app, &hub.0, &hub.1, &code).await.json();

    let answer = exchange_id_token(&app, &hub, exchange_form(tokens["id_token"].as_str().unwrap(), &[]))
        .await
        .json();

    let claims = id_jag_claims(&app, answer["access_token"].as_str().unwrap()).await;
    assert!(claims["auth_time"].is_i64());
    assert_eq!(claims["amr"], json!(["pwd", "otp"]));
    assert_eq!(claims["acr"], "urn:example:mfa");
}

#[tokio::test]
async fn discovery_names_the_token_exchange() {
    let app = issuing_app(policy());

    let metadata = app.get("/.well-known/openid-configuration").await.json();

    let grants = metadata["grant_types_supported"].as_array().unwrap();
    assert!(grants.contains(&json!(GRANT_TYPE_TOKEN_EXCHANGE)));
    assert!(grants.contains(&json!("authorization_code")));
    assert_eq!(
        metadata["identity_chaining_requested_token_types_supported"],
        json!([TOKEN_TYPE_ID_JAG])
    );

    let rfc8414 = app.get("/.well-known/oauth-authorization-server").await;
    rfc8414.assert_ok();
    let rfc8414 = rfc8414.json();
    assert!(
        rfc8414["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!(GRANT_TYPE_TOKEN_EXCHANGE))
    );
    assert!(
        rfc8414
            .get("identity_chaining_requested_token_types_supported")
            .is_some()
    );

    let off = app_with(|_| {}).get("/.well-known/openid-configuration").await.json();
    assert!(
        !off["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!(GRANT_TYPE_TOKEN_EXCHANGE))
    );
    assert!(off.get("identity_chaining_requested_token_types_supported").is_none());
}

#[tokio::test]
async fn the_token_exchange_is_off_unless_enabled() {
    let app = app();
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;

    let response = exchange_id_token(&app, &hub, exchange_form(&token, &[])).await;

    response.assert_status(400);
    assert_eq!(response.json()["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn the_token_exchange_refuses_bad_requests() {
    let app = issuing_app(policy());
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let other = grant_client(&app, "Other", false, &["authorization_code", GRANT_TYPE_TOKEN_EXCHANGE]).await;
    let (good, tokens) = id_token(&app, &taylor, &hub).await;
    let (others, _) = id_token(&app, &taylor, &other).await;
    let access = tokens["access_token"].as_str().unwrap();
    let tampered = format!("{}AAAA", &good[..good.len() - 4]);

    for (name, form, error) in [
        (
            "another requested token type",
            exchange_form(
                &good,
                &[(
                    "requested_token_type",
                    Some("urn:ietf:params:oauth:token-type:access_token"),
                )],
            ),
            "invalid_request",
        ),
        (
            "no subject token type",
            exchange_form(&good, &[("subject_token_type", None)]),
            "invalid_request",
        ),
        ("no subject token", exchange_form("", &[]), "invalid_request"),
        (
            "no audience",
            exchange_form(&good, &[("audience", None)]),
            "invalid_request",
        ),
        (
            "an ID token for another client",
            exchange_form(&others, &[]),
            "invalid_grant",
        ),
        ("an access token", exchange_form(access, &[]), "invalid_grant"),
        ("a tampered ID token", exchange_form(&tampered, &[]), "invalid_grant"),
    ] {
        let response = exchange_id_token(&app, &hub, form).await;
        assert_eq!(response.status(), 400, "{name}");
        assert_eq!(response.json()["error"], error, "{name}");
    }
}

#[tokio::test]
async fn the_token_exchange_checks_the_client() {
    let app = issuing_app(policy());
    let taylor = taylor(&app).await;

    let without_grant = grant_client(&app, "No exchange", false, &["authorization_code"]).await;
    let (token, _) = id_token(&app, &taylor, &without_grant).await;
    let response = exchange_id_token(&app, &without_grant, exchange_form(&token, &[])).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "unauthorized_client");

    let public = hub(&app, true).await;
    let (token, _) = id_token(&app, &taylor, &public).await;
    let response = exchange_id_token(&app, &public, exchange_form(&token, &[])).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "unauthorized_client");

    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;
    let wrong = (hub.0.clone(), "wrong".to_owned());
    let response = exchange_id_token(&app, &wrong, exchange_form(&token, &[])).await;
    response
        .assert_status(401)
        .assert_header("www-authenticate", "Basic realm=\"oauth\"");
    assert_eq!(response.json()["error"], "invalid_client");
}

#[tokio::test]
async fn wrong_client_secrets_are_limited_across_an_ipv6_network() {
    let app = issuing_app(policy());
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;
    let wrong = (hub.0.clone(), "wrong".to_owned());
    let exchange = |client: &(String, String), ip: &str| {
        app.post("/oauth/token")
            .with_ip(ip.parse::<std::net::IpAddr>().unwrap())
            .header("authorization", basic(client))
            .form(exchange_form(&token, &[]))
    };

    // Each attempt comes from a different address in one /64, as a client rotating addresses would.
    for host in 1..=10 {
        exchange(&wrong, &format!("2001:db8:1:2::{host}"))
            .await
            .assert_status(401);
    }
    let response = exchange(&wrong, "2001:db8:1:2::99").await;
    response.assert_status(429);
    assert_eq!(response.json()["error"], "invalid_client");
    // Another network isn't held back.
    exchange(&hub, "2001:db8:1:3::1").await.assert_ok();
}

#[tokio::test]
async fn a_public_client_may_exchange_when_allowed() {
    let app = issuing_app_with(policy(), |settings| {
        settings.token_exchange.id_jag.require_confidential_client = false;
    });
    let taylor = taylor(&app).await;
    let public = hub(&app, true).await;
    let (token, _) = id_token(&app, &taylor, &public).await;

    exchange_id_token(&app, &public, exchange_form(&token, &[]))
        .await
        .assert_ok();
}

#[tokio::test]
async fn the_token_exchange_allows_leeway_on_expiry() {
    let app = issuing_app(policy());
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;

    app.travel(3630.seconds());
    exchange_id_token(&app, &hub, exchange_form(&token, &[]))
        .await
        .assert_ok();
    app.travel(1.minutes());
    let response = exchange_id_token(&app, &hub, exchange_form(&token, &[])).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn the_token_exchange_checks_the_user() {
    let app = issuing_app(policy());
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;

    // Blocked since the ID token was issued.
    let id = taylor.id;
    app.scope(async || laravel::model::update!(User::query().filter(User::id.eq(id)) { email: BLOCKED }).await)
        .await
        .unwrap();
    let response = exchange_id_token(&app, &hub, exchange_form(&token, &[])).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "invalid_grant");

    // Deleted since.
    app.scope(async || User::query().filter(User::id.eq(id)).delete().await)
        .await
        .unwrap();
    let response = exchange_id_token(&app, &hub, exchange_form(&token, &[])).await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn the_policy_decides() {
    let decision = Arc::new(Mutex::new(IdJagDecision::deny(
        "invalid_target",
        Some("Not that server."),
    )));
    let seen = Arc::new(Mutex::new(None));
    let policy = {
        let (decision, seen) = (Arc::clone(&decision), Arc::clone(&seen));
        IdJagPolicy::new(move |request| {
            let decision = decision.lock().unwrap().clone();
            let user = request.user::<User>().map(|user| user.email.clone());
            *seen.lock().unwrap() = Some((
                request.audience.clone(),
                request.resource.clone(),
                request.scopes.clone(),
                request.user_id,
                request.client.id.to_string(),
                user,
                request.subject_token["azp"].clone(),
            ));
            async move { Ok(decision) }
        })
    };
    let app = issuing_app(policy);
    let taylor = taylor(&app).await;
    let hub = hub(&app, false).await;
    let (token, _) = id_token(&app, &taylor, &hub).await;
    let decide = |next: IdJagDecision| *decision.lock().unwrap() = next;
    let request = async || exchange_id_token(&app, &hub, exchange_form(&token, &[])).await;

    let response = request().await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "invalid_target");
    assert_eq!(response.json()["error_description"], "Not that server.");
    assert_eq!(
        seen.lock().unwrap().clone().unwrap(),
        (
            AUDIENCE.to_owned(),
            Some(RESOURCE.to_owned()),
            vec!["mcp:read".to_owned(), "mcp:write".to_owned()],
            taylor.id,
            hub.0.clone(),
            Some("taylor@example.com".to_owned()),
            json!(hub.0),
        )
    );

    for code in ["invalid_scope", "invalid_grant", "unauthorized_client"] {
        decide(IdJagDecision::deny(code, None));
        let response = request().await;
        response.assert_status(400);
        assert_eq!(response.json()["error"], code);
    }

    // A policy may narrow the scopes, which the answer then names.
    decide(IdJagDecision::allow("hub-at-target", ["mcp:read"], None, Claims::new()));
    let answer = request().await.json();
    assert_eq!(answer["scope"], "mcp:read");
    assert_eq!(answer["expires_in"], 300);

    // But not widen them.
    decide(IdJagDecision::allow(
        "hub-at-target",
        ["mcp:read", "admin"],
        Some(SignedDuration::from_mins(1)),
        Claims::new(),
    ));
    let response = request().await;
    response.assert_status(400);
    assert_eq!(response.json()["error"], "invalid_scope");

    // Nor last longer than the maximum.
    decide(IdJagDecision::allow(
        "hub-at-target",
        Vec::<String>::new(),
        Some(SignedDuration::from_hours(1)),
        Claims::new(),
    ));
    assert_eq!(request().await.json()["expires_in"], 300);

    // Nor replace the claims the exchange sets.
    decide(IdJagDecision::allow(
        "hub-at-target",
        Vec::<String>::new(),
        None,
        Claims::new().with("sub", "someone-else"),
    ));
    request().await.assert_status(500);

    // Nor refuse with an error of its own making.
    decide(IdJagDecision::deny("access_denied", None));
    request().await.assert_status(500);
}

#[tokio::test]
async fn issuing_id_jags_without_a_policy_fails_to_boot() {
    let app = app_with_env(&[("OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED", "true")]);

    let error = app.boot().await.unwrap_err();

    assert!(error.to_string().contains("policy"), "{error}");
}
