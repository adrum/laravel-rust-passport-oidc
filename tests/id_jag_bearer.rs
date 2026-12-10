//! Accepting ID-JAGs from trusted IdPs in the JWT bearer grant.

mod support;

use std::sync::{Arc, Mutex};

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use passport::Keys;
use passport_oidc::{
    GRANT_PROFILE_ID_JAG, GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE, ID_JAG_TYPE, IdJagDecision, IdJagPolicy,
    JwtBearerIdJagConfig, OidcConfig, SubjectResolver, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN, TrustedIssuer,
};
use serde_json::Map;
use support::*;

const APP_URL: &str = "http://localhost";
const MCP: &str = "http://localhost/mcp";
const IDP: &str = "https://idp.example.com";

/// An enterprise IdP, signing ID-JAGs with a key of its own, which a local server publishes.
struct Idp {
    keys: Keys,
    jwks_uri: String,
}

impl Idp {
    async fn start() -> Self {
        let keys = Keys::generate();
        let jwks_uri = serve_json(keys.jwks()).await;
        Self { keys, jwks_uri }
    }

    /// An ID-JAG for `client_id` about Taylor, for the application's MCP server, scoped
    /// `mcp:use`, as `change` leaves it.
    async fn sign(&self, app: &Application, client_id: &str, change: impl FnOnce(&mut Value)) -> String {
        let now = app.scope(async || laravel::now().timestamp().as_second()).await;
        let mut claims = json!({
            "iss": IDP,
            "sub": "usr_01TAYLOR",
            "aud": APP_URL,
            "client_id": client_id,
            "jti": laravel::str::random(24),
            "iat": now,
            "exp": now + 300,
            "resource": MCP,
            "scope": "mcp:use",
            "email": "taylor@example.com",
            "email_verified": true,
        });
        change(&mut claims);
        let mut header = Map::new();
        header.insert("typ".to_owned(), json!(ID_JAG_TYPE));
        self.keys.sign_with_header(&header, &claims).unwrap()
    }
}

/// Serve `body` from a local server, returning its URL.
async fn serve_json(body: Value) -> String {
    let router = laravel::axum::Router::new().fallback(move || {
        let body = body.clone();
        async move { laravel::axum::Json(body) }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { laravel::axum::serve(listener, router).await.unwrap() });
    format!("http://{address}/jwks")
}

/// Finds the user by a verified email, as an application's resolver might.
fn by_email() -> SubjectResolver {
    SubjectResolver::new(|subject| async move {
        let Some(email) = subject.email_fallback().map(str::to_owned) else {
            return Ok(None);
        };
        Ok(User::query()
            .filter(User::email.eq(email))
            .first()
            .await?
            .map(|user| user.id))
    })
}

/// An application that accepts the IdP's ID-JAGs for its MCP servers.
fn bearer_app(jwks_uri: &str, issuer: &str, change: impl FnOnce(&mut JwtBearerIdJagConfig) + 'static) -> Application {
    let (jwks_uri, issuer) = (jwks_uri.to_owned(), issuer.to_owned());
    app_with(move |config| {
        let id_jag = &mut config.section_mut::<OidcConfig>().jwt_bearer.id_jag;
        id_jag.enabled = true;
        id_jag.resources = vec![MCP.to_owned(), format!("{MCP}/other")];
        id_jag.allow_private_hosts = true;
        id_jag.subject_resolver = Some(by_email());
        id_jag.trusted_issuers = vec![TrustedIssuer {
            jwks_uri: Some(jwks_uri),
            allow_email_fallback: true,
            ..TrustedIssuer::new("idp", issuer)
        }];
        change(id_jag);
    })
}

/// Post a JWT bearer token request as the client.
async fn present(
    app: &Application,
    client: &(String, String),
    assertion: &str,
    extra: &[(&str, &str)],
) -> TestResponse {
    let mut form = json!({
        "grant_type": GRANT_TYPE_JWT_BEARER,
        "assertion": assertion,
        "client_id": client.0,
    });
    if !client.1.is_empty() {
        form["client_secret"] = json!(client.1);
    }
    for (name, value) in extra {
        form[*name] = json!(value);
    }
    app.post("/oauth/token").form(form).await
}

async fn bearer_client(app: &Application) -> (String, String) {
    grant_client(app, "Hub", false, &[GRANT_TYPE_JWT_BEARER, "refresh_token"]).await
}

fn error(response: &TestResponse) -> String {
    response.json()["error"].as_str().unwrap_or_default().to_owned()
}

#[tokio::test]
async fn an_id_jag_gets_an_access_token_for_its_resource_only() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |_| {});
    let taylor = taylor(&app).await;
    let hub = bearer_client(&app).await;

    let response = present(&app, &hub, &idp.sign(&app, &hub.0, |_| {}).await, &[]).await;

    response.assert_ok().assert_header("cache-control", "no-store");
    let answer = response.json();
    assert_eq!(answer["token_type"], "Bearer");
    assert_eq!(answer["scope"], "mcp:use");
    assert!(answer.get("refresh_token").is_none());
    assert!(answer.get("id_token").is_none(), "no openid, no ID token");
    let token = answer["access_token"].as_str().unwrap();
    let me = app.get("/mcp").token(token).await;
    me.assert_ok();
    assert_eq!(me.json()["email"], "taylor@example.com");
    app.get("/mcp/other")
        .token(token)
        .header("accept", "application/json")
        .await
        .assert_status(401);
    let resource = app
        .scope(async || {
            passport::models::AccessToken::query()
                .filter(passport::models::AccessToken::user_id.eq(taylor.id))
                .first()
                .await
        })
        .await
        .unwrap()
        .expect("the token is stored")
        .resource;
    assert_eq!(resource.as_deref(), Some(MCP));
}

#[tokio::test]
async fn an_id_jag_for_openid_gets_an_id_token_too() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |_| {});
    let taylor = taylor(&app).await;
    let hub = bearer_client(&app).await;
    let assertion = idp
        .sign(&app, &hub.0, |claims| claims["scope"] = json!("openid mcp:use"))
        .await;

    let answer = present(&app, &hub, &assertion, &[]).await.json();

    let claims = verified_claims(&app, answer["id_token"].as_str().expect("an ID token")).await;
    assert_eq!(claims["sub"], taylor.id.to_string());
    assert_eq!(claims["aud"], hub.0);
}

#[tokio::test]
async fn the_jwt_bearer_grant_refuses_bad_requests() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |_| {});
    taylor(&app).await;
    let hub = bearer_client(&app).await;

    let response = present(&app, &hub, "not-a-jwt", &[]).await;
    response.assert_status(400);
    assert_eq!(error(&response), "invalid_grant");
    assert_eq!(response.json()["error_description"], "The assertion is invalid.");

    let good = idp.sign(&app, &hub.0, |_| {}).await;
    let response = present(&app, &(hub.0.clone(), "wrong".to_owned()), &good, &[]).await;
    response.assert_status(401);
    assert_eq!(error(&response), "invalid_client");

    let admin = idp
        .sign(&app, &hub.0, |claims| claims["scope"] = json!("mcp:use admin"))
        .await;
    let response = present(&app, &hub, &admin, &[("scope", "admin")]).await;
    assert_eq!(
        error(&response),
        "invalid_scope",
        "admin isn't a scope this server grants"
    );

    let response = present(&app, &hub, &good, &[("resource", "http://localhost/mcp/other")]).await;
    assert_eq!(error(&response), "invalid_target");

    let elsewhere = idp
        .sign(&app, &hub.0, |claims| {
            claims["aud"] = json!("https://elsewhere.example.com")
        })
        .await;
    assert_eq!(error(&present(&app, &hub, &elsewhere, &[]).await), "invalid_grant");

    present(&app, &hub, &good, &[]).await.assert_ok();
    let replay = present(&app, &hub, &good, &[]).await;
    replay.assert_status(400);
    assert_eq!(error(&replay), "invalid_grant");
}

#[tokio::test]
async fn the_jwt_bearer_grant_checks_the_client() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |_| {});
    taylor(&app).await;

    let without_grant = grant_client(&app, "No bearer", false, &["authorization_code"]).await;
    let response = present(
        &app,
        &without_grant,
        &idp.sign(&app, &without_grant.0, |_| {}).await,
        &[],
    )
    .await;
    assert_eq!(error(&response), "unauthorized_client");

    let public = grant_client(&app, "Public", true, &[GRANT_TYPE_JWT_BEARER]).await;
    let response = present(&app, &public, &idp.sign(&app, &public.0, |_| {}).await, &[]).await;
    assert_eq!(error(&response), "unauthorized_client");

    // An ID-JAG names the client it was issued to.
    let (hub, other) = (bearer_client(&app).await, bearer_client(&app).await);
    let response = present(&app, &hub, &idp.sign(&app, &other.0, |_| {}).await, &[]).await;
    assert_eq!(error(&response), "invalid_grant");
}

#[tokio::test]
async fn an_unknown_or_blocked_user_is_access_denied() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |_| {});
    let taylor = taylor(&app).await;
    let hub = bearer_client(&app).await;

    let someone = idp
        .sign(&app, &hub.0, |claims| claims["email"] = json!("someone@example.com"))
        .await;
    assert_eq!(error(&present(&app, &hub, &someone, &[]).await), "access_denied");

    let unverified = idp
        .sign(&app, &hub.0, |claims| claims["email_verified"] = json!("true"))
        .await;
    assert_eq!(error(&present(&app, &hub, &unverified, &[]).await), "access_denied");

    let id = taylor.id;
    app.scope(async || laravel::model::update!(User::query().filter(User::id.eq(id)) { email: BLOCKED }).await)
        .await
        .unwrap();
    let blocked = idp.sign(&app, &hub.0, |claims| claims["email"] = json!(BLOCKED)).await;
    assert_eq!(error(&present(&app, &hub, &blocked, &[]).await), "access_denied");
}

#[tokio::test]
async fn a_refresh_token_is_issued_only_when_allowed_and_stays_bound() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |config| config.issue_refresh_token = true);
    taylor(&app).await;
    let hub = bearer_client(&app).await;

    let answer = present(&app, &hub, &idp.sign(&app, &hub.0, |_| {}).await, &[])
        .await
        .json();
    let refresh_token = answer["refresh_token"].as_str().expect("a refresh token");

    let refreshed = app
        .post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": hub.0,
            "client_secret": hub.1,
        }))
        .await;
    refreshed.assert_ok();
    let token = refreshed.json()["access_token"].as_str().unwrap().to_owned();
    app.get("/mcp").token(&token).await.assert_ok();
    app.get("/mcp/other")
        .token(&token)
        .header("accept", "application/json")
        .await
        .assert_status(401);
}

#[tokio::test]
async fn the_metadata_advertises_the_jwt_bearer_grant() {
    let idp = Idp::start().await;
    let app = bearer_app(&idp.jwks_uri, IDP, |_| {});

    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/mcp",
        "/.well-known/openid-configuration",
    ] {
        let response = app.get(path).await;
        response.assert_ok();
        let metadata = response.json();
        let grants = metadata["grant_types_supported"].as_array().unwrap();
        assert!(grants.contains(&json!(GRANT_TYPE_JWT_BEARER)), "{path}");
        assert!(grants.contains(&json!("authorization_code")), "{path}");
        assert_eq!(
            metadata["authorization_grant_profiles_supported"],
            json!([GRANT_PROFILE_ID_JAG]),
            "{path}"
        );
        assert_eq!(metadata["issuer"], APP_URL, "{path}");
    }
}

#[tokio::test]
async fn nothing_changes_while_id_jags_arent_accepted() {
    let idp = Idp::start().await;
    let app = app();
    taylor(&app).await;
    let hub = bearer_client(&app).await;

    let response = present(&app, &hub, &idp.sign(&app, &hub.0, |_| {}).await, &[]).await;

    response.assert_status(400);
    assert_eq!(error(&response), "unsupported_grant_type");
    let metadata = app.get("/.well-known/oauth-authorization-server").await.json();
    assert!(metadata.get("authorization_grant_profiles_supported").is_none());
}

#[tokio::test]
async fn accepting_id_jags_without_a_subject_resolver_fails_to_boot() {
    let app = app_with(|config| {
        let id_jag = &mut config.section_mut::<OidcConfig>().jwt_bearer.id_jag;
        id_jag.enabled = true;
        id_jag.resources = vec![MCP.to_owned()];
        id_jag.trusted_issuers = vec![TrustedIssuer::new("idp", IDP)];
    });

    let error = app.boot().await.unwrap_err();

    assert!(error.to_string().contains("subject resolver"), "{error}");
}

/// This package plays both roles: one application issues an ID-JAG for its user, and another,
/// which trusts it, accepts the ID-JAG for an access token for its own user.
#[tokio::test]
async fn an_id_jag_from_one_provider_is_accepted_by_another() {
    const ISSUING: &str = "https://id.example.com";
    let target = Arc::new(Mutex::new(String::new()));
    let policy = {
        let target = Arc::clone(&target);
        IdJagPolicy::new(move |request| {
            let target = target.lock().unwrap().clone();
            async move {
                let email = request.user::<User>().unwrap().email.clone();
                Ok(IdJagDecision::allow(
                    target,
                    request.scopes.clone(),
                    None,
                    passport_oidc::Claims::new()
                        .with("email", email)
                        .with("email_verified", true),
                ))
            }
        })
    };
    let issuing = app_with(move |config| {
        config.section_mut::<passport::PassportConfig>().issuer = Some(ISSUING.to_owned());
        let settings = config.section_mut::<OidcConfig>();
        settings.token_exchange.id_jag.enabled = true;
        settings.token_exchange.id_jag.policy = Some(policy);
    });
    let user = taylor(&issuing).await;
    let issuing_keys = issuing.scope(async || laravel::resolve::<Keys>().await).await.unwrap();
    let jwks_uri = serve_json(passport_oidc::jwt::jwks(&issuing_keys)).await;

    let accepting = bearer_app(&jwks_uri, ISSUING, |_| {});
    let local = taylor(&accepting).await;
    let hub = bearer_client(&accepting).await;
    target.lock().unwrap().clone_from(&hub.0);

    let gateway = grant_client(
        &issuing,
        "Gateway",
        false,
        &["authorization_code", GRANT_TYPE_TOKEN_EXCHANGE],
    )
    .await;
    let (tokens, _) = connect(&issuing, &user, &gateway, "openid", None).await;
    let exchanged = issuing
        .post("/oauth/token")
        .header("authorization", basic(&gateway))
        .form(json!({
            "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
            "requested_token_type": TOKEN_TYPE_ID_JAG,
            "subject_token": tokens["id_token"],
            "subject_token_type": TOKEN_TYPE_ID_TOKEN,
            "audience": APP_URL,
            "resource": MCP,
            "scope": "mcp:use",
        }))
        .await;
    exchanged.assert_ok();

    let issued = present(
        &accepting,
        &hub,
        exchanged.json()["access_token"].as_str().unwrap(),
        &[],
    )
    .await;
    issued.assert_ok();
    let me = accepting
        .get("/mcp")
        .token(issued.json()["access_token"].as_str().unwrap())
        .await;
    me.assert_ok();
    assert_eq!(me.json()["id"], local.id);
}
