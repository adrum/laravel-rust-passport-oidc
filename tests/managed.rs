//! MCP enterprise-managed sign-in, walked the way an MCP gateway does it, with this package as
//! both the IdP and the app.

mod support;

use std::sync::{Arc, Mutex, OnceLock};

use laravel::testing::prelude::*;
use passport_oidc::{
    Claims, GRANT_TYPE_JWT_BEARER, GRANT_TYPE_TOKEN_EXCHANGE, IdJagDecision, IdJagPolicy, IdJagSubject, OidcConfig,
    SubjectResolver, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN, TrustedIssuer,
};
use support::*;

const APP_URL: &str = "http://localhost";
const MCP: &str = "http://localhost/mcp";

/// Serve `app` over HTTP on a local port, returning its URL, so another application fetches its
/// metadata and keys as it would in production. The application is set once it's made, since
/// its URL must be known first.
async fn serve(app: Arc<OnceLock<Application>>) -> String {
    use laravel::axum::extract::State;
    use laravel::axum::http::{StatusCode, Uri, header};
    use laravel::axum::response::IntoResponse;

    async fn proxy(State(app): State<Arc<OnceLock<Application>>>, uri: Uri) -> laravel::axum::response::Response {
        let app = app.get().expect("the IdP is made");
        let path = uri.path_and_query().map_or("/", |path| path.as_str()).to_owned();
        let response = app.get(path).await;
        let content_type = response.header("content-type").unwrap_or("application/json").to_owned();
        IntoResponse::into_response((
            StatusCode::from_u16(response.status().as_u16()).unwrap(),
            [(header::CONTENT_TYPE, content_type)],
            response.text(),
        ))
    }

    let router = laravel::axum::Router::new().fallback(proxy).with_state(app);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { laravel::axum::serve(listener, router).await.unwrap() });
    format!("http://{address}")
}

/// The gateway's request at the IdP to exchange an ID token for an ID-JAG for the app, with
/// `client_secret_post`.
fn exchange_form(gateway: &(String, String), id_token: &str, audience: &str) -> Value {
    json!({
        "grant_type": GRANT_TYPE_TOKEN_EXCHANGE,
        "requested_token_type": TOKEN_TYPE_ID_JAG,
        "subject_token": id_token,
        "subject_token_type": TOKEN_TYPE_ID_TOKEN,
        "audience": audience,
        "resource": MCP,
        "scope": "mcp:read mcp:write",
        "client_id": gateway.0,
        "client_secret": gateway.1,
    })
}

/// The gateway's request at the app: `client_secret_post`, the resource, and no scope.
fn present_form(app_client: &(String, String), assertion: &str) -> Value {
    json!({
        "grant_type": GRANT_TYPE_JWT_BEARER,
        "assertion": assertion,
        "resource": MCP,
        "client_id": app_client.0,
        "client_secret": app_client.1,
    })
}

#[tokio::test]
async fn managed_sign_in_as_the_gateway_does_it() {
    // The IdP is served over HTTP, so the app finds its keys through its metadata.
    let idp_slot = Arc::new(OnceLock::new());
    let idp_url = serve(Arc::clone(&idp_slot)).await;

    // The app, which trusts the IdP and finds users by the claims it vouches for.
    let subjects: Arc<Mutex<Vec<IdJagSubject>>> = Arc::default();
    let resolver = {
        let subjects = Arc::clone(&subjects);
        SubjectResolver::new(move |subject| {
            subjects.lock().unwrap().push(subject.clone());
            async move {
                let Some(email) = subject.email_fallback().map(str::to_owned) else {
                    return Ok(None);
                };
                Ok(User::query()
                    .filter(User::email.eq(email))
                    .first()
                    .await?
                    .map(|user| user.id))
            }
        })
    };
    let trusted = idp_url.clone();
    let app = app_with(move |config| {
        let id_jag = &mut config.section_mut::<OidcConfig>().jwt_bearer.id_jag;
        id_jag.enabled = true;
        id_jag.resources = vec![MCP.to_owned(), format!("{MCP}/other")];
        id_jag.allow_private_hosts = true;
        id_jag.subject_resolver = Some(resolver);
        id_jag.trusted_issuers = vec![TrustedIssuer {
            subject_claim: "public_id".to_owned(),
            allow_email_fallback: true,
            ..TrustedIssuer::new("idp", trusted)
        }];
    });
    let local = taylor(&app).await;
    let app_client = grant_client(&app, "Gateway", false, &[GRANT_TYPE_JWT_BEARER]).await;

    // The gateway reads the app's authorization server metadata: its issuer is the ID-JAG's
    // audience.
    let metadata = app.get("/.well-known/oauth-authorization-server/mcp").await;
    metadata.assert_ok();
    let metadata = metadata.json();
    let audience = metadata["issuer"].as_str().unwrap().to_owned();
    assert_eq!(audience, APP_URL);
    assert!(
        metadata["grant_types_supported"]
            .as_array()
            .unwrap()
            .contains(&json!(GRANT_TYPE_JWT_BEARER))
    );

    // The IdP, whose policy maps the app's issuer to the gateway's client there, and adds the
    // claims the app finds users by.
    let target = app_client.0.clone();
    let policy = IdJagPolicy::new(move |request| {
        let target = target.clone();
        async move {
            if request.audience != APP_URL {
                return Ok(IdJagDecision::deny("invalid_target", None));
            }
            let user = request.user::<User>().expect("a user");
            Ok(IdJagDecision::allow(
                target,
                request.scopes.clone(),
                Some(laravel::time::SignedDuration::from_mins(5)),
                Claims::new()
                    .with("public_id", format!("usr_{}", user.id))
                    .with("email", &user.email)
                    .with("email_verified", true),
            ))
        }
    });
    let own_url = idp_url.clone();
    let idp = app_with(move |config| {
        config.app.url.clone_from(&own_url);
        config.section_mut::<passport::PassportConfig>().issuer = Some(own_url);
        let settings = config.section_mut::<OidcConfig>();
        settings.token_exchange.id_jag.enabled = true;
        settings.token_exchange.id_jag.policy = Some(policy);
    });
    let user = taylor(&idp).await;
    let gateway = grant_client(
        &idp,
        "Gateway",
        false,
        &["authorization_code", "refresh_token", GRANT_TYPE_TOKEN_EXCHANGE],
    )
    .await;
    let discovery = idp.get("/.well-known/openid-configuration").await.json();
    assert_eq!(
        discovery["identity_chaining_requested_token_types_supported"],
        json!([TOKEN_TYPE_ID_JAG])
    );
    let idp = idp_slot.get_or_init(|| idp);

    // The gateway signs the user in at the IdP, authenticating with client_secret_post, as it
    // does everywhere.
    let browser = sign_in_with(idp, &user, None, None, &["pwd", "mfa"]).await;
    let (code, _) = authorize(idp, &browser, &gateway.0, "openid email", None).await;
    let tokens = exchange(idp, &gateway.0, &gateway.1, &code).await;
    tokens.assert_ok();
    let tokens = tokens.json();

    // Later, the ID token has expired: the exchange fails with invalid_grant, so the gateway
    // refreshes it once and tries again.
    idp.travel(2.hours());
    app.travel(2.hours());
    let stale = idp
        .post("/oauth/token")
        .form(exchange_form(&gateway, tokens["id_token"].as_str().unwrap(), &audience))
        .await;
    stale.assert_status(400);
    assert_eq!(stale.json()["error"], "invalid_grant");
    let refreshed = refresh(idp, &gateway, tokens["refresh_token"].as_str().unwrap()).await;
    refreshed.assert_ok();
    let exchanged = idp
        .post("/oauth/token")
        .form(exchange_form(
            &gateway,
            refreshed.json()["id_token"].as_str().unwrap(),
            &audience,
        ))
        .await;
    exchanged.assert_ok();
    let assertion = exchanged.json()["access_token"].as_str().unwrap().to_owned();

    // At the app: client_secret_post, the same resource, and no scope.
    let answer = app
        .post("/oauth/token")
        .form(present_form(&app_client, &assertion))
        .await;
    answer.assert_ok();
    let answer = answer.json();
    assert_eq!(answer["scope"], "mcp:read mcp:write");
    assert!(answer["expires_in"].is_i64());
    assert!(answer.get("refresh_token").is_none());
    let token = answer["access_token"].as_str().unwrap();
    let me = app.get("/mcp").token(token).await;
    me.assert_ok();
    assert_eq!(me.json()["id"], local.id);
    app.get("/mcp/other")
        .token(token)
        .header("accept", "application/json")
        .await
        .assert_status(401);

    // The app saw who the IdP vouched for, and how they signed in, through the refresh.
    let seen = subjects.lock().unwrap().last().unwrap().clone();
    assert_eq!(seen.subject, Some(format!("usr_{}", user.id)));
    assert!(seen.email_fallback_allowed);
    assert_eq!(seen.issuer.issuer, idp_url);
    assert_eq!(seen.claims["amr"], json!(["pwd", "mfa"]));
    assert!(seen.claims["auth_time"].is_i64());

    // A member the app doesn't know is access_denied, which the gateway answers by sending them
    // through the app's own OAuth.
    let stranger = idp
        .scope(async || {
            laravel::model::create!(User {
                name: "Stranger",
                email: "stranger@example.com",
                email_verified_at: None::<laravel::time::Timestamp>,
                password: None::<laravel::hash::PasswordHash>,
            })
            .await
        })
        .await
        .unwrap();
    let browser = sign_in_with(idp, &stranger, None, None, &["pwd"]).await;
    let (code, _) = authorize(idp, &browser, &gateway.0, "openid", None).await;
    let theirs = exchange(idp, &gateway.0, &gateway.1, &code).await.json();
    let exchanged = idp
        .post("/oauth/token")
        .form(exchange_form(&gateway, theirs["id_token"].as_str().unwrap(), &audience))
        .await;
    exchanged.assert_ok();
    let denied = app
        .post("/oauth/token")
        .form(present_form(
            &app_client,
            exchanged.json()["access_token"].as_str().unwrap(),
        ))
        .await;
    denied.assert_status(400);
    assert_eq!(denied.json()["error"], "access_denied");
}
