//! A host application for the tests: a `User` model with claims, the OpenID Connect provider,
//! and helpers that walk through the flows as a client, a browser, and a relying party's
//! back-channel endpoint would.
#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::auth::{Auth, Authenticatable, RememberToken};
use laravel::config::database::ConnectionConfig;
use laravel::hash::PasswordHash;
use laravel::model::{create, model};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use passport::OAuthUser;
use passport_oidc::{Claims, OpenIdConnect, OpenIdUser};

pub use serde_json::{Value, json};

laravel::db::migrations!(fn migrations = "tests/fixtures/migrations");

/// The PKCE pair from RFC 7636, appendix B.
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
pub const REDIRECT_URI: &str = "https://rp.example.com/callback";
pub const POST_LOGOUT_URI: &str = "https://rp.example.com/signed-out";

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
}

impl OAuthUser for User {
    async fn find_oauth_user(id: i64) -> laravel::Result<Option<Self>> {
        Self::find(id).await
    }

    async fn find_for_passport(username: &str) -> laravel::Result<Option<Self>> {
        Self::query().filter(Self::email.eq(username)).first().await
    }

    /// A blocked user may connect nothing.
    fn may_connect(&self, _client: &passport::Client) -> bool {
        self.email != BLOCKED
    }
}

/// The email of a user who may connect no client.
pub const BLOCKED: &str = "blocked@example.com";

impl OpenIdUser for User {
    async fn claims(&self) -> laravel::Result<Claims> {
        Ok(Claims::new()
            .with("name", &self.name)
            .with("nickname", "Tay")
            .with("email", &self.email)
            .with("email_verified", self.email_verified_at.is_some())
            .with("phone_number", "+1 555 0100")
            .with("address", json!({ "formatted": "1 Main St, Little Rock, AR" }))
            .with("company_name", "Laravel")
            // Claims can't stand in for the ones the server sets.
            .with("sub", "someone-else")
            .with("iss", "https://evil.test"))
    }
}

struct HandleInertiaRequests;

impl laravel::inertia::Middleware for HandleInertiaRequests {
    async fn share(&self, _request: &laravel::http::Request) -> laravel::Result<laravel::inertia::Props> {
        Ok(laravel::inertia::props! {})
    }
}

async fn login() -> &'static str {
    "Log in"
}

/// Sign in through the session, as a login form does.
async fn log_in_as(
    auth: Auth<User>,
    laravel::routing::Params(id): laravel::routing::Params<i64>,
) -> laravel::Result<&'static str> {
    let user = User::find(id).await?.expect("the user exists");
    auth.login(&user).await?;
    Ok("Signed in")
}

/// Sign in and record when, as an application's login handler does.
async fn log_in_and_record(
    auth: Auth<User>,
    session: laravel::session::Session,
    laravel::routing::Params(id): laravel::routing::Params<i64>,
) -> laravel::Result<&'static str> {
    let user = User::find(id).await?.expect("the user exists");
    auth.login(&user).await?;
    passport_oidc::record_login(&session, user.id);
    Ok("Signed in")
}

/// Who an access token acts for, on a resource that takes Passport's tokens, such as an MCP
/// server.
async fn me(request: laravel::http::Request) -> laravel::Result<laravel::http::Json<Value>> {
    let token = passport::token(&request).await?.expect("the guard let a token through");
    let user = User::find(token.user_id.expect("a user"))
        .await?
        .expect("the user exists");
    Ok(laravel::http::Json(json!({ "id": user.id, "email": user.email })))
}

/// How a test login says the user signed in: the methods, separated by commas, and the `acr`.
#[laravel::input]
#[derive(Default)]
struct SignInWith {
    amr: Option<String>,
    acr: Option<String>,
}

/// Sign in and record how, as a login page with a second factor does.
async fn log_in_with(
    auth: Auth<User>,
    laravel::routing::Params(id): laravel::routing::Params<i64>,
    request: laravel::http::Request,
) -> laravel::Result<&'static str> {
    let form: SignInWith = request.parse().unwrap_or_default();
    let user = User::find(id).await?.expect("the user exists");
    auth.login(&user).await?;
    let amr = form.amr.unwrap_or_default();
    let amr: Vec<&str> = amr.split(',').filter(|method| !method.is_empty()).collect();
    passport_oidc::record_login_with(request.session()?, user.id, form.acr.as_deref(), &amr);
    Ok("Signed in")
}

/// What the login page sees of the `acr_values` that sent the user there.
async fn requested_acr(session: laravel::session::Session) -> laravel::http::Json<Vec<String>> {
    laravel::http::Json(passport_oidc::requested_acr(&session))
}

/// Drop this server's record of the sign-in, as a remember cookie's new session lacks it.
async fn forget_sign_in(session: laravel::session::Session) -> &'static str {
    session.forget("oidc.auth_time");
    "Forgotten"
}

/// Who's signed in.
async fn whoami(auth: Auth<User>) -> laravel::Result<String> {
    Ok(match auth.user().await? {
        Some(user) => format!("Hello, {}", user.name),
        None => "Hello, guest".to_owned(),
    })
}

/// The application's own logout, which tells clients too.
async fn log_out(auth: Auth<User>, session: laravel::session::Session) -> laravel::Result<&'static str> {
    passport_oidc::logout(&auth, &session).await?;
    Ok("Signed out")
}

pub fn app() -> Application {
    app_with(|_| {})
}

/// The database the tests run on: SQLite in memory, or the PostgreSQL or MySQL database
/// `OIDC_TEST_DATABASE_URL` names, which each test borrows a numbered copy of.
fn database_url() -> Option<String> {
    std::env::var("OIDC_TEST_DATABASE_URL")
        .ok()
        .filter(|url| !url.is_empty())
}

pub fn app_with_env(env: &[(&'static str, &'static str)]) -> Application {
    configure(|_| {}).with_envs(env.to_vec()).create()
}

pub fn app_with(edit: impl FnOnce(&mut laravel::config::Config) + 'static) -> Application {
    configure(edit).create()
}

/// An application whose `web` group lacks `Reauthenticate`.
pub fn app_without_reauthenticate() -> Application {
    configure(|_| {})
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.remove::<passport_oidc::Reauthenticate<User>>();
            });
        })
        .create()
}

fn configure(edit: impl FnOnce(&mut laravel::config::Config) + 'static) -> laravel::foundation::ApplicationBuilder {
    let url = database_url();
    let builder = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(move |config, _| {
            let mut connection = ConnectionConfig::new(url.as_deref().unwrap_or("sqlite::memory:"));
            connection.max_connections = 1;
            config.database.default = "app".into();
            config.database.add_connection("app", connection);
            edit(config);
        });
    let builder = if database_url().is_some() {
        builder.refresh_database()
    } else {
        builder
    };
    builder
        .with_providers(|providers| {
            providers.add(OpenIdConnect::<User>::new());
        })
        .with_migrations(migrations())
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<User>>();
            auth.__page(laravel::auth::__PageKind::Login, login, concat!(file!(), ":", line!()));
        })
        .with_middleware(|middleware, _| {
            middleware.web(|web| {
                web.append(laravel::inertia::middleware(HandleInertiaRequests));
            });
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .middleware(laravel::auth::Authenticate::via::<passport::TokenGuard<User>>())
                    .group(|route| {
                        route.get("/mcp", me);
                        route.get("/mcp/other", me);
                    });
            });
            routing.web(|route| {
                route.get("/login", login);
                route.post("/test/login/{id}", log_in_as);
                route.post("/test/recorded-login/{id}", log_in_and_record);
                route.post("/test/login-with/{id}", log_in_with);
                route.get("/test/requested-acr", requested_acr);
                route.get("/test/whoami", whoami);
                route.post("/test/forget-sign-in", forget_sign_in);
                route.post("/test/logout", log_out);
            });
        })
}

/// Migrate, then create Taylor.
pub async fn taylor(app: &Application) -> User {
    app.command("migrate").await.assert_successful();
    app.scope(async || {
        create!(User {
            name: "Taylor Otwell",
            email: "taylor@example.com",
            email_verified_at: Some(laravel::now().timestamp()),
            password: None::<PasswordHash>,
        })
        .await
    })
    .await
    .unwrap()
}

/// Make a confidential client that skips consent, returning its ID and secret.
pub async fn client(app: &Application, name: &str) -> (String, String) {
    let new = app
        .scope(async || {
            passport::clients::create_authorization_code_client(name, vec![REDIRECT_URI.to_owned()], true, None).await
        })
        .await
        .unwrap();
    app.scope(async || {
        laravel::model::update!(passport::Client::query().filter(passport::Client::id.eq(new.client.id)) {
            skips_consent: true,
        })
        .await
    })
    .await
    .unwrap();
    (
        new.client.id.to_string(),
        new.plain_secret.expect("a confidential client has a secret"),
    )
}

/// Make a client that skips consent, holds `grants`, and is confidential unless `public`,
/// returning its ID and its secret, which is empty for a public client.
pub async fn grant_client(app: &Application, name: &str, public: bool, grants: &[&str]) -> (String, String) {
    let name = name.to_owned();
    let new = app
        .scope(async move || {
            passport::clients::create_authorization_code_client(name, vec![REDIRECT_URI.to_owned()], !public, None)
                .await
        })
        .await
        .unwrap();
    let grants: Vec<String> = grants.iter().map(|grant| (*grant).to_owned()).collect();
    app.scope(async || {
        laravel::model::update!(passport::Client::query().filter(passport::Client::id.eq(new.client.id)) {
            skips_consent: true,
            grant_types: passport::models::JsonText(grants),
        })
        .await
    })
    .await
    .unwrap();
    (new.client.id.to_string(), new.plain_secret.unwrap_or_default())
}

/// HTTP Basic credentials for a client.
pub fn basic(client: &(String, String)) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", client.0, client.1))
    )
}

/// Register where a client goes after logging out, and where its logout tokens go.
pub async fn register_logout(app: &Application, client_id: &str, backchannel: Option<&str>) {
    let backchannel = backchannel.map(str::to_owned);
    let client_id = client_id.to_owned();
    app.scope(async move || {
        let client = passport::Client::find_active(&client_id)
            .await?
            .expect("the client exists");
        passport_oidc::clients::register_logout(
            &client,
            &passport_oidc::clients::LogoutRegistration {
                post_logout_redirect_uris: vec![POST_LOGOUT_URI.to_owned()],
                backchannel_logout_uri: backchannel,
                backchannel_logout_session_required: true,
            },
        )
        .await
    })
    .await
    .unwrap();
}

pub fn authorize_url(client_id: &str, scope: &str, nonce: Option<&str>) -> String {
    let mut url = format!(
        "/oauth/authorize?response_type=code&client_id={client_id}&redirect_uri={}&scope={}&state=xyz&code_challenge={CHALLENGE}&code_challenge_method=S256",
        encode(REDIRECT_URI),
        encode(scope),
    );
    if let Some(nonce) = nonce {
        url.push_str(&format!("&nonce={}", encode(nonce)));
    }
    url
}

pub fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// A query parameter of the redirect's `Location`.
pub fn redirect_param(response: &TestResponse, name: &str) -> Option<String> {
    let location = response.header("location").expect("the response redirects");
    let url = url::Url::parse(location).expect("the redirect is a full URL");
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// Sign `user` in through the session, as a browser does, returning the response whose cookies
/// carry the session.
pub async fn sign_in(app: &Application, user: &User) -> TestResponse {
    let response = app.post(format!("/test/login/{}", user.id)).await;
    response.assert_ok();
    response
}

/// Sign `user` in with the methods `amr` and the `acr`, carrying on the session of `browser`, if
/// any, returning the response whose cookies carry it.
pub async fn sign_in_with(
    app: &Application,
    user: &User,
    browser: Option<&TestResponse>,
    acr: Option<&str>,
    amr: &[&str],
) -> TestResponse {
    let mut request = app
        .post(format!("/test/login-with/{}", user.id))
        .form(json!({ "amr": amr.join(","), "acr": acr.unwrap_or_default() }));
    if let Some(browser) = browser {
        request = request.with_cookies_from(browser);
    }
    let response = request.await;
    response.assert_ok();
    response
}

/// Authorize the client as the signed-in browser, which skips consent, returning the code and
/// the response, whose cookies carry the session on.
pub async fn authorize(
    app: &Application,
    browser: &TestResponse,
    client_id: &str,
    scope: &str,
    nonce: Option<&str>,
) -> (String, TestResponse) {
    let response = app
        .get(authorize_url(client_id, scope, nonce))
        .with_cookies_from(browser)
        .await;
    let code = redirect_param(&response, "code").expect("the redirect carries a code");
    (code, response)
}

/// Refresh as the client, with its secret in the body.
pub async fn refresh(app: &Application, client: &(String, String), refresh_token: &str) -> TestResponse {
    app.post("/oauth/token")
        .form(json!({
            "grant_type": "refresh_token",
            "client_id": client.0,
            "client_secret": client.1,
            "refresh_token": refresh_token,
        }))
        .await
}

pub async fn exchange(app: &Application, client_id: &str, secret: &str, code: &str) -> TestResponse {
    app.post("/oauth/token")
        .form(json!({
            "grant_type": "authorization_code",
            "client_id": client_id,
            "client_secret": secret,
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": VERIFIER,
        }))
        .await
}

/// Sign in, authorize, and exchange the code, returning the token response and the browser.
pub async fn connect(
    app: &Application,
    user: &User,
    client: &(String, String),
    scope: &str,
    nonce: Option<&str>,
) -> (Value, TestResponse) {
    let browser = sign_in(app, user).await;
    let (code, browser) = authorize(app, &browser, &client.0, scope, nonce).await;
    let tokens = exchange(app, &client.0, &client.1, &code).await;
    tokens.assert_ok();
    (tokens.json(), browser)
}

/// The claims of a JWT, checked as a client would: with the key the application's JWKS
/// publishes under the token's `kid`.
pub async fn verified_claims(app: &Application, token: &str) -> Value {
    let jwks = app.get("/oauth/jwks").await.json();
    let mut parts = token.split('.');
    let (header, payload, signature) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
    assert_eq!(header["alg"], "RS256");
    let key = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["kid"] == header["kid"])
        .expect("the JWKS has the token's key");
    let number = |name: &str| {
        rsa::BoxedUint::from_be_slice_vartime(&URL_SAFE_NO_PAD.decode(key[name].as_str().unwrap()).unwrap())
    };
    let public = rsa::PublicKey::new(number("n"), number("e")).unwrap();
    let signed = format!("{}.{payload}", token.split('.').next().unwrap());
    public
        .pkcs1v15_verify::<sha2::Sha256>(signed.as_bytes(), &URL_SAFE_NO_PAD.decode(signature).unwrap())
        .expect("the signature checks out against the JWKS");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// The header of a JWT.
pub fn header(token: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(token.split('.').next().unwrap()).unwrap()).unwrap()
}

/// A relying party's back-channel logout endpoint on a local port, recording each request.
#[derive(Clone)]
pub struct Receiver {
    pub uri: String,
    pub requests: Arc<Mutex<Vec<Received>>>,
}

/// A request the receiver got.
#[derive(Clone, Debug)]
pub struct Received {
    pub logout_token: Option<String>,
    pub cache_control: Option<String>,
    pub content_type: Option<String>,
}

impl Receiver {
    /// Start one answering each request with `status`.
    pub async fn start(status: u16) -> Self {
        use laravel::axum::Router;
        use laravel::axum::extract::State;
        use laravel::axum::http::{HeaderMap, StatusCode};
        use laravel::axum::routing::post;

        type Shared = (Arc<Mutex<Vec<Received>>>, u16);

        async fn receive(State((requests, status)): State<Shared>, headers: HeaderMap, body: String) -> StatusCode {
            let logout_token = url::form_urlencoded::parse(body.as_bytes())
                .find(|(name, _)| name == "logout_token")
                .map(|(_, value)| value.into_owned());
            let header = |name: &str| {
                headers
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            };
            requests.lock().unwrap().push(Received {
                logout_token,
                cache_control: header("cache-control"),
                content_type: header("content-type"),
            });
            StatusCode::from_u16(status).unwrap()
        }

        let requests = Arc::new(Mutex::new(Vec::new()));
        let router = Router::new()
            .route("/backchannel", post(receive))
            .with_state((Arc::clone(&requests), status));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            laravel::axum::serve(listener, router).await.unwrap();
        });
        Self {
            uri: format!("http://{address}/backchannel"),
            requests,
        }
    }

    pub fn received(&self) -> Vec<Received> {
        self.requests.lock().unwrap().clone()
    }
}
