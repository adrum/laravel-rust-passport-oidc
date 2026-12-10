//! The ID-JAG conformance cases openid-connect, openid-connect-go, openid-connect-rust, and this
//! package share, run through the JWT bearer grant's decision. Their client, `client-1`, isn't a
//! Passport client, so they run here rather than through the token endpoint.

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use laravel::Application;
use laravel::time::{SignedDuration, Timestamp};
use serde_json::Value;

use super::accept::{BearerRequest, grant, verify};
use super::keys::{IdJagKeys, fetch_keys};
use super::settings::{IdJagSubject, JwtBearerIdJagConfig, SubjectResolver, TrustedIssuer};
use crate::config::{OidcConfig, config};

static VECTORS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("../../tests/fixtures/id_jag_vectors.json")).unwrap());

const CLIENT: &str = "client-1";

/// A local server answering every request with `body`, counting them.
struct Server {
    url: String,
    requests: Arc<AtomicUsize>,
}

impl Server {
    async fn start(answer: impl Fn(&str) -> Option<Value> + Send + Sync + 'static) -> Self {
        use laravel::axum::Router;
        use laravel::axum::extract::{Request, State};
        use laravel::axum::http::StatusCode;
        use laravel::axum::response::{IntoResponse, Response};

        type Shared = (Arc<AtomicUsize>, Arc<dyn Fn(&str) -> Option<Value> + Send + Sync>);

        async fn serve(State((requests, answer)): State<Shared>, request: Request) -> Response {
            requests.fetch_add(1, Ordering::SeqCst);
            match answer(request.uri().path()) {
                Some(body) => laravel::axum::Json(body).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }

        let requests = Arc::new(AtomicUsize::new(0));
        let router = Router::new()
            .fallback(serve)
            .with_state((Arc::clone(&requests), Arc::new(answer) as Arc<_>));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { laravel::axum::serve(listener, router).await.unwrap() });
        Self {
            url: format!("http://{address}"),
            requests,
        }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

/// The resolver's answers and the subjects it was asked about.
#[derive(Clone, Default)]
struct Resolver {
    user: Arc<AtomicI64>,
    subjects: Arc<Mutex<Vec<IdJagSubject>>>,
}

impl Resolver {
    fn resolver(&self) -> SubjectResolver {
        let this = self.clone();
        SubjectResolver::new(move |subject| {
            this.subjects.lock().unwrap().push(subject);
            let user = this.user.load(Ordering::SeqCst);
            async move { Ok((user != 0).then_some(user)) }
        })
    }

    fn last(&self) -> IdJagSubject {
        self.subjects.lock().unwrap().last().unwrap().clone()
    }
}

/// An application accepting the vectors' ID-JAGs, with the keys at `jwks_uri`, its clock at the
/// vectors' `now`.
struct VectorsApp {
    app: Application,
    keys: Arc<IdJagKeys>,
    resolver: Resolver,
}

fn vectors_app(jwks_uri: &str, change: impl FnOnce(&mut JwtBearerIdJagConfig) + Send + 'static) -> VectorsApp {
    let resolver = Resolver::default();
    resolver.user.store(7, Ordering::SeqCst);
    let resolve = resolver.resolver();
    let jwks_uri = jwks_uri.to_owned();
    let app = Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(move |config, env| {
            let vectors = &VECTORS["config"];
            let strings = |value: &Value| -> Vec<String> {
                value
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|item| item.as_str().unwrap().to_owned())
                    .collect()
            };
            let mut settings = OidcConfig::from_env(env);
            let id_jag = &mut settings.jwt_bearer.id_jag;
            id_jag.enabled = true;
            id_jag.audience = Some(vectors["audience"].as_str().unwrap().to_owned());
            id_jag.algorithms = strings(&vectors["algorithms"]);
            id_jag.leeway = SignedDuration::from_secs(vectors["leeway"].as_i64().unwrap());
            id_jag.max_lifetime = SignedDuration::from_secs(vectors["max_lifetime"].as_i64().unwrap());
            id_jag.resources = strings(&vectors["resources"]);
            id_jag.allow_private_hosts = true;
            id_jag.subject_resolver = Some(resolve);
            id_jag.trusted_issuers = vectors["trusted_issuers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|trusted| TrustedIssuer {
                    jwks_uri: Some(jwks_uri.clone()),
                    allowed_client_ids: strings(&trusted["allowed_client_ids"]),
                    subject_claim: trusted["subject_claim"].as_str().unwrap().to_owned(),
                    allow_email_fallback: trusted["allow_email_fallback"].as_bool().unwrap(),
                    ..TrustedIssuer::new("idp", trusted["issuer"].as_str().unwrap())
                })
                .collect();
            change(id_jag);
            config.set(settings);
        })
        .create();
    app.travel_to(Timestamp::from_second(VECTORS["now"].as_i64().unwrap()).unwrap());
    VectorsApp {
        app,
        keys: Arc::new(IdJagKeys::default()),
        resolver,
    }
}

async fn jwks_server() -> Server {
    Server::start(|_| Some(VECTORS["jwks"].clone())).await
}

/// What the grant decided: the user, resource, and scopes, or the OAuth error.
type Decided = Result<(i64, String, Vec<String>), &'static str>;

impl VectorsApp {
    async fn grant(&self, assertion: &str, scope: Option<&str>, resource: Option<&str>, confidential: bool) -> Decided {
        let keys = Arc::clone(&self.keys);
        let (assertion, scope, resource) = (
            assertion.to_owned(),
            scope.map(str::to_owned),
            resource.map(str::to_owned),
        );
        self.app
            .scope(async move || {
                grant(
                    &keys,
                    &config().jwt_bearer.id_jag,
                    BearerRequest {
                        assertion: Some(&assertion),
                        scope: scope.as_deref(),
                        resource: resource.as_deref(),
                        client_id: CLIENT,
                        confidential,
                        allowed_scopes: None,
                        may_connect: None,
                    },
                )
                .await
                .unwrap()
                .map(|decided| (decided.user_id, decided.resource, decided.scopes))
                .map_err(|error| error.code)
            })
            .await
    }

    async fn verify(&self, assertion: &str) -> Result<(), &'static str> {
        let keys = Arc::clone(&self.keys);
        let assertion = assertion.to_owned();
        self.app
            .scope(async move || {
                verify(&keys, &config().jwt_bearer.id_jag, &assertion, CLIENT)
                    .await
                    .map(|_| ())
                    .map_err(|error| error.reason)
            })
            .await
    }
}

fn case(name: &str) -> &'static Value {
    VECTORS["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == name)
        .unwrap()
}

fn assertion(name: &str) -> &'static str {
    case(name)["assertion"].as_str().unwrap()
}

#[tokio::test]
async fn the_shared_conformance_cases_pass() {
    let idp = jwks_server().await;
    let app = vectors_app(&idp.url, |_| {});
    let accepted = &VECTORS["expected_on_accept"];

    for case in VECTORS["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let assertion = case["assertion"].as_str().unwrap();
        let request = &case["request"];
        let verified = app.verify(assertion).await;
        let decided = app
            .grant(assertion, request["scope"].as_str(), request["resource"].as_str(), true)
            .await;
        let expect = &case["expect"];

        if expect["outcome"] == "accept" {
            assert_eq!(verified, Ok(()), "{name}");
            let (user, resource, scopes) = decided.unwrap_or_else(|code| panic!("{name} was refused with {code}"));
            let subject = app.resolver.last();
            assert_eq!(subject.subject.as_deref(), accepted["subject"].as_str(), "{name}");
            assert_eq!(subject.email.as_deref(), accepted["email"].as_str(), "{name}");
            assert_eq!(
                subject.email_fallback_allowed,
                name != "email-unverified-string",
                "{name}"
            );
            let want: Vec<&str> = if name == "scope-narrowed" {
                vec!["read"]
            } else {
                accepted["scopes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|scope| scope.as_str().unwrap())
                    .collect()
            };
            assert_eq!(user, 7, "{name}");
            assert_eq!(resource, accepted["resource"].as_str().unwrap(), "{name}");
            assert_eq!(scopes, want, "{name}");
            continue;
        }

        assert_eq!(decided.err(), expect["outcome"].as_str(), "{name}");
        if expect["outcome"] != "invalid_grant" {
            continue;
        }
        let reasons: Vec<&str> = match expect.get("reasons") {
            Some(reasons) => reasons
                .as_array()
                .unwrap()
                .iter()
                .map(|reason| reason.as_str().unwrap())
                .collect(),
            None => vec![expect["reason"].as_str().unwrap()],
        };
        let reason = verified.expect_err(name);
        assert!(
            reasons.contains(&reason),
            "{name}: refused for {reason}, want {reasons:?}"
        );
    }
}

#[tokio::test]
async fn an_id_jag_can_only_be_used_once() {
    let idp = jwks_server().await;
    let app = vectors_app(&idp.url, |_| {});

    assert!(app.grant(assertion("valid-rs256"), None, None, true).await.is_ok());
    assert_eq!(
        app.grant(assertion("valid-rs256"), None, None, true).await,
        Err("invalid_grant")
    );
}

#[tokio::test]
async fn a_refused_request_leaves_the_id_jag_usable() {
    let idp = jwks_server().await;
    let app = vectors_app(&idp.url, |_| {});

    assert_eq!(
        app.grant(assertion("valid-rs256"), Some("admin"), None, true).await,
        Err("invalid_scope")
    );
    assert!(
        app.grant(assertion("valid-rs256"), Some("read"), None, true)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn a_valid_id_jag_for_a_client_or_user_that_isnt_served_is_access_denied() {
    let idp = jwks_server().await;
    let other = vectors_app(&idp.url, |config| {
        config.trusted_issuers[0].allowed_client_ids = vec!["client-2".to_owned()];
    });
    assert_eq!(
        other.grant(assertion("valid-rs256"), None, None, true).await,
        Err("access_denied")
    );

    let unknown = vectors_app(&idp.url, |_| {});
    unknown.resolver.user.store(0, Ordering::SeqCst);
    assert_eq!(
        unknown.grant(assertion("valid-rs256"), None, None, true).await,
        Err("access_denied")
    );
    // Neither spent the ID-JAG.
    unknown.resolver.user.store(7, Ordering::SeqCst);
    assert!(unknown.grant(assertion("valid-rs256"), None, None, true).await.is_ok());
}

#[tokio::test]
async fn a_public_client_cant_present_an_id_jag_unless_allowed() {
    let idp = jwks_server().await;

    let app = vectors_app(&idp.url, |_| {});
    assert_eq!(
        app.grant(assertion("valid-rs256"), None, None, false).await,
        Err("unauthorized_client")
    );

    let allowed = vectors_app(&idp.url, |config| config.require_confidential_client = false);
    assert!(allowed.grant(assertion("valid-rs256"), None, None, false).await.is_ok());
}

#[tokio::test]
async fn the_issuers_keys_are_cached_and_refetched_for_an_unknown_key_at_most_once_a_minute() {
    let idp = jwks_server().await;
    let app = vectors_app(&idp.url, |_| {});

    for _ in 0..2 {
        assert_eq!(app.verify(assertion("valid-rs256")).await, Ok(()));
    }
    assert_eq!(idp.requests(), 1);
    for _ in 0..3 {
        assert_eq!(app.verify(assertion("kid-unknown")).await, Err("kid"));
    }
    assert_eq!(idp.requests(), 1, "an unknown key within the minute fetches nothing");
    app.app.travel(SignedDuration::from_secs(61));
    assert_eq!(app.verify(assertion("kid-unknown")).await, Err("kid"));
    assert_eq!(idp.requests(), 2);
}

#[tokio::test]
async fn keys_that_cant_be_fetched_refuse_the_id_jag() {
    let app = vectors_app("http://127.0.0.1:1/jwks", |_| {});

    assert_eq!(app.verify(assertion("valid-rs256")).await, Err("jwks"));
    assert_eq!(
        app.grant(assertion("valid-rs256"), None, None, true).await,
        Err("invalid_grant")
    );
}

#[tokio::test]
async fn issuers_keys_are_only_fetched_over_https_from_public_addresses() {
    let server = Server::start(|_| Some(serde_json::json!({ "keys": [] }))).await;
    let trusted = TrustedIssuer {
        jwks_uri: Some(format!("{}/jwks", server.url)),
        ..TrustedIssuer::new("idp", "https://idp.example.com")
    };
    let mut config = JwtBearerIdJagConfig::from_env(&laravel::config::Env::default());
    let app = context();

    let refused = app
        .scope(async || fetch_keys(&trusted, &config).await)
        .await
        .unwrap_err();
    assert!(refused.contains("isn't https"), "{refused}");
    let loopback = TrustedIssuer {
        jwks_uri: Some("https://127.0.0.1:1/jwks".to_owned()),
        ..trusted.clone()
    };
    let refused = app
        .scope(async || fetch_keys(&loopback, &config).await)
        .await
        .unwrap_err();
    assert!(refused.contains("private address"), "{refused}");
    assert_eq!(server.requests(), 0);

    config.allow_private_hosts = true;
    let found = app.scope(async || fetch_keys(&trusted, &config).await).await;
    assert!(found.unwrap().is_empty());
}

/// An application to fetch from.
fn context() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .create()
}

#[tokio::test]
async fn issuers_keys_are_found_through_their_metadata() {
    let url = Arc::new(Mutex::new(String::new()));
    let base = Arc::clone(&url);
    let server = Server::start(move |path| {
        let url = base.lock().unwrap().clone();
        match path {
            // Metadata naming another issuer isn't this one's.
            "/.well-known/oauth-authorization-server/tenant" => Some(serde_json::json!({
                "issuer": "https://evil.example.com",
                "jwks_uri": format!("{url}/evil"),
            })),
            "/tenant/.well-known/openid-configuration" => Some(serde_json::json!({
                "issuer": format!("{url}/tenant"),
                "jwks_uri": format!("{url}/jwks"),
            })),
            "/jwks" => Some(serde_json::json!({ "keys": [
                { "kty": "EC", "kid": "ec-1", "crv": "P-256", "x": "dp8U173jUHQZXR0aXblTDXTn-nR1_jRPWdYILNjvnYw", "y": "L2XemckfxsHqQHWKTHIcWt8zqzKYBHvInXO9j16jKaI" },
                { "kty": "RSA", "kid": "weak", "n": "AQAB", "e": "AQAB" },
                { "kty": 7, "kid": "unreadable" },
            ]})),
            _ => None,
        }
    })
    .await;
    url.lock().unwrap().clone_from(&server.url);
    let trusted = TrustedIssuer::new("tenant", format!("{}/tenant", server.url));
    let mut config = JwtBearerIdJagConfig::from_env(&laravel::config::Env::default());
    config.allow_private_hosts = true;

    let found = context()
        .scope(async || fetch_keys(&trusted, &config).await)
        .await
        .unwrap();

    let kids: Vec<_> = found.iter().map(|key| key.kid.as_deref().unwrap()).collect();
    assert_eq!(kids, ["ec-1", "weak", "unreadable"]);
    assert_eq!(super::jws::check_key(&found[0], "ES256"), Ok(()));
    assert!(super::jws::check_key(&found[1], "RS256").is_err());
    assert!(super::jws::check_key(&found[2], "RS256").is_err());
}
