//! The settings for accepting ID-JAGs in the JWT bearer grant, read from
//! `OIDC_JWT_BEARER_ID_JAG_*`, named after openid-connect's `jwt_bearer.id_jag` settings.
//!
//! ```ini
//! OIDC_JWT_BEARER_ID_JAG_ENABLED=true
//! OIDC_JWT_BEARER_ID_JAG_RESOURCES=https://app.example.com/mcp
//! OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS=acme-id
//!
//! OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER=https://id.example.com
//! OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM=public_id
//! OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK=true
//! ```

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use laravel::config::Env;
use laravel::time::SignedDuration;
use passport::extension::BoxFuture;
use serde_json::{Map, Value};

use super::jws::ALGORITHMS;

/// Where the settings' variables begin.
const PREFIX: &str = "OIDC_JWT_BEARER_ID_JAG_";

/// The JWT bearer grant ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)).
#[derive(Clone, Debug)]
pub struct JwtBearerConfig {
    /// Accepting ID-JAGs.
    pub id_jag: JwtBearerIdJagConfig,
}

/// Accepting ID-JAGs in the JWT bearer grant: an enterprise IdP vouches for one of its users to
/// this provider, which then issues a Passport access token without the user signing in again.
/// This is how MCP enterprise-managed authorization connects a user's MCP client to an MCP
/// server.
#[derive(Clone, Debug)]
pub struct JwtBearerIdJagConfig {
    /// Whether ID-JAGs are accepted. Off unless `OIDC_JWT_BEARER_ID_JAG_ENABLED` is set.
    pub enabled: bool,
    /// This authorization server's issuer identifier, which an ID-JAG's `aud` must equal exactly.
    /// Read from `OIDC_JWT_BEARER_ID_JAG_AUDIENCE`; the provider's issuer unless set.
    pub audience: Option<String>,
    /// Finds the user an ID-JAG is for. Required when enabled.
    pub subject_resolver: Option<SubjectResolver>,
    /// The algorithms an ID-JAG may be signed with, `RS256` and `ES256` unless set. `RS384`,
    /// `RS512`, and `ES384` may be added; `none`, HMAC, and anything else never are. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_ALGORITHMS`, separated by commas or spaces.
    pub algorithms: Vec<String>,
    /// How far an issuer's clock may drift from this server's on `exp`, `iat`, and `nbf`. Read
    /// from `OIDC_JWT_BEARER_ID_JAG_LEEWAY`, in seconds, 60 unless set.
    pub leeway: SignedDuration,
    /// The longest an ID-JAG may be valid for, from `iat` to `exp`. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME`, in seconds, 600 unless set.
    pub max_lifetime: SignedDuration,
    /// The resources ([RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707)) tokens may be for,
    /// such as the MCP servers' URLs. At least one is required. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_RESOURCES`, separated by commas or spaces.
    pub resources: Vec<String>,
    /// The resource a token is for when neither the ID-JAG nor the request names one. It must be
    /// one of the resources. Read from `OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE`.
    pub default_resource: Option<String>,
    /// Whether a refresh token comes with the access token. Off unless
    /// `OIDC_JWT_BEARER_ID_JAG_ISSUE_REFRESH_TOKEN` is set, since a client should present a new
    /// ID-JAG instead, which keeps the IdP's policy in the loop.
    pub issue_refresh_token: bool,
    /// Whether clients without a secret are refused. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT`, on unless set.
    pub require_confidential_client: bool,
    /// How long an issuer's keys are kept before they're fetched again. An ID-JAG signed by a key
    /// they lack fetches them again, at most once a minute for each issuer. Read from
    /// `OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL`, in seconds, 3600 unless set.
    pub jwks_cache_ttl: SignedDuration,
    /// Whether issuers' metadata and keys may be fetched from private addresses and over plain
    /// HTTP, for local development only. Otherwise they're fetched over HTTPS from public addresses
    /// only, without following redirects. Read from `OIDC_JWT_BEARER_ID_JAG_ALLOW_PRIVATE_HOSTS`.
    pub allow_private_hosts: bool,
    /// The IdPs whose ID-JAGs are accepted. At least one is required.
    /// `OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS` names them, separated by commas or spaces, and
    /// each reads its settings from variables named after it: `acme-id` reads
    /// `OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER`, `..._SUBJECT_CLAIM`, and so on.
    pub trusted_issuers: Vec<TrustedIssuer>,
    /// A setting the environment got wrong, which stops the application from booting.
    pub(crate) env_error: Option<String>,
}

/// An IdP whose ID-JAGs are accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuer {
    /// What the issuer's variables are named after. Only used to read and report the settings.
    pub name: String,
    /// The IdP's issuer identifier, which an ID-JAG's `iss` must equal exactly. Read from
    /// `{NAME}_ISSUER`.
    pub issuer: String,
    /// Where the IdP publishes its keys. Without one, it's read from the IdP's metadata: RFC 8414
    /// authorization server metadata first, then OpenID Connect discovery. Read from
    /// `{NAME}_JWKS_URI`.
    pub jwks_uri: Option<String>,
    /// The clients that may present the IdP's ID-JAGs, or any client when empty. Read from
    /// `{NAME}_ALLOWED_CLIENT_IDS`, separated by commas or spaces.
    pub allowed_client_ids: Vec<String>,
    /// The claim that identifies the user, `sub` unless set, such as `public_id` for an IdP whose
    /// `sub` may change. Read from `{NAME}_SUBJECT_CLAIM`.
    pub subject_claim: String,
    /// Whether the [`SubjectResolver`] may find the user by the ID-JAG's email when the subject
    /// claim matches no one. The email must be verified (`email_verified` is `true`) unless
    /// `trust_unverified_email` is set. Read from `{NAME}_ALLOW_EMAIL_FALLBACK`.
    pub allow_email_fallback: bool,
    /// Whether the email fallback works for an IdP that doesn't send `email_verified`. Only set
    /// it for an IdP that verifies every email it vouches for. Read from
    /// `{NAME}_TRUST_UNVERIFIED_EMAIL`.
    pub trust_unverified_email: bool,
}

impl TrustedIssuer {
    /// The issuer `issuer`, named `name`, with the defaults.
    #[must_use]
    pub fn new(name: impl Into<String>, issuer: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            issuer: issuer.into(),
            jwks_uri: None,
            allowed_client_ids: Vec::new(),
            subject_claim: "sub".to_owned(),
            allow_email_fallback: false,
            trust_unverified_email: false,
        }
    }

    /// Whether `client_id` may present the issuer's ID-JAGs.
    #[must_use]
    pub fn allows_client(&self, client_id: &str) -> bool {
        self.allowed_client_ids.is_empty() || self.allowed_client_ids.iter().any(|allowed| allowed == client_id)
    }
}

/// Who an ID-JAG is for, as the [`SubjectResolver`] sees it.
#[derive(Clone, Debug)]
pub struct IdJagSubject {
    /// The trusted issuer that vouched for the user.
    pub issuer: TrustedIssuer,
    /// The value of the issuer's subject claim, or `None` when the ID-JAG lacks it.
    pub subject: Option<String>,
    /// The ID-JAG's `email` claim.
    pub email: Option<String>,
    /// Whether the user may be found by email: the issuer allows the fallback, and the email is
    /// verified, or the issuer is trusted to have verified it.
    pub email_fallback_allowed: bool,
    /// The client the ID-JAG was issued to.
    pub client_id: String,
    /// All of the ID-JAG's claims.
    pub claims: Map<String, Value>,
}

impl IdJagSubject {
    /// The email to find the user by, when that's allowed.
    #[must_use]
    pub fn email_fallback(&self) -> Option<&str> {
        self.email.as_deref().filter(|_| self.email_fallback_allowed)
    }
}

type Resolve = dyn Fn(IdJagSubject) -> BoxFuture<'static, laravel::Result<Option<i64>>> + Send + Sync;

/// Finds the ID of the Passport user an ID-JAG is for, or `None` when there's none, which
/// refuses the request with `access_denied`. It may create the user. Match the subject first,
/// and the email only through [`IdJagSubject::email_fallback`].
///
/// Two requests replaying one ID-JAG at once can both reach the resolver, though only one gets a
/// token, so it must be safe to call twice for the same user: find the user first, and only then
/// create them.
///
/// ```ignore
/// config.section_mut::<passport_oidc::OidcConfig>().jwt_bearer.id_jag.subject_resolver =
///     Some(passport_oidc::SubjectResolver::new(|subject| async move {
///         if let Some(user) = User::by_acme_id(subject.subject.as_deref()).await? {
///             return Ok(Some(user.id));
///         }
///         match subject.email_fallback() {
///             Some(email) => Ok(User::by_email(email).await?.map(|user| user.id)),
///             None => Ok(None),
///         }
///     }));
/// ```
#[derive(Clone)]
pub struct SubjectResolver(pub(crate) Arc<Resolve>);

impl SubjectResolver {
    /// The resolver `resolve`.
    pub fn new<F, Fut>(resolve: F) -> Self
    where
        F: Fn(IdJagSubject) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = laravel::Result<Option<i64>>> + Send + 'static,
    {
        Self(Arc::new(move |subject| Box::pin(resolve(subject))))
    }
}

impl fmt::Debug for SubjectResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubjectResolver")
    }
}

impl JwtBearerIdJagConfig {
    pub(crate) fn from_env(env: &Env) -> Self {
        let get = |name: &str| {
            env.get::<String>(&format!("{PREFIX}{name}"))
                .filter(|value| !value.is_empty())
        };
        let seconds = |name: &str, default: i64| {
            SignedDuration::from_secs(env.get(&format!("{PREFIX}{name}")).unwrap_or(default).max(0))
        };
        let flag = |name: &str, default: bool| env.get(&format!("{PREFIX}{name}")).unwrap_or(default);
        let algorithms = list(get("ALGORITHMS").as_deref());
        let mut config = Self {
            enabled: flag("ENABLED", false),
            audience: get("AUDIENCE"),
            subject_resolver: None,
            algorithms: if algorithms.is_empty() {
                vec!["RS256".to_owned(), "ES256".to_owned()]
            } else {
                algorithms
            },
            leeway: seconds("LEEWAY", 60),
            max_lifetime: seconds("MAX_LIFETIME", 600),
            resources: list(get("RESOURCES").as_deref()),
            default_resource: get("DEFAULT_RESOURCE"),
            issue_refresh_token: flag("ISSUE_REFRESH_TOKEN", false),
            require_confidential_client: flag("REQUIRE_CONFIDENTIAL_CLIENT", true),
            jwks_cache_ttl: seconds("JWKS_CACHE_TTL", 3600),
            allow_private_hosts: flag("ALLOW_PRIVATE_HOSTS", false),
            trusted_issuers: Vec::new(),
            env_error: None,
        };
        for name in list(get("TRUSTED_ISSUERS").as_deref()) {
            let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            if !valid {
                config.env_error.get_or_insert(format!(
                    "{PREFIX}TRUSTED_ISSUERS names \"{name}\", which isn't an issuer name: use letters, digits, dashes, and underscores."
                ));
                continue;
            }
            let vars = format!("{PREFIX}{}", env_prefix(&name));
            let issuer_var = |suffix: &str| {
                env.get::<String>(&format!("{vars}_{suffix}"))
                    .filter(|value| !value.is_empty())
            };
            let Some(issuer) = issuer_var("ISSUER") else {
                config.env_error.get_or_insert(format!(
                    "Set {vars}_ISSUER to accept ID-JAGs from the trusted issuer {name}, or remove it from {PREFIX}TRUSTED_ISSUERS."
                ));
                continue;
            };
            config.trusted_issuers.push(TrustedIssuer {
                jwks_uri: issuer_var("JWKS_URI"),
                allowed_client_ids: list(issuer_var("ALLOWED_CLIENT_IDS").as_deref()),
                subject_claim: issuer_var("SUBJECT_CLAIM").unwrap_or_else(|| "sub".to_owned()),
                allow_email_fallback: env.get(&format!("{vars}_ALLOW_EMAIL_FALLBACK")).unwrap_or(false),
                trust_unverified_email: env.get(&format!("{vars}_TRUST_UNVERIFIED_EMAIL")).unwrap_or(false),
                ..TrustedIssuer::new(name, issuer)
            });
        }
        config
    }

    /// A setting that can't work while ID-JAGs are accepted, which stops the application from
    /// booting rather than refusing every ID-JAG.
    pub(crate) fn check(&self) -> Result<(), String> {
        if let Some(error) = &self.env_error {
            return Err(error.clone());
        }
        if !self.enabled {
            return Ok(());
        }
        if self.subject_resolver.is_none() {
            return Err(
                "Accepting ID-JAGs needs a subject resolver in OidcConfig::jwt_bearer.id_jag to find their users."
                    .to_owned(),
            );
        }
        if self.resources.is_empty() {
            return Err(format!(
                "Accepting ID-JAGs needs the resources tokens may be for: set {PREFIX}RESOURCES."
            ));
        }
        if self.trusted_issuers.is_empty() {
            return Err(format!(
                "Accepting ID-JAGs needs an issuer to trust: set {PREFIX}TRUSTED_ISSUERS."
            ));
        }
        if let Some(resource) = &self.default_resource
            && !self.resources.contains(resource)
        {
            return Err(format!(
                "The ID-JAG default resource \"{resource}\" isn't one of {PREFIX}RESOURCES."
            ));
        }
        if self.algorithms.is_empty() {
            return Err("Accepting ID-JAGs needs an algorithm they may be signed with.".to_owned());
        }
        if let Some(alg) = self.algorithms.iter().find(|alg| !ALGORITHMS.contains(&alg.as_str())) {
            return Err(format!(
                "ID-JAGs can't be signed with \"{alg}\": use any of {}.",
                ALGORITHMS.join(", ")
            ));
        }
        let mut issuers: Vec<&str> = Vec::new();
        let mut names: Vec<(String, &str)> = Vec::new();
        for trusted in &self.trusted_issuers {
            let label = if trusted.name.is_empty() {
                trusted.issuer.as_str()
            } else {
                trusted.name.as_str()
            };
            if trusted.issuer.is_empty() {
                return Err(format!("The trusted issuer {label} has no issuer."));
            }
            if issuers.contains(&trusted.issuer.as_str()) {
                return Err(format!("The issuer {} is trusted twice.", trusted.issuer));
            }
            issuers.push(&trusted.issuer);
            if !trusted.name.is_empty() {
                // acme-id and acme_id would read the same variables.
                let key = env_prefix(&trusted.name);
                if let Some((_, other)) = names.iter().find(|(seen, _)| *seen == key) {
                    return Err(format!(
                        "The trusted issuers {other} and {} read the same {PREFIX}{key}_* variables: rename one.",
                        trusted.name
                    ));
                }
                names.push((key, &trusted.name));
            }
            if trusted.subject_claim.is_empty() {
                return Err(format!("The trusted issuer {label} has no subject claim."));
            }
            for uri in std::iter::once(&trusted.issuer).chain(&trusted.jwks_uri) {
                let fits = url::Url::parse(uri).is_ok_and(|url| {
                    url.host_str().is_some_and(|host| !host.is_empty())
                        && (url.scheme() == "https" || (url.scheme() == "http" && self.allow_private_hosts))
                });
                if !fits {
                    return Err(format!(
                        "The trusted issuer {label} has the URL \"{uri}\": use an https URL."
                    ));
                }
            }
        }
        Ok(())
    }

    /// The trusted issuer whose identifier is `issuer`.
    pub(crate) fn trusted_issuer(&self, issuer: &str) -> Option<&TrustedIssuer> {
        self.trusted_issuers.iter().find(|trusted| trusted.issuer == issuer)
    }
}

/// The prefix of a trusted issuer's variables: `acme-id` reads `ACME_ID_*`.
fn env_prefix(name: &str) -> String {
    name.to_ascii_uppercase().replace('-', "_")
}

/// A list separated by commas or spaces.
fn list(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split([',', ' '])
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> Env {
        Env::from_iter(pairs.iter().copied())
    }

    fn resolver() -> SubjectResolver {
        SubjectResolver::new(|_| async { Ok(None) })
    }

    #[test]
    fn settings_come_from_the_environment() {
        let config = JwtBearerIdJagConfig::from_env(&env(&[
            ("OIDC_JWT_BEARER_ID_JAG_ENABLED", "true"),
            ("OIDC_JWT_BEARER_ID_JAG_AUDIENCE", "https://app.example.com"),
            ("OIDC_JWT_BEARER_ID_JAG_ALGORITHMS", "RS256 ES384"),
            ("OIDC_JWT_BEARER_ID_JAG_LEEWAY", "30"),
            ("OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME", "300"),
            (
                "OIDC_JWT_BEARER_ID_JAG_RESOURCES",
                "https://app.example.com/mcp, https://app.example.com/mcp/admin",
            ),
            ("OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE", "https://app.example.com/mcp"),
            ("OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL", "600"),
            ("OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS", "acme-id, claude"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER", "https://id.example.com"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM", "public_id"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK", "true"),
            ("OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOWED_CLIENT_IDS", "hub, cli"),
            (
                "OIDC_JWT_BEARER_ID_JAG_CLAUDE_ISSUER",
                "https://identity.anthropic.com/issuers/org",
            ),
            (
                "OIDC_JWT_BEARER_ID_JAG_CLAUDE_JWKS_URI",
                "https://identity.anthropic.com/jwks",
            ),
            ("OIDC_JWT_BEARER_ID_JAG_CLAUDE_TRUST_UNVERIFIED_EMAIL", "true"),
        ]));

        assert_eq!(config.env_error, None);
        assert!(config.enabled);
        assert_eq!(config.audience.as_deref(), Some("https://app.example.com"));
        assert_eq!(config.algorithms, ["RS256", "ES384"]);
        assert_eq!(config.leeway, SignedDuration::from_secs(30));
        assert_eq!(config.max_lifetime, SignedDuration::from_mins(5));
        assert_eq!(config.resources.len(), 2);
        assert_eq!(config.default_resource.as_deref(), Some("https://app.example.com/mcp"));
        assert_eq!(config.jwks_cache_ttl, SignedDuration::from_mins(10));
        assert!(config.require_confidential_client && !config.issue_refresh_token && !config.allow_private_hosts);

        let (acme, claude) = (&config.trusted_issuers[0], &config.trusted_issuers[1]);
        assert_eq!(acme.name, "acme-id");
        assert_eq!(acme.subject_claim, "public_id");
        assert!(acme.allow_email_fallback && !acme.trust_unverified_email);
        assert_eq!(acme.allowed_client_ids, ["hub", "cli"]);
        assert!(acme.allows_client("hub") && !acme.allows_client("other"));
        assert_eq!(claude.jwks_uri.as_deref(), Some("https://identity.anthropic.com/jwks"));
        assert_eq!(claude.subject_claim, "sub");
        assert!(claude.trust_unverified_email && !claude.allow_email_fallback);
        assert!(claude.allows_client("anyone"));
    }

    #[test]
    fn settings_are_off_and_strict_unless_set() {
        let config = JwtBearerIdJagConfig::from_env(&env(&[]));

        assert!(!config.enabled);
        assert_eq!(config.algorithms, ["RS256", "ES256"]);
        assert_eq!(config.leeway, SignedDuration::from_mins(1));
        assert_eq!(config.max_lifetime, SignedDuration::from_mins(10));
        assert_eq!(config.jwks_cache_ttl, SignedDuration::from_hours(1));
        assert!(config.require_confidential_client);
        assert_eq!(config.check(), Ok(()));
    }

    #[test]
    fn a_trusted_issuer_without_an_issuer_fails_to_boot() {
        let config = JwtBearerIdJagConfig::from_env(&env(&[("OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS", "acme")]));

        assert!(
            config
                .check()
                .unwrap_err()
                .contains("OIDC_JWT_BEARER_ID_JAG_ACME_ISSUER")
        );
    }

    #[test]
    fn settings_that_cant_work_fail_to_boot() {
        let valid = || JwtBearerIdJagConfig {
            enabled: true,
            subject_resolver: Some(resolver()),
            algorithms: vec!["RS256".to_owned()],
            resources: vec!["https://app.example.com/mcp".to_owned()],
            trusted_issuers: vec![TrustedIssuer::new("acme-id", "https://id.example.com")],
            ..JwtBearerIdJagConfig::from_env(&env(&[]))
        };
        assert_eq!(valid().check(), Ok(()));

        type Change = fn(&mut JwtBearerIdJagConfig);
        let cases: [(&str, Change); 10] = [
            ("no resolver", |config| config.subject_resolver = None),
            ("no resources", |config| config.resources.clear()),
            ("no trusted issuers", |config| config.trusted_issuers.clear()),
            ("HMAC", |config| config.algorithms = vec!["HS256".to_owned()]),
            ("none", |config| config.algorithms = vec!["none".to_owned()]),
            ("a default that isn't served", |config| {
                config.default_resource = Some("https://app.example.com/other".to_owned());
            }),
            ("an issuer trusted twice", |config| {
                config
                    .trusted_issuers
                    .push(TrustedIssuer::new("again", "https://id.example.com"));
            }),
            ("names that read the same variables", |config| {
                config
                    .trusted_issuers
                    .push(TrustedIssuer::new("acme_id", "https://other.example.com"));
            }),
            ("an http issuer", |config| {
                config.trusted_issuers[0].issuer = "http://id.example.com".to_owned();
            }),
            ("an http jwks_uri", |config| {
                config.trusted_issuers[0].jwks_uri = Some("http://id.example.com/jwks".to_owned());
            }),
        ];
        for (name, change) in cases {
            let mut config = valid();
            change(&mut config);
            assert!(config.check().is_err(), "{name} boots");
        }

        let mut config = valid();
        config.allow_private_hosts = true;
        config.trusted_issuers[0].jwks_uri = Some("http://localhost:8000/jwks".to_owned());
        assert_eq!(config.check(), Ok(()));
        config.enabled = false;
        config.subject_resolver = None;
        assert_eq!(config.check(), Ok(()), "settings that are off boot");
    }
}
