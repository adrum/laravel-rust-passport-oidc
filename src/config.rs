//! The package's settings, a config section the provider fills from the environment.
//!
//! ```ini
//! # The issuer, when it isn't APP_URL. The same as PASSPORT_ISSUER, which wins when both are set.
//! OIDC_ISSUER=
//! OIDC_ID_TOKEN_MINUTES=60
//!
//! # RP-initiated logout, at /oauth/logout. Off unless set.
//! OIDC_END_SESSION=false
//! OIDC_END_SESSION_CONFIRM=unverified
//!
//! # Back-channel logout. Off unless set.
//! OIDC_BACKCHANNEL_LOGOUT=false
//!
//! # Issuing ID-JAGs through a token exchange. Off unless set, and needs a policy.
//! OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED=false
//!
//! # Accepting ID-JAGs in the JWT bearer grant. Off unless set, and needs a subject resolver,
//! # resources, and trusted issuers: see `JwtBearerIdJagConfig`.
//! OIDC_JWT_BEARER_ID_JAG_ENABLED=false
//! ```

use laravel::config::Env;
use laravel::time::SignedDuration;

use crate::claims::ClaimSet;
use crate::id_jag::{IdJagPolicy, JwtBearerConfig, JwtBearerIdJagConfig};

/// OpenID Connect's settings.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// How long ID tokens last. Read from `OIDC_ID_TOKEN_MINUTES`, an hour unless set.
    pub id_token_lifetime: SignedDuration,
    /// Whether ID tokens carry the claims their scopes release, such as `email`, as well as
    /// `/oauth/userinfo`, as the PHP package does. With it off, ID tokens carry only who signed in,
    /// and clients read the rest from `/oauth/userinfo`. Read from `OIDC_ID_TOKEN_CLAIMS`.
    pub claims_in_id_token: bool,
    /// Scopes beyond `profile`, `email`, `address`, and `phone`, each releasing the claims it
    /// names. Register each scope with Passport too, so clients may ask for it. A claim set for
    /// `openid` releases its claims with every ID token and userinfo answer, such as an ID of the
    /// user's that isn't their `sub`.
    pub claim_sets: Vec<ClaimSet>,
    /// Whether `GET /.well-known/openid-configuration` is served. Read from `OIDC_DISCOVERY`.
    pub discovery: bool,
    /// Whether `GET /oauth/jwks` is served. Read from `OIDC_JWKS`.
    pub jwks: bool,
    /// Whether `GET` and `POST /oauth/userinfo` are served. Read from `OIDC_USERINFO`.
    pub userinfo: bool,
    /// RP-initiated logout.
    pub end_session: EndSessionConfig,
    /// Back-channel logout.
    pub backchannel_logout: BackchannelLogoutConfig,
    /// The token exchange grant ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)) at
    /// `/oauth/token`.
    pub token_exchange: TokenExchangeConfig,
    /// The JWT bearer grant ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)) at
    /// `/oauth/token`.
    pub jwt_bearer: JwtBearerConfig,
}

/// The token exchange grant ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)).
#[derive(Clone, Debug)]
pub struct TokenExchangeConfig {
    /// Issuing ID-JAGs.
    pub id_jag: TokenExchangeIdJagConfig,
}

/// Issuing Identity Assertion JWT Authorization Grants (ID-JAGs): a client exchanges an ID token
/// this provider issued it for an assertion it presents to another authorization server, which
/// trusts this provider, to get an access token there for the same user.
#[derive(Clone, Debug)]
pub struct TokenExchangeIdJagConfig {
    /// Whether ID-JAGs are issued. Off unless `OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED` is set.
    pub enabled: bool,
    /// Decides each exchange. Required when enabled.
    pub policy: Option<IdJagPolicy>,
    /// The longest an ID-JAG may last, which a policy can shorten. Read from
    /// `OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL`, in seconds, 300 unless set.
    pub max_ttl: SignedDuration,
    /// The clock drift allowed on the ID token's `exp`. Read from
    /// `OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY`, in seconds, 60 unless set.
    pub leeway: SignedDuration,
    /// Whether clients without a secret are refused. Read from
    /// `OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT`, on unless set.
    pub require_confidential_client: bool,
}

/// RP-initiated logout ([OpenID Connect RP-Initiated Logout 1.0](https://openid.net/specs/openid-connect-rpinitiated-1_0.html)).
#[derive(Clone, Debug)]
pub struct EndSessionConfig {
    /// Whether the end session endpoint is served. Off unless `OIDC_END_SESSION` is set, since it
    /// adds a route that ends users' sessions.
    pub enabled: bool,
    /// Where it's served, `/oauth/logout` unless set. Read from `OIDC_END_SESSION_PATH`.
    pub path: String,
    /// When to ask the user before ending their session. Read from `OIDC_END_SESSION_CONFIRM`.
    pub confirm: Confirm,
    /// Whether a `post_logout_redirect_uri` needs a verified `id_token_hint` to say which client
    /// is asking. With it off, a bare `client_id` may, which anyone can claim to be. Read from
    /// `OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT`.
    pub require_id_token_hint: bool,
    /// Where the browser goes when there's no registered `post_logout_redirect_uri` to send it
    /// to, `/` unless set. Read from `OIDC_END_SESSION_DEFAULT_REDIRECT`.
    pub default_redirect: String,
}

/// When the end session endpoint asks the user to confirm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Confirm {
    /// Unless the request carries a verified `id_token_hint` for the signed-in user, as the spec
    /// requires.
    #[default]
    Unverified,
    /// Always.
    Always,
    /// Never. Any page can then sign users out with a link or an image.
    Never,
}

impl Confirm {
    fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "always" | "true" => Self::Always,
            "never" | "false" => Self::Never,
            _ => Self::Unverified,
        }
    }
}

/// Back-channel logout ([OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)).
#[derive(Clone, Debug)]
pub struct BackchannelLogoutConfig {
    /// Whether clients hear of logouts. It also puts `sid` in ID tokens and promises
    /// back-channel logout in discovery, for every client, so it's off unless
    /// `OIDC_BACKCHANNEL_LOGOUT` is set.
    pub enabled: bool,
    /// Whether logout tokens carry `sub` beside `sid`. Read from
    /// `OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT`.
    pub include_subject: bool,
    /// The queue logout tokens are sent from, the default queue unless set. Read from
    /// `OIDC_BACKCHANNEL_LOGOUT_QUEUE`.
    pub queue: Option<String>,
    /// How long to wait on a client's endpoint. Read from `OIDC_BACKCHANNEL_LOGOUT_TIMEOUT`, in
    /// seconds, 5 unless set.
    pub timeout: SignedDuration,
    /// How long a logout token stays valid, which must outlast the delivery's retries, the last
    /// of which is 65 seconds after the first. Read from `OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL`, in
    /// seconds, 120 unless set.
    pub token_ttl: SignedDuration,
    /// Whether logout URIs may be `http`, or name private or reserved addresses, such as
    /// `127.0.0.1`. Only for local development: otherwise a client's registration could aim this
    /// server's requests at the network it's on. Read from
    /// `OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS`.
    pub allow_private_hosts: bool,
}

impl OidcConfig {
    pub(crate) fn from_env(env: &Env) -> Self {
        Self {
            id_token_lifetime: SignedDuration::from_mins(env.get("OIDC_ID_TOKEN_MINUTES").unwrap_or(60_i64).max(1)),
            claims_in_id_token: env.get("OIDC_ID_TOKEN_CLAIMS").unwrap_or(true),
            claim_sets: Vec::new(),
            discovery: env.get("OIDC_DISCOVERY").unwrap_or(true),
            jwks: env.get("OIDC_JWKS").unwrap_or(true),
            userinfo: env.get("OIDC_USERINFO").unwrap_or(true),
            end_session: EndSessionConfig {
                enabled: env.get("OIDC_END_SESSION").unwrap_or(false),
                path: env
                    .get::<String>("OIDC_END_SESSION_PATH")
                    .filter(|path| !path.trim().is_empty())
                    .map_or_else(
                        || "/oauth/logout".to_owned(),
                        |path| format!("/{}", path.trim_matches('/')),
                    ),
                confirm: env
                    .get::<String>("OIDC_END_SESSION_CONFIRM")
                    .map_or_else(Confirm::default, |value| Confirm::parse(&value)),
                require_id_token_hint: env.get("OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT").unwrap_or(true),
                default_redirect: env
                    .get::<String>("OIDC_END_SESSION_DEFAULT_REDIRECT")
                    .unwrap_or_else(|| "/".to_owned()),
            },
            backchannel_logout: BackchannelLogoutConfig {
                enabled: env.get("OIDC_BACKCHANNEL_LOGOUT").unwrap_or(false),
                include_subject: env.get("OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT").unwrap_or(true),
                queue: env
                    .get::<String>("OIDC_BACKCHANNEL_LOGOUT_QUEUE")
                    .filter(|queue| !queue.is_empty()),
                timeout: SignedDuration::from_secs(env.get("OIDC_BACKCHANNEL_LOGOUT_TIMEOUT").unwrap_or(5_i64).max(1)),
                token_ttl: SignedDuration::from_secs(
                    env.get("OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL").unwrap_or(120_i64).max(1),
                ),
                allow_private_hosts: env.get("OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS").unwrap_or(false),
            },
            token_exchange: TokenExchangeConfig {
                id_jag: TokenExchangeIdJagConfig {
                    enabled: env.get("OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED").unwrap_or(false),
                    policy: None,
                    max_ttl: SignedDuration::from_secs(
                        env.get("OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL").unwrap_or(300_i64),
                    ),
                    leeway: SignedDuration::from_secs(
                        env.get("OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY").unwrap_or(60_i64).max(0),
                    ),
                    require_confidential_client: env
                        .get("OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT")
                        .unwrap_or(true),
                },
            },
            jwt_bearer: JwtBearerConfig {
                id_jag: JwtBearerIdJagConfig::from_env(env),
            },
        }
    }

    /// A setting that can't work, which stops the application from booting.
    pub(crate) fn check(&self) -> Result<(), String> {
        self.jwt_bearer.id_jag.check()?;
        let id_jag = &self.token_exchange.id_jag;
        if id_jag.enabled {
            if id_jag.policy.is_none() {
                return Err("Issuing ID-JAGs needs a policy in OidcConfig::token_exchange.id_jag.".to_owned());
            }
            if id_jag.max_ttl < SignedDuration::from_secs(1) {
                return Err("The ID-JAG max TTL must be at least a second.".to_owned());
            }
        }
        Ok(())
    }
}

/// The package's config section.
pub(crate) fn config() -> OidcConfig {
    laravel::config().section::<OidcConfig>().clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_come_from_the_environment() {
        let config = OidcConfig::from_env(&Env::from_iter([
            ("OIDC_ID_TOKEN_MINUTES", "5"),
            ("OIDC_END_SESSION", "true"),
            ("OIDC_END_SESSION_PATH", "sign-out/"),
            ("OIDC_END_SESSION_CONFIRM", "always"),
            ("OIDC_BACKCHANNEL_LOGOUT", "true"),
            ("OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL", "300"),
        ]));

        assert_eq!(config.id_token_lifetime, SignedDuration::from_mins(5));
        assert!(config.end_session.enabled);
        assert_eq!(config.end_session.path, "/sign-out");
        assert_eq!(config.end_session.confirm, Confirm::Always);
        assert!(config.backchannel_logout.enabled);
        assert_eq!(config.backchannel_logout.token_ttl, SignedDuration::from_secs(300));
    }

    #[test]
    fn logout_is_off_and_careful_by_default() {
        let config = OidcConfig::from_env(&Env::from_iter::<[(&str, &str); 0]>([]));

        assert!(!config.end_session.enabled);
        assert_eq!(config.end_session.confirm, Confirm::Unverified);
        assert!(config.end_session.require_id_token_hint);
        assert!(!config.backchannel_logout.enabled);
        assert!(!config.backchannel_logout.allow_private_hosts);
        assert!(config.discovery && config.jwks && config.userinfo);
    }

    #[test]
    fn issuing_id_jags_needs_a_policy() {
        let mut config = OidcConfig::from_env(&Env::from_iter([("OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED", "true")]));
        assert!(config.check().unwrap_err().contains("policy"));
        assert_eq!(config.token_exchange.id_jag.max_ttl, SignedDuration::from_secs(300));
        assert_eq!(config.token_exchange.id_jag.leeway, SignedDuration::from_mins(1));
        assert!(config.token_exchange.id_jag.require_confidential_client);

        config.token_exchange.id_jag.policy = Some(IdJagPolicy::new(|_| async {
            Ok(crate::IdJagDecision::deny("invalid_target", None))
        }));
        assert_eq!(config.check(), Ok(()));
    }

    #[test]
    fn booleans_name_confirmation_modes() {
        assert_eq!(Confirm::parse("true"), Confirm::Always);
        assert_eq!(Confirm::parse("never"), Confirm::Never);
        assert_eq!(Confirm::parse("anything"), Confirm::Unverified);
    }
}
