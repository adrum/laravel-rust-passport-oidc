use std::fmt;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::middleware::PreventRequestForgery;
use passport::{Passport, PassportConfig, Scope};

use crate::config::OidcConfig;
use crate::console::{PruneSessionClients, PruneSignIns};
use crate::id_jag::IdJagKeys;
use crate::id_token::{IdTokens, OPENID};
use crate::reauth::Reauthenticate;
use crate::token_endpoint::TokenEndpoint;
use crate::{OpenIdUser, discovery, end_session, userinfo};

laravel::db::migrations!(fn migrations = "database/migrations");

/// The service provider for Passport with OpenID Connect, for the application's user model `U`.
/// Register it in place of [`passport::Passport`], whose provider it runs first:
///
/// ```ignore
/// laravel::Application::configure().with_providers(|providers| {
///     providers.add(passport_oidc::OpenIdConnect::<User>::new());
/// });
/// ```
///
/// It adds the `openid`, `profile`, `email`, `address`, and `phone` scopes, ID tokens, the
/// migrations, the `oidc:prune-session-clients` and `oidc:prune-sign-ins` commands, [`Reauthenticate`] to the `web` group,
/// and the routes:
///
/// | Route | Group | |
/// | --- | --- | --- |
/// | `GET /.well-known/openid-configuration` | none | Discovery |
/// | `GET /oauth/jwks` | none | The key set ID tokens are checked with |
/// | `GET`, `POST /oauth/userinfo` | none | The user's claims, for an access token |
/// | `GET`, `POST /oauth/logout`, with `OIDC_END_SESSION` | `web`, no CSRF token | RP-initiated logout |
///
/// Global middleware goes ahead of Passport at `POST /oauth/token`. While it issues or accepts
/// ID-JAGs, it answers the token exchange or JWT bearer grant type, and the authorization server
/// metadata, and Passport answers every other grant type. It also keeps each grant's sign-in in
/// `oidc_sign_ins`, so refreshed ID tokens say when and how the user first signed in.
pub struct OpenIdConnect<U> {
    passport: Passport<U>,
}

impl<U> OpenIdConnect<U> {
    /// The provider, with Passport's inside it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            passport: Passport::new(),
        }
    }
}

impl<U> Default for OpenIdConnect<U> {
    fn default() -> Self {
        Self::new()
    }
}

impl<U> fmt::Debug for OpenIdConnect<U> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OpenIdConnect")
    }
}

impl<U: OpenIdUser> ServiceProvider for OpenIdConnect<U> {
    fn config(&self, config: &mut Config, env: &Env) {
        self.passport.config(config, env);
        config.set(OidcConfig::from_env(env));

        let passport = config.section_mut::<PassportConfig>();
        if passport.issuer.is_none() {
            passport.issuer = env.get::<String>("OIDC_ISSUER").filter(|issuer| !issuer.is_empty());
        }
        for (id, description) in [
            (OPENID, "Sign you in with your account"),
            ("profile", "See your profile: your name, picture, and similar details"),
            ("email", "See your email address"),
            ("address", "See your postal address"),
            ("phone", "See your phone number"),
        ] {
            if passport.scope(id).is_none() {
                passport.scopes.push(Scope::new(id, description));
            }
        }
        passport.extensions.push(IdTokens::<U>::new());
    }

    fn register(&self, app: &mut Registrar) {
        self.passport.register(app);
        let settings = app.config().section::<OidcConfig>().clone();

        app.migrations().add(migrations());
        app.commands().add::<PruneSessionClients>();
        app.commands().add::<PruneSignIns>();
        app.schedule().command("oidc:prune-sign-ins").daily();
        // After the session starts, which the web group does first.
        app.middleware().web(|web| {
            web.append(Reauthenticate::<U>::new());
        });
        if settings.jwt_bearer.id_jag.enabled {
            app.singleton(async |_| Ok(IdJagKeys::default()));
        }
        // Passport answers /oauth/token and its metadata, so the ID-JAG grants, and following
        // sign-ins through refreshes, go in front of it.
        app.middleware().append(TokenEndpoint::<U>::new());
        if settings.backchannel_logout.enabled {
            app.schedule().command("oidc:prune-session-clients").daily();
        }

        app.routing().routes(move |route| {
            if settings.discovery {
                route.get("/.well-known/openid-configuration", discovery::show);
            }
            if settings.jwks {
                route.get("/oauth/jwks", discovery::jwks);
            }
            if settings.userinfo {
                route.get("/oauth/userinfo", userinfo::show::<U>);
                route.post("/oauth/userinfo", userinfo::show::<U>);
            }
        });

        let end_session = app.config().section::<OidcConfig>().end_session.clone();
        if end_session.enabled {
            app.routing().web(move |route| {
                route.get(&end_session.path, end_session::logout::<U>);
                // A logout arriving from a client's site carries no CSRF token. The confirmation
                // page posts back a one-time token instead.
                route
                    .post(&end_session.path, end_session::logout::<U>)
                    .without_middleware::<PreventRequestForgery>();
            });
        }
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        self.passport.boot(app).await?;
        let settings = app.config().section::<OidcConfig>().clone();
        settings.check().map_err(laravel::Error::msg)?;
        crate::claim_extractor()?;
        let passport = app.config().section::<PassportConfig>().clone();
        if let Some(set) = settings
            .claim_sets
            .iter()
            .find(|set| passport.scope(&set.scope).is_none())
        {
            return Err(laravel::Error::msg(format!(
                "The claim set for \"{}\" needs the scope registered with Passport too.",
                set.scope
            )));
        }
        Ok(())
    }
}
