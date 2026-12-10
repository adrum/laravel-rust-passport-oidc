//! OpenID Connect for [Passport](https://crates.io/crates/laravel-rust-passport), as
//! `ronvanderheijden/openid-connect` is for Laravel Passport: Passport's token endpoint answers
//! grants with the `openid` scope with ID tokens, and the application serves discovery, a key
//! set, userinfo, and, when turned on, RP-initiated and back-channel logout, and ID-JAGs: issuing
//! them through a token exchange, and accepting them in the JWT bearer grant.
//!
//! Register [`OpenIdConnect`] in place of Passport's provider, and implement [`OpenIdUser`] for
//! the user model as well as [`passport::OAuthUser`]:
//!
//! ```ignore
//! impl passport_oidc::OpenIdUser for User {
//!     async fn claims(&self) -> laravel::Result<passport_oidc::Claims> {
//!         Ok(passport_oidc::Claims::new()
//!             .with("name", &self.name)
//!             .with("email", &self.email)
//!             .with("email_verified", self.email_verified_at.is_some()))
//!     }
//! }
//!
//! laravel::Application::configure().with_providers(|providers| {
//!     providers.add(passport_oidc::OpenIdConnect::<User>::new());
//! });
//! ```
//!
//! ID tokens are RS256 JWTs signed with Passport's key, named by its JWK thumbprint. They carry
//! `iss`, `sub`, `aud`, `azp`, `iat`, `exp`, `at_hash`, and, from the authorization code grant,
//! `auth_time`, `amr` and `acr` when the login recorded them, the client's `nonce`, and, with
//! back-channel logout, the session's `sid`, as well as the claims the token's scopes release.

mod backchannel;
mod claims;
pub mod clients;
mod config;
mod console;
mod discovery;
mod end_session;
mod id_jag;
mod id_token;
mod issuer;
pub mod jwt;
mod provider;
mod reauth;
mod session;
mod sign_ins;
#[cfg(feature = "testing")]
pub mod testing;
mod token_endpoint;
mod user;
mod userinfo;

pub use backchannel::{LOGOUT_EVENT, SendLogoutToken, clients_for, logout_token, notify};
pub use claims::{ClaimExtractor, ClaimSet, Claims, ProtectedScope, STANDARD_SCOPES};
pub use config::{
    BackchannelLogoutConfig, Confirm, EndSessionConfig, OidcConfig, TokenExchangeConfig, TokenExchangeIdJagConfig,
};
pub use discovery::openid_configuration;
pub use end_session::LogoutInput;
pub use id_jag::{
    GRANT_PROFILE_ID_JAG, GRANT_TYPE_JWT_BEARER, ID_JAG_TYPE, IdJag, IdJagDecision, IdJagError, IdJagGrant,
    IdJagIssued, IdJagPolicy, IdJagRequest, IdJagSubject, JwtBearerConfig, JwtBearerIdJagConfig, SubjectResolver,
    TOKEN_TYPE_ID_JAG, TOKEN_TYPE_ID_TOKEN, TrustedIssuer, verify_id_jag,
};
pub use id_token::{OPENID, issue_id_token};
pub use issuer::issuer;
pub use provider::OpenIdConnect;
pub use reauth::Reauthenticate;
pub use session::{existing_session_id, record_login, record_login_with, requested_acr, session_id};
pub use token_endpoint::{GRANT_TYPE_TOKEN_EXCHANGE, authorization_server_metadata};
pub use user::OpenIdUser;

use laravel::auth::Auth;
use laravel::session::Session;

/// The claim sets in force: the standard scopes', then [`OidcConfig::claim_sets`].
///
/// # Errors
///
/// Fails when a configured claim set redefines a standard scope.
pub fn claim_extractor() -> laravel::Result<ClaimExtractor> {
    ClaimExtractor::new(config::config().claim_sets).map_err(|error| laravel::Error::msg(error.to_string()))
}

/// Log the user out of this server and tell the clients that shared their session, as the end
/// session endpoint does. Use it in the application's own logout, so signing out there signs
/// the user out of clients too:
///
/// ```ignore
/// pub async fn destroy(auth: Auth<User>, session: Session) -> laravel::Result<Redirect> {
///     passport_oidc::logout(&auth, &session).await?;
///     Ok(Redirect::to("/"))
/// }
/// ```
///
/// # Errors
///
/// Fails when logging out does. Telling clients is queued and only logged when it fails, since
/// the user is signed out here whatever happens next.
pub async fn logout<U: OpenIdUser>(auth: &Auth<U>, session: &Session) -> laravel::Result<()> {
    // Read first: logging out empties the session and forgets the user.
    let session_id = existing_session_id(session);
    let subject = auth.id().await?.map(|id| id.to_string());
    if subject.is_some() {
        auth.logout().await?;
    } else {
        session.invalidate()?;
    }
    if let Err(error) = notify(session_id.as_deref(), subject.as_deref()).await {
        tracing::warn!(%error, "Back-channel logout couldn't tell clients of a logout.");
    }
    Ok(())
}
