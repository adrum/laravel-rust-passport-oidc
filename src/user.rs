use std::future::Future;

use passport::OAuthUser;

use crate::Claims;

/// What OpenID Connect needs from the application's user model, beyond Passport's [`OAuthUser`]:
/// the claims a client may learn about the user. The user's ID is always their `sub`.
///
/// ```ignore
/// impl passport_oidc::OpenIdUser for User {
///     async fn claims(&self) -> laravel::Result<passport_oidc::Claims> {
///         Ok(passport_oidc::Claims::new()
///             .with("name", &self.name)
///             .with("email", &self.email)
///             .with("email_verified", self.email_verified_at.is_some())
///             .with("updated_at", self.updated_at.as_second()))
///     }
/// }
/// ```
///
/// Return every claim the user has. Each client sees only those its token's scopes release:
/// `name` with `profile`, `email` with `email`, and so on, as [`ClaimSet`](crate::ClaimSet)s
/// define.
pub trait OpenIdUser: OAuthUser {
    /// The user's claims, such as `name`, `email`, `address`, and `phone_number`.
    fn claims(&self) -> impl Future<Output = laravel::Result<Claims>> + Send;
}
