//! OpenID Connect for [Passport](https://crates.io/crates/laravel-rust-passport), as
//! `ronvanderheijden/openid-connect` is for Laravel Passport.

mod claims;
mod user;

pub use claims::{ClaimExtractor, ClaimSet, Claims, ProtectedScope, STANDARD_SCOPES};
pub use user::OpenIdUser;
