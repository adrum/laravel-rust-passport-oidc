//! Claims: what a user's ID token and userinfo say about them, released scope by scope. The
//! `profile`, `email`, `address`, and `phone` scopes release the claims OpenID Connect Core
//! [§5.4](https://openid.net/specs/openid-connect-core-1_0.html#ScopeClaims) gives them, and an
//! application may add scopes of its own with [`ClaimSet`].

use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};

/// The scopes OpenID Connect defines claims for, which [`ClaimSet`]s can't redefine.
pub const STANDARD_SCOPES: [&str; 4] = ["profile", "email", "address", "phone"];

/// What a user says about themselves, such as `email` and `name`, before scopes decide which
/// claims a client sees.
///
/// ```
/// let claims = passport_oidc::Claims::new()
///     .with("name", "Taylor Otwell")
///     .with("email", "taylor@example.com")
///     .with("email_verified", true);
///
/// assert_eq!(claims.get("email").unwrap(), "taylor@example.com");
/// ```
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Claims(Map<String, Value>);

impl Claims {
    /// No claims.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The claims with `name` set to `value`. A `None` leaves the claim out.
    #[must_use]
    pub fn with(mut self, name: impl Into<String>, value: impl Serialize) -> Self {
        self.insert(name, value);
        self
    }

    /// Set `name` to `value`. A value that serializes to `null`, such as `None`, removes it.
    pub fn insert(&mut self, name: impl Into<String>, value: impl Serialize) {
        let name = name.into();
        match serde_json::to_value(value) {
            Ok(Value::Null) | Err(_) => {
                self.0.remove(&name);
            }
            Ok(value) => {
                self.0.insert(name, value);
            }
        }
    }

    /// The claim `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name)
    }

    /// The claims as a JSON object.
    #[must_use]
    pub fn into_map(self) -> Map<String, Value> {
        self.0
    }
}

impl From<Map<String, Value>> for Claims {
    fn from(map: Map<String, Value>) -> Self {
        Self(map)
    }
}

/// A JSON object's fields as claims. Anything other than an object has none.
impl From<Value> for Claims {
    fn from(value: Value) -> Self {
        match value {
            Value::Object(map) => Self(map),
            _ => Self::default(),
        }
    }
}

/// A scope and the claims it releases, such as a `company` scope releasing `company_name`.
///
/// ```ignore
/// .with_config(|config, _| {
///     config.section_mut::<passport::PassportConfig>().scopes.push(passport::Scope::new("company", "Your company"));
///     config.section_mut::<passport_oidc::OidcConfig>().claim_sets.push(
///         passport_oidc::ClaimSet::new("company", ["company_name", "company_phone"]),
///     );
/// })
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimSet {
    /// The scope that releases the claims.
    pub scope: String,
    /// The claims it releases.
    pub claims: Vec<String>,
}

impl ClaimSet {
    /// The claims `scope` releases.
    #[must_use]
    pub fn new(scope: impl Into<String>, claims: impl IntoIterator<Item = impl Into<String>>) -> Self {
        Self {
            scope: scope.into(),
            claims: claims.into_iter().map(Into::into).collect(),
        }
    }

    /// The `profile` scope's claims.
    #[must_use]
    pub fn profile() -> Self {
        Self::new(
            "profile",
            [
                "name",
                "family_name",
                "given_name",
                "middle_name",
                "nickname",
                "preferred_username",
                "profile",
                "picture",
                "website",
                "gender",
                "birthdate",
                "zoneinfo",
                "locale",
                "updated_at",
            ],
        )
    }

    /// The `email` scope's claims.
    #[must_use]
    pub fn email() -> Self {
        Self::new("email", ["email", "email_verified"])
    }

    /// The `address` scope's claim, a JSON object of the postal address's parts.
    #[must_use]
    pub fn address() -> Self {
        Self::new("address", ["address"])
    }

    /// The `phone` scope's claims.
    #[must_use]
    pub fn phone() -> Self {
        Self::new("phone", ["phone_number", "phone_number_verified"])
    }
}

/// A [`ClaimSet`] that tries to redefine one of the [standard scopes](STANDARD_SCOPES).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedScope(pub String);

impl fmt::Display for ProtectedScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "The \"{}\" scope's claims are OpenID Connect's, and can't be redefined.",
            self.0
        )
    }
}

impl std::error::Error for ProtectedScope {}

/// The claim sets in force: the standard ones, then the application's.
#[derive(Clone, Debug)]
pub struct ClaimExtractor {
    sets: Vec<ClaimSet>,
}

impl ClaimExtractor {
    /// The standard claim sets with `custom` added.
    ///
    /// # Errors
    ///
    /// Fails when a custom set names a [standard scope](STANDARD_SCOPES).
    pub fn new(custom: impl IntoIterator<Item = ClaimSet>) -> Result<Self, ProtectedScope> {
        let mut extractor = Self {
            sets: vec![
                ClaimSet::profile(),
                ClaimSet::email(),
                ClaimSet::address(),
                ClaimSet::phone(),
            ],
        };
        for set in custom {
            extractor.add(set)?;
        }
        Ok(extractor)
    }

    /// Add a claim set, replacing an earlier custom one for the same scope.
    ///
    /// # Errors
    ///
    /// Fails when it names a [standard scope](STANDARD_SCOPES).
    pub fn add(&mut self, set: ClaimSet) -> Result<(), ProtectedScope> {
        if STANDARD_SCOPES.contains(&set.scope.as_str()) {
            return Err(ProtectedScope(set.scope));
        }
        self.sets.retain(|existing| existing.scope != set.scope);
        self.sets.push(set);
        Ok(())
    }

    /// The claim set for `scope`.
    #[must_use]
    pub fn claim_set(&self, scope: &str) -> Option<&ClaimSet> {
        self.sets.iter().find(|set| set.scope == scope)
    }

    /// Every claim some scope releases, for discovery's `claims_supported`.
    #[must_use]
    pub fn claim_names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = Vec::new();
        for claim in self.sets.iter().flat_map(|set| &set.claims) {
            if !names.contains(&claim.as_str()) {
                names.push(claim);
            }
        }
        names
    }

    /// The claims of `claims` that `scopes` release.
    #[must_use]
    pub fn extract(&self, scopes: &[String], claims: &Claims) -> Map<String, Value> {
        let mut released = Map::new();
        for set in scopes.iter().filter_map(|scope| self.claim_set(scope)) {
            for name in &set.claims {
                if let Some(value) = claims.get(name) {
                    released.insert(name.clone(), value.clone());
                }
            }
        }
        released
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn scopes(scopes: &[&str]) -> Vec<String> {
        scopes.iter().map(|scope| (*scope).to_owned()).collect()
    }

    fn jon() -> Claims {
        Claims::from(json!({
            "name": "Jon Snow",
            "nickname": "The Bastard of Winterfell",
            "email": "jon.snow@example.com",
            "email_verified": true,
            "phone_number": "0031 493 123 456",
            "address": { "formatted": "Castle Black, The North" },
            "what_he_knows": "Nothing!",
        }))
    }

    #[test]
    fn scopes_release_their_claims_only() {
        let extractor = ClaimExtractor::new([]).unwrap();

        assert_eq!(
            Value::Object(extractor.extract(&scopes(&["openid", "email"]), &jon())),
            json!({ "email": "jon.snow@example.com", "email_verified": true })
        );
        assert_eq!(
            Value::Object(extractor.extract(&scopes(&["profile", "address"]), &jon())),
            json!({ "name": "Jon Snow", "nickname": "The Bastard of Winterfell", "address": { "formatted": "Castle Black, The North" } })
        );
        assert!(extractor.extract(&scopes(&["openid"]), &jon()).is_empty());
    }

    #[test]
    fn custom_claim_sets_release_custom_claims() {
        let extractor = ClaimExtractor::new([ClaimSet::new("knowledge", ["what_he_knows"])]).unwrap();

        assert_eq!(
            Value::Object(extractor.extract(&scopes(&["knowledge"]), &jon())),
            json!({ "what_he_knows": "Nothing!" })
        );
        assert!(extractor.claim_names().contains(&"what_he_knows"));
    }

    #[test]
    fn an_openid_claim_set_releases_with_openid_alone() {
        let extractor = ClaimExtractor::new([ClaimSet::new("openid", ["what_he_knows"])]).unwrap();

        assert_eq!(
            Value::Object(extractor.extract(&scopes(&["openid"]), &jon())),
            json!({ "what_he_knows": "Nothing!" })
        );
    }

    #[test]
    fn standard_scopes_cannot_be_redefined() {
        let error = ClaimExtractor::new([ClaimSet::new("email", ["password"])]).unwrap_err();

        assert_eq!(error, ProtectedScope("email".to_owned()));
    }

    #[test]
    fn missing_values_are_left_out() {
        let claims = Claims::new()
            .with("email", "a@example.com")
            .with("name", None::<String>);

        assert_eq!(claims.get("name"), None);
        assert_eq!(claims.into_map().len(), 1);
    }
}
