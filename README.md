# OpenID Connect for Passport

[OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) for [Passport for Laravel for Rust](https://github.com/reusserdesign/laravel-rust-passport), after [ronvanderheijden/openid-connect](https://github.com/ronvanderheijden/openid-connect) for Laravel Passport: ID tokens from the token endpoint, claims released scope by scope, discovery, a JSON Web Key Set, userinfo, RP-initiated logout, back-channel logout, and ID-JAGs, both issuing them through a token exchange and accepting them in the JWT bearer grant.

ID tokens are RS256 JWTs signed with Passport's key and named by its JWK thumbprint ([RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638)). The authorization code, refresh token, device code, and password grants answer a request with the `openid` scope with an `id_token` beside the access token, carrying `iss`, `sub`, `aud`, `azp`, `iat`, `exp`, and `at_hash`, and from the authorization code grant, `auth_time`, `amr` and `acr` when the login records them, the client's `nonce`, and, with back-channel logout, the session's `sid`. Authorization requests' `max_age` and `acr_values` are honored.

## Install

```toml
[dependencies]
laravel-rust-passport = "0.3.2"
laravel-rust-passport-oidc = "0.3"
```

The crate is `laravel-rust-passport-oidc`, and its library is `passport_oidc`, so code uses `passport_oidc::...`.

SQLite is on by default. For MySQL or PostgreSQL, turn off the default features and turn on `database-mysql` or `database-postgres`, for Passport too.

Set Passport up as its README describes, then implement `OpenIdUser` for the user model, returning the claims a client may learn:

```rust
impl passport_oidc::OpenIdUser for User {
    async fn claims(&self) -> laravel::Result<passport_oidc::Claims> {
        Ok(passport_oidc::Claims::new()
            .with("name", &self.name)
            .with("email", &self.email)
            .with("email_verified", self.email_verified_at.is_some())
            .with("updated_at", self.updated_at.as_second()))
    }
}
```

Register `OpenIdConnect` in place of Passport's provider, whose work it does first:

```rust
laravel::Application::configure().with_providers(|providers| {
    providers.add(passport_oidc::OpenIdConnect::<User>::new());
});
```

It registers the `openid`, `profile`, `email`, `address`, and `phone` scopes with Passport, and migrations that add logout columns to `oauth_clients` and the `oidc_session_clients` and `oidc_sign_ins` tables, so run them:

```shell
laravel migrate
```

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `PASSPORT_ISSUER`, or `OIDC_ISSUER` | `APP_URL` | The issuer, in ID tokens, access tokens, logout tokens, and discovery. Set it behind a TLS-terminating proxy, since clients compare it exactly. |
| `OIDC_ID_TOKEN_MINUTES` | `60` | |
| `OIDC_ID_TOKEN_CLAIMS` | `true` | Whether ID tokens carry the scopes' claims, as well as userinfo |
| `OIDC_DISCOVERY`, `OIDC_JWKS`, `OIDC_USERINFO` | `true` | Serve each endpoint |
| `OIDC_END_SESSION` | `false` | Serve the [end session endpoint](#logout) |
| `OIDC_END_SESSION_PATH` | `/oauth/logout` | |
| `OIDC_END_SESSION_CONFIRM` | `unverified` | When to [ask the user](#asking-the-user), `unverified`, `always`, or `never` |
| `OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT` | `true` | Whether a `post_logout_redirect_uri` needs an `id_token_hint` to say which client asks |
| `OIDC_END_SESSION_DEFAULT_REDIRECT` | `/` | Where the browser goes without a registered redirect |
| `OIDC_BACKCHANNEL_LOGOUT` | `false` | Turn on [back-channel logout](#back-channel-logout) |
| `OIDC_BACKCHANNEL_LOGOUT_INCLUDE_SUBJECT` | `true` | Put `sub` in logout tokens beside `sid` |
| `OIDC_BACKCHANNEL_LOGOUT_QUEUE` | the default | The queue logout tokens are sent from |
| `OIDC_BACKCHANNEL_LOGOUT_TIMEOUT` | `5` | Seconds to wait on a client |
| `OIDC_BACKCHANNEL_LOGOUT_TOKEN_TTL` | `120` | Seconds a logout token lasts, longer than the retries take |
| `OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS` | `false` | Allow `http` and private addresses, for local development only |
| `OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED` | `false` | [Issue ID-JAGs](#issuing-id-jags), with a policy |
| `OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL` | `300` | Seconds an ID-JAG lasts at most |
| `OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY` | `60` | Seconds of clock drift allowed on the ID token's `exp` |
| `OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT` | `true` | Refuse clients without a secret |
| `OIDC_JWT_BEARER_ID_JAG_*` | | [Accept ID-JAGs](#accepting-id-jags) |

Change anything else in `with_config`, through `OidcConfig` and Passport's `PassportConfig`.

## Claims

Each scope releases the claims OpenID Connect gives it, from those `OpenIdUser::claims` returns:

| Scope | Claims |
| --- | --- |
| `profile` | `name`, `family_name`, `given_name`, `middle_name`, `nickname`, `preferred_username`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`, `updated_at` |
| `email` | `email`, `email_verified` |
| `address` | `address`, a JSON object |
| `phone` | `phone_number`, `phone_number_verified` |

Return every claim the user has; each client sees only those its scopes release. A user's claims can't replace `sub`, `iss`, `auth_time`, `amr`, `acr`, or the others the server sets.

Add scopes of your own with a `ClaimSet`, registering the scope with Passport too, or the application won't boot:

```rust
.with_config(|config, _| {
    config.section_mut::<passport::PassportConfig>().scopes.push(passport::Scope::new("company", "Your company"));
    config.section_mut::<passport_oidc::OidcConfig>().claim_sets.push(
        passport_oidc::ClaimSet::new("company", ["company_name", "company_phone"]),
    );
})
```

The four standard scopes can't be redefined.

A claim set for `openid` itself releases its claims with every ID token and userinfo answer, such as an ID of the user's other than `sub`:

```rust
config.section_mut::<passport_oidc::OidcConfig>().claim_sets.push(
    passport_oidc::ClaimSet::new("openid", ["public_id"]),
);
```

`auth_time` is when the user signed in. Record it in the application's login, after the user signs in, with how they signed in, for `amr` and `acr`. The methods are [RFC 8176](https://www.rfc-editor.org/rfc/rfc8176)'s, such as `pwd`, `otp`, `mfa`, and `hwk`, and the `acr` is the assurance level the sign-in reached, if the application names one:

```rust
passport_oidc::record_login_with(&session, user.id, None, &["pwd"]);
passport_oidc::record_login_with(&session, user.id, Some("urn:example:mfa"), &["pwd", "otp", "mfa"]);
```

A refreshed ID token says when and how the user first signed in, as OpenID Connect Core §12.2 asks, through every refresh, so an ID-JAG exchanged for one does too, though not the `nonce` or `sid`. Passport seals refresh tokens with a key only it holds, so the token endpoint's middleware keeps each grant's sign-in in `oidc_sign_ins`, by its latest access token and the SHA-256 of its refresh token, and `oidc:prune-sign-ins` deletes those whose tokens Passport purged, daily.

`passport_oidc::record_login(&session, user.id)` records the time alone. Without either, `auth_time` is when the authorization endpoint first saw the user signed in to the session, and ID tokens have no `amr` or `acr`.

### Signing in again

An authorization request may ask for a recent sign-in with `max_age`, in seconds, or for a particular assurance level with `acr_values`. A signed-in user who authenticated longer ago than `max_age`, or whose `acr` isn't one `acr_values` names, is signed out and sent to the login page, which returns them to the request once they sign in, as Passport does for `prompt=login`. Their session's `sid` carries over, so relying parties aren't sent logout tokens; someone else signing in there gets a new one.

`acr_values` only asks, so the user is sent to sign in once: whatever `acr` they sign in with then goes in the ID token, and the relying party decides whether it's enough. The login page can read `passport_oidc::requested_acr(&session)` to ask for a stronger sign-in, such as a second factor, and record what it got with `record_login_with`. A login page that doesn't record the sign-in still counts as the new sign-in.

With `prompt=none`, a user whose sign-in is older than `max_age` is sent back to the client with `login_required`, since they can't be asked to sign in. A sign-in this server didn't see, such as by a remember cookie, which starts a session without its record, never meets `max_age`.

Only an authorization request from a live client, to a redirect URI it registered (or its only one when the request names none), signs the user out, so a link from any page can't. Passport refuses the others.

`OpenIdConnect` adds the `Reauthenticate` middleware that does this to the `web` group itself, after the session starts. An authorization request with `max_age` or `acr_values` fails while it's removed, rather than being answered without them.

## Endpoints

| Route | Group | |
| --- | --- | --- |
| `GET /.well-known/openid-configuration` | none | Discovery: Passport's metadata with OpenID Connect's |
| `GET /oauth/jwks` | none | The key set, with Passport's key under its thumbprint, which ID tokens name, and under Passport's `kid`, which access tokens name |
| `GET`, `POST /oauth/userinfo` | none | The user's `sub` and the claims the access token's scopes release. The token goes in the `Authorization: Bearer` header and needs the `openid` scope. |
| `GET`, `POST /oauth/logout` | `web`, without the CSRF check | [RP-initiated logout](#logout), with `OIDC_END_SESSION` |

Passport's own routes, such as `/oauth/authorize` and `/oauth/token`, stay as they are. Allow the new paths in the application's CORS settings with Passport's.

Global middleware goes ahead of Passport at `POST /oauth/token`. While ID-JAGs are issued or accepted, it answers their grant types, and Passport answers every other grant type, and it keeps each grant's sign-in for its refreshed ID tokens. It also serves Passport's `/.well-known/oauth-authorization-server` with the ID-JAG grants that are on, and `/oauth/jwks` as its `jwks_uri`, since Passport's own key set lacks the `kid` ID tokens and ID-JAGs name, and an authorization server that accepts ID-JAGs finds the issuer's keys through this metadata first.

## Issuing ID-JAGs

A client can exchange an ID token this provider issued it for an Identity Assertion JWT Authorization Grant (ID-JAG, [draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)) addressed to another authorization server that trusts this one, through a token exchange ([RFC 8693](https://datatracker.ietf.org/doc/html/rfc8693)). It presents the ID-JAG there for an access token for the same user, who doesn't sign in again, as an enterprise IdP does for MCP's enterprise-managed authorization:

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&requested_token_type=urn:ietf:params:oauth:token-type:id-jag
&subject_token=<id_token>
&subject_token_type=urn:ietf:params:oauth:token-type:id_token
&audience=<the other authorization server's issuer>
&resource=<optional>
&scope=<scopes at that server>
```

Turn it on with `OIDC_TOKEN_EXCHANGE_ID_JAG_ENABLED=true` and a policy, which decides each exchange, or the application won't boot:

```rust
.with_config(|config, _| {
    config.section_mut::<passport_oidc::OidcConfig>().token_exchange.id_jag.policy =
        Some(passport_oidc::IdJagPolicy::new(|request| async move {
            if request.audience != "https://tools.example.com" {
                return Ok(passport_oidc::IdJagDecision::deny("invalid_target", None));
            }
            let user = request.user::<User>().expect("the application's user");
            Ok(passport_oidc::IdJagDecision::allow(
                "client-id-at-tools",
                request.scopes.clone(),
                Some(laravel::time::SignedDuration::from_mins(5)),
                passport_oidc::Claims::new()
                    .with("email", &user.email)
                    .with("email_verified", user.email_verified_at.is_some()),
            ))
        }));
})
```

A policy may narrow the scopes asked for, but not widen them, and refuse with `invalid_target`, `invalid_scope`, `invalid_grant`, or `unauthorized_client`. Its extra claims can't replace the ones the grant sets. Send `email_verified` as a boolean, since receivers match users by email only when it's `true`.

Before asking the policy, the grant checks that:

- the client authenticated, as at Passport's grants, and holds `urn:ietf:params:oauth:grant-type:token-exchange` among its grant types
- the client is confidential, unless `OIDC_TOKEN_EXCHANGE_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT=false`
- the ID token is one this provider signed, with its issuer, issued to that client (its `aud` and `azp`, which an access token lacks), and unexpired, give or take `OIDC_TOKEN_EXCHANGE_ID_JAG_LEEWAY` seconds
- the user can still be found, and may still connect the client, by `OAuthUser::may_connect`

The ID-JAG is signed with the key and `kid` that sign ID tokens, with the header `typ` `oauth-id-jag+jwt`, and carries `iss`, `sub`, `aud`, `client_id` (the client's ID at the other server), `jti`, `iat`, `exp`, `resource` and `scope` when set, and `auth_time`, `amr`, and `acr` copied from the ID token. It lasts as long as the policy says, at most `OIDC_TOKEN_EXCHANGE_ID_JAG_MAX_TTL` seconds. The answer is `access_token`, `issued_token_type`, `token_type` `N_A`, and `expires_in`, with `scope` when it differs from what was asked, and `Cache-Control: no-store`. Nothing is stored: `IdJagIssued` is dispatched for each one, for an audit log.

Discovery and the authorization server metadata then list the grant type in `grant_types_supported`, and `identity_chaining_requested_token_types_supported`.

## Accepting ID-JAGs

The provider can also play the other side: accept ID-JAGs that a trusted enterprise IdP issued, in the JWT bearer grant ([RFC 7523](https://datatracker.ietf.org/doc/html/rfc7523)), and answer with a Passport access token for its own user, bound to one of its resources, such as its MCP server:

```
POST /oauth/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&assertion=<ID-JAG>
&scope=<optional, a subset of the ID-JAG's scope>
&resource=<optional, must match the ID-JAG's resource>
```

Turn it on, name the resources and the issuers to trust, and give a subject resolver, which finds the user an ID-JAG is for, or the application won't boot:

```ini
OIDC_JWT_BEARER_ID_JAG_ENABLED=true
OIDC_JWT_BEARER_ID_JAG_RESOURCES=https://app.example.com/mcp
OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS=acme-id
OIDC_JWT_BEARER_ID_JAG_ACME_ID_ISSUER=https://id.example.com
OIDC_JWT_BEARER_ID_JAG_ACME_ID_SUBJECT_CLAIM=public_id
OIDC_JWT_BEARER_ID_JAG_ACME_ID_ALLOW_EMAIL_FALLBACK=true
```

```rust
.with_config(|config, _| {
    config.section_mut::<passport_oidc::OidcConfig>().jwt_bearer.id_jag.subject_resolver =
        Some(passport_oidc::SubjectResolver::new(|subject| async move {
            if let Some(user) = User::query().filter(User::acme_id.eq(subject.subject.clone())).first().await? {
                return Ok(Some(user.id));
            }
            let Some(email) = subject.email_fallback().map(str::to_owned) else {
                return Ok(None);
            };
            Ok(User::query().filter(User::email.eq(email)).first().await?.map(|user| user.id))
        }));
})
```

Match on `subject`, the value of the issuer's subject claim, first, and on the email only through `email_fallback()`, which gives it when the issuer allows the fallback, and `email_verified` is JSON `true`, or the issuer is trusted not to need it. Return `None` when there's no user. The resolver may create the user, but two requests replaying one ID-JAG can both reach it, so find before creating. A user who may not connect the client, by `OAuthUser::may_connect`, is refused too.

| Variable | Default | |
| --- | --- | --- |
| `OIDC_JWT_BEARER_ID_JAG_AUDIENCE` | the issuer | What an ID-JAG's `aud` must equal |
| `OIDC_JWT_BEARER_ID_JAG_ALGORITHMS` | `RS256,ES256` | Also `RS384`, `RS512`, or `ES384`. Never `none` or HMAC. |
| `OIDC_JWT_BEARER_ID_JAG_LEEWAY` | `60` | Seconds of clock drift allowed on `exp`, `iat`, and `nbf` |
| `OIDC_JWT_BEARER_ID_JAG_MAX_LIFETIME` | `600` | The longest an ID-JAG may be valid for, in seconds |
| `OIDC_JWT_BEARER_ID_JAG_RESOURCES` | none | The resources tokens may be for. Required. |
| `OIDC_JWT_BEARER_ID_JAG_DEFAULT_RESOURCE` | none | The resource when neither the ID-JAG nor the request names one |
| `OIDC_JWT_BEARER_ID_JAG_ISSUE_REFRESH_TOKEN` | `false` | Also issue a refresh token, which stays bound to the resource |
| `OIDC_JWT_BEARER_ID_JAG_REQUIRE_CONFIDENTIAL_CLIENT` | `true` | Refuse clients without a secret |
| `OIDC_JWT_BEARER_ID_JAG_JWKS_CACHE_TTL` | `3600` | Seconds an issuer's keys are kept |
| `OIDC_JWT_BEARER_ID_JAG_ALLOW_PRIVATE_HOSTS` | `false` | Fetch issuers' metadata and keys from private addresses and over plain HTTP, in local development |
| `OIDC_JWT_BEARER_ID_JAG_TRUSTED_ISSUERS` | none | The issuers to trust, by name. Required. |

Each trusted issuer reads `OIDC_JWT_BEARER_ID_JAG_{NAME}_ISSUER` (required), `_JWKS_URI` (found from the issuer's RFC 8414 metadata, then its OpenID Connect discovery, unless set), `_ALLOWED_CLIENT_IDS` (any client unless set), `_SUBJECT_CLAIM` (`sub`), `_ALLOW_EMAIL_FALLBACK`, and `_TRUST_UNVERIFIED_EMAIL`. They're `JwtBearerIdJagConfig` and `TrustedIssuer` in `with_config`, too.

Add `urn:ietf:params:oauth:grant-type:jwt-bearer` to the grant types of each client that presents ID-JAGs. Its ID must be the `client_id` the IdP puts in them for this provider.

An ID-JAG is refused with `invalid_grant`, `The assertion is invalid.`, unless its header's `typ` is `oauth-id-jag+jwt` and its `alg` allowed; its `iss` is trusted; it has no `cnf`; a key the issuer publishes signed it; it has `iss`, `sub`, `aud`, `client_id`, `jti`, `exp`, and `iat`; its `aud` names this server alone; it's current, and valid no longer than the maximum; and its `client_id` is the client that authenticated. The reason is logged, as one of `malformed`, `typ`, `alg`, `iss`, `cnf`, `kid`, `jwks`, `jwk`, `signature`, `claims`, `aud`, `exp`, `iat`, `nbf`, `lifetime`, `client_id`, `resource`, `scope`, or `replay`, the same as [openid-connect](https://github.com/adrum/openid-connect)'s, with whose conformance cases the grant is tested. `passport_oidc::verify_id_jag` runs the same checks, without spending the ID-JAG. Then:

- **`access_denied`:** a client the issuer doesn't allow, or a user the resolver doesn't find.
- **`invalid_target`:** a resource that isn't one of the resources. It's the ID-JAG's, which the request may repeat but not change, or else the request's, or else the default.
- **`invalid_scope`:** a requested scope that isn't in the ID-JAG's, or isn't one Passport knows.
- **Replay:** the `jti` is spent last, in the cache, until the ID-JAG expires, so a request refused for its scope or resource can be corrected and sent again. Use a shared cache store when more than one server runs.

The token's `aud` is the resource, so Passport's guard accepts it only on that resource's routes. With `openid` in its scopes, an ID token comes with it. A refresh token is a random secret kept as its hash, which Passport's refresh token grant accepts, since the refresh tokens Passport seals itself need a key only Passport holds; the client needs the `refresh_token` grant type to use it. Issuers' metadata and keys are fetched over HTTPS from public addresses only, checked as each connection is made, without following redirects.

The authorization server metadata, at `/.well-known/oauth-authorization-server` and in discovery, then lists the grant type and `authorization_grant_profiles_supported`.

## Logout

With `OIDC_END_SESSION=true`, [RP-Initiated Logout](https://openid.net/specs/openid-connect-rpinitiated-1_0.html) is served at `/oauth/logout` and named in discovery as `end_session_endpoint`. It always ends the user's session. Its parameters decide only where the browser goes afterwards:

- `id_token_hint`: an ID token this server issued, whose signature and issuer are checked and whose `aud` names the client. Its expiry isn't, since by the time a user logs out it usually has.
- `post_logout_redirect_uri`: followed only when it exactly matches one the client registered. Anything else goes to `OIDC_END_SESSION_DEFAULT_REDIRECT`.
- `state`: added to the redirect.
- `client_id`: names the client without a hint only when `OIDC_END_SESSION_REQUIRE_ID_TOKEN_HINT=false`, since anyone can claim to be any client.

Register a client's logout URIs in code:

```rust
passport_oidc::clients::register_logout(&client, &passport_oidc::clients::LogoutRegistration {
    post_logout_redirect_uris: vec!["https://app.example.com/signed-out".into()],
    backchannel_logout_uri: Some("https://app.example.com/oidc/backchannel-logout".into()),
    backchannel_logout_session_required: true,
}).await?;
```

They're kept in `oauth_clients`, in `post_logout_redirect_uris` (a JSON array; a list separated by spaces or commas, as a PHP application may have written, is read too), `backchannel_logout_uri`, and `backchannel_logout_session_required`.

Call `passport_oidc::logout(&auth, &session)` from the application's own logout, so signing out there tells clients too.

### Asking the user

The spec requires asking the user when there's no `id_token_hint`, or it's for someone else, so that a page can't sign users out with `<img src="https://op.example/oauth/logout">`. `OIDC_END_SESSION_CONFIRM` decides:

| Value | |
| --- | --- |
| `unverified` | Ask unless a verified `id_token_hint` names the signed-in user, which every real RP-initiated logout has |
| `always` | Always ask |
| `never` | Never ask |

A guest is never asked. The application renders the Inertia page `oauth/logout`, which gets `client` (`id` and `name`, or `null`), `confirmation`, `logoutUrl`, and `cancelUrl`. Confirm with a native form post of `confirmation` to `logoutUrl`. The request is parked in the session meanwhile, so a changed form can't swap in another redirect, and each confirmation token works once. Declining stays here: a link to `cancelUrl` will do, since the spec gives the client no way to hear "no".

## Back-channel logout

With `OIDC_BACKCHANNEL_LOGOUT=true`, ending a session here, at the end session endpoint or through `passport_oidc::logout`, posts a signed logout token to each client that received an ID token for that session and registered a `backchannel_logout_uri`, as [Back-Channel Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html) describes. ID tokens then carry `sid`, and discovery says `backchannel_logout_supported` and `backchannel_logout_session_supported`.

- The session's `sid` is random, kept in the session, so it lasts as long as the session, through sign-in's new session ID, and says nothing about the session cookie.
- Which clients took part is recorded in `oidc_session_clients` when each exchanges its code, and only they are told. The record goes once the logout is sent, and `oidc:prune-session-clients` deletes those of abandoned sessions, daily, after twice the session lifetime.
- Logout tokens are typed `logout+jwt` and carry `iss`, `aud`, `iat`, `exp`, a random `jti`, `events`, `sid`, and `sub`, and never a `nonce`.
- Each is posted from the queue by the `SendLogoutToken` job, as a form with `Cache-Control: no-cache, no-store`, without following redirects. A failure is retried after 5, 15, and 45 seconds, within the token's lifetime, and logged when it gives up. Run a queue worker.
- A logout URI must be `https`, and resolve only to public addresses, so a client's registration can't aim this server's requests at its own network. `OIDC_BACKCHANNEL_LOGOUT_ALLOW_PRIVATE_HOSTS=true` lifts both for local development.

## Testing an application

With the `testing` feature, `passport_oidc::testing` reads the ID tokens and logout tokens an application issues, checked as a client would: their signature, `kid`, `typ`, and issuer.

```toml
[dev-dependencies]
laravel-rust-passport-oidc = { version = "0.3", features = ["testing"] }
```

```rust
let claims = app.scope(async || passport_oidc::testing::id_token_claims(&id_token).await).await;
assert_eq!(claims["email"], "taylor@example.com");
```

`passport_oidc::issue_id_token(&client, &user, ["openid"])` signs an ID token for a client and user as a refresh would, without a `nonce`, `sid`, `auth_time`, `amr`, `acr`, or `at_hash`, skipping the grants' checks, such as for an `id_token_hint` or a token exchange's `subject_token` in a test.

## Testing this package

```shell
cargo test --all-features
```

The tests use SQLite in memory, and local HTTP servers as a client's back-channel logout endpoint and an IdP's keys. The ID-JAG conformance cases in `tests/fixtures/id_jag_vectors.json` are openid-connect's, shared with the Go and Rust libraries. To run them on PostgreSQL or MySQL, name a database in `OIDC_TEST_DATABASE_URL`, and each test borrows a copy beside it, which it creates and wipes:

```shell
OIDC_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/passport_oidc cargo test --all-features
```

## Compared with ronvanderheijden/openid-connect

The same features, as Passport for Rust has them:

- One provider, `OpenIdConnect`, in place of Passport's, as the PHP package's `PassportServiceProvider` replaces Laravel Passport's. ID tokens, the `nonce`, and `sid` go through Passport's extension hooks rather than replacing its response type and auth code grant.
- Claims come from `OpenIdUser::claims` on the user model, rather than an identity entity and repository. Claim sets and the protected standard scopes are the same.
- ID tokens are always RS256 with Passport's RSA key; the PHP package's configurable signer, such as HMAC, isn't offered.
- Beyond the PHP package: a userinfo endpoint (PHP leaves it to the application), `at_hash`, `auth_time`, `amr`, `acr`, and `azp` in ID tokens, `max_age` and `acr_values`, and discovery's `claims_supported`.
- ID-JAGs both ways, as openid-connect's `next` branch does: the token exchange that issues them, and the JWT bearer grant that accepts them.
- `amr` and `acr` travel in the authorization code with `nonce` and `auth_time`, so they need no table. Passport's device flow carries nothing for extensions, so a device's ID token has no `auth_time`, `amr`, or `acr`.
- The key set at `/oauth/jwks` names Passport's key by its thumbprint, as the PHP package's does, and also by Passport's own `kid`, so one key set checks access tokens too.
- Logout registration lives in columns this package's migrations add to `oauth_clients`, where the PHP package leaves adding them to the application. Existing PHP columns are kept.
- The confirmation page is an Inertia page rather than a Blade view, and RP-initiated logout is configured through the environment rather than `config/openid.php`. The issuer is Passport's, one value everywhere, as the PHP package's `Issuer` resolves it.
- Back-channel logout is the same: the session-client table, `sid` only when it's on, logout tokens on the queue with the same retries and token lifetime, the same checks on logout URIs, and pruning, scheduled here.

Not supported, as in the PHP package: hybrid and implicit `id_token` response types, `prompt=select_account`, the `claims` and `request` parameters, front-channel logout, and encrypted ID tokens.

## License

MIT. See [LICENSE](LICENSE).
