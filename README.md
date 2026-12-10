# OpenID Connect for Passport

[OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html) for [Passport for Laravel for Rust](https://github.com/reusserdesign/laravel-rust-passport), after [ronvanderheijden/openid-connect](https://github.com/ronvanderheijden/openid-connect) for Laravel Passport: ID tokens from the token endpoint, claims released scope by scope, discovery, a JSON Web Key Set, userinfo, RP-initiated logout, and back-channel logout.

ID tokens are RS256 JWTs signed with Passport's key and named by its JWK thumbprint ([RFC 7638](https://datatracker.ietf.org/doc/html/rfc7638)). The authorization code, refresh token, device code, and password grants answer a request with the `openid` scope with an `id_token` beside the access token, carrying `iss`, `sub`, `aud`, `azp`, `iat`, `exp`, and `at_hash`, and from the authorization code grant, `auth_time`, the client's `nonce`, and, with back-channel logout, the session's `sid`.

## Install

```toml
[dependencies]
laravel-rust-passport = "0.3.1"
laravel-rust-passport-oidc = "0.1"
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

It registers the `openid`, `profile`, `email`, `address`, and `phone` scopes with Passport, and migrations that add logout columns to `oauth_clients` and the `oidc_session_clients` table, so run them:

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

Change anything else in `with_config`, through `OidcConfig` and Passport's `PassportConfig`.

## Claims

Each scope releases the claims OpenID Connect gives it, from those `OpenIdUser::claims` returns:

| Scope | Claims |
| --- | --- |
| `profile` | `name`, `family_name`, `given_name`, `middle_name`, `nickname`, `preferred_username`, `profile`, `picture`, `website`, `gender`, `birthdate`, `zoneinfo`, `locale`, `updated_at` |
| `email` | `email`, `email_verified` |
| `address` | `address`, a JSON object |
| `phone` | `phone_number`, `phone_number_verified` |

Return every claim the user has; each client sees only those its scopes release. A user's claims can't replace `sub`, `iss`, or the others the server sets.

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

`auth_time` is when the user signed in. Record it in the application's login, after the user signs in:

```rust
passport_oidc::record_login(&session, user.id);
```

Without it, `auth_time` is when the authorization endpoint first saw the user signed in to the session.

## Endpoints

| Route | Group | |
| --- | --- | --- |
| `GET /.well-known/openid-configuration` | none | Discovery: Passport's metadata with OpenID Connect's |
| `GET /oauth/jwks` | none | The key set, with Passport's key under its thumbprint, which ID tokens name, and under Passport's `kid`, which access tokens name |
| `GET`, `POST /oauth/userinfo` | none | The user's `sub` and the claims the access token's scopes release. The token goes in the `Authorization: Bearer` header and needs the `openid` scope. |
| `GET`, `POST /oauth/logout` | `web`, without the CSRF check | [RP-initiated logout](#logout), with `OIDC_END_SESSION` |

Passport's own routes, such as `/oauth/authorize` and `/oauth/token`, stay as they are. Allow the new paths in the application's CORS settings with Passport's.

While ID-JAGs are issued, global middleware answers `POST /oauth/token` for their grant type ahead of Passport, which answers every other grant type, and serves Passport's `/.well-known/oauth-authorization-server` with the grant added.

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
laravel-rust-passport-oidc = { version = "0.1", features = ["testing"] }
```

```rust
let claims = app.scope(async || passport_oidc::testing::id_token_claims(&id_token).await).await;
assert_eq!(claims["email"], "taylor@example.com");
```

## Testing this package

```shell
cargo test --all-features
```

The tests use SQLite in memory, and a local HTTP server as a client's back-channel logout endpoint. To run them on PostgreSQL or MySQL, name a database in `OIDC_TEST_DATABASE_URL`, and each test borrows a copy beside it, which it creates and wipes:

```shell
OIDC_TEST_DATABASE_URL=postgres://postgres@127.0.0.1/passport_oidc cargo test --all-features
```

## Compared with ronvanderheijden/openid-connect

The same features, as Passport for Rust has them:

- One provider, `OpenIdConnect`, in place of Passport's, as the PHP package's `PassportServiceProvider` replaces Laravel Passport's. ID tokens, the `nonce`, and `sid` go through Passport's extension hooks rather than replacing its response type and auth code grant.
- Claims come from `OpenIdUser::claims` on the user model, rather than an identity entity and repository. Claim sets and the protected standard scopes are the same.
- ID tokens are always RS256 with Passport's RSA key; the PHP package's configurable signer, such as HMAC, isn't offered.
- Beyond the PHP package: a userinfo endpoint (PHP leaves it to the application), `at_hash`, `auth_time`, and `azp` in ID tokens, and discovery's `claims_supported`.
- The key set at `/oauth/jwks` names Passport's key by its thumbprint, as the PHP package's does, and also by Passport's own `kid`, so one key set checks access tokens too.
- Logout registration lives in columns this package's migrations add to `oauth_clients`, where the PHP package leaves adding them to the application. Existing PHP columns are kept.
- The confirmation page is an Inertia page rather than a Blade view, and RP-initiated logout is configured through the environment rather than `config/openid.php`. The issuer is Passport's, one value everywhere, as the PHP package's `Issuer` resolves it.
- Back-channel logout is the same: the session-client table, `sid` only when it's on, logout tokens on the queue with the same retries and token lifetime, the same checks on logout URIs, and pruning, scheduled here.

Not supported, as in the PHP package: hybrid and implicit `id_token` response types, `prompt=select_account`, `max_age` enforcement, the `claims` and `request` parameters, front-channel logout, and encrypted ID tokens.

## License

MIT. See [LICENSE](LICENSE).
