//! Back-channel logout ([OpenID Connect Back-Channel Logout 1.0](https://openid.net/specs/openid-connect-backchannel-1_0.html)):
//! when a user's session here ends, each client that received an ID token for it gets a signed
//! logout token, posted server to server, so it can end its own session too.
//!
//! Which clients took part in which session is kept in `oidc_session_clients`, written when a
//! client exchanges its code for an ID token carrying the session's `sid`. Only those clients are
//! told, so a logout never tells a client the user never used that they signed in somewhere.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs as _};

use laravel::db::{self, col, values};
use laravel::http::client;
use laravel::queue::{Queueable, job};
use laravel::time::SignedDuration;
use laravel::time::Timestamp;
use passport::Keys;
use serde_json::json;

use crate::config::config;

/// The event that marks a JWT as a logout token, a key of its `events` claim.
pub const LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// The table of which clients took part in which session.
pub const TABLE: &str = "oidc_session_clients";

/// A logout token ([§2.4](https://openid.net/specs/openid-connect-backchannel-1_0.html#LogoutToken))
/// for `audience`, saying the session `session_id` of `subject` ended. It lasts `ttl`.
///
/// # Errors
///
/// Fails without a subject or a session, since a token naming neither ends nobody's session, and
/// when Passport's keys can't sign.
pub fn logout_token(
    keys: &Keys,
    audience: &str,
    subject: Option<&str>,
    session_id: Option<&str>,
    ttl: SignedDuration,
) -> laravel::Result<String> {
    let subject = subject.filter(|subject| !subject.is_empty());
    let session_id = session_id.filter(|sid| !sid.is_empty());
    if subject.is_none() && session_id.is_none() {
        return Err(laravel::Error::msg(
            "A logout token must carry a sub claim, a sid claim, or both.",
        ));
    }
    let now = laravel::now().timestamp().as_second();
    // No `nonce`: §2.4 forbids one, so a logout token can't pass for an ID token.
    let mut claims = json!({
        "iss": crate::issuer(),
        "aud": audience,
        "iat": now,
        "exp": now + ttl.as_secs(),
        // A client refuses a `jti` it has seen (§2.6), so it's random.
        "jti": crate::jwt::random_id(),
        // An empty object, not an empty array, as §2.4 asks.
        "events": { LOGOUT_EVENT: {} },
    });
    if let Some(subject) = subject {
        claims["sub"] = json!(subject);
    }
    if let Some(session_id) = session_id {
        claims["sid"] = json!(session_id);
    }
    crate::jwt::sign(keys, "logout+jwt", &claims)
}

/// Note that `client_id` received an ID token for the session `session_id`.
pub(crate) async fn remember(session_id: &str, client_id: &str) -> laravel::Result<()> {
    let now = laravel::now().timestamp();
    db::table(TABLE)
        .upsert(
            values! {
                session_id: session_id,
                client_id: client_id,
                created_at: now,
                updated_at: now,
            },
            ["session_id", "client_id"],
            ["updated_at"],
        )
        .await?;
    Ok(())
}

/// The clients that received an ID token for the session `session_id`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn clients_for(session_id: &str) -> laravel::Result<Vec<String>> {
    db::table(TABLE)
        .filter(col("session_id").eq(session_id))
        .order_by("id")
        .pluck("client_id")
        .await
}

async fn forget(session_id: &str) -> laravel::Result<()> {
    db::table(TABLE)
        .filter(col("session_id").eq(session_id))
        .delete()
        .await?;
    Ok(())
}

/// Delete the records of sessions last touched before `cutoff`, returning how many.
pub(crate) async fn prune(cutoff: Timestamp) -> laravel::Result<u64> {
    db::table(TABLE).filter(col("updated_at").lt(cutoff)).delete().await
}

/// Tell each client that took part in the session `session_id` that it ended, by queueing a
/// logout token for each one that registered a back-channel logout URI. `subject` is the user
/// whose session it was. Does nothing unless back-channel logout is on, or without a session.
///
/// The end session endpoint calls this; call it from the application's own logout too, or use
/// [`logout`](crate::logout), which does both.
///
/// # Errors
///
/// Fails when the database or Passport's keys do. A client that can't be reached isn't an error
/// here: its delivery is retried on the queue.
pub async fn notify(session_id: Option<&str>, subject: Option<&str>) -> laravel::Result<()> {
    let settings = config().backchannel_logout;
    if !settings.enabled {
        return Ok(());
    }
    // Participation is recorded for the session, not the user. Telling every client the user
    // ever authorized would reach applications they aren't signed in to.
    let Some(session_id) = session_id.filter(|sid| !sid.is_empty()) else {
        return Ok(());
    };
    let clients = clients_for(session_id).await?;
    if clients.is_empty() {
        return Ok(());
    }
    let keys = laravel::resolve::<Keys>().await?;
    for client_id in clients {
        let Some(uri) = crate::clients::logout_registration(&client_id)
            .await?
            .and_then(|registration| registration.backchannel_logout_uri)
        else {
            // A client that registered nothing wants nothing, such as an API without sessions.
            continue;
        };
        // §3.1: the URI "MUST be an https URL". Checking where it resolves to waits for the queue,
        // since a DNS lookup here would hold up the user's logout.
        if !uri.starts_with("https://") && !settings.allow_private_hosts {
            tracing::warn!(client_id, "Back-channel logout refused a logout URI that isn't https.");
            continue;
        }
        let subject = subject.filter(|_| settings.include_subject);
        let token = logout_token(&keys, &client_id, subject, Some(session_id), settings.token_ttl)?;
        let job = SendLogoutToken {
            uri,
            logout_token: token,
            client_id: client_id.clone(),
        };
        let dispatched = match &settings.queue {
            Some(queue) => job.dispatch().on_queue(queue.as_str()).await,
            None => job.dispatch().await,
        };
        // One client failing mustn't stop the others hearing, nor the user's logout.
        if let Err(error) = dispatched {
            tracing::warn!(client_id, %error, "Back-channel logout couldn't queue a logout token.");
        }
    }
    // The session is over, so its record is no use, and a later session given the same `sid`
    // mustn't tell these clients anything.
    forget(session_id).await
}

/// Posts one logout token to one client's back-channel logout URI
/// ([§2.5](https://openid.net/specs/openid-connect-backchannel-1_0.html#BCRequest)).
///
/// Queued, since the user's logout shouldn't wait on clients, and a client that's down shouldn't
/// fail it. A failed delivery is retried after 5, 15, and 45 seconds, spread out so clients that
/// went down together aren't all retried at once, and within the token's lifetime, since every
/// attempt sends the same token.
#[derive(Queueable)]
pub struct SendLogoutToken {
    /// The client's back-channel logout URI.
    pub uri: String,
    /// The signed logout token.
    pub logout_token: String,
    /// The client it's for.
    pub client_id: String,
}

#[job(
    name = "passport-oidc.send-logout-token",
    tries = 4,
    backoff = [5.seconds(), 15.seconds(), 45.seconds()],
)]
impl SendLogoutToken {
    async fn handle(self) -> laravel::Result<()> {
        let settings = config().backchannel_logout;
        let uri = self.uri.clone();
        let allow_private = settings.allow_private_hosts;
        if !laravel::task::spawn_blocking(move || deliverable(&uri, allow_private)).await? {
            tracing::warn!(
                client_id = self.client_id,
                uri = self.uri,
                "Back-channel logout refused to post to a private address."
            );
            // Not an error: a retry resolves the same way.
            return Ok(());
        }
        let response = client::post(&self.uri)
            .form([("logout_token", self.logout_token.as_str())])
            // §2.5: neither cached nor logged by anything in between.
            .header("cache-control", "no-cache, no-store")
            .header("pragma", "no-cache")
            .timeout(settings.timeout)
            // §2.5: redirects aren't followed, which would send the token somewhere the client
            // never registered.
            .configure_transport(|transport| transport.redirect(client::reqwest::redirect::Policy::none()))
            .await?;
        if response.successful() {
            return Ok(());
        }
        Err(laravel::Error::msg(format!(
            "Back-channel logout for client {} was answered with HTTP {}.",
            self.client_id,
            response.status()
        )))
    }

    async fn failed(self, error: &laravel::Error) -> laravel::Result<()> {
        // The URI is logged, but not the token, which can end a session until it expires.
        tracing::warn!(
            client_id = self.client_id,
            uri = self.uri,
            %error,
            "Back-channel logout gave up on a client."
        );
        Ok(())
    }
}

/// Whether this server should post to `uri`: `https`, on a host that resolves only to public
/// addresses, unless private hosts are allowed.
///
/// A registered URI is only as trustworthy as whoever can write to the clients table, and
/// unlike a redirect URI this server fetches it itself, from inside its network. Unchecked, it
/// could aim requests at cloud metadata endpoints or internal services. The check can't be
/// complete, since the HTTP client resolves the host again, but it makes such a registration
/// far harder to use.
pub(crate) fn deliverable(uri: &str, allow_private: bool) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if url.host_str().is_none_or(str::is_empty) {
        return false;
    }
    if allow_private {
        return matches!(url.scheme(), "https" | "http");
    }
    if url.scheme() != "https" {
        return false;
    }
    let addresses: Vec<IpAddr> = match url.host() {
        Some(url::Host::Ipv4(ip)) => vec![IpAddr::V4(ip)],
        Some(url::Host::Ipv6(ip)) => vec![IpAddr::V6(ip)],
        Some(url::Host::Domain(domain)) => (domain, url.port_or_known_default().unwrap_or(443))
            .to_socket_addrs()
            .map(|addresses| addresses.map(|address| address.ip()).collect())
            .unwrap_or_default(),
        None => Vec::new(),
    };
    // Resolving to nothing isn't deliverable either. Every address must be public, since which
    // one the HTTP client connects to isn't this check's choice.
    !addresses.is_empty() && addresses.iter().all(|address| public(*address))
}

pub(crate) fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(ip) => public_v4(ip),
            None => public_v6(ip),
        },
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        // Shared address space (RFC 6598), and benchmarking (RFC 2544).
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && ip.octets()[2] == 0))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique local, link-local, and documentation addresses.
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || (first == 0x2001 && ip.segments()[1] == 0x0db8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_and_reserved_addresses_are_refused() {
        for uri in [
            "https://127.0.0.1/logout",
            "https://10.0.0.8/logout",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/",
            "https://[::1]/logout",
            "https://[fd00::1]/logout",
            "https://[::ffff:192.168.1.1]/logout",
            "http://93.184.215.14/logout",
            "https:///logout",
            "not a url",
        ] {
            assert!(!deliverable(uri, false), "{uri} should be refused");
        }
        assert!(deliverable("https://93.184.215.14/logout", false));
        assert!(deliverable("https://[2606:2800:21f:cb07:6820:80da:af6b:8b2c]/", false));
    }

    #[test]
    fn logout_tokens_need_a_subject_or_a_session() {
        let keys = Keys::generate();

        let error = logout_token(&keys, "client", None, Some(""), SignedDuration::from_mins(2)).unwrap_err();

        assert!(error.to_string().contains("sub claim, a sid claim"));
    }

    #[test]
    fn local_development_may_use_private_hosts() {
        assert!(deliverable("http://127.0.0.1:8000/logout", true));
        assert!(!deliverable("ftp://127.0.0.1/logout", true));
    }
}
