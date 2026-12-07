//! What clients register for logging out, in columns this package adds to `oauth_clients`:
//! where the browser may go after RP-initiated logout, and where logout tokens go.

use laravel::db::{self, col, values};
use laravel::str::Uuid;
use passport::Client;

/// A client's logout registration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogoutRegistration {
    /// Where the end session endpoint may send the browser afterwards, each compared exactly.
    pub post_logout_redirect_uris: Vec<String>,
    /// Where logout tokens are posted. Must be `https`, without a fragment.
    pub backchannel_logout_uri: Option<String>,
    /// Whether the client needs `sid` in its logout tokens. This server always sends one, so it
    /// changes nothing, but it's kept, as the client registered it.
    pub backchannel_logout_session_required: bool,
}

#[derive(db::FromRow)]
struct Row {
    post_logout_redirect_uris: Option<String>,
    backchannel_logout_uri: Option<String>,
    backchannel_logout_session_required: Option<bool>,
}

/// The logout registration of the client `client_id`, if there's such a client.
///
/// # Errors
///
/// Fails when the database does.
pub async fn logout_registration(client_id: &str) -> laravel::Result<Option<LogoutRegistration>> {
    let Ok(id) = client_id.parse::<Uuid>() else {
        return Ok(None);
    };
    let row: Option<Row> = db::table("oauth_clients")
        .select([
            "post_logout_redirect_uris",
            "backchannel_logout_uri",
            "backchannel_logout_session_required",
        ])
        .filter(col("id").eq(id))
        .first()
        .await?;
    Ok(row.map(|row| LogoutRegistration {
        post_logout_redirect_uris: row
            .post_logout_redirect_uris
            .as_deref()
            .map(uri_list)
            .unwrap_or_default(),
        backchannel_logout_uri: row.backchannel_logout_uri.filter(|uri| !uri.is_empty()),
        backchannel_logout_session_required: row.backchannel_logout_session_required.unwrap_or(false),
    }))
}

/// Register where `client` goes after logging out, and where its logout tokens go.
///
/// # Errors
///
/// Fails when a back-channel logout URI isn't an absolute URL without a fragment, or when the
/// database does.
pub async fn register_logout(client: &Client, registration: &LogoutRegistration) -> laravel::Result<()> {
    if let Some(uri) = &registration.backchannel_logout_uri
        && url::Url::parse(uri).map_or(true, |url| url.fragment().is_some())
    {
        return Err(laravel::Error::msg(
            "A back-channel logout URI must be an absolute URL without a fragment.",
        ));
    }
    let uris = serde_json::to_string(&registration.post_logout_redirect_uris)?;
    db::table("oauth_clients")
        .filter(col("id").eq(client.id))
        .update(values! {
            post_logout_redirect_uris: uris,
            backchannel_logout_uri: registration.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: registration.backchannel_logout_session_required,
        })
        .await?;
    Ok(())
}

/// Registered URIs as JSON, as this package writes them, or separated by spaces or commas, as a
/// PHP application's column may hold them.
fn uri_list(value: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(value).unwrap_or_else(|_| {
        value
            .split([',', ' ', '\n', '\t'])
            .filter(|uri| !uri.is_empty())
            .map(str::to_owned)
            .collect()
    })
}

/// Whether `client_id` registered `uri` as a `post_logout_redirect_uri`, compared exactly, as
/// RP-Initiated Logout §2 asks: a prefix match would let `https://rp.example.com.evil.test`
/// through.
pub(crate) async fn post_logout_redirect_registered(client_id: &str, uri: &str) -> laravel::Result<bool> {
    Ok(logout_registration(client_id).await?.is_some_and(|registration| {
        registration
            .post_logout_redirect_uris
            .iter()
            .any(|registered| subtle::ConstantTimeEq::ct_eq(registered.as_bytes(), uri.as_bytes()).into())
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_lists_read_as_json_or_separated() {
        assert_eq!(
            uri_list(r#"["https://a.test/x","https://b.test"]"#),
            ["https://a.test/x", "https://b.test"]
        );
        assert_eq!(
            uri_list("https://a.test, https://b.test"),
            ["https://a.test", "https://b.test"]
        );
        assert!(uri_list("").is_empty());
    }
}
