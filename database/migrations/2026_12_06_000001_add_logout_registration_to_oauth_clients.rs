use laravel::db::AnyTransaction;

/// Where each client goes after RP-initiated logout, and where its logout tokens go. Laravel
/// Passport's `oauth_clients` has no such columns, so a PHP application using
/// ronvanderheijden/openid-connect may have added `post_logout_redirect_uris` and
/// `backchannel_logout_uri` already, which are kept.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx.schema().has_column("oauth_clients", "post_logout_redirect_uris").await? {
        tx.schema()
            .alter("oauth_clients", |table| {
                table.text("post_logout_redirect_uris").nullable();
            })
            .await?;
    }
    if !tx.schema().has_column("oauth_clients", "backchannel_logout_uri").await? {
        tx.schema()
            .alter("oauth_clients", |table| {
                table.string("backchannel_logout_uri").length(2048).nullable();
            })
            .await?;
    }
    if !tx
        .schema()
        .has_column("oauth_clients", "backchannel_logout_session_required")
        .await?
    {
        tx.schema()
            .alter("oauth_clients", |table| {
                table.boolean("backchannel_logout_session_required").default(false);
            })
            .await?;
    }
    Ok(())
}
