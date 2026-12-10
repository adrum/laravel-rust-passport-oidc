use laravel::db::AnyTransaction;

/// When and how the user signed in for each grant, by its latest access token and the SHA-256 of
/// its refresh token, for the ID tokens of its refreshes.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("oidc_sign_ins").await? {
        return Ok(());
    }
    tx.schema()
        .create("oidc_sign_ins", |table| {
            // The ID of the grant's latest access token.
            table.string("id").length(100).primary();
            table.string("refresh_token").length(64).unique();
            table.big_integer("auth_time");
            table.text("amr").nullable();
            table.string("acr").nullable();
        })
        .await
}
