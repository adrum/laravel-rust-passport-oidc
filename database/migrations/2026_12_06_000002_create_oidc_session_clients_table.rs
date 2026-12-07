use laravel::db::AnyTransaction;

/// Which clients took part in which session, so back-channel logout tells the clients involved
/// and no others. The same table the PHP package's migration makes.
pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("oidc_session_clients").await? {
        return Ok(());
    }
    tx.schema()
        .create("oidc_session_clients", |table| {
            table.id();
            // The `sid` claim, not the session's ID. Every logout looks it up.
            table.string("session_id").length(128).index();
            table.string("client_id");
            // A client may go through the flow more than once in a session, and the upsert that
            // records it relies on this.
            table.unique(["session_id", "client_id"]);
            table.timestamps();
        })
        .await
}
