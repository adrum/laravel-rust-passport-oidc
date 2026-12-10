//! The `oidc:prune-session-clients` command.

use laravel::console::{Console, clap};
use laravel::time::SignedDuration;

/// Delete back-channel logout's records of sessions that have expired.
///
/// A session's record goes when it's logged out, but most sessions are abandoned rather than
/// logged out, so without this the table only grows, keeping who signed in to what for as long
/// as the database lives.
#[derive(clap::Parser)]
#[command(name = "oidc:prune-session-clients")]
pub struct PruneSessionClients {
    /// Delete records last touched more than this many hours ago. Twice the session lifetime
    /// unless set, since deleting a live session's record would stop its clients hearing of its
    /// logout.
    #[arg(long)]
    hours: Option<i64>,
}

#[laravel::console::command]
impl PruneSessionClients {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let hours = self.hours.unwrap_or_else(default_hours).max(1);
        let cutoff = laravel::now()
            .timestamp()
            .checked_sub(SignedDuration::from_hours(hours))
            .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let deleted = crate::backchannel::prune(cutoff).await?;
        console.success(format!(
            "Pruned {deleted} session record(s) last touched more than {hours} hour(s) ago."
        ));
        Ok(0)
    }
}

/// Delete the sign-ins kept for grants whose access tokens Passport has purged, which their
/// refreshes no longer need. Scheduled daily.
#[derive(clap::Parser)]
#[command(name = "oidc:prune-sign-ins")]
pub struct PruneSignIns;

#[laravel::console::command]
impl PruneSignIns {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        let deleted = crate::sign_ins::prune().await?;
        console.success(format!("Pruned {deleted} sign-in(s) of purged grants."));
        Ok(0)
    }
}

/// Twice the session lifetime, in whole hours.
fn default_hours() -> i64 {
    let minutes = i64::try_from(laravel::config().session.lifetime.as_secs() / 60).unwrap_or(i64::MAX);
    (minutes.max(1) + 59) / 60 * 2
}
