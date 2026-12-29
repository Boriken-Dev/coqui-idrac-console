//! What the examples share: who and where, from the environment.
//!
//! `IDRAC_HOST`, `IDRAC_USER`, `IDRAC_PASSWORD`, and `IDRAC_TRUST`: nothing for the system's authorities, `ca:FILE` for others in
//! PEM, or `shown` for whichever certificate the controller shows.

use anyhow::Context;
use coqui_idrac_console::{Session, Trust, certificate};

/// Logs in. With `force`, everybody else is thrown out of the console and of virtual media first.
pub async fn log_in(force: bool) -> anyhow::Result<Session> {
    let var = |name| std::env::var(name).with_context(|| format!("{name} is not set"));
    let (host, user) = (var("IDRAC_HOST")?, var("IDRAC_USER")?);
    let password = var("IDRAC_PASSWORD")?;
    let trust = match std::env::var("IDRAC_TRUST").unwrap_or_default().as_str() {
        "" => Trust::System,
        "shown" => {
            let shown = certificate(&host, 443, &Trust::System).await?;
            match &shown.problem {
                Some(problem) => println!("the certificate: {problem}"),
                None => println!("the certificate: it is all right"),
            }
            Trust::Certificate(shown.certificate)
        }
        other => {
            let file = other
                .strip_prefix("ca:")
                .context("IDRAC_TRUST is not understood")?;
            Trust::Bundle(file.into())
        }
    };
    let web = Session::login(&host, 443, &user, &password, &trust).await?;
    println!("logged in");
    if force {
        println!("{:?}", web.reclaim_oem_sessions(&user, &password).await?);
        // It takes a moment until they are free.
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
    }
    Ok(web)
}
