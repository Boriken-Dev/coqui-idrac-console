//! Gives the server a file as its CD, for a while.
//!
//! `cargo run --example map_iso -- FILE.iso [SECONDS] [--force]`. With `--force` it throws out whoever uses virtual media or
//! the console. See `support/mod.rs` for the variables it needs.

mod support;

use std::time::Duration;

use anyhow::Context;
use coqui_idrac_console::Session;
use coqui_idrac_console::media::VmediaSession;
use coqui_idrac_console::media::msd::{BlockSource, FileBlockSource, MediaGeometry};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let force = arguments.iter().any(|argument| argument == "--force");
    let mut plain = arguments
        .iter()
        .filter(|argument| !argument.starts_with("--"));
    let file = plain.next().context("which file?")?;
    let seconds = plain.next().map_or(Ok(45), |seconds| seconds.parse())?;
    // Before anything is taken, as a file that is no CD fails here.
    let source = FileBlockSource::open(file).await?;
    let geometry = MediaGeometry::cd_dvd(source.len())?;
    let web = support::log_in(force).await?;
    let served = serve(&web, source, geometry, Duration::from_secs(seconds)).await;
    web.logout().await?;
    served
}

async fn serve(
    web: &Session,
    source: FileBlockSource<tokio::fs::File>,
    geometry: MediaGeometry,
    time: Duration,
) -> anyhow::Result<()> {
    let media = VmediaSession::open(web).await?;
    let mut media = match media.map(source, geometry).await {
        Ok(media) => media,
        Err(failed) => {
            failed.session.close().await?;
            return Err(failed.error.into());
        }
    };
    println!("the server has it");
    let ended = tokio::select! {
        ended = media.serve(Some(time)) => ended.map(Some),
        _ = tokio::signal::ctrl_c() => Ok(None),
    };
    println!("read and bytes: {:?}", media.served());
    media.unmap_and_close().await?;
    println!("ended with {:?}", ended?);
    Ok(())
}
