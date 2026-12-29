//! Writes the picture of a console into a file, in PPM, and types nothing.
//!
//! `cargo run --example screenshot -- FILE.ppm [--force]`. With `--force` it throws out whoever uses the console. See
//! `support/mod.rs` for the variables it needs.

mod support;

use std::time::Duration;

use anyhow::Context;
use coqui_idrac_console::{Console, ConsoleEvent, Session};
use coqui_vnc::Event;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    let force = arguments.iter().any(|argument| argument == "--force");
    let file = arguments
        .iter()
        .find(|argument| !argument.starts_with("--"))
        .context("which file?")?;
    let web = support::log_in(force).await?;
    let shown = show(&web, file).await;
    web.logout().await?;
    shown
}

async fn show(web: &Session, file: &str) -> anyhow::Result<()> {
    let mut console = Console::open(web).await?;
    let picture = tokio::time::timeout(Duration::from_secs(20), picture(&mut console)).await;
    console.close().await?;
    println!("let go of the console");
    std::fs::write(file, picture.context("no picture came in time")??)?;
    println!("wrote {file}");
    Ok(())
}

async fn picture(console: &mut Console) -> anyhow::Result<Vec<u8>> {
    loop {
        match console
            .next_event()
            .await?
            .context("the console was closed")?
        {
            ConsoleEvent::Desktop(Event::Updated(_)) => break,
            ConsoleEvent::SessionShared => anyhow::bail!("somebody else has the console"),
            other => println!("{other:?}"),
        }
    }
    Ok(console.controls().act(|desktop| {
        let picture = desktop.picture();
        let mut ppm = format!("P6\n{} {}\n255\n", picture.width(), picture.height()).into_bytes();
        for pixel in picture.pixels().as_chunks::<4>().0 {
            ppm.extend([pixel[2], pixel[1], pixel[0]]);
        }
        ppm
    }))
}
