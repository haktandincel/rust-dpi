
mod bypass;
mod cli;
mod config;
mod engine;

use anyhow::Result;
use clap::Parser;
use tracing::info;

use cli::Args;

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    info!("RustDPI başlatılıyor...");

    match args.command {
        cli::Commands::Start { fake_ttl } => {
            println!("RustDPI motoru başlatılıyor...");
            engine::start(fake_ttl)?;
        }
        cli::Commands::Stop => {
            println!("RustDPI durdurma isteği alındı.");
        }
        cli::Commands::Config => {
            config::show()?;
        }
    }

    Ok(())
}
