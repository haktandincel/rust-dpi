
mod cli;
mod config;
mod engine;
mod packet;

use anyhow::Result;
use clap::Parser;
use tracing::info;

use cli::Args;

fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let args = Args::parse();

    info!("RustDPI başlatılıyor...");

    match args.command {
        cli::Commands::Start => {
            println!("RustDPI motoru başlatılıyor...");
            engine::start()?;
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
