mod bypass;
mod cli;
mod config;
mod engine;

use anyhow::Result;
use clap::Parser;
use tracing::info;

use cli::{Args, Commands};

fn main() {
    tracing_subscriber::fmt::init();

    if let Err(error) = run() {
        // Keeps the window open when the exe was started by double-click.
        eprintln!("\nHata: {error:#}");
        pause();
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = Args::parse();

    info!("RustDPI başlatılıyor...");

    match args.command {
        None => {
            println!("RustDPI motoru başlatılıyor...");
            engine::start(bypass::DEFAULT_FAKE_TTL)?;
        }
        Some(Commands::Start { fake_ttl }) => {
            println!("RustDPI motoru başlatılıyor...");
            engine::start(fake_ttl)?;
        }
        Some(Commands::Stop) => {
            println!("RustDPI durdurma isteği alındı.");
        }
        Some(Commands::Config) => {
            config::show()?;
        }
    }

    Ok(())
}

fn pause() {
    use std::io::{BufRead, Write};

    print!("\nKapatmak için Enter'a basın...");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
}
