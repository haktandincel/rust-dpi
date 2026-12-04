
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "RustDPI",
    version,
    about = "Rust tabanlı Windows ağ analiz aracı"
)]
pub struct Args {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    Start,
    Stop,
    Config,
}
