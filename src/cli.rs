use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "RustDPI",
    version,
    about = "Rust tabanlı Windows ağ analiz aracı"
)]
pub struct Args {
    /// Without a command (e.g. double-clicking the exe) the engine starts.
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand)]
pub enum Commands {
    Start {
        /// IP TTL of the decoy packet. Higher reaches the DPI on longer
        /// paths; too high reaches the server and breaks the connection.
        #[arg(long, default_value_t = crate::bypass::DEFAULT_FAKE_TTL)]
        fake_ttl: u8,
    },
    Stop,
    Config,
}
