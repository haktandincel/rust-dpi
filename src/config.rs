
use anyhow::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub struct AppConfig {
    pub interface: String,
    pub logging: bool,
    pub packet_inspection: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            interface: "default".to_string(),
            logging: true,
            packet_inspection: true,
        }
    }
}

pub fn show() -> Result<()> {
    let config = AppConfig::default();
    println!("{:#?}", config);
    Ok(())
}
