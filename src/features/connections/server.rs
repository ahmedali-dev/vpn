//! A server a session may use: the chosen one or a backup.

use crate::config::Config;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

/// More would only delay the start, because each address is looked up first.
pub const MAX_BACKUPS: usize = 8;

/// A server as it is sent to the administrator helper.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerArgs {
    pub id: i64,
    pub name: String,
    pub args: Vec<String>,
}

#[derive(Clone)]
pub struct Server {
    /// The saved profile; zero when it is not known.
    pub id: i64,
    pub name: String,
    pub config: Config,
}

impl Server {
    pub fn unnamed(config: Config) -> Self {
        Self {
            id: 0,
            name: String::new(),
            config,
        }
    }

    pub fn parse(server: &ServerArgs) -> Result<Self> {
        let config = Config::parse(&server.args)?;
        ensure!(
            !config.boolean("ui"),
            "nested control servers are forbidden"
        );
        Ok(Self {
            id: server.id,
            name: server.name.clone(),
            config,
        })
    }
}
