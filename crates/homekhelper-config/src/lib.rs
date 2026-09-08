use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub listen: SocketAddr,
    pub state_path: PathBuf,
    pub dev_bootstrap_auth: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9080),
            state_path: PathBuf::from("./homekhelper.db"),
            dev_bootstrap_auth: false,
        }
    }
}

impl Config {
    /// Read only non-secret daemon settings from the environment. `HOMEKHELPER_DEV_BOOTSTRAP_AUTH`
    /// remains off unless it is explicitly set to `true` or `1`; it must never be enabled on an
    /// exposed production service.
    pub fn from_environment() -> Result<Self> {
        let mut config = Self::default();
        if let Ok(listen) = std::env::var("HOMEKHELPER_LISTEN") {
            config.listen = parse_listen(&listen)?;
        }
        if let Ok(path) = std::env::var("HOMEKHELPER_STATE_PATH") {
            if path.trim().is_empty() {
                bail!("HOMEKHELPER_STATE_PATH cannot be empty")
            }
            config.state_path = PathBuf::from(path);
        }
        if let Ok(enabled) = std::env::var("HOMEKHELPER_DEV_BOOTSTRAP_AUTH") {
            config.dev_bootstrap_auth = parse_bool("HOMEKHELPER_DEV_BOOTSTRAP_AUTH", &enabled)?;
        }
        validate_security(&config)?;
        Ok(config)
    }
}

fn validate_security(config: &Config) -> Result<()> {
    if config.dev_bootstrap_auth && !config.listen.ip().is_loopback() {
        bail!(
            "HOMEKHELPER_DEV_BOOTSTRAP_AUTH may only be enabled while listening on a loopback address"
        )
    }
    Ok(())
}

fn parse_listen(value: &str) -> Result<SocketAddr> {
    value
        .parse()
        .with_context(|| "HOMEKHELPER_LISTEN must be an IP address and port")
}

fn parse_bool(name: &str, value: &str) -> Result<bool> {
    match value.trim() {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => bail!("{name} must be one of true, false, 1, or 0"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_and_boolean_values_are_strictly_validated() {
        assert_eq!(parse_listen("127.0.0.1:9080").unwrap().port(), 9080);
        assert!(parse_listen("localhost:9080").is_err());
        assert!(parse_listen("127.0.0.1").is_err());
        assert!(parse_bool("test", "yes").is_err());
        assert!(parse_bool("test", "1").unwrap());
        assert!(!parse_bool("test", "false").unwrap());
    }

    #[test]
    fn development_bootstrap_is_refused_on_an_exposed_listener() {
        let exposed = Config {
            listen: "0.0.0.0:9080".parse().unwrap(),
            state_path: PathBuf::from("state.db"),
            dev_bootstrap_auth: true,
        };
        assert!(validate_security(&exposed).is_err());
        let loopback = Config {
            listen: "[::1]:9080".parse().unwrap(),
            ..exposed
        };
        assert!(validate_security(&loopback).is_ok());
    }
}
