//! Tests one server with a short real connection: login, delay and speed.
//!
//! It runs beside the current connection as a local proxy on its own port, so
//! no device traffic is routed through the tested server.

use super::health::light_check;
use super::session::Session;
use super::status::Reporter;
use crate::config::Config;
use anyhow::{Context, Result};
use serde::Serialize;
use std::time::{Duration, Instant};

const SIGN_IN: Duration = Duration::from_secs(30);
const ANSWER: Duration = Duration::from_secs(10);
/// Enough for a useful number without using much of a mobile data plan.
pub const SPEED_BYTES: u64 = 3_000_000;
const SPEED_TIME: Duration = Duration::from_secs(8);
const SPEED_SOURCE: &str = "https://speed.cloudflare.com/__down?bytes=";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Login {
    Accepted,
    Rejected,
    /// The server did not get that far, or does not say.
    Unknown,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCheck {
    pub login: Login,
    /// One secure request through the server, there and back.
    pub delay_ms: Option<u64>,
    pub download_mbps: Option<f64>,
    pub error: Option<String>,
    pub error_code: Option<String>,
}

pub async fn check_server(config: &Config, speed: bool) -> Result<ServerCheck> {
    let config = test_config(config)?;
    let port = config.socks_port();
    let report = Reporter::default();
    report.hide_secrets(&config);
    let mut session = Session::start_with_report(config.clone(), report.clone());
    let result = measure(&report, &config, port, speed).await;
    session.stop().await;
    result
}

/// The same server without anything that touches the device.
fn test_config(config: &Config) -> Result<Config> {
    let mut config = config.clone();
    let port = std::net::TcpListener::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    for flag in ["backup-endpoints", "routing-rules", "dns-forwarder-port"] {
        config.flags.remove(flag);
    }
    for (flag, value) in [
        ("tun", "false"),
        ("auto-route", "false"),
        ("pre-tun-kill-switch", "false"),
        ("pac-port", "0"),
        ("socks-port", &port.to_string()),
        ("idle-check", "off"),
        ("ssh-pool-size", "1"),
        ("reconnect-max-attempts", "1"),
    ] {
        config.flags.insert(flag.into(), value.into());
    }
    Ok(config)
}

async fn measure(
    report: &Reporter,
    config: &Config,
    port: u16,
    speed: bool,
) -> Result<ServerCheck> {
    let mut check = ServerCheck {
        login: Login::Unknown,
        delay_ms: None,
        download_mbps: None,
        error: None,
        error_code: None,
    };
    if let Err(status) = signed_in(report).await {
        let failure = &status["recovery"]["lastFailure"];
        if failure["category"] == "authentication" {
            check.login = Login::Rejected;
        }
        let reason = failure["reason"].as_str().filter(|text| !text.is_empty());
        check.error = Some(
            reason
                .unwrap_or("The server did not finish signing in within 30 seconds")
                .into(),
        );
        check.error_code = failure["errorCode"].as_str().map(str::to_owned);
        return Ok(check);
    }
    if ["ssh", "wireguard"].contains(&config.mode()) {
        check.login = Login::Accepted;
    }
    let endpoints = config.probe_endpoints()?;
    let started = Instant::now();
    match light_check(port, ANSWER, &endpoints).await {
        Ok(_) => {
            // The other protocols forward nothing until the login is right.
            check.login = Login::Accepted;
            check.delay_ms = Some(started.elapsed().as_millis() as u64);
        }
        Err(error) => {
            check.error = Some(report.clean(&format!(
                "Websites did not open through this server: {error:#}"
            )));
            check.error_code = Some("E-TRANSPORT".into());
            return Ok(check);
        }
    }
    if speed {
        match download(port).await {
            Ok(mbps) => check.download_mbps = Some(mbps),
            Err(error) => check.error = Some(format!("Speed was not measured: {error:#}")),
        }
    }
    Ok(check)
}

/// Waits for the first attempt; an Err holds the status that explains it.
async fn signed_in(report: &Reporter) -> Result<(), serde_json::Value> {
    let deadline = Instant::now() + SIGN_IN;
    loop {
        let status = report.snapshot();
        if status["state"] == "connected" {
            return Ok(());
        }
        let failed = !status["recovery"]["lastFailure"].is_null();
        if failed || Instant::now() >= deadline {
            return Err(status);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Megabits per second, counted from the first byte.
async fn download(port: u16) -> Result<f64> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?)
        .timeout(SPEED_TIME * 2)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let url = format!("{SPEED_SOURCE}{SPEED_BYTES}");
    let mut response = client.get(url).send().await?.error_for_status()?;
    let first = response.chunk().await?.context("no data was received")?;
    let started = Instant::now();
    let mut received = first.len() as u64;
    let mut counted = 0u64;
    while received < SPEED_BYTES && started.elapsed() < SPEED_TIME {
        let left = SPEED_TIME.saturating_sub(started.elapsed());
        match tokio::time::timeout(left, response.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                received += chunk.len() as u64;
                counted += chunk.len() as u64;
            }
            Ok(Err(error)) => return Err(error.into()),
            Ok(Ok(None)) | Err(_) => break,
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    anyhow::ensure!(counted > 0 && seconds > 0.0, "too little data was received");
    Ok((counted as f64 * 8.0 / seconds / 1e6 * 10.0).round() / 10.0)
}
