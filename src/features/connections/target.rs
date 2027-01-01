//! The server a session currently connects to.

use super::status::Reporter;
use crate::config::Config;
use crate::transport;
use anyhow::Result;
use serde_json::json;

pub(super) struct ServerTarget {
    pub host: String,
    pub port: u16,
    pub sni: String,
    /// `auto`, `insecure`, `none` or a configured certificate pin.
    pub trust: String,
    /// Extra certificate authority file.
    pub ca: String,
}

impl ServerTarget {
    pub fn from_config(c: &Config) -> Result<Self> {
        let none = || "none".to_string();
        if c.mode() == "ssh" {
            let host = c.get("H", "").to_string();
            let sni = c.get("S", "");
            return Ok(Self {
                sni: if sni.is_empty() { &host } else { sni }.to_string(),
                port: c.number("P", 0)? as u16,
                trust: c.get("ssh-cert-sha256", "auto").to_string(),
                ca: c.get("tls-ca", "").to_string(),
                host,
            });
        }
        if !c.get("v2ray-config", "").is_empty() {
            return Ok(Self {
                host: String::new(),
                port: 0,
                sni: String::new(),
                trust: none(),
                ca: String::new(),
            });
        }
        let p = c.protocol()?;
        // sing-box checks certificates itself, and its servers have no TCP
        // port from which one could be read first.
        let discover = p.security == "tls" && !p.uses_sing_box();
        Ok(Self {
            trust: if discover {
                c.get("v2ray-cert-sha256", "auto").to_string()
            } else {
                none()
            },
            host: p.address,
            port: p.port as u16,
            sni: p.effective_sni,
            ca: String::new(),
        })
    }

    pub fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// How the server proves who it is, for the window.
    fn trust_state(&self, c: &Config) -> &'static str {
        if !c.get("v2ray-config", "").is_empty() {
            return "custom_config";
        }
        if c.mode() == "wireguard" {
            return "wireguard_key";
        }
        if c.mode() != "ssh"
            && let Ok(p) = c.protocol()
        {
            match p.security.as_str() {
                "none" => return "not_enabled",
                "reality" => return "reality_key",
                _ => {}
            }
        }
        match self.trust.as_str() {
            "insecure" => "session_unverified",
            "auto" | "none" => "certificate_verified",
            _ => "configured_pin",
        }
    }

    pub fn show(&self, c: &Config, r: &Reporter) {
        let ssh = c.mode() == "ssh";
        r.lock().connection = json!({
            "server": transport::authority(&self.host, self.port),
            "sni": self.sni,
            "mode": c.mode(),
            "sshHost": if ssh { self.host.as_str() } else { "" },
            "sshPort": self.port,
            "tlsTrust": self.trust_state(c),
        });
    }

    /// Moves to another address of the same profile.
    pub fn rotate(&mut self, c: &mut Config, host: String, port: u16, r: &Reporter) {
        let ssh = c.mode() == "ssh";
        let (host_flag, port_flag) = if ssh {
            ("H", "P")
        } else {
            ("v2ray-addr", "v2ray-port")
        };
        c.flags.insert(host_flag.into(), host.clone());
        c.flags.insert(port_flag.into(), port.to_string());
        if ssh && c.get("S", "").is_empty() {
            self.sni = host.clone();
        }
        self.host = host;
        self.port = port;
        let mut status = r.lock();
        status.connection["server"] = json!(transport::authority(&self.host, port));
        status.connection["sni"] = json!(self.sni);
        if ssh {
            status.connection["sshHost"] = json!(self.host);
            status.connection["sshPort"] = json!(port);
        }
    }
}
