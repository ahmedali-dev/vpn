//! Xray v26.12.22 flat outbound settings: nested `settings.vnext[]`
//! (VMess/VLESS) and `settings.servers[]` (Trojan/Shadowsocks) were
//! removed upstream; outbound-level `mux` is ignored in favour of
//! `settings.multiplex`, and freedom `noise` became `noises`.
//! These tests pin the generated shape for every protocol, and the
//! XRAY_BIN-gated test runs the real pinned core's `run -test`
//! against each generated config.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use tunnelnest::{
    config::{Config, Protocol},
    core::xray_config,
};

fn links() -> Vec<(&'static str, String)> {
    let vmess = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({"add":"example.com","port":"443","id":"00000000-0000-0000-0000-000000000001","net":"ws","tls":"tls","host":"example.com","path":"/ws","aid":"0","scy":"auto"})
                .to_string()
        )
    );
    vec![
        ("vmess", vmess),
        (
            "vless",
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&sni=example.com"
                .into(),
        ),
        (
            "vless-reality",
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=0123456789abcdef&flow=xtls-rprx-vision"
                .into(),
        ),
        ("trojan", "trojan://secret@example.com:443?sni=example.com".into()),
        (
            "shadowsocks",
            format!(
                "ss://{}@example.com:443",
                STANDARD.encode("aes-128-gcm:secret")
            ),
        ),
    ]
}

fn generated(link: &str, extra: &[&str]) -> serde_json::Value {
    let mut args: Vec<String> = ["-mode", "xray", "-v2ray-link", link]
        .iter()
        .map(|s| s.to_string())
        .collect();
    args.extend(extra.iter().map(|s| s.to_string()));
    let c = Config::parse(&args).unwrap();
    xray_config(&c, &c.protocol().unwrap(), None)
}

#[test]
fn generated_outbounds_are_flat_for_every_protocol() {
    for (name, link) in links() {
        let v = generated(&link, &[]);
        let settings = &v["outbounds"][0]["settings"];
        assert!(
            settings.get("vnext").is_none(),
            "{name}: vnext must be gone"
        );
        assert!(
            settings.get("servers").is_none(),
            "{name}: servers must be gone"
        );
        assert_eq!(settings["address"], "example.com", "{name}");
        assert_eq!(settings["port"], 443, "{name}");
        match name {
            "vmess" => {
                assert_eq!(settings["id"], "00000000-0000-0000-0000-000000000001");
                assert_eq!(settings["alterId"], 0);
                assert_eq!(settings["security"], "auto");
            }
            "vless" | "vless-reality" => {
                assert_eq!(settings["id"], "00000000-0000-0000-0000-000000000001");
                assert_eq!(settings["encryption"], "none");
            }
            "trojan" => assert_eq!(settings["password"], "secret"),
            "shadowsocks" => {
                assert_eq!(settings["password"], "secret");
                assert_eq!(settings["method"], "aes-128-gcm");
            }
            _ => unreachable!(),
        }
        // Explicit DNS servers + timeoutMs (issue #7739 guard).
        for server in v["dns"]["servers"].as_array().unwrap() {
            assert!(server["address"].is_string(), "{name}");
            assert_eq!(server["timeoutMs"], 4000, "{name}");
        }
        // No outbound-level mux anywhere.
        for outbound in v["outbounds"].as_array().unwrap() {
            assert!(outbound.get("mux").is_none(), "{name}");
        }
        let _ = Protocol::parse(&link).unwrap();
    }
}

#[test]
fn mux_and_noise_use_new_locations() {
    let v = generated(
        "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&sni=example.com",
        &[
            "-xray-mux",
            "-xray-mux-concurrency",
            "16",
            "-xray-noise",
            "rand:50-100:10-20",
            "-block-quic",
            "-block-doh",
        ],
    );
    assert_eq!(
        v["outbounds"][0]["settings"]["multiplex"]["maxInnerConns"],
        16
    );
    let fragment = v["outbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["tag"] == "fragment")
        .unwrap();
    assert!(fragment["settings"].get("noise").is_none());
    assert_eq!(fragment["settings"]["noises"][0]["type"], "rand");
}

/// Real-core gate: every generated protocol config (plus mux/noise/
/// block variants) must pass the pinned Xray's `run -test`.
/// Runs when XRAY_BIN is set; skips otherwise. Geo data is loaded
/// from beside the binary, so run with that as the working dir.
#[test]
fn generated_configs_pass_xray_run_test_when_binary_available() {
    let Ok(bin) = std::env::var("XRAY_BIN") else {
        return;
    };
    let bin = std::path::PathBuf::from(bin);
    let workdir = bin.parent().unwrap().to_path_buf();
    let mut cases: Vec<(String, serde_json::Value)> = links()
        .into_iter()
        .map(|(name, link)| (name.to_string(), generated(&link, &[])))
        .collect();
    cases.push((
        "vless-mux-noise-block".into(),
        generated(
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&sni=example.com",
            &[
                "-xray-mux",
                "-xray-mux-concurrency",
                "16",
                "-xray-tcp-fast-open",
                "-xray-fragment-length",
                "50-100",
                "-xray-noise",
                "rand:50-100:10-20",
                "-block-quic",
                "-block-doh",
            ],
        ),
    ));
    for (name, v) in cases {
        let path = std::env::temp_dir().join(format!(
            "tunnelnest-xray-check-{name}-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
        let out = std::process::Command::new(&bin)
            .args(["run", "-test", "-c"])
            .arg(&path)
            .current_dir(&workdir)
            .output()
            .unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(
            out.status.success(),
            "xray run -test failed for {name}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
