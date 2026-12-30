use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use tunnelnest::{
    config::{Config, Protocol},
    core::{tun_config, xray_config},
    runtime::pac_script,
    sharing,
    store::Profile,
};
fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|x| x.to_string()).collect()
}
fn ssh() -> Profile {
    Profile {
        name: "Test SSH".into(),
        mode: "ssh".into(),
        args: args(&[
            "-mode",
            "ssh",
            "-H",
            "example.com",
            "-P",
            "443",
            "-u",
            "alice",
            "-p",
            "a-secret-password",
            "-ssh-host-key",
            "SHA256:test",
        ]),
        ..Default::default()
    }
}
#[test]
fn imports_transports_sni_and_ipv6() {
    let vmess=format!("vmess://{}",STANDARD.encode(serde_json::to_vec(&json!({"add":"server.example","port":443,"id":"00000000-0000-0000-0000-000000000001","net":"ws","tls":"tls","host":"cdn.example:443","path":"/ws","aid":"0","alpn":"h2,http/1.1"})).unwrap()));
    let p = Protocol::parse(&vmess).unwrap();
    assert_eq!(p.sni, "");
    assert_eq!(p.effective_sni, "cdn.example");
    assert_eq!(p.sni_source, "host");
    assert_eq!(p.alpn, vec!["h2", "http/1.1"]);
    let p=Protocol::parse("vless://00000000-0000-0000-0000-000000000001@[2001:db8::1]:443?security=reality&sni=cdn.example&pbk=qR9bb5s1e4p7Afvz30C_BM1Ww6qg1EWhC2xLr6vj4Gs&sid=ab&type=grpc&serviceName=a%2Fb&fp=chrome").unwrap();
    assert_eq!(p.address, "2001:db8::1");
    assert_eq!(p.service_name, "a/b");
    assert_eq!(
        p.reality_public_key,
        "qR9bb5s1e4p7Afvz30C_BM1Ww6qg1EWhC2xLr6vj4Gs"
    );
    let p = Protocol::parse("trojan://p%40ss@host.example:443?type=ws&host=cdn.example").unwrap();
    assert_eq!(p.uuid, "p@ss");
    assert_eq!(p.security, "tls");
    assert_eq!(p.sni, "");
    assert_eq!(p.effective_sni, "host.example");
    let p =
        Protocol::parse("vless://00000000-0000-0000-0000-000000000001@host.example:443?security=tls&sni=explicit.example").unwrap();
    assert_eq!(p.sni, "explicit.example");
}
#[test]
fn rejects_invalid_configuration() {
    for a in [
        vec!["-mode", "invalid"],
        vec!["-ui", "-socks-port", "0"],
        vec!["-ui", "-pac-port", "65536"],
        vec!["-ui", "-socks-port", "1080", "-pac-port", "1080"],
        vec!["-ui", "-tls-version", "tls1.0"],
        vec!["-ui", "-v2ray-cert-sha256", "bad"],
        vec!["-ui", "-proxy", "file:///etc/passwd"],
        vec!["-ui", "-unknown", "x"],
        vec!["-ui", "trailing"],
    ] {
        assert!(Config::parse(&args(&a)).is_err(), "{a:?}");
    }
    for s in [
        "vmess://%%%",
        "vless://u@host:0",
        "vless://u@host:443?security=reality",
        "trojan://u@host:443?type=bad",
    ] {
        assert!(Protocol::parse(s).is_err());
    }
    let mut p = ssh();
    p.args.extend(args(&["-socks-port", "65536"]));
    assert!(Config::parse(&p.args).is_err());
}
#[test]
fn config_generation_preserves_security_and_routes() {
    let c=Config::parse(&args(&["-mode","xray","-v2ray-link","vless://00000000-0000-0000-0000-000000000001@host.example:443?security=tls&sni=cdn.example&type=ws&host=cdn.example&path=%2Fabc","-tls-version","tls1.3"])).unwrap();
    let p = c.protocol().unwrap();
    let v = xray_config(&c, &p, Some(&"ab".repeat(32)));
    assert_eq!(v["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(
        v["outbounds"][0]["streamSettings"]["tlsSettings"]["minVersion"],
        "1.3"
    );
    assert!(
        v["outbounds"][0]["streamSettings"]["tlsSettings"]
            .get("allowInsecure")
            .is_none()
    );
    assert_eq!(
        v["outbounds"][0]["streamSettings"]["wsSettings"]["path"],
        "/abc"
    );
    let c = Config::parse(&ssh().args).unwrap();
    let v = tun_config(&c, &["192.0.2.1/32".into()], "linux").unwrap();
    assert_eq!(v["inbounds"][0]["auto_redirect"], true);
    assert_eq!(v["inbounds"][0]["route_exclude_address"][0], "192.0.2.1/32");
    assert_eq!(v["outbounds"][0]["network"], "tcp");
    assert_eq!(v["route"]["rules"][1]["action"], "reject");
    assert_eq!(v["dns"]["servers"][0]["detour"], "proxy");
    assert!(
        tun_config(&c, &[], "macos").unwrap()["inbounds"][0]
            .get("auto_redirect")
            .is_none()
    );
    assert!(!pac_script(1080).contains("; DIRECT"));
}
#[test]
fn ipv4_dns_filters_aaaa_and_service_hints_only_for_ssh_compatibility() {
    for platform in ["linux", "macos", "windows"] {
        let mut c = Config::parse(&ssh().args).unwrap();
        assert_eq!(
            tun_config(&c, &[], platform).unwrap()["dns"]["rules"],
            json!([])
        );
        c.flags.insert("ssh-ipv4-only".into(), "true".into());
        let v = tun_config(&c, &[], platform).unwrap();
        assert_eq!(v["dns"]["strategy"], "ipv4_only");
        assert_eq!(
            v["dns"]["rules"][0],
            json!({"query_type":["AAAA","HTTPS","SVCB"],"action":"predefined","rcode":"NOERROR"})
        );
        // IPv6 remains captured: unsupported traffic must not escape directly.
        assert_eq!(v["inbounds"][0]["address"].as_array().unwrap().len(), 2);
        c.flags.insert("mode".into(), "xray".into());
        assert_eq!(
            tun_config(&c, &[], platform).unwrap()["dns"]["rules"],
            json!([])
        );
    }
}
#[test]
fn compact_sharing_roundtrip_and_tamper_rejection() {
    for password in ["", "password123"] {
        let p = ssh();
        let code = sharing::encode(p.clone(), password).unwrap();
        assert!(code.starts_with(if password.is_empty() { "TN2." } else { "TN2P." }));
        let decoded = sharing::decode(&code, password).unwrap();
        assert_eq!(decoded.args, p.args);
        assert_eq!(decoded.name, p.name);
        let mut damaged = code.into_bytes();
        let n = damaged.len() - 5;
        damaged[n] = if damaged[n] == b'A' { b'B' } else { b'A' };
        assert!(sharing::decode(std::str::from_utf8(&damaged).unwrap(), password).is_err());
    }
    let code = sharing::encode(ssh(), "password123").unwrap();
    assert!(sharing::decode(&code, "wrong-password").is_err());
    assert!(sharing::encode(ssh(), "short").is_err());
    let mut p = ssh();
    p.args.extend(args(&["-payload-file", "/etc/passwd"]));
    assert!(sharing::encode(p, "").is_err());
    let mut p = ssh();
    p.args.extend(args(&["-ui"]));
    assert!(sharing::validate(p).is_err());
    let mut p = ssh();
    p.args.extend(args(&["-H", "other"]));
    assert!(sharing::validate(p).is_err());
    assert!(sharing::decode(&format!("TN2.{}", "A".repeat(25000)), "").is_err());
}
#[test]
fn explicit_session_trust_opt_out_is_portable_and_does_not_expose_session_credentials() {
    let mut profile = ssh();
    profile
        .args
        .insert(0, "-ssh-trust-on-first-use=false".into());
    let encoded = sharing::encode(profile.clone(), "").unwrap();
    let decoded = sharing::decode(&encoded, "").unwrap();
    assert_eq!(decoded.args, profile.args);
    assert!(
        !Config::parse(&decoded.args)
            .unwrap()
            .boolean("ssh-trust-on-first-use")
    );
    let removed = tunnelnest::store::credentials_removed(&decoded.args);
    assert!(
        !removed
            .iter()
            .any(|value| value == "a-secret-password" || value == "alice")
    );
    let mut duplicate = profile;
    duplicate.args.push("-ssh-trust-on-first-use".into());
    assert!(sharing::validate(duplicate).is_err());
}

#[test]
fn imported_sni_stays_authored_while_runtime_fallback_is_separate() {
    for (address, host, sni, expected, source) in [
        ("fr2.vpnjantit.com", "", "", "fr2.vpnjantit.com", "server"),
        (
            "us-23.hihu.net",
            "web.whatsapp.com",
            "",
            "web.whatsapp.com",
            "host",
        ),
        (
            "us-23.hihu.net",
            "web.whatsapp.com",
            "tls.example",
            "tls.example",
            "link",
        ),
    ] {
        let link=format!("vmess://{}",STANDARD.encode(serde_json::to_vec(&json!({"add":address,"host":host,"sni":sni,"port":"443","id":"00000000-0000-0000-0000-000000000001","net":"ws","tls":"tls","path":"/vpnjantit","aid":"0"})).unwrap()));
        let c = Config::parse(&args(&["-mode", "xray", "-v2ray-link", &link])).unwrap();
        let mut p = c.protocol().unwrap();
        assert_eq!(p.sni, sni);
        assert_eq!(p.host, host);
        assert_eq!(p.address, address);
        assert_eq!(p.effective_sni, expected);
        assert_eq!(p.sni_source, source);
        p.finish().unwrap();
        assert_eq!(p.sni, sni);
        assert_eq!(p.effective_sni, expected);
        let stream = xray_config(&c, &p, None)["outbounds"][0]["streamSettings"].clone();
        assert_eq!(stream["tlsSettings"]["serverName"], expected);
        if host.is_empty() {
            assert!(stream["wsSettings"].get("headers").is_none());
        } else {
            assert_eq!(stream["wsSettings"]["headers"]["Host"], host);
        }
        let mut overridden = c.clone();
        overridden
            .flags
            .insert("v2ray-sni".into(), "override.example".into());
        assert_eq!(
            overridden.protocol().unwrap().effective_sni,
            "override.example"
        );
        overridden.flags.insert("v2ray-sni".into(), String::new());
        assert_eq!(overridden.protocol().unwrap().sni, "");
    }
}
#[test]
fn canonical_arguments_preserve_explicit_boolean_opt_out() {
    let c = Config::parse(&args(&[
        "-ui",
        "-ssh-trust-on-first-use=false",
        "-block-quic=false",
    ]))
    .unwrap();
    let normalized = c.canonical_args();
    assert!(normalized.contains(&"-ssh-trust-on-first-use=false".into()));
    assert!(normalized.contains(&"-block-quic=false".into()));
    let mut profile = ssh();
    profile
        .args
        .extend(args(&["-tun=false", "-ssh-ipv4-only=false"]));
    let decoded = sharing::decode(&sharing::encode(profile.clone(), "").unwrap(), "").unwrap();
    assert_eq!(decoded.args, profile.args);
}
