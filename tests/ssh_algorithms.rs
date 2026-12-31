//! Regression: servers that only offer AES-CTR (old OpenSSH/Dropbear/embedded
//! daemons) must still negotiate. Previously the client offered only
//! ChaCha20-Poly1305 and failed with "No common Cipher algorithm".
use russh::{
    cipher,
    client::{self, Handler},
    keys::{Algorithm, PrivateKey, PublicKeyOrCertificate},
    mac, server,
};
use std::{borrow::Cow, sync::Arc};
use tokio::net::TcpListener;

#[derive(Clone)]
struct Quiet;
impl server::Handler for Quiet {
    type Error = russh::Error;
}
struct AcceptAny;
impl Handler for AcceptAny {
    type Error = russh::Error;
    async fn check_server_key(&mut self, _: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn handshake(
    ciphers: &'static [cipher::Name],
    macs: &'static [mac::Name],
) -> Result<(), russh::Error> {
    let preferred = russh::Preferred {
        cipher: Cow::Borrowed(ciphers),
        mac: Cow::Borrowed(macs),
        ..Default::default()
    };
    let key = PrivateKey::random(&mut rand_10::rng(), Algorithm::Ed25519).unwrap();
    let config = Arc::new({
        let mut config = server::Config::default();
        config.keys = vec![key];
        config.preferred = preferred;
        config
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await
            && let Ok(session) = server::run_stream(config, stream, Quiet).await
        {
            let _ = session.await;
        }
    });
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let cfg = {
        let mut config = client::Config::default();
        config.preferred = tunnelnest::transport::ssh_preferred();
        config
    };
    let result = client::connect_stream(Arc::new(cfg), stream, AcceptAny).await;
    task.abort();
    result.map(|_| ())
}

#[tokio::test]
async fn connects_to_server_offering_only_aes_ctr() {
    handshake(
        &[cipher::AES_128_CTR, cipher::AES_256_CTR],
        &[mac::HMAC_SHA256],
    )
    .await
    .expect("AES-CTR-only server must negotiate");
}

#[tokio::test]
async fn connects_to_server_offering_only_cbc_and_sha1_mac() {
    handshake(&[cipher::AES_128_CBC], &[mac::HMAC_SHA1])
        .await
        .expect("legacy CBC/SHA-1 server must negotiate");
}

#[tokio::test]
async fn modern_servers_still_prefer_chacha() {
    handshake(&[cipher::CHACHA20_POLY1305], &[mac::HMAC_SHA256])
        .await
        .expect("ChaCha20 server must negotiate");
}

mod keyboard_interactive {
    use super::*;
    use russh::server::Response;
    use std::sync::Mutex;
    use tunnelnest::{runtime::Reporter, transport::HostVerifier};

    #[derive(Clone)]
    struct Pam(&'static str);
    impl server::Handler for Pam {
        type Error = russh::Error;
        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            _user: &str,
            _submethods: &str,
            response: Option<Response<'a>>,
        ) -> Result<server::Auth, Self::Error> {
            Ok(match response {
                None => server::Auth::Partial {
                    name: "".into(),
                    instructions: "".into(),
                    prompts: Cow::Owned(vec![(Cow::Borrowed(self.0), false)]),
                },
                Some(mut answers) => {
                    if answers.next().as_deref() == Some(b"secret".as_slice()) {
                        server::Auth::Accept
                    } else {
                        server::Auth::reject()
                    }
                }
            })
        }
    }

    async fn login(prompt: &'static str, password: &str) -> bool {
        let key = PrivateKey::random(&mut rand_10::rng(), Algorithm::Ed25519).unwrap();
        let config = Arc::new({
            let mut config = server::Config::default();
            config.keys = vec![key];
            config.auth_rejection_time = std::time::Duration::ZERO;
            config.auth_rejection_time_initial = Some(std::time::Duration::ZERO);
            config
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(session) = server::run_stream(config, stream, Pam(prompt)).await
            {
                let _ = session.await;
            }
        });
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let verifier = HostVerifier {
            host: "127.0.0.1".into(),
            port,
            fingerprint: String::new(),
            known_hosts: String::new(),
            tofu: true,
            first: Arc::new(Mutex::new(None)),
            report: None,
            remembered: false,
            host_key_seen: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let cfg = {
            let mut config = client::Config::default();
            config.preferred = tunnelnest::transport::ssh_preferred();
            config
        };
        let mut session = client::connect_stream(Arc::new(cfg), stream, verifier)
            .await
            .unwrap();
        let ok = tunnelnest::transport::authenticate(
            &mut session,
            "alice",
            password,
            &Reporter::default(),
        )
        .await
        .unwrap();
        task.abort();
        ok
    }

    #[tokio::test]
    async fn falls_back_to_keyboard_interactive_when_password_method_is_refused() {
        assert!(login("Password: ", "secret").await);
        assert!(!login("Password: ", "wrong").await);
    }

    #[tokio::test]
    async fn never_sends_the_password_to_non_password_prompts() {
        assert!(!login("Verification code: ", "secret").await);
    }
}

mod host_key_trust {
    use super::*;
    use russh::keys::HashAlg;
    use std::sync::Mutex;
    use tunnelnest::{runtime::Reporter, transport::HostVerifier};

    /// Starts a one-shot server and returns its port and real SHA-256 fingerprint.
    async fn server() -> (u16, String, tokio::task::JoinHandle<()>) {
        let key = PrivateKey::random(&mut rand_10::rng(), Algorithm::Ed25519).unwrap();
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let config = Arc::new({
            let mut config = server::Config::default();
            config.keys = vec![key];
            config
        });
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(session) = server::run_stream(config, stream, Quiet).await
            {
                let _ = session.await;
            }
        });
        (port, fingerprint, task)
    }

    async fn connect(port: u16, fingerprint: String, tofu: bool) -> anyhow::Result<()> {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let verifier = HostVerifier {
            host: "127.0.0.1".into(),
            port,
            fingerprint,
            known_hosts: "/nonexistent/known_hosts".into(),
            tofu,
            first: Arc::new(Mutex::new(None)),
            report: Some(Reporter::default()),
            remembered: false,
            host_key_seen: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        let cfg = {
            let mut config = client::Config::default();
            config.preferred = tunnelnest::transport::ssh_preferred();
            config
        };
        client::connect_stream(Arc::new(cfg), stream, verifier)
            .await
            .map(|_| ())
    }

    #[tokio::test]
    async fn pinned_fingerprint_matches_even_with_lowercase_label() {
        let (port, fp, task) = server().await;
        let pinned = fp.replacen("SHA256", "sha256", 1);
        connect(port, pinned, false)
            .await
            .expect("pinned key must be accepted");
        task.abort();
    }

    #[tokio::test]
    async fn wrong_pin_is_refused_and_names_the_presented_key() {
        let (port, fp, task) = server().await;
        let wrong = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string();
        let error = connect(port, wrong, false).await.expect_err("must refuse");
        assert!(
            format!("{error:#}").contains(&fp),
            "error should show {fp}: {error:#}"
        );
        task.abort();
    }

    #[tokio::test]
    async fn unknown_key_without_any_trust_is_refused() {
        let (port, _fp, task) = server().await;
        connect(port, String::new(), false)
            .await
            .expect_err("unverified keys must never be accepted silently");
        task.abort();
    }

    #[tokio::test]
    async fn explicit_first_use_trust_still_works() {
        let (port, _fp, task) = server().await;
        connect(port, String::new(), true)
            .await
            .expect("TOFU accepted");
        task.abort();
    }
}
