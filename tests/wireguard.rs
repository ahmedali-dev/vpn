//! WireGuard against a real server on this computer: connect, a download that
//! survives an outage and a change of address, reconnect, and disconnect.
//!
//! The server is the bundled sing-box. Everything between it and the client
//! passes a small relay, which can drop packets or change the client's port.

use serde_json::json;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tunnelnest::config::Config;
use tunnelnest::core::CoreProcess;
use tunnelnest::runtime::server::{Server, ServerArgs};
use tunnelnest::runtime::{Reporter, Session};

const SIZE: usize = 24 * 1024 * 1024;

/// The bundled sing-box, in `cores/` beside this test like in the installed app.
/// The app refuses cores from any other place when it runs as administrator,
/// and the release builds run these tests as administrator.
fn sing_box() -> Option<PathBuf> {
    static INSTALLED: OnceLock<Option<PathBuf>> = OnceLock::new();
    INSTALLED
        .get_or_init(|| {
            let original = downloaded_sing_box()?;
            let cores = std::env::current_exe().unwrap().with_file_name("cores");
            std::fs::create_dir_all(&cores).unwrap();
            let installed = cores.join(original.file_name().unwrap());
            // Renamed into place: another test run may be using the old file.
            let fresh = cores.join(format!("sing-box-{}", std::process::id()));
            std::fs::copy(&original, &fresh).unwrap();
            std::fs::rename(&fresh, &installed).unwrap();
            Some(installed)
        })
        .clone()
}

fn downloaded_sing_box() -> Option<PathBuf> {
    let key = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "darwin-arm64",
        ("macos", "x86_64") => "darwin-x64",
        ("linux", "x86_64") => "linux-x64",
        ("linux", "aarch64") => "linux-arm64",
        ("windows", "x86_64") => "win32-x64",
        _ => return None,
    };
    let cores = std::env::var_os("TUNNELNEST_CORE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("dist/runtime")
                .join(key)
                .join("cores")
        });
    let binary = cores.join(format!("sing-box{}", std::env::consts::EXE_SUFFIX));
    if !binary.is_file() {
        eprintln!("WireGuard test skipped: no bundled sing-box");
        return None;
    }
    Some(binary)
}

/// (private, public)
fn keys(binary: &PathBuf) -> (String, String) {
    let out = Command::new(binary)
        .args(["generate", "wg-keypair"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let mut keys = text
        .lines()
        .map(|line| line.split_once(": ").unwrap().1.to_owned());
    (keys.next().unwrap(), keys.next().unwrap())
}

/// Below the range that the system gives to parallel tests, because the port is
/// free again until the program under test opens it.
fn free_port() -> u16 {
    std::iter::repeat_with(|| 20_000 + rand::random::<u16>() % 12_000)
        .find(|port| {
            std::net::TcpListener::bind(("127.0.0.1", *port)).is_ok()
                && std::net::UdpSocket::bind(("127.0.0.1", *port)).is_ok()
        })
        .unwrap()
}

#[derive(Default)]
struct Relay {
    /// Website greetings that arrived before a handshake.
    greetings: AtomicUsize,
    down: AtomicBool,
    /// Use a new port towards the server, like a phone changing networks.
    move_address: AtomicBool,
}

async fn relay(state: Arc<Relay>, outside: UdpSocket, server: u16) {
    let mut client = None;
    let connect = || async {
        let socket = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        socket.connect(("127.0.0.1", server)).await.unwrap();
        socket
    };
    let mut inside = connect().await;
    let (mut a, mut b) = (vec![0; 65536], vec![0; 65536]);
    loop {
        if state.move_address.swap(false, Ordering::SeqCst) {
            inside = connect().await;
        }
        let up = !state.down.load(Ordering::SeqCst);
        tokio::select! {
            Ok((size, from)) = outside.recv_from(&mut a) => {
                client = Some(from);
                if size == 1200 && a[..5] == [a[0], 0, 0, 0, 1] && a[0] >= 0xc0 {
                    state.greetings.fetch_add(1, Ordering::SeqCst);
                }
                if up {
                    let _ = inside.send(&a[..size]).await;
                }
            }
            Ok(size) = inside.recv(&mut b) => {
                if let (true, Some(client)) = (up, client) {
                    let _ = outside.send_to(&b[..size], client).await;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

/// A tiny website. `/big` sends SIZE bytes slowly enough to be interrupted.
async fn website(listener: TcpListener) {
    while let Ok((mut stream, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut request = [0; 2048];
            let size = stream.read(&mut request).await.unwrap_or(0);
            let big = request[..size].starts_with(b"GET /big");
            let length = if big { SIZE } else { 2 };
            let head =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
            let _ = stream.write_all(head.as_bytes()).await;
            if !big {
                let _ = stream.write_all(b"ok").await;
                // Let the client close first. In about 1 of 300 requests the
                // sing-box server loses a reply that is closed at once.
                let closed = stream.read(&mut request);
                let _ = tokio::time::timeout(Duration::from_secs(2), closed).await;
                return;
            }
            let chunk = vec![7; 256 * 1024];
            for _ in 0..SIZE / chunk.len() {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        });
    }
}

/// A step that stalls must fail and say what the client saw.
async fn within<T>(step: &str, session: &Session, work: impl std::future::Future<Output = T>) -> T {
    let report = session.report.clone();
    match tokio::time::timeout(Duration::from_secs(30), work).await {
        Ok(done) => done,
        Err(_) => panic!("{step} stalled: {}", report.snapshot()["logs"]),
    }
}

async fn wait_for(session: &Session, state: &str, limit: u64) {
    let deadline = Instant::now() + Duration::from_secs(limit);
    while session.report.snapshot()["state"] != state {
        assert!(
            Instant::now() < deadline,
            "never became {state}: {}",
            session.report.snapshot()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn server_config(private: &str, client_public: &str, port: u16) -> serde_json::Value {
    json!({
        "log": {"level": "warn"},
        "endpoints": [{
            "type": "wireguard", "tag": "wg", "address": ["10.9.0.1/24"],
            "private_key": private, "listen_port": port,
            "peers": [{"public_key": client_public, "allowed_ips": ["10.9.0.2/32"]}],
        }],
    })
}

/// The chosen SSH server is down, so a WireGuard backup takes over. The local
/// proxy address stays the same, and the window can see which server is used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_server_takes_over() {
    let Some(binary) = sing_box() else { return };
    let (server_key, server_public) = keys(&binary);
    let (client_key, client_public) = keys(&binary);
    let site = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let site_port = site.local_addr().unwrap().port();
    tokio::spawn(website(site));
    let port = free_port();
    let config = server_config(&server_key, &client_public, port);
    let mut server = CoreProcess::start(binary.clone(), Some(config), "", true)
        .await
        .unwrap();
    let file = format!(
        "[Interface]\nPrivateKey = {client_key}\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = {server_public}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{port}\n"
    );
    let (socks, closed) = (free_port().to_string(), free_port().to_string());
    let parse = |id, name: &str, args: &[&str]| {
        Server::parse(&ServerArgs {
            id,
            name: name.into(),
            args: args.iter().map(ToString::to_string).collect(),
        })
        .unwrap()
    };
    let binary = binary.to_str().unwrap();
    let first = parse(
        7,
        "First",
        &[
            "-H",
            "127.0.0.1",
            "-P",
            &closed,
            "-u",
            "user",
            "-p",
            "first-password",
            "-socks-port",
            &socks,
            "-tun-binary",
            binary,
            "-idle-check",
            "off",
        ],
    );
    let second = parse(8, "Second", &["-mode", "wireguard", "-wg-config", &file]);
    let mut session = Session::start_with_backups(vec![first, second], Reporter::default());
    wait_for(&session, "connected", 50).await;
    let snapshot = session.report.snapshot();
    assert_eq!(snapshot["connection"]["profileId"], 8, "{snapshot}");
    assert_eq!(snapshot["connection"]["profileName"], "Second");
    assert_eq!(snapshot["connection"]["backup"], true);
    assert!(!snapshot.to_string().contains(&client_key));
    let reply = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks}")).unwrap())
        .build()
        .unwrap()
        .get(format!("http://10.9.0.1:{site_port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.text().await.unwrap(), "ok");
    session.stop().await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_download_survives_an_outage_and_a_new_address() {
    let Some(binary) = sing_box() else { return };
    let (server_key, server_public) = keys(&binary);
    let (client_key, client_public) = keys(&binary);
    let site = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let site_port = site.local_addr().unwrap().port();
    tokio::spawn(website(site));
    let server_port = free_port();
    let server_config = server_config(&server_key, &client_public, server_port);
    let mut server = CoreProcess::start(binary.clone(), Some(server_config.clone()), "", true)
        .await
        .unwrap();
    let outside = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let relay_port = outside.local_addr().unwrap().port();
    let state = Arc::new(Relay::default());
    tokio::spawn(relay(state.clone(), outside, server_port));

    let file = format!(
        "[Interface]\nPrivateKey = {client_key}\nAddress = 10.9.0.2/32\nPostUp = touch /tmp/never\n[Peer]\nPublicKey = {server_public}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:{relay_port}\n"
    );
    let socks = free_port();
    let args = [
        "-mode",
        "wireguard",
        "-wg-config",
        &file,
        "-wg-sni",
        "web.example.com",
        "-socks-port",
        &socks.to_string(),
        "-tun-binary",
        binary.to_str().unwrap(),
        "-idle-check",
        "off",
    ]
    .map(String::from);
    let config = Config::parse(&args).unwrap();
    let mut session = Session::start_with_report(config, Reporter::default());
    wait_for(&session, "connected", 20).await;

    assert!(state.greetings.load(Ordering::SeqCst) >= 1, "no greeting");

    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks}")).unwrap())
        .pool_max_idle_per_host(0)
        .build()
        .unwrap();
    let url = |path: &str| format!("http://10.9.0.1:{site_port}/{path}");
    let small = within("small", &session, client.get(url("")).send())
        .await
        .unwrap();
    assert_eq!(small.text().await.unwrap(), "ok");

    let mut download = within("big", &session, client.get(url("big")).send())
        .await
        .unwrap();
    let (mut received, mut disturbed) = (0, false);
    // The outage lasts 5 s. A client that stays silent after it needs 25 s and
    // more, because the server keeps sending to the old address.
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(20), download.chunk())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "the download stopped at {received}: {}",
                session.report.snapshot()["logs"]
            )
        })
        .expect("the download was cut")
    {
        received += chunk.len();
        if received > SIZE / 4 && !disturbed {
            disturbed = true;
            state.down.store(true, Ordering::SeqCst);
            state.move_address.store(true, Ordering::SeqCst);
            let state = state.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                state.down.store(false, Ordering::SeqCst);
            });
        }
    }
    assert!(disturbed);
    assert_eq!(received, SIZE);
    let snapshot = session.report.snapshot();
    assert_eq!(snapshot["recovery"]["attempt"], 1, "{snapshot}");
    assert!(snapshot["quality"]["bytesAvailable"].as_bool().unwrap());

    // A restarted server has forgotten the client; WireGuard signs in again.
    tokio::time::timeout(Duration::from_secs(30), server.stop())
        .await
        .expect("the server did not stop");
    let mut server = CoreProcess::start(binary, Some(server_config), "", true)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    loop {
        let reply = client
            .get(url(""))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        if reply.is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "did not recover: {reply:?}");
    }

    let report = session.report.clone();
    tokio::time::timeout(Duration::from_secs(30), session.stop())
        .await
        .unwrap_or_else(|_| panic!("stop stalled: {}", report.snapshot()["logs"]));
    assert_eq!(session.report.snapshot()["state"], "disconnected");
    assert!(
        tokio::net::TcpStream::connect(("127.0.0.1", socks))
            .await
            .is_err()
    );
    let logs = session.report.snapshot().to_string();
    assert!(!logs.contains(&client_key), "the private key was logged");
    server.stop().await;
}
