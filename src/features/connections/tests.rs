//! Regression tests for connection orchestration and recovery.
use super::core_logs::core_line;
use super::core_logs::pipe_log;
use super::forwarding::socks_connection;
use super::health::ProbeOutcome;
use super::health::check_endpoints;
use super::health::finish_core_logs;
use super::health::matching_exit;
use super::health::parse_exit;
use super::health::startup_work;
use super::health::wait_ready;
use super::health::{monitor_connection, monitor_connection_with_liveness};
use super::status::Reporter;
use crate::config::Config;
use crate::transport;
use anyhow::Result;
use anyhow::bail;
use serde_json::json;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
#[path = "../../../tests/common/mod.rs"]
mod test_server;

#[cfg(test)]
mod forwarding_tests {
    use super::*;

    #[tokio::test]
    async fn cached_ipv6_requests_recover_hostname_over_verified_tls_ssh() {
        for data in [
            crate::hostname::tests::client_hello(true),
            b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
        ] {
            recovered_request(&data).await;
        }
    }

    /// Automatic shows the network only the SNI host, and still accepts only a
    /// trusted certificate for the real server name.
    #[tokio::test]
    async fn automatic_sends_only_the_sni_host_and_checks_the_real_name() {
        let server = test_server::server().await;
        let ca = server.ca.path().to_str().unwrap();
        // Reads the name in the first packet, then carries the bytes on.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (real, names) = (server.port, Arc::new(Mutex::new(Vec::new())));
        let seen = names.clone();
        let network = tokio::spawn(async move {
            loop {
                let (mut client, _) = listener.accept().await.unwrap();
                let (name, first) = crate::hostname::recover(&mut client).await.unwrap();
                seen.lock().unwrap().push(name);
                let mut server = TcpStream::connect(("127.0.0.1", real)).await.unwrap();
                server.write_all(&first).await.unwrap();
                tokio::spawn(async move {
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                });
            }
        });
        let check = |host: &'static str, ca: String| async move {
            let sni = "front.example";
            transport::resolve_pin_candidates(host, port, "127.0.0.1", sni, "auto", &ca, "auto")
                .await
        };
        let pin = check("localhost", ca.into()).await.unwrap();
        assert_eq!(pin.as_deref(), Some(server.certificate_pin.as_str()));
        let wrong_name = check("other.example", ca.into()).await;
        assert!(format!("{:#}", wrong_name.unwrap_err()).contains("this server is other.example"));
        assert!(
            check("localhost", String::new()).await.is_err(),
            "untrusted"
        );
        assert_eq!(*names.lock().unwrap(), ["front.example"; 3]);
        network.abort();
    }

    /// The test server refuses IPv6 addresses, like a server without IPv6.
    #[tokio::test]
    async fn a_server_without_ipv6_is_noticed_and_websites_use_their_names() {
        let server = test_server::server().await;
        let args = [
            "-H",
            "127.0.0.1",
            "-P",
            &server.port.to_string(),
            "-S",
            "localhost",
            "-u",
            "alice",
            "-p",
            "secret",
            "-tls-ca",
            server.ca.path().to_str().unwrap(),
            "-ssh-host-key",
            &server.ssh_fingerprint,
        ];
        let c = Config::parse(&args.map(String::from)).unwrap();
        let report = Reporter::default();
        let pin = Some(server.certificate_pin.as_str());
        let key = Arc::new(Mutex::new(None));
        let ssh = transport::connect_ssh_logged(&c, pin, key, report.clone());
        let pool = transport::SshPool::from_sessions(vec![Arc::new(ssh.await.unwrap())]);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let access = |server: String| super::super::forwarding::Ipv6Access::new(false, server);
        let name = format!("127.0.0.1:{}", server.port);
        let task = tokio::spawn(super::super::forwarding::socks_server(
            listener,
            Arc::new(pool),
            10,
            access(name.clone()),
            cancel.clone(),
            report.clone(),
            Duration::from_secs(5),
            Default::default(),
            Arc::default(),
            false,
        ));
        let open = |ip: &'static str, to: u16| async move {
            let mut client = TcpStream::connect(port).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            client.read_exact(&mut [0; 2]).await.unwrap();
            let mut request = vec![5, 1, 0, 4];
            request.extend(ip.parse::<std::net::Ipv6Addr>().unwrap().octets());
            request.extend(to.to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0; 10];
            client.read_exact(&mut reply).await.unwrap();
            (reply[1], client)
        };
        // The same address twice proves nothing; a second address does.
        for ip in ["2001:db8::1", "2001:db8::1", "2001:db8::2"] {
            assert_eq!(open(ip, 443).await.0, 4);
        }
        let (reply, mut client) = open("2001:db8::1", 443).await;
        assert_eq!(reply, 0);
        let hello = crate::hostname::tests::client_hello(true);
        client.write_all(&hello).await.unwrap();
        let mut echo = vec![0; hello.len()];
        let back = tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echo));
        back.await.unwrap().unwrap();
        assert_eq!(echo, hello);
        // Other services send no name, so they still get the plain answer.
        for _ in 0..30 {
            assert_eq!(open("2001:db8::1", 22).await.0, 4);
        }
        let snapshot = report.snapshot();
        let text = snapshot["logs"].as_str().unwrap();
        // A destination that keeps failing must not fill the log.
        let lines = text
            .lines()
            .filter(|line| line.contains("]:22") || line.contains("::1:22"));
        assert!((1..6).contains(&lines.count()), "{text}");
        assert!(text.contains("via hostname example.com"), "{text}");
        assert_eq!(text.matches("This server has no IPv6").count(), 1);
        // A reconnect knows it at once; another server starts from scratch.
        assert!(access(name).use_name("2001:db8::1", 443));
        assert!(!access("other.example:443".into()).use_name("2001:db8::1", 443));
        cancel.cancel();
        task.await.unwrap();
    }

    async fn recovered_request(data: &[u8]) {
        let server = test_server::server().await;
        let c = Config::parse(&[
            "-H".into(),
            "127.0.0.1".into(),
            "-P".into(),
            server.port.to_string(),
            "-S".into(),
            "localhost".into(),
            "-u".into(),
            "alice".into(),
            "-p".into(),
            "secret".into(),
            "-tls-ca".into(),
            server.ca.path().to_str().unwrap().into(),
            "-ssh-host-key".into(),
            server.ssh_fingerprint.clone(),
        ])
        .unwrap();
        let report = Reporter::default();
        let ssh = Arc::new(
            transport::connect_ssh_logged(
                &c,
                Some(&server.certificate_pin),
                Arc::new(Mutex::new(None)),
                report.clone(),
            )
            .await
            .unwrap(),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let log = report.clone();
        let pool = Arc::new(transport::SshPool::from_sessions(vec![ssh]));
        let task = tokio::spawn(async move { socks_connection(stream, pool, true, &log).await });
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        let mut request = vec![5, 1, 0, 4];
        request.extend_from_slice(
            &"2001:db8::10"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        request.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0);
        client.write_all(data).await.unwrap();
        let mut echo = vec![0; data.len()];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut echo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(echo, data);
        drop(client);
        task.await.unwrap().unwrap();
        let snapshot = report.snapshot();
        let text = snapshot["logs"].as_str().unwrap();
        assert!(
            text.contains("Opening TCP channel to example.com:443"),
            "{text}"
        );
        assert!(!text.contains("Opening TCP channel to 2001:db8"), "{text}");
    }
}

#[cfg(test)]
mod benchmark_tests {
    use super::super::forwarding::{ForwardTimeouts, socks_server};
    use super::*;
    use tokio_util::sync::CancellationToken;

    /// Loopback SOCKS -> SSH pool -> echo benchmark (Phase 5 proof).
    /// Ignored by default so CI stays fast; run explicitly with:
    /// `cargo test --locked --lib benchmark -- --ignored --nocapture`
    /// Uses the TLS-wrapped SSH echo fixture in tests/common; numbers are
    /// loopback-only and comparative (buffer/pool changes), not WAN claims.
    #[tokio::test]
    #[ignore = "manual loopback benchmark; run with --ignored --nocapture"]
    async fn socks_ssh_echo_throughput_and_latency() {
        let server = test_server::server().await;
        let c = Config::parse(&[
            "-H".into(),
            "127.0.0.1".into(),
            "-P".into(),
            server.port.to_string(),
            "-S".into(),
            "localhost".into(),
            "-u".into(),
            "alice".into(),
            "-p".into(),
            "secret".into(),
            "-tls-ca".into(),
            server.ca.path().to_str().unwrap().into(),
            "-ssh-host-key".into(),
            server.ssh_fingerprint.clone(),
            "-ssh-pool-size".into(),
            std::env::var("TUNNELNEST_BENCH_POOL").unwrap_or_else(|_| "2".into()),
        ])
        .unwrap();
        let pool_size = c.ssh_pool_size();
        let report = Reporter::default();
        let pool = Arc::new(
            transport::connect_ssh_pool_logged(
                &c,
                Some(&server.certificate_pin),
                Arc::new(Mutex::new(None)),
                report.clone(),
            )
            .await
            .unwrap(),
        );
        // Lazy pool: fill remaining sessions as the replenisher does.
        while pool.live_count() < pool_size {
            let session = transport::connect_ssh_logged(
                &c,
                Some(&server.certificate_pin),
                Arc::new(Mutex::new(None)),
                report.clone(),
            )
            .await
            .unwrap();
            assert!(pool.replace_closed(Arc::new(session)));
        }
        assert_eq!(pool.len(), pool_size);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let socks_addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let server_task = tokio::spawn(socks_server(
            listener,
            pool.clone(),
            64,
            Default::default(),
            cancel.clone(),
            report.clone(),
            Duration::from_secs(10),
            ForwardTimeouts::default(),
            Arc::new(Mutex::new(None)),
            false,
        ));

        async fn socks_connect(addr: std::net::SocketAddr) -> TcpStream {
            let mut client = TcpStream::connect(addr).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0u8; 2];
            client.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);
            // CONNECT example.com:443 (echo fixture ignores the target).
            let mut request = vec![5, 1, 0, 3, 11];
            request.extend_from_slice(b"example.com");
            request.extend_from_slice(&443u16.to_be_bytes());
            client.write_all(&request).await.unwrap();
            let mut reply = [0u8; 10];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply[1], 0, "SOCKS CONNECT must succeed");
            client
        }

        // Latency: 100 sequential 64-byte ping-pongs on one channel.
        let mut client = socks_connect(socks_addr).await;
        let payload = [7u8; 64];
        let mut rtts = Vec::new();
        for _ in 0..100 {
            let started = std::time::Instant::now();
            client.write_all(&payload).await.unwrap();
            let mut echo = [0u8; 64];
            client.read_exact(&mut echo).await.unwrap();
            assert_eq!(echo, payload);
            rtts.push(started.elapsed());
        }
        rtts.sort();
        let median_rtt = rtts[rtts.len() / 2];
        drop(client);

        // Throughput: 4 concurrent channels (round-robin over the pool),
        // 4 MiB each direction-checked echo.
        const CHANNELS: usize = 4;
        const BYTES_PER_CHANNEL: usize = 4 * 1024 * 1024;
        let started = std::time::Instant::now();
        let mut jobs = JoinSet::new();
        for channel in 0..CHANNELS {
            jobs.spawn(async move {
                let client = socks_connect(socks_addr).await;
                let (mut read_half, mut write_half) = client.into_split();
                let writer = tokio::spawn(async move {
                    let chunk = vec![channel as u8; 64 * 1024];
                    let mut sent = 0usize;
                    while sent < BYTES_PER_CHANNEL {
                        write_half.write_all(&chunk).await.unwrap();
                        sent += chunk.len();
                    }
                    write_half.shutdown().await.unwrap();
                });
                let mut received = 0usize;
                let mut buffer = vec![0u8; 64 * 1024];
                while received < BYTES_PER_CHANNEL {
                    let read = read_half.read(&mut buffer).await.unwrap();
                    assert!(read > 0, "echo closed early at {received} bytes");
                    assert!(buffer[..read].iter().all(|b| *b == channel as u8));
                    received += read;
                }
                writer.await.unwrap();
                received
            });
        }
        let mut total = 0usize;
        while let Some(result) = jobs.join_next().await {
            total += result.unwrap();
        }
        let elapsed = started.elapsed();
        let mib_per_sec = (total as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
        println!(
            "BENCHMARK loopback SOCKS->SSH(pool={pool_size})->echo: latency median RTT {:.3} ms (100x64B); throughput {:.1} MiB/s aggregate echo ({CHANNELS} channels x {} MiB in {:.2}s)",
            median_rtt.as_secs_f64() * 1000.0,
            mib_per_sec,
            BYTES_PER_CHANNEL / (1024 * 1024),
            elapsed.as_secs_f64(),
        );
        cancel.cancel();
        let _ = server_task.await;
        pool.disconnect_all().await;
    }
}

#[cfg(test)]
mod recovery_monitor_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    #[tokio::test]
    async fn pending_probe_does_not_block_liveness_or_leak_on_exit() {
        let probes = Arc::new(AtomicUsize::new(0));
        let active = probes.clone();
        let mut ticks = 0;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            monitor_connection(
                CancellationToken::new(),
                Reporter::default(),
                || {
                    ticks += 1;
                    if ticks >= 5 {
                        bail!("child stopped")
                    }
                    Ok(())
                },
                move || {
                    let active = active.clone();
                    async move {
                        struct Guard(Arc<AtomicUsize>);
                        impl Drop for Guard {
                            fn drop(&mut self) {
                                self.0.fetch_sub(1, Ordering::SeqCst);
                            }
                        }
                        active.fetch_add(1, Ordering::SeqCst);
                        let _guard = Guard(active);
                        std::future::pending::<Result<ProbeOutcome>>().await
                    }
                },
                Duration::from_millis(10),
                Duration::from_millis(1),
            ),
        )
        .await
        .unwrap();
        assert!(result.unwrap_err().to_string().contains("child stopped"));
        assert_eq!(probes.load(Ordering::SeqCst), 0);
    }
    #[tokio::test]
    async fn intermittent_failures_recover_and_only_three_consecutive_failures_restart() {
        let report = Reporter::default();
        let mut cycle = 0;
        let result = tokio::time::timeout(
            Duration::from_secs(1),
            monitor_connection(
                CancellationToken::new(),
                report.clone(),
                || Ok(()),
                || {
                    cycle += 1;
                    let pass = cycle == 3;
                    async move {
                        if pass {
                            Ok(ProbeOutcome::Healthy(None))
                        } else {
                            bail!("temporary probe failure")
                        }
                    }
                },
                Duration::from_millis(1),
                Duration::from_millis(2),
            ),
        )
        .await
        .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("three consecutive")
        );
        assert_eq!(cycle, 6);
        assert_eq!(report.snapshot()["health"]["state"], "degraded");
    }
    fn reporter_with_counters() -> Reporter {
        let report = Reporter::default();
        report.lock().quality.bytes_available = true;
        report
    }
    #[tokio::test]
    async fn probe_failures_under_load_do_not_restart_the_tunnel() {
        // Every probe fails, but each cycle a megabyte moves through
        // the counters (a large download saturating the pipe and
        // queueing the probe). The monitor must never restart; it
        // only ends when liveness itself fails.
        let report = reporter_with_counters();
        let flowing = report.clone();
        let mut ticks = 0;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            monitor_connection(
                CancellationToken::new(),
                report.clone(),
                || {
                    ticks += 1;
                    if ticks >= 60 {
                        bail!("stop")
                    }
                    Ok(())
                },
                move || {
                    let (_, down) = flowing.byte_counters();
                    down.fetch_add(1024 * 1024, Ordering::Relaxed);
                    async { bail!("probe timed out behind bulk download") }
                },
                Duration::from_millis(1),
                Duration::from_millis(2),
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("stop"), "{error}");
        assert!(!error.contains("three consecutive"), "{error}");
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("under load"), "{logs}");
        assert!(logs.contains("not counting toward restart"), "{logs}");
    }
    #[tokio::test]
    async fn upload_saturation_with_ssh_liveness_does_not_restart() {
        // Speed-test upload phase: upload counters saturate,
        // download is ~0, every HTTPS probe fails queued behind
        // bulk data, but the SSH server answers keepalives. The
        // monitor must never restart; health stays degraded.
        let report = reporter_with_counters();
        let flowing = report.clone();
        let mut ticks = 0;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            monitor_connection_with_liveness(
                CancellationToken::new(),
                report.clone(),
                || {
                    ticks += 1;
                    if ticks >= 60 {
                        bail!("stop")
                    }
                    Ok(())
                },
                move || {
                    let (up, _) = flowing.byte_counters();
                    up.fetch_add(1024 * 1024, Ordering::Relaxed);
                    async { bail!("probe timed out behind bulk upload") }
                },
                Duration::from_millis(1),
                Duration::from_millis(2),
                Some(|| async { Ok(()) }),
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("stop"), "{error}");
        assert!(!error.contains("three consecutive"), "{error}");
        assert_eq!(report.snapshot()["health"]["state"], "degraded");
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("under upload load"), "{logs}");
        assert!(logs.contains("SSH liveness confirmed"), "{logs}");
        assert!(logs.contains("not counting toward restart"), "{logs}");
    }
    #[tokio::test]
    async fn upload_into_black_hole_without_ssh_liveness_restarts() {
        // Same saturating upload, but no SSH reply ever arrives
        // (black hole: local socket reads keep counting upload
        // bytes). Failures must count and restart after three,
        // preserving the 5.3.0 upload-masking protection.
        let report = reporter_with_counters();
        let flowing = report.clone();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            monitor_connection_with_liveness(
                CancellationToken::new(),
                report.clone(),
                || Ok(()),
                move || {
                    let (up, _) = flowing.byte_counters();
                    up.fetch_add(1024 * 1024, Ordering::Relaxed);
                    async { bail!("probe blackholed") }
                },
                Duration::from_millis(1),
                Duration::from_millis(2),
                Some(|| async { bail!("no SSH keepalive reply within 3s") }),
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("three consecutive"), "{error}");
        assert!(error.contains("possible black hole"), "{error}");
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("upload flowing"), "{logs}");
        assert!(logs.contains("SSH liveness failed"), "{logs}");
        assert!(logs.contains("counting toward restart"), "{logs}");
    }
    /// The upload window used to reach back to the last failed check, so an
    /// upload that ended long ago was reported as current load.
    #[tokio::test]
    async fn an_upload_that_ended_before_the_last_check_is_not_load() {
        let report = reporter_with_counters();
        let uploading = report.clone();
        let (mut ticks, mut cycle) = (0, 0);
        let result = monitor_connection_with_liveness(
            CancellationToken::new(),
            report.clone(),
            || {
                ticks += 1;
                if ticks >= 60 {
                    bail!("stop")
                }
                Ok(())
            },
            move || {
                cycle += 1;
                let failed = cycle > 2;
                if cycle == 1 {
                    let (up, _) = uploading.byte_counters();
                    up.fetch_add(64 * 1024 * 1024, Ordering::Relaxed);
                }
                async move {
                    if failed {
                        bail!("https leg failed")
                    }
                    Ok(ProbeOutcome::Healthy(None))
                }
            },
            Duration::from_millis(1),
            Duration::from_millis(2),
            Some(|| async { Ok(()) }),
        )
        .await;
        assert!(result.unwrap_err().to_string().contains("stop"));
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("SSH liveness confirmed"), "{logs}");
        assert!(!logs.contains("under upload load"), "{logs}");
    }
    #[tokio::test]
    async fn a_connection_is_kept_while_this_device_has_no_internet() {
        let report = reporter_with_counters();
        report.lock().outage = json!({"cause": "internet"});
        let returned = report.clone();
        let mut cycle = 0;
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            monitor_connection(
                CancellationToken::new(),
                report.clone(),
                || Ok(()),
                move || {
                    cycle += 1;
                    if cycle == 8 {
                        // The internet is back, but the server is gone.
                        returned.lock().outage = json!({"cause": "server"});
                    }
                    async move { bail!("no reply in cycle {cycle}") }
                },
                Duration::from_millis(1),
                Duration::from_millis(2),
            ),
        )
        .await
        .expect("a dead server must still be detected");
        assert!(format!("{:#}", result.unwrap_err()).contains("cycle 8"));
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert_eq!(logs.matches("for the internet to return").count(), 1);
    }
    #[tokio::test]
    async fn https_leg_failure_with_ssh_liveness_is_degraded_not_restart() {
        // Degraded server (2026-12-18): HTTPS probe leg times out,
        // traffic stalled, but SSH keepalive answers. Must stay
        // connected/degraded inside the bounded window, never
        // count toward the 3-failure restart.
        let report = reporter_with_counters();
        let mut ticks = 0;
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            monitor_connection_with_liveness(
                CancellationToken::new(),
                report.clone(),
                || {
                    ticks += 1;
                    if ticks >= 60 {
                        bail!("stop")
                    }
                    Ok(())
                },
                || async { bail!("https leg failed: probe endpoints timed out") },
                Duration::from_millis(1),
                Duration::from_millis(2),
                Some(|| async { Ok(()) }),
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("stop"), "{error}");
        assert!(!error.contains("three consecutive"), "{error}");
        assert_eq!(report.snapshot()["health"]["state"], "degraded");
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("SSH liveness confirmed"), "{logs}");
        assert!(logs.contains("not counting toward restart"), "{logs}");
    }
    #[tokio::test]
    async fn https_leg_failure_without_ssh_liveness_restarts() {
        // Same HTTPS failure with no SSH reply: black hole,
        // failures count and restart after three.
        let report = reporter_with_counters();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            monitor_connection_with_liveness(
                CancellationToken::new(),
                report.clone(),
                || Ok(()),
                || async { bail!("https leg failed: probe endpoints timed out") },
                Duration::from_millis(1),
                Duration::from_millis(2),
                Some(|| async { bail!("no SSH keepalive reply within 3s") }),
            ),
        )
        .await
        .unwrap();
        let error = result.unwrap_err().to_string();
        assert!(error.contains("three consecutive"), "{error}");
        assert!(error.contains("possible black hole"), "{error}");
    }
    #[tokio::test]
    async fn probe_failures_with_stalled_traffic_restart_the_tunnel() {
        // Counters available but nothing moves: three failed probes
        // restart, exactly as before (blackhole detection unchanged).
        let report = reporter_with_counters();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            monitor_connection(
                CancellationToken::new(),
                report.clone(),
                || Ok(()),
                || async { bail!("probe blackholed") },
                Duration::from_millis(1),
                Duration::from_millis(2),
            ),
        )
        .await
        .unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("three consecutive")
        );
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("traffic stalled"), "{logs}");
    }
    #[tokio::test]
    async fn large_transfer_simulation_survives_probe_timeouts_until_it_stalls() {
        // Simulated large download: a background task moves bytes at a
        // throttled rate for ~300ms while every probe times out. No
        // restart may happen while bytes flow; once the transfer
        // stalls and probes still fail, the tunnel restarts.
        let report = reporter_with_counters();
        let (_, down) = report.byte_counters();
        let transfer = tokio::spawn(async move {
            let started = std::time::Instant::now();
            while started.elapsed() < Duration::from_millis(300) {
                down.fetch_add(256 * 1024, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            monitor_connection(
                CancellationToken::new(),
                report.clone(),
                || Ok(()),
                || async { bail!("probe timed out") },
                Duration::from_millis(5),
                Duration::from_millis(20),
            ),
        )
        .await
        .unwrap();
        transfer.await.unwrap();
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("three consecutive")
        );
        assert!(
            started.elapsed() >= Duration::from_millis(300),
            "restarted during the transfer after {:?}",
            started.elapsed()
        );
        let logs = report.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("under load"), "{logs}");
        assert!(logs.contains("traffic stalled"), "{logs}");
    }
    #[tokio::test]
    async fn cancellation_stops_pending_health_work() {
        let token = CancellationToken::new();
        let stop = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            stop.cancel();
        });
        tokio::time::timeout(
            Duration::from_secs(1),
            monitor_connection(
                token,
                Reporter::default(),
                || Ok(()),
                std::future::pending::<Result<ProbeOutcome>>,
                Duration::from_millis(1),
                Duration::from_millis(1),
            ),
        )
        .await
        .unwrap()
        .unwrap();
    }
}

#[cfg(test)]
mod recovery_diagnostics_tests {
    use super::*;
    #[tokio::test]
    async fn completed_stages_and_recovery_timing_are_exported() {
        let r = Reporter::default();
        {
            let mut s = r.lock();
            s.recovery = json!({"attempt":2,"attemptStartedAt":(chrono::Utc::now()-chrono::Duration::seconds(2)).to_rfc3339(),
                "recoveryStartedAt":(chrono::Utc::now()-chrono::Duration::seconds(5)).to_rfc3339(),
                "lastFailure":{"reason":"temporary failure"},"nextRetryAt":"old retry"});
        }
        r.stage("test stage", async { Ok(()) }).await.unwrap();
        r.connected(true);
        let snapshot = r.snapshot();
        assert_eq!(snapshot["recovery"]["lastStage"]["name"], "test stage");
        assert_eq!(snapshot["recovery"]["lastStage"]["success"], true);
        assert!(snapshot["recovery"]["startupMs"].as_i64().unwrap() >= 2000);
        assert!(snapshot["recovery"]["recoveryMs"].as_i64().unwrap() >= 5000);
        assert_eq!(
            snapshot["recovery"]["lastFailure"]["reason"],
            "temporary failure"
        );
        assert!(snapshot["recovery"]["nextRetryAt"].is_null());
        assert_eq!(snapshot["state"], "connected");
    }
}

#[cfg(test)]
mod readiness_tests {
    use super::*;
    #[test]
    fn ordinary_internet_access_cannot_pass_as_working_vpn_routing() {
        assert_eq!(
            parse_exit(b"192.0.2.1", false).unwrap().to_string(),
            "192.0.2.1"
        );
        assert_eq!(
            parse_exit(b"fl=1\nip=192.0.2.2\nhttp=h2\n", true)
                .unwrap()
                .to_string(),
            "192.0.2.2"
        );
        assert!(parse_exit(b"::1", false).is_err());
        assert!(parse_exit(b"a web page instead of an IP", false).is_err());
        let proxy = "192.0.2.1".parse().unwrap();
        assert!(matching_exit(proxy, "192.0.2.2".parse().unwrap()).is_err());
        matching_exit(proxy, proxy).unwrap();
    }
    #[tokio::test]
    async fn readiness_retries_temporary_failures_without_a_fixed_startup_delay() {
        let mut calls = 0;
        assert!(
            wait_ready(
                CancellationToken::new(),
                Duration::from_secs(2),
                || Ok(()),
                || {
                    calls += 1;
                    let ready = calls >= 3;
                    async move {
                        if ready {
                            Ok(true)
                        } else {
                            bail!("routes not ready")
                        }
                    }
                }
            )
            .await
            .unwrap()
        );
        assert_eq!(calls, 3);
    }
    #[tokio::test]
    async fn readiness_monitors_core_death_while_probe_is_stuck() {
        let mut checks = 0;
        let error = wait_ready(
            CancellationToken::new(),
            Duration::from_secs(5),
            || {
                checks += 1;
                if checks == 2 {
                    bail!("core exited")
                }
                Ok(())
            },
            std::future::pending::<Result<bool>>,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("core exited"));
    }
    #[tokio::test]
    async fn readiness_deadline_and_cancel_bound_pending_work() {
        let error = wait_ready(
            CancellationToken::new(),
            Duration::from_millis(25),
            || Ok(()),
            std::future::pending::<Result<bool>>,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("readiness deadline"));
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(
            !wait_ready(
                cancel,
                Duration::from_secs(10),
                || Ok(()),
                std::future::pending::<Result<bool>>
            )
            .await
            .unwrap()
        );
    }
}

#[cfg(test)]
mod transport_probe_tests {
    use super::*;
    #[tokio::test]
    async fn error_burst_checks_a_live_transport_without_restarting_it() {
        let r = Reporter::default();
        let cancel = CancellationToken::new();
        let monitor = cancel.clone();
        let report = r.clone();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let probes = count.clone();
        let task = tokio::spawn(async move {
            monitor_connection(
                monitor,
                report,
                || Ok(()),
                move || {
                    let count = probes.clone();
                    async move {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        Ok(ProbeOutcome::Healthy(None))
                    }
                },
                Duration::from_millis(1),
                Duration::from_secs(3600),
            )
            .await
        });
        for _ in 0..3 {
            core_line(
                &r,
                "CORE/STDOUT",
                b"connection ends > websocket: close 1006 (abnormal closure): unexpected EOF",
                false,
            );
        }
        tokio::time::timeout(Duration::from_secs(1), async {
            while count.load(std::sync::atomic::Ordering::SeqCst) == 0
                || r.snapshot()["health"]["state"] != "healthy"
            {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(
            !task.is_finished(),
            "successful probes must keep the existing transport alive"
        );
        assert_eq!(r.snapshot()["transportErrors"]["websocketClosures"], 3);
        assert!(
            r.snapshot()["logs"]
                .as_str()
                .unwrap()
                .contains("[WARN] [CORE/STDOUT]")
        );
        cancel.cancel();
        task.await.unwrap().unwrap();
    }
    #[test]
    fn cursors_remain_valid_when_unicode_logs_roll_over() {
        let r = Reporter::default();
        for n in 0..1500 {
            r.event("INFO", "TEST", format!("{n} مرحبا {}", "x".repeat(80)));
        }
        let s = r.snapshot();
        assert!(s["logStart"].as_u64().unwrap() > 0);
        assert_eq!(
            s["logEnd"].as_u64().unwrap() - s["logStart"].as_u64().unwrap(),
            s["logs"].as_str().unwrap().len() as u64
        );
    }
}

#[cfg(test)]
mod verification_tests {
    use super::*;
    async fn response(status: u16, wait: Duration) -> (String, JoinHandle<()>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await;
            tokio::time::sleep(wait).await;
            let _ = stream
                .write_all(
                    format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await;
        });
        (format!("http://{addr}/"), task)
    }
    #[tokio::test]
    async fn passing_endpoint_does_not_wait_for_a_stalled_endpoint() {
        let (slow, slow_task) = response(200, Duration::from_secs(3)).await;
        let (fast, fast_task) = response(200, Duration::ZERO).await;
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            check_endpoints(
                client,
                &[&slow, &fast],
                None,
                "test proxy",
                Duration::from_secs(2),
            ),
        )
        .await
        .unwrap()
        .unwrap();
        slow_task.abort();
        fast_task.await.unwrap();
    }
    #[tokio::test]
    async fn failure_includes_http_status_timeout_endpoint_and_cause() {
        let (bad, bad_task) = response(503, Duration::ZERO).await;
        let (slow, slow_task) = response(200, Duration::from_secs(3)).await;
        let deadline = Duration::from_millis(100);
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(deadline)
            .build()
            .unwrap();
        let error = check_endpoints(client, &[&bad, &slow], None, "test proxy", deadline)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("503"), "{error}");
        assert!(error.contains("timeout"), "{error}");
        assert!(error.contains(&bad));
        assert!(error.contains(&slow));
        bad_task.await.unwrap();
        slow_task.abort();
    }
    #[test]
    fn xray_deprecation_warnings_are_not_promoted_by_the_common_errors_package_name() {
        let r = Reporter::default();
        core_line(
            &r,
            "CORE/STDOUT",
            b"2026/10/27 21:47:01 [Warning] common/errors: The feature VMess is deprecated",
            false,
        );
        assert!(
            r.snapshot()["logs"]
                .as_str()
                .unwrap()
                .contains("[WARN] [CORE/STDOUT]")
        );
        assert!(!r.snapshot()["logs"].as_str().unwrap().contains("[ERROR]"));
    }
}

#[cfg(test)]
mod startup_guard_tests {
    use super::*;
    #[tokio::test]
    async fn core_exit_interrupts_a_pending_verification_and_cancellation_is_not_success() {
        let started = std::time::Instant::now();
        let result = startup_work(
            CancellationToken::new(),
            || Err(anyhow::anyhow!("core exited").context(crate::recovery::FailureCategory::Core)),
            std::future::pending::<Result<ProbeOutcome>>(),
        )
        .await;
        assert_eq!(
            crate::recovery::category(&result.unwrap_err()),
            crate::recovery::FailureCategory::Core
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        let cancel = CancellationToken::new();
        cancel.cancel();
        assert!(
            startup_work(cancel, || Ok(()), async { Ok(()) })
                .await
                .unwrap()
                .is_none()
        );
    }
    #[tokio::test]
    async fn readiness_preserves_dns_origin_through_the_deadline_and_outer_stage() {
        let report = Reporter::default();
        let error = report
            .stage(
                "TUN interface and route readiness",
                wait_ready(
                    CancellationToken::new(),
                    Duration::from_millis(20),
                    || Ok(()),
                    || async {
                        Err(anyhow::anyhow!("system DNS failed")
                            .context(crate::recovery::FailureCategory::Dns))
                    },
                ),
            )
            .await
            .unwrap_err();
        assert_eq!(
            crate::recovery::category(&error),
            crate::recovery::FailureCategory::Dns
        );
        assert_eq!(
            report.snapshot()["recovery"]["lastStage"]["category"],
            "dns"
        );
    }
    #[tokio::test]
    async fn verification_result_and_failure_are_preserved() {
        assert_eq!(
            startup_work(CancellationToken::new(), || Ok(()), async { Ok(42) })
                .await
                .unwrap(),
            Some(42)
        );
        let error = startup_work(CancellationToken::new(), || Ok(()), async {
            Err::<(), _>(
                anyhow::anyhow!("DNS failed").context(crate::recovery::FailureCategory::Dns),
            )
        })
        .await
        .unwrap_err();
        assert_eq!(
            crate::recovery::category(&error),
            crate::recovery::FailureCategory::Dns
        );
    }
}

#[cfg(test)]
mod recovered_failure_tests {
    use super::*;
    #[test]
    fn successful_retry_marks_historical_failure_recovered_without_erasing_diagnostics() {
        let r = Reporter::default();
        r.lock().recovery =
            json!({"lastFailure":{"category":"routing","reason":"TUN exited: exit status 0"}});
        r.connected(true);
        let status = r.snapshot();
        assert_eq!(status["state"], "connected");
        assert_eq!(status["health"]["state"], "healthy");
        assert!(status["recovery"]["lastFailure"]["recoveredAt"].is_string());
        assert_eq!(
            status["recovery"]["lastFailure"]["reason"],
            "TUN exited: exit status 0"
        );
    }
    #[tokio::test]
    async fn final_core_output_is_drained_before_cleanup_finishes() {
        let r = Reporter::default();
        let (reader, mut writer) = tokio::io::duplex(1024);
        let mut jobs = JoinSet::new();
        jobs.spawn(pipe_log(reader, r.clone(), "TUN/STDERR"));
        let write = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            writer
                .write_all(b"final TUN shutdown detail\n")
                .await
                .unwrap();
        });
        finish_core_logs(&mut jobs, &r).await;
        write.await.unwrap();
        assert!(
            r.snapshot()["logs"]
                .as_str()
                .unwrap()
                .contains("final TUN shutdown detail")
        );
        assert!(jobs.is_empty());
    }
}

/// Faults that a loopback test server can reproduce: a stalled reader, a
/// silent black hole, and a move to another network.
#[cfg(test)]
mod fault_tests {
    use super::super::forwarding::{ForwardTimeouts, socks_server};
    use super::super::handover::{Handover, HandoverSlot, hand_over, respond};
    use super::super::upkeep::{RESTORE_LIMIT, Restore, Task, Upkeep};
    use super::*;
    use crate::network::NetworkEvent;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;
    use test_server::{DOWNLOAD_HOST, FaultyLink, TestServer};

    struct Tunnel {
        _server: TestServer,
        link: FaultyLink,
        config: Config,
        pin: String,
        pool: Arc<transport::SshPool>,
        proxy: std::net::SocketAddr,
        report: Reporter,
        cancel: CancellationToken,
    }
    impl Drop for Tunnel {
        fn drop(&mut self) {
            self.cancel.cancel();
        }
    }
    async fn tunnel(sessions: usize) -> Tunnel {
        let server = test_server::server().await;
        let link = FaultyLink::to(server.port).await;
        let (port, size) = (link.port.to_string(), sessions.to_string());
        let config = Config::parse(
            &[
                "-H",
                "127.0.0.1",
                "-P",
                &port,
                "-S",
                "localhost",
                "-u",
                "alice",
                "-p",
                "secret",
                "-tls-ca",
                server.ca.path().to_str().unwrap(),
                "-ssh-host-key",
                &server.ssh_fingerprint,
                "-ssh-pool-size",
                &size,
            ]
            .map(String::from),
        )
        .unwrap();
        let pin = server.certificate_pin.clone();
        let report = Reporter::default();
        let first = Arc::new(Mutex::new(None));
        let pool = Arc::new(
            transport::connect_ssh_pool_logged(&config, Some(&pin), first.clone(), report.clone())
                .await
                .unwrap(),
        );
        while pool.live_count() < sessions {
            let session =
                transport::connect_ssh_logged(&config, Some(&pin), first.clone(), report.clone())
                    .await
                    .unwrap();
            assert!(pool.replace_closed(Arc::new(session)));
        }
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let proxy = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        tokio::spawn(socks_server(
            listener,
            pool.clone(),
            64,
            Default::default(),
            cancel.clone(),
            report.clone(),
            Duration::from_secs(5),
            ForwardTimeouts::default(),
            Arc::new(Mutex::new(None)),
            false,
        ));
        Tunnel {
            _server: server,
            link,
            config,
            pin,
            pool,
            proxy,
            report,
            cancel,
        }
    }
    async fn open(proxy: std::net::SocketAddr, host: &str) -> std::io::Result<TcpStream> {
        let mut client = TcpStream::connect(proxy).await?;
        client.write_all(&[5, 1, 0]).await?;
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await?;
        let mut request = vec![5, 1, 0, 3, host.len() as u8];
        request.extend_from_slice(host.as_bytes());
        request.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&request).await?;
        let mut reply = [0u8; 10];
        client.read_exact(&mut reply).await?;
        if reply[1] != 0 {
            return Err(std::io::Error::other(format!("SOCKS reply {}", reply[1])));
        }
        Ok(client)
    }
    async fn echo(client: &mut TcpStream) -> Result<Duration> {
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(3), async {
            client.write_all(&[7u8; 64]).await?;
            let mut reply = [0u8; 64];
            client.read_exact(&mut reply).await
        })
        .await??;
        Ok(started.elapsed())
    }

    /// One application that stops reading (a paused video) used to fill its
    /// queue and block the whole session, health ping included.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_paused_download_does_not_stall_other_connections() {
        let t = tunnel(1).await;
        let mut other = open(t.proxy, "echo.test").await.unwrap();
        echo(&mut other).await.unwrap();
        let _paused = open(t.proxy, DOWNLOAD_HOST).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        echo(&mut other).await.expect("existing connection stalled");
        let mut fresh = open(t.proxy, "echo.test").await.unwrap();
        echo(&mut fresh).await.expect("new connection stalled");
        t.pool.ping_live(Duration::from_secs(3)).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn new_connections_avoid_the_session_with_a_large_download() {
        let t = tunnel(2).await;
        let mut download = open(t.proxy, DOWNLOAD_HOST).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut buffer = vec![0u8; 64 * 1024];
            while download.read(&mut buffer).await.is_ok_and(|n| n > 0) {}
        });
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let mut quiet = Vec::new();
        for _ in 0..6 {
            quiet.push(open(t.proxy, "echo.test").await.unwrap());
        }
        let mut loads = t.pool.load_snapshot();
        loads.sort();
        assert_eq!(loads, [1, 6]);
        reader.abort();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_black_hole_is_detected_by_the_ping() {
        let t = tunnel(2).await;
        t.link.delay(Duration::from_millis(40));
        t.pool.ping_live(Duration::from_secs(2)).await.unwrap();
        t.link.blackhole_existing();
        assert!(t.pool.ping_live(Duration::from_secs(1)).await.is_err());
    }

    fn slot(t: &Tunnel) -> HandoverSlot {
        Arc::new(Mutex::new(Some(Handover {
            pool: t.pool.clone(),
            config: t.config.clone(),
            pin: Some(t.pin.clone()),
            first_key: Default::default(),
        })))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_network_change_keeps_the_proxy_port_working() {
        let t = tunnel(2).await;
        let mut old = open(t.proxy, "echo.test").await.unwrap();
        echo(&mut old).await.unwrap();
        t.link.blackhole_existing();
        assert!(hand_over(&slot(&t), &t.cancel, &t.report, &[]).await);
        // Same proxy port, no restart: new connections use the new session.
        for _ in 0..4 {
            let mut client = open(t.proxy, "echo.test").await.unwrap();
            echo(&mut client).await.unwrap();
        }
        // The other session is queued for replacement, not used.
        assert_eq!(t.pool.suspect_slots(), [1]);
    }

    const SHORT: Duration = Duration::from_millis(100);

    /// Live log 2026-12-31: the server closed the replacement early and a
    /// working connection was torn down with it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_handover_keeps_a_connection_that_still_works() {
        let t = tunnel(2).await;
        let mut client = open(t.proxy, "echo.test").await.unwrap();
        t.link.refuse_new();
        assert!(hand_over(&slot(&t), &t.cancel, &t.report, &[SHORT, SHORT]).await);
        echo(&mut client).await.unwrap();
        assert_eq!(t.pool.live_count(), 2);
        assert!(!t.cancel.is_cancelled());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_handover_is_tried_again() {
        let t = tunnel(2).await;
        t.link.refuse_new();
        let slot = slot(&t);
        let delays = [Duration::from_secs(1)];
        let (moved, ()) = tokio::join!(hand_over(&slot, &t.cancel, &t.report, &delays), async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            t.link.accept_new();
        });
        assert!(moved);
        // Only a completed move queues the other session for replacement.
        assert_eq!(t.pool.suspect_slots(), [1]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_failed_handover_on_a_dead_path_starts_the_normal_reconnect() {
        let t = tunnel(1).await;
        t.link.refuse_new();
        t.link.blackhole_existing();
        assert!(!hand_over(&slot(&t), &t.cancel, &t.report, &[SHORT]).await);
        assert!(!hand_over(&HandoverSlot::default(), &t.cancel, &t.report, &[SHORT]).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_ipv6_only_change_keeps_a_connection_that_answers() {
        let t = tunnel(2).await;
        let mut client = open(t.proxy, "echo.test").await.unwrap();
        // A move would fail here, so success proves that none was tried.
        t.link.refuse_new();
        let event = NetworkEvent::Ipv6Only;
        assert!(respond(event, &slot(&t), &t.cancel, &t.report).await);
        echo(&mut client).await.unwrap();
        assert!(t.pool.suspect_slots().is_empty());
        // Before the connection is up there is nothing to interrupt.
        assert!(respond(event, &HandoverSlot::default(), &t.cancel, &t.report).await);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_ipv6_only_change_replaces_a_connection_that_went_silent() {
        let t = tunnel(1).await;
        t.link.blackhole_existing();
        assert!(respond(NetworkEvent::Ipv6Only, &slot(&t), &t.cancel, &t.report).await);
        let mut client = open(t.proxy, "echo.test").await.unwrap();
        echo(&mut client).await.unwrap();
    }

    fn upkeep(t: &Tunnel) -> (Upkeep, Arc<Restore>) {
        let restore = Arc::new(Restore::default());
        let upkeep = Upkeep {
            pool: t.pool.clone(),
            config: t.config.clone(),
            pin: Some(t.pin.clone()),
            first_key: Default::default(),
            report: t.report.clone(),
            restore: restore.clone(),
            cancel: t.cancel.clone(),
        };
        (upkeep, restore)
    }
    async fn login(t: &Tunnel) -> transport::SshSession {
        let key = Default::default();
        transport::connect_ssh_logged(&t.config, Some(&t.pin), key, Reporter::default())
            .await
            .map(Arc::new)
            .unwrap()
    }
    /// Downloads until the connection ends; counts the bytes.
    fn download(mut client: TcpStream) -> (Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
        let bytes = Arc::new(AtomicU64::new(0));
        let count = bytes.clone();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 64 * 1024];
            while let Ok(n @ 1..) = client.read(&mut buffer).await {
                count.fetch_add(n as u64, Ordering::Relaxed);
            }
        });
        (bytes, task)
    }
    fn logs(t: &Tunnel) -> String {
        t.report.flush_logs(Duration::from_secs(2));
        t.report.snapshot()["logs"].as_str().unwrap().to_owned()
    }

    /// 11.0.4 closed a replaced session after 120 s, download or not.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_replaced_session_is_kept_while_a_download_runs_on_it() {
        let t = tunnel(1).await;
        let (bytes, reader) = download(open(t.proxy, DOWNLOAD_HOST).await.unwrap());
        let old = t.pool.replace_slot(0, login(&t).await).unwrap();
        let session = old.session.clone();
        let drained = tokio::spawn(async move { old.drain(SHORT, SHORT * 15).await });
        tokio::time::sleep(Duration::from_secs(5)).await;
        let before = bytes.load(Ordering::Relaxed);
        tokio::time::sleep(SHORT * 5).await;
        assert!(bytes.load(Ordering::Relaxed) > before, "download was cut");
        assert!(!session.is_closed());
        reader.abort();
        tokio::time::timeout(Duration::from_secs(5), drained)
            .await
            .expect("session must end with its download")
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_replaced_session_with_only_idle_connections_still_ends() {
        let t = tunnel(1).await;
        let _idle = open(t.proxy, "echo.test").await.unwrap();
        let old = t.pool.replace_slot(0, login(&t).await).unwrap();
        tokio::time::timeout(Duration::from_secs(5), old.drain(SHORT, SHORT))
            .await
            .expect("idle connections must not keep a session forever");
        assert_eq!(old.active_channels(), 1);
    }

    /// Live log 2026-12-31 23:40: a new session was 300 ms away when the whole
    /// connection was torn down.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_whose_sessions_all_ended_is_restored_in_place() {
        let t = tunnel(2).await;
        let (upkeep, restore) = upkeep(&t);
        tokio::spawn(upkeep.run());
        t.link.close_existing();
        while !t.pool.is_closed() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(restore.allows(true));
        // An application that connects in the gap waits instead of failing.
        let mut client = open(t.proxy, "echo.test").await.unwrap();
        echo(&mut client).await.unwrap();
        assert!(restore.allows(t.pool.is_closed()));
        assert!(logs(&t).contains("without a full reconnect"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_pool_that_cannot_be_restored_is_given_up_soon() {
        let t = tunnel(1).await;
        let (upkeep, restore) = upkeep(&t);
        t.link.refuse_new();
        t.link.close_existing();
        let started = Instant::now();
        tokio::time::timeout(RESTORE_LIMIT, upkeep.run())
            .await
            .expect("upkeep must stop");
        assert!(!restore.allows(true));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Live log 2027-01-01 00:00: timeouts of a replaced session marked each
    /// new session in its slot, which was then replaced as well.
    #[tokio::test(flavor = "multi_thread")]
    async fn late_timeouts_never_blame_the_replacement() {
        let t = tunnel(1).await;
        let old = t.pool.replace_slot(0, login(&t).await).unwrap();
        t.pool.mark_suspect(&old.session);
        assert!(t.pool.suspect_slots().is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_session_that_does_not_answer_is_replaced() {
        let t = tunnel(1).await;
        let (session, guard, _) = t.pool.acquire_session().unwrap();
        drop(guard);
        t.pool.mark_suspect(&session);
        // It answers: the destination was slow, not the session.
        assert_eq!(t.pool.slot_to_replace(SHORT * 20).await, None);
        assert!(t.pool.suspect_slots().is_empty());
        t.link.blackhole_existing();
        t.pool.mark_suspect(&session);
        assert_eq!(t.pool.slot_to_replace(SHORT * 5).await, Some(0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_session_is_opened_while_the_server_is_unreachable() {
        let t = tunnel(1).await;
        let (session, guard, _) = t.pool.acquire_session().unwrap();
        drop(guard);
        t.link.blackhole_existing();
        t.pool.mark_suspect(&session);
        let (upkeep, _) = upkeep(&t);
        for cause in ["internet", "server"] {
            t.report.lock().outage = json!({ "cause": cause });
            assert_eq!(upkeep.next_task(&mut 0).await, Task::Wait);
        }
        t.report.clear_outage();
        let replace = upkeep.next_task(&mut 0).await;
        assert_eq!(replace, Task::Replace(0));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn one_more_session_is_opened_when_all_carry_downloads() {
        let t = tunnel(2).await;
        let first = download(open(t.proxy, DOWNLOAD_HOST).await.unwrap());
        tokio::time::sleep(Duration::from_millis(1600)).await;
        assert!(!t.pool.all_busy());
        let second = download(open(t.proxy, DOWNLOAD_HOST).await.unwrap());
        tokio::time::sleep(Duration::from_millis(1600)).await;
        assert!(t.pool.all_busy());
        let (upkeep, _) = upkeep(&t);
        assert_eq!(upkeep.next_task(&mut 1).await, Task::Wait);
        assert_eq!(upkeep.next_task(&mut 2).await, Task::Extra);
        t.pool.add_extra(login(&t).await);
        assert_eq!((t.pool.live_count(), t.pool.target()), (3, 3));
        // New connections get the free session.
        let _quiet = open(t.proxy, "echo.test").await.unwrap();
        assert_eq!(t.pool.load_snapshot()[2], 1);
        // A server that refused once is not asked again.
        t.report
            .login_pacer(crate::recovery::LoginPacer::refuse_extra);
        assert_eq!(upkeep.next_task(&mut 2).await, Task::Wait);
        first.1.abort();
        second.1.abort();
    }

    /// Live log 2027-01-01 12:45: a server that allows two logins ended all of
    /// them every minute, because the extra one was opened again each time.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_that_ends_all_logins_gets_no_extra_one_again() {
        let t = tunnel(2).await;
        t.pool.add_extra(login(&t).await);
        assert_eq!((t.pool.live_count(), t.pool.target()), (3, 3));
        let (running, _) = upkeep(&t);
        let cancel = running.cancel.clone();
        let task = tokio::spawn(running.run());
        t.link.close_existing();
        let restored = async {
            while t.pool.target() != 2 || t.pool.live_count() != 2 {
                tokio::time::sleep(SHORT).await;
            }
        };
        let limit = Duration::from_secs(10);
        tokio::time::timeout(limit, restored)
            .await
            .expect("two logins");
        cancel.cancel();
        task.await.unwrap();
        // The next connection has a new report, and still knows.
        let (mut next, _) = upkeep(&t);
        next.report = Reporter::default();
        assert_eq!(next.next_task(&mut 2).await, Task::Wait);
        // Another login on the same server is not affected.
        next.config.flags.insert("u".into(), "bob".into());
        assert_eq!(next.next_task(&mut 2).await, Task::Extra);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_log_says_why_a_server_refused() {
        let t = tunnel(1).await;
        *t._server.refuse_with.lock().unwrap() = Some("HTTP/1.1 503 Too many users\r\n\r\n");
        let first = Arc::new(Mutex::new(None));
        let refused =
            transport::connect_ssh_logged(&t.config, Some(&t.pin), first, t.report.clone());
        let error = refused.await.err().expect("refused");
        assert!(crate::recovery::server_closed_during_kex(&error));
        let snapshot = t.report.snapshot();
        let text = snapshot["logs"].as_str().unwrap();
        assert!(
            text.contains("after saying: HTTP/1.1 503 Too many users"),
            "{text}"
        );
    }

    /// Live log 2027-01-01 14:26: with unsent data on a dead line, the goodbye
    /// to the old sessions held up the reconnect for 21 seconds.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_dead_line_full_of_data_does_not_delay_the_reconnect() {
        let t = tunnel(1).await;
        let mut uploads = Vec::new();
        for _ in 0..24 {
            uploads.push(open(t.proxy, "echo.test").await.unwrap());
        }
        t.link.blackhole_existing();
        for mut upload in uploads {
            tokio::spawn(async move {
                let block = vec![7; 1 << 16];
                while upload.write_all(&block).await.is_ok() {}
            });
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        // Apps keep asking for new connections, and nothing can be sent.
        for _ in 0..16 {
            tokio::spawn(open(t.proxy, "echo.test"));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let started = Instant::now();
        let goodbye = tokio::time::timeout(Duration::from_secs(8), t.pool.disconnect_all());
        assert!(goodbye.await.is_ok(), "the goodbye never finished");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// Plan, stage 1: 1 GB through a replaced session and a 10 s outage.
    /// Slow: cargo test --release -- --ignored large_download
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "takes about a minute"]
    async fn large_download_survives_a_replacement_and_an_outage() {
        let t = tunnel(2).await;
        let (upkeep, restore) = upkeep(&t);
        tokio::spawn(upkeep.run());
        t.link.delay(Duration::from_millis(1));
        let (bytes, reader) = download(open(t.proxy, DOWNLOAD_HOST).await.unwrap());
        tokio::time::sleep(Duration::from_secs(2)).await;
        let slot = t.pool.load_snapshot().iter().position(|n| *n == 1).unwrap();
        let old = t.pool.replace_slot(slot, login(&t).await).unwrap();
        tokio::spawn(async move { old.drain(SHORT, Duration::from_secs(12)).await });
        tokio::time::sleep(Duration::from_secs(2)).await;
        t.link.blackhole_existing();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let held = bytes.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(bytes.load(Ordering::Relaxed), held, "outage was not real");
        t.link.end_outage();
        let started = Instant::now();
        while bytes.load(Ordering::Relaxed) < 1 << 30 {
            assert!(!reader.is_finished(), "download was cut");
            assert!(started.elapsed() < Duration::from_secs(240), "too slow");
            tokio::time::sleep(SHORT).await;
        }
        assert!(restore.allows(t.pool.is_closed()));
        println!("1 GB after the outage in {:?}", started.elapsed());
        reader.abort();
    }

    /// Plan, stage 1: no growth in memory or open files over a long run with
    /// drops and replacements. SOAK_SECS sets the length (default 60).
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "takes a minute or more"]
    async fn long_run_does_not_leak() {
        fn usage() -> (usize, usize) {
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let rss = status.lines().find(|l| l.starts_with("VmRSS")).unwrap();
            let rss = rss.split_whitespace().nth(1).unwrap().parse().unwrap();
            (rss, std::fs::read_dir("/proc/self/fd").unwrap().count())
        }
        let length = std::env::var("SOAK_SECS").map_or(60, |s| s.parse().unwrap());
        let (length, started) = (Duration::from_secs(length), Instant::now());
        let t = tunnel(2).await;
        let (upkeep, restore) = upkeep(&t);
        tokio::spawn(upkeep.run());
        let (mut round, mut failed, mut warm) = (0u32, 0u32, None);
        while started.elapsed() < length {
            round += 1;
            for _ in 0..5 {
                match open(t.proxy, "echo.test").await {
                    Ok(mut client) => drop(echo(&mut client).await),
                    Err(_) => failed += 1,
                }
            }
            if round.is_multiple_of(4) {
                t.link.close_existing();
            } else if let Ok(session) = transport::connect_ssh_logged(
                &t.config,
                Some(&t.pin),
                Default::default(),
                Reporter::default(),
            )
            .await
                && let Some(old) = t.pool.replace_slot(0, Arc::new(session))
            {
                tokio::spawn(async move { old.drain(SHORT, SHORT).await });
            }
            tokio::time::sleep(SHORT * 5).await;
            assert!(restore.allows(t.pool.is_closed()), "gave up, round {round}");
            if warm.is_none() && started.elapsed() > length / 3 {
                warm = Some(usage());
            }
        }
        let (before, after) = (warm.unwrap(), usage());
        println!("{round} rounds, {failed} refused; KiB and files {before:?} -> {after:?}");
        assert_eq!(failed, 0);
        assert!(after.0 < before.0 + 16 * 1024, "memory grew");
        assert!(after.1 < before.1 + 20, "open files grew");
    }
}
