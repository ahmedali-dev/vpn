//! Byte counters of a proxy core, polled into the Reporter.

use crate::features::connections::status::Reporter;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Polls the counters of a core this attempt started into the Reporter.
/// The first successful poll marks counters available, so the
/// health gate's download proof works in Xray mode exactly as in SSH
/// mode. Any poll error logs once and stops the poller: counters
/// stay/become unavailable rather than stale or fabricated. (If a
/// poll succeeded before and a later one fails, already-recorded
/// bytes remain but stop growing, so the gate simply stops being
/// suppressed — the safe direction.)
pub(super) async fn run_stats_poller<S: crate::core::CoreStatsSource>(
    mut source: S,
    report: Reporter,
    cancel: CancellationToken,
    port: u16,
    interval: Duration,
) {
    let mut tracker = crate::core::StatsDeltaTracker::fresh();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        match source.poll().await {
            Ok(totals) => {
                let (up, down) = tracker.delta(totals);
                report.record_core_traffic_delta(up, down);
            }
            Err(error) => {
                report.event(
                    "WARN",
                    "CORE",
                    format!(
                        "Xray stats polling unavailable on 127.0.0.1:{port} ({error:#}); byte counters unavailable, load-aware health gate inactive in Xray mode"
                    ),
                );
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    struct FakeStatsSource {
        totals: std::collections::VecDeque<anyhow::Result<(u64, u64)>>,
    }
    impl crate::core::CoreStatsSource for FakeStatsSource {
        fn poll(
            &mut self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<(u64, u64)>> + Send + '_>,
        > {
            let next = self
                .totals
                .pop_front()
                .unwrap_or_else(|| Err(anyhow::anyhow!("no more samples")));
            Box::pin(async move { next })
        }
    }

    #[tokio::test]
    async fn stats_poller_feeds_download_counter_from_fake_source() {
        use crate::features::connections::status::Reporter;
        let report = Reporter::default();
        assert_eq!(report.download_bytes(), None, "unavailable before any poll");
        let source = FakeStatsSource {
            totals: [
                Ok((1000, 5000)),
                Ok((1500, 9000)),
                Err(anyhow::anyhow!("core gone")),
            ]
            .into(),
        };
        // Short poll interval for the test; the error sample stops
        // the poller.
        super::run_stats_poller(
            source,
            report.clone(),
            tokio_util::sync::CancellationToken::new(),
            10085,
            Duration::from_millis(10),
        )
        .await;
        // The core is ours, so its first second of traffic counts too.
        assert_eq!(report.download_bytes(), Some(9000));
        assert_eq!(report.traffic_bytes(), Some(10500));
        assert!(
            report.snapshot()["quality"]["bytesAvailable"]
                .as_bool()
                .unwrap()
        );
    }
}
