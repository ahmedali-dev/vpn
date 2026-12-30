# Tuning experiments — 5.4.0

Loopback only (SOCKS -> SSH pool -> echo fixture, 4 channels x
4 MiB, 100x64B RTT), sandbox Ubuntu x86_64, 2026-12-20.
Comparative numbers, not WAN throughput claims. One run each;
treat differences under ~15% as noise.

| Pool | Median RTT | Aggregate echo |
| --- | --- | --- |
| 1 | 0.361 ms | 26.4 MiB/s |
| 2 (default) | 0.205 ms | 27.5 MiB/s |
| 3 | 0.225 ms | 30.8 MiB/s |
| 4 | 0.258 ms | 30.4 MiB/s |

Decision: no default change. Pool 3 was ~12% above pool 2 in a
single loopback run, below a safe ship threshold once noise and
server concurrent-session limits (the live logs show servers
refusing extra sessions during key exchange) are counted.
Channel window (8 MiB) and copy buffer (64 KiB) variants and
netem profiles (clean / 2% loss / 150 ms) were not run in the
sandbox; they need the fault lab on a Linux host with netns.
Cipher order is now CPU-aware (AES-GCM first with hardware AES,
ChaCha20-Poly1305 otherwise) instead of a benchmarked default.
