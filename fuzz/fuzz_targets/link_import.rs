//! Fuzz target for VMess/VLESS/Trojan/Shadowsocks link import parsing.
//!
//! cargo fuzz run link_import -- -max_total_time=60
//! Bounded property sweep without cargo-fuzz:
//!   cargo run --manifest-path fuzz/Cargo.toml --bin link_import
//! Invariants: arbitrary input never panics; a parsed link has a non-empty
//! address and a valid port, and TLS security is never silently downgraded
//! to "none" when the link asked for tls/reality.
#![cfg_attr(fuzzing, no_main)]

use tunnelnest::config::Protocol;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let text = text.trim();
    if let Ok(parsed) = Protocol::parse(text) {
        assert!(
            !parsed.address.is_empty(),
            "parsed link with empty address: {text:?}"
        );
        assert!(parsed.port >= 1, "parsed link with port 0: {text:?}");
        let lower = text.to_ascii_lowercase();
        if lower.contains("security=tls") || lower.contains("security=reality") {
            assert_ne!(
                parsed.security, "none",
                "TLS silently downgraded for {text:?}"
            );
        }
    }
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    exercise(data);
});

#[cfg(not(fuzzing))]
fn sweep(seed: u64, iterations: u64, mut make: impl FnMut(&mut dyn FnMut() -> u64) -> Vec<u8>) {
    let mut state = seed;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..iterations {
        let data = make(&mut next);
        exercise(&data);
    }
}

#[cfg(not(fuzzing))]
fn iterations() -> u64 {
    std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(50_000)
}

#[cfg(not(fuzzing))]
#[allow(dead_code)]
fn random_bytes(next: &mut dyn FnMut() -> u64, max: usize) -> Vec<u8> {
    let len = (next() % (max as u64 + 1)) as usize;
    (0..len).map(|_| next() as u8).collect()
}

#[cfg(not(fuzzing))]
fn main() {
    let iterations = iterations();
    sweep(0x243f_6a88_85a3_08d3, iterations, |next| {
        let scheme: &[u8] = match next() % 5 {
            0 => b"vless://",
            1 => b"vmess://",
            2 => b"trojan://",
            3 => b"ss://",
            _ => b"",
        };
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789-._~:/?#[]@!$&'()*+,;=%";
        let body_len = (next() % 600) as usize;
        let mut data = scheme.to_vec();
        for _ in 0..body_len {
            data.push(if next() % 10 == 0 {
                next() as u8
            } else {
                alphabet[(next() as usize) % alphabet.len()]
            });
        }
        // Occasionally append a security parameter to exercise the
        // no-silent-downgrade invariant.
        if next() % 4 == 0 {
            data.extend_from_slice(b"?security=tls&type=ws#name");
        }
        data
    });
    println!("link_import property sweep passed: {iterations} inputs, no panic");
}
