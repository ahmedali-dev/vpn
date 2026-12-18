//! Fuzz target for TN1/TN2/TN2P share-code decoding.
//!
//! cargo fuzz run share_code_decode -- -max_total_time=60
//! Bounded property sweep without cargo-fuzz:
//!   cargo run --manifest-path fuzz/Cargo.toml --bin share_code_decode
//! Invariant: arbitrary input never panics, and a code that decodes must
//! re-encode and decode again to the same profile name/mode. Decoding uses
//! a fixed test password; no real credential is involved.
#![cfg_attr(fuzzing, no_main)]

use tunnelnest::sharing;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let text = text.trim();
    // Exercise both the plain and password paths.
    for password in ["", "fuzz-test-password"] {
        if let Ok(profile) = sharing::decode(text, password) {
            assert!(!profile.name.is_empty() || !profile.mode.is_empty());
            if let Ok(code) = sharing::encode(profile.clone(), password) {
                let again = match sharing::decode(&code, password) {
                    Ok(profile) => profile,
                    Err(_) => panic!("a code we just encoded must decode"),
                };
                assert_eq!(again.name, profile.name);
                assert_eq!(again.mode, profile.mode);
            }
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
    sweep(0x9e37_79b9_7f4a_7c15, iterations, |next| {
        // Bias towards plausible share-code prefixes and base64-ish bodies.
        let prefix: &[u8] = match next() % 4 {
            0 => b"TN2.",
            1 => b"TN2P.",
            2 => b"TN1.",
            _ => b"",
        };
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=.+/";
        let body_len = (next() % 512) as usize;
        let mut data = prefix.to_vec();
        for _ in 0..body_len {
            data.push(if next() % 8 == 0 {
                next() as u8
            } else {
                alphabet[(next() as usize) % alphabet.len()]
            });
        }
        data
    });
    println!("share_code_decode property sweep passed: {iterations} inputs, no panic");
}
