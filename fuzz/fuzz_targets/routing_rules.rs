//! Fuzz target for the split-routing rules parser.
//!
//! cargo fuzz run routing_rules -- -max_total_time=60
//! Bounded property sweep without cargo-fuzz:
//!   cargo run --manifest-path fuzz/Cargo.toml --bin routing_rules
//! Invariants: arbitrary input never panics; accepted rules are within the
//! documented caps, and translating them for a core (SSH and Xray) never
//! panics either.
#![cfg_attr(fuzzing, no_main)]

use tunnelnest::routing;

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(rules) = routing::parse(text) {
        assert!(rules.len() <= 64);
        for rule in &rules {
            assert!(!rule.value.is_empty() && rule.value.len() <= 253);
            assert!(!rule.value.chars().any(char::is_control));
        }
        let _ = routing::core_rules(&rules, true);
        let _ = routing::core_rules(&rules, false);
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
    sweep(0x4528_21e6_38d0_1377, iterations, |next| {
        if next() % 2 == 0 {
            return random_bytes(next, 9000);
        }
        // Bias towards near-valid JSON rule arrays with mutated fields.
        let kinds = ["domain", "ip", "process", "bogus"];
        let actions = ["direct", "proxy", "block", "bogus"];
        let long = "x".repeat(300);
        let values = [
            "example.com",
            "10.0.0.0/8",
            "curl",
            "",
            "../etc",
            "a..b",
            "2001:db8::/32",
            long.as_str(),
        ];
        let count = (next() % 70) as usize;
        let mut text = String::from("[");
        for i in 0..count {
            if i > 0 {
                text.push(',');
            }
            text.push_str(&format!(
                "{{\"kind\":\"{}\",\"value\":\"{}\",\"action\":\"{}\"}}",
                kinds[(next() as usize) % kinds.len()],
                values[(next() as usize) % values.len()],
                actions[(next() as usize) % actions.len()],
            ));
        }
        text.push(']');
        text.into_bytes()
    });
    println!("routing_rules property sweep passed: {iterations} inputs, no panic");
}
