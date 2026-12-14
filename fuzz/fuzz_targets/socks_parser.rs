//! Fuzz target for the SOCKS5 greeting/request parser.
//!
//! Run with cargo-fuzz:  cargo fuzz run socks_parser -- -max_total_time=60
//! Without cargo-fuzz, the same file builds as a plain binary that runs a
//! bounded deterministic property sweep (also covered by unit tests):
//!   cargo run --manifest-path fuzz/Cargo.toml --bin socks_parser
#![cfg_attr(fuzzing, no_main)]

use tunnelnest::runtime::{SocksParse, parse_socks_greeting, parse_socks_request};

fn exercise(data: &[u8]) {
    if let SocksParse::Ok(_, consumed) = parse_socks_greeting(data) {
        assert!(consumed <= data.len());
    }
    if let SocksParse::Ok((host, _), consumed) = parse_socks_request(data) {
        assert!(consumed <= data.len());
        assert!(!host.is_empty() && host.len() <= 255);
        assert!(!host.contains(['\0', '\r', '\n', ' ']));
    }
    // Also exercise greeting-then-request framing as the server sees it.
    if let SocksParse::Ok(_, consumed) = parse_socks_greeting(data) {
        let _ = parse_socks_request(&data[consumed..]);
    }
}

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    exercise(data);
});

#[cfg(not(fuzzing))]
fn main() {
    // Deterministic xorshift sweep, biased towards plausible SOCKS headers.
    let mut state = 0x853c_49e6_748f_ea9bu64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let iterations = std::env::args()
        .nth(1)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(200_000);
    for _ in 0..iterations {
        let len = (next() % 600) as usize;
        let mut data = vec![0u8; len];
        for byte in &mut data {
            *byte = next() as u8;
        }
        if len >= 4 && next() % 2 == 0 {
            data[0] = 5;
            data[1] = 1;
            data[2] = 0;
            data[3] = [1, 3, 4][(next() % 3) as usize];
        }
        exercise(&data);
    }
    println!("socks_parser property sweep passed: {iterations} inputs, no panic");
}
