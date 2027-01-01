//! Keeps the layers apart and the functions short.

use std::path::{Path, PathBuf};

/// Longer functions are hard to follow and to test.
const MAX_FUNCTION_LINES: usize = 150;

fn sources(folder: &str) -> Vec<(PathBuf, String)> {
    let mut found = vec![];
    let mut folders = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join(folder)];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                found.push((path, text));
            }
        }
    }
    found
}

#[test]
fn domain_uses_no_other_layer() {
    let files = sources("src/domain");
    assert!(files.len() >= 4);
    for (path, text) in files {
        for (number, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            let outside = code.contains("crate::") && !code.contains("crate::domain");
            let io = [
                "tokio::",
                "std::net::Tcp",
                "std::fs",
                "std::process",
                "reqwest",
            ]
            .iter()
            .any(|name| code.contains(name));
            assert!(
                !outside && !io,
                "{}:{}: domain may not use this: {line}",
                path.display(),
                number + 1
            );
        }
    }
}

#[test]
fn infrastructure_does_not_use_the_interfaces() {
    for (path, text) in sources("src/infrastructure") {
        assert!(
            !text.contains("crate::interfaces") && !text.contains("crate::control"),
            "{} uses the interface layer",
            path.display()
        );
    }
}

/// Relies on rustfmt: a function ends at the first `}` with its own indent.
#[test]
fn no_function_is_too_long() {
    for (path, text) in sources("src") {
        let production = text.split("#[cfg(test)]\nmod ").next().unwrap_or_default();
        if path.ends_with("tests.rs") {
            continue;
        }
        let lines: Vec<&str> = production.lines().collect();
        for (start, line) in lines.iter().enumerate() {
            let code = line.trim_start();
            let signature = code.split('(').next().unwrap_or_default();
            if !signature.split(' ').any(|word| word == "fn") || code.starts_with("//") {
                continue;
            }
            let end = format!("{}}}", &line[..line.len() - code.len()]);
            let length = lines[start..]
                .iter()
                .position(|line| *line == end)
                .map_or(1, |last| last + 1);
            assert!(
                length <= MAX_FUNCTION_LINES,
                "{}:{}: {length} lines: {code}",
                path.display(),
                start + 1
            );
        }
    }
}
