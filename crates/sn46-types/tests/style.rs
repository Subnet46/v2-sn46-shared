//! House rules the compiler and clippy cannot check, checked here over every crate's `src/`.
//!
//! - No `assert!`, `assert_eq!` or `assert_ne!` outside test modules. Programmer errors are checked
//!   with `debug_assert!`: tests and fuzzers run with them, release builds compile them out, and a
//!   request can never crash a router through one. (Clippy's `disallowed_macros` cannot enforce
//!   this: `debug_assert!` expands to `assert!`.)
//! - Assertion density: on average at least two `debug_assert`s per function that has a body worth
//!   checking.
//! - No line over 100 columns in non-test code, comments included.

use std::path::{Path, PathBuf};

fn sources() -> Vec<PathBuf> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for krate in std::fs::read_dir(crates).unwrap().flatten() {
        let src = krate.path().join("src");
        let Ok(entries) = std::fs::read_dir(src) else { continue };
        files.extend(
            entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "rs")),
        );
    }
    assert!(files.len() >= 15, "found {} source files", files.len());
    files
}

/// The part of a file before its `#[cfg(test)]` module.
fn production(text: &str) -> &str {
    text.split("#[cfg(test)]").next().unwrap_or(text)
}

#[test]
fn no_plain_assert_in_production_code() {
    let mut found = Vec::new();
    for file in sources() {
        let text = std::fs::read_to_string(&file).unwrap();
        for (number, line) in production(&text).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for name in ["assert!(", "assert_eq!(", "assert_ne!("] {
                let mut rest = code;
                while let Some(at) = rest.find(name) {
                    if !rest[..at].ends_with("debug_") {
                        found.push(format!("{}:{}: {}", file.display(), number + 1, line.trim()));
                    }
                    rest = &rest[at + name.len()..];
                }
            }
        }
    }
    assert!(found.is_empty(), "use debug_assert! in production code:\n{}", found.join("\n"));
}

/// Where the drafts are today, rounded down. TigerStyle's target is 2.0; raise this as code is
/// written.
const DENSITY_FLOOR: f64 = 1.0;

#[test]
fn assertion_density_is_reported_and_does_not_fall() {
    let (mut functions, mut asserts) = (0usize, 0usize);
    let mut per_file = Vec::new();
    for file in sources() {
        let text = std::fs::read_to_string(&file).unwrap();
        let code = production(&text);
        // Functions with real work in them: a body of four lines or more. One-line getters and
        // trait method signatures have nothing to check.
        let lines: Vec<&str> = code.lines().collect();
        let mut f = 0usize;
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim_start();
            let is_fn = (t.starts_with("fn ")
                || t.starts_with("pub fn ")
                || t.starts_with("pub const fn ")
                || t.starts_with("const fn ")
                || t.starts_with("pub(crate) fn "))
                && !t.ends_with(';');
            if !is_fn {
                continue;
            }
            let indent = line.len() - t.len();
            let close = format!("{}}}", " ".repeat(indent));
            let body = lines[i + 1..].iter().take_while(|l| **l != close).count();
            if body >= 4 {
                f += 1;
            }
        }
        let a = code.matches("debug_assert").count() + code.matches("static_check!(").count();
        per_file.push((file.file_name().unwrap().to_string_lossy().into_owned(), f, a));
        functions += f;
        asserts += a;
    }
    per_file.sort();
    for (name, f, a) in &per_file {
        println!("{name:14} functions {f:3}  assertions {a:3}");
    }
    let density = asserts as f64 / functions.max(1) as f64;
    println!("total: {asserts} assertions in {functions} functions = {density:.2} per function");
    // TigerStyle's target is 2.0. This floor is where the drafts are today; raise it as code is
    // written.
    assert!(density >= DENSITY_FLOOR, "assertion density fell to {density:.2}");
}

#[test]
fn no_line_over_one_hundred_columns_in_production_code() {
    let mut long = Vec::new();
    for file in sources() {
        let text = std::fs::read_to_string(&file).unwrap();
        for (number, line) in production(&text).lines().enumerate() {
            if line.chars().count() > 100 {
                long.push(format!(
                    "{}:{} ({} columns)",
                    file.display(),
                    number + 1,
                    line.chars().count()
                ));
            }
        }
    }
    assert!(
        long.is_empty(),
        "{} lines over 100 columns, first few:\n{}",
        long.len(),
        long.iter().take(8).cloned().collect::<Vec<_>>().join("\n")
    );
}
