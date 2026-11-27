//! The watcher's catalogue, generated from the event declarations.

use crate::{Class, EventSpec, Level, Severity};

/// `catalogue/<module>.toml` for sn46-watcher: one rule per event, matched on the fixed message and
/// the `event=<name>` field, so two events can never be mistaken for each other. Anything a service
/// prints that is not one of these (a panic, a line from a library) stays unlisted, and the watcher
/// alerts the first time.
pub fn toml(module: &str, groups: &[(&str, &[EventSpec])]) -> String {
    let mut out = format!(
        "# Generated from sn46-log's event declarations for module \"{module}\". Do not edit:
\
         # change the events and regenerate (the test `catalogue_is_up_to_date` checks this file).
"
    );
    for spec in groups.iter().filter(|(m, _)| *m == module).flat_map(|(_, specs)| specs.iter()) {
        out.push_str("\n[[rule]]\n");
        out.push_str(&format!("starts = \"{}\"\n", spec.message));
        out.push_str(&format!("field = \"event={}\"\n", spec.name));
        match spec.class {
            Class::Serious { severity, check } => {
                out.push_str("class = \"serious\"\n");
                out.push_str(&format!(
                    "severity = \"{}\"\n",
                    match severity {
                        Severity::Info => "info",
                        Severity::Warning => "warning",
                        Severity::Critical => "critical",
                    }
                ));
                out.push_str(&format!("check = \"{check}\"\n"));
            }
            Class::Routine { floor } => {
                out.push_str("class = \"routine\"\n");
                out.push_str(&format!("floor = {floor}\n"));
            }
            Class::Ignore => out.push_str("class = \"ignore\"\n"),
        }
    }
    out
}

/// Why a declaration is not acceptable. Checked for every event by a test, so a bad one never
/// ships.
pub fn lint(spec: &EventSpec) -> Result<(), &'static str> {
    let m = spec.message;
    if m.is_empty() || m.len() > 80 {
        return Err("message must be 1 to 80 characters");
    }
    if !m.chars().all(|c| c.is_ascii_lowercase() || c == ' ' || c == '-' || c == '\'')
        || m.starts_with(' ')
        || m.ends_with(' ')
        || m.contains("  ")
    {
        return Err(
            "message is lowercase words only: no digits, quotes, punctuation or key=value \
             (the watcher masks or splits them)",
        );
    }
    if !spec.name.chars().all(|c| c.is_ascii_alphanumeric())
        || !spec.name.starts_with(|c: char| c.is_ascii_uppercase())
    {
        return Err("event name is a CamelCase identifier");
    }
    if !spec
        .target
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == ':')
        || !spec.target.starts_with(|c: char| c.is_ascii_lowercase())
    {
        return Err(
            "target must look like a Rust path, or the watcher does not strip it from the message",
        );
    }
    match (spec.level, spec.class) {
        (Level::Error, Class::Ignore) => Err("an ERROR line cannot be ignored by the watcher"),
        (Level::Debug | Level::Info, Class::Serious { .. }) => {
            Err("a serious event is logged at WARN or ERROR")
        }
        (_, Class::Routine { floor: 0 }) => Err("a routine event needs a floor above zero"),
        (_, Class::Serious { check, .. })
            if check.is_empty() || !check.chars().all(|c| c.is_ascii_lowercase() || c == '_') =>
        {
            Err("check names are snake_case")
        }
        _ if spec.max_per_sec == 0 => Err("max_per_sec must be above zero"),
        _ => Ok(()),
    }
}
