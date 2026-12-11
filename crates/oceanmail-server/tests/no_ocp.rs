//! Guard for project ADR-025: the Server never speaks OCP and must not depend
//! on the `ocp/` crate (package `oceanmail-ocp`, ADR-020), which lives in the
//! Station repository. CI builds with `--locked`, so the workspace `Cargo.lock`
//! is the full list of what gets compiled. STATIC: reads one file, no network.

use std::path::Path;

/// `ocp`, `oceanmail-ocp`, `ocp-wire`, `rust_ocp`, ...: "ocp" as a whole
/// word of the package name.
fn is_ocp_name(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split(['-', '_'])
        .any(|part| part == "ocp")
}

/// A git or path source in the Station repository, whatever the package name.
fn is_station_source(source: &str) -> bool {
    source.to_ascii_lowercase().contains("oceanmail-station")
}

fn quoted(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?;
    Some(rest.trim().trim_matches('"').to_owned())
}

/// Offending packages in a `Cargo.lock`, one line each.
fn offending(lock: &str) -> (usize, Vec<String>) {
    let mut packages = 0;
    let mut found = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        packages += 1;
        let mut name = String::new();
        let mut source = String::new();
        for line in block.lines() {
            if let Some(v) = quoted(line, "name") {
                name = v;
            } else if let Some(v) = quoted(line, "source") {
                source = v;
            }
        }
        if is_ocp_name(&name) {
            found.push(format!("{name}: OCP crate"));
        } else if is_station_source(&source) {
            found.push(format!("{name} from {source}: Station repository"));
        }
    }
    (packages, found)
}

#[test]
fn cargo_lock_has_no_ocp_crate() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock");
    let lock = std::fs::read_to_string(&path).expect("read workspace Cargo.lock");
    let (packages, found) = offending(&lock);
    assert!(packages > 0, "no packages parsed from {}", path.display());
    assert!(
        found.is_empty(),
        "ADR-025: the Server must not depend on OCP; Cargo.lock has {found:?}"
    );
}

#[test]
fn guard_catches_ocp_and_station_packages() {
    let lock = r#"
[[package]]
name = "axum"
version = "0.8.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "oceanmail-ocp"
version = "0.1.0"
source = "git+https://github.com/OceanMail/oceanmail-station?tag=v0.1#abc"

[[package]]
name = "station-core"
version = "0.1.0"
source = "git+https://github.com/OceanMail/oceanmail-station#abc"

[[package]]
name = "ocp"
version = "0.1.0"
"#;
    let (packages, found) = offending(lock);
    assert_eq!(packages, 4);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(!is_ocp_name("tokio-postgres"));
    assert!(!is_ocp_name("socpack"));
}
