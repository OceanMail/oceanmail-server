//! Guard for project ADR-025: the Server never speaks OCP and must not depend
//! on the `ocp/` crate (package `oceanmail-ocp`, ADR-020), which lives in the
//! Station repository. CI builds with `--locked`, so the workspace `Cargo.lock`
//! is the full list of what gets compiled.
//!
//! A path dependency has no `source` in `Cargo.lock`, so a Station crate used
//! by path under another name would pass the name and source checks. Every
//! package without a source must therefore be a listed workspace member: one
//! that is not is a path crate from outside this workspace (or an unlisted
//! one, which should be listed). STATIC: reads the lock file and the workspace
//! manifests, no network.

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

/// The strings of a one-line TOML array, `key = ["a", "b"]`.
fn string_array(line: &str, key: &str) -> Option<Vec<String>> {
    let rest = line
        .strip_prefix(key)?
        .trim_start()
        .strip_prefix('=')?
        .trim();
    let inner = rest.strip_prefix('[')?.strip_suffix(']')?;
    Some(
        inner
            .split(',')
            .map(|v| v.trim().trim_matches('"').to_owned())
            .filter(|v| !v.is_empty())
            .collect(),
    )
}

/// Package names of the workspace members listed in the root `Cargo.toml`.
/// Members must be a one-line list of directories; a glob or a multi-line
/// list fails the test, so the guard is updated with the manifest.
fn member_names(root: &Path) -> Vec<String> {
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let members = manifest
        .lines()
        .find_map(|l| string_array(l.trim(), "members"))
        .expect("root Cargo.toml lists workspace members on one line");
    assert!(!members.is_empty(), "no workspace members listed");
    members
        .iter()
        .map(|dir| {
            assert!(
                !dir.contains(['*', '?', '[']),
                "glob member {dir:?}: update this guard"
            );
            let path = root.join(dir).join("Cargo.toml");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            text.split("[package]")
                .nth(1)
                .and_then(|pkg| pkg.lines().find_map(|l| quoted(l.trim(), "name")))
                .unwrap_or_else(|| panic!("no package name in {}", path.display()))
        })
        .collect()
}

/// Offending packages in a `Cargo.lock`, one line each. `members` are the
/// workspace's own packages, the only ones allowed to have no source.
fn offending(lock: &str, members: &[String]) -> (usize, Vec<String>) {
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
        } else if source.is_empty() && !members.contains(&name) {
            found.push(format!(
                "{name}: path crate that is not a workspace member (outside this workspace?)"
            ));
        }
    }
    (packages, found)
}

#[test]
fn cargo_lock_has_no_ocp_crate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let path = root.join("Cargo.lock");
    let lock = std::fs::read_to_string(&path).expect("read workspace Cargo.lock");
    let members = member_names(&root);
    assert!(
        members.iter().any(|m| m == env!("CARGO_PKG_NAME")),
        "this crate is not among the members read: {members:?}"
    );
    let (packages, found) = offending(&lock, &members);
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
    let (packages, found) = offending(lock, &[]);
    assert_eq!(packages, 4);
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(!is_ocp_name("tokio-postgres"));
    assert!(!is_ocp_name("socpack"));
}

#[test]
fn guard_catches_a_path_crate_outside_the_workspace() {
    let lock = r#"
[[package]]
name = "oceanmail-server"
version = "0.2.0"
dependencies = [
 "station-shared",
]

[[package]]
name = "station-shared"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let members = vec!["oceanmail-server".to_owned()];
    let (packages, found) = offending(lock, &members);
    assert_eq!(packages, 3);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("station-shared:"), "{found:?}");
    assert_eq!(
        string_array(r#"members = ["crates/a", "crates/b"]"#, "members"),
        Some(vec!["crates/a".to_owned(), "crates/b".to_owned()])
    );
}
