//! What the checked repository's cargo configuration may do before the
//! sandbox starts.
//!
//! `cargo metadata` and `cargo vendor` run outside the sandbox: they need the
//! network, and the dependency policy reads their answer. Cargo runs programs
//! named in configuration during both: a registry's credential provider, and,
//! through `[env]`, a library loaded into the compiler it asks about the
//! target (measured on cargo 1.99.1, 2026-12-22). So the checker reads the
//! merged configuration first and compares it with the operator's own.
//!
//! Cargo itself does the merging (`cargo config get`), so included files,
//! parent directories and escaped key names are seen as cargo sees them. That
//! subcommand is unstable: `RUSTC_BOOTSTRAP=1` is set for it alone, and an
//! answer the checker cannot read stops the check. It starts no compiler and
//! no provider (measured).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::json::Json;
use crate::{PINNED_CONFIG_ENV, Toolchain};

/// Keys of `[registry]` and `[registries.NAME]` that name a program to run.
const PROVIDER_KEYS: &[&str] = &["credential-provider", "global-credential-providers"];

/// Proof that the repository's configuration was read and accepted, with the
/// overrides the unsandboxed cargo commands need. Only [`vet`] makes one, and
/// [`crate::metadata_command`] and [`crate::vendor_command`] require it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vetted {
    overrides: Vec<String>,
}

impl Vetted {
    /// `--config` arguments that blank the repository's `[env]` entries.
    pub(crate) fn overrides(&self) -> &[String] {
        &self.overrides
    }
}

/// Reads the configuration cargo would use in the current directory and the
/// one it uses in `/` (the operator's: `$CARGO_HOME`), and accepts the first
/// unless it names a credential provider the second does not.
///
/// # Errors
///
/// A message for the operator: the setting refused, or why the configuration
/// could not be read.
pub fn vet(toolchain: &Toolchain) -> Result<Vetted, String> {
    let here = merged(toolchain, None)?;
    let operator = merged(toolchain, Some(Path::new("/")))?;
    compare(&here, &operator)
}

/// The configuration cargo merges for `dir`, or for the current directory.
fn merged(toolchain: &Toolchain, dir: Option<&Path>) -> Result<Json, String> {
    let mut cmd = Command::new(&toolchain.cargo);
    cmd.args(["-Zunstable-options", "config", "get", "--format", "json"])
        .env("RUSTC_BOOTSTRAP", "1")
        .stdin(Stdio::null());
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("could not run cargo config get: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo config get failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    // The text can hold registry tokens, so no message quotes it.
    let text = String::from_utf8(out.stdout)
        .map_err(|_| "cargo config get did not print UTF-8".to_owned())?;
    match Json::parse(&text) {
        Ok(config @ Json::Object(_)) => Ok(config),
        Ok(_) => Err("cargo config get did not print an object".to_owned()),
        Err(e) => Err(format!("cargo config get: {e}")),
    }
}

fn compare(here: &Json, operator: &Json) -> Result<Vetted, String> {
    let theirs = providers(operator);
    for (key, value) in providers(here) {
        if theirs.get(&key) != Some(&value) {
            return Err(format!(
                "this directory's cargo configuration sets `{}`, which names a program cargo runs outside the sandbox. Remove it there; if you trust it, set it in your own $CARGO_HOME/config.toml",
                key.escape_debug()
            ));
        }
    }
    let mut overrides = Vec::new();
    if let Some(Json::Object(env)) = here.get("env") {
        for (name, value) in env {
            let own = operator.get("env").and_then(|e| e.get(name));
            if own == Some(value) || PINNED_CONFIG_ENV.contains(&name.as_str()) {
                continue;
            }
            overrides.extend(blank(name, value)?);
        }
    }
    Ok(Vetted { overrides })
}

/// Every setting that names a program for registry credentials, by its path.
/// An alias counts: it can give a program the name of a provider the operator
/// configured.
fn providers(config: &Json) -> BTreeMap<String, &Json> {
    let mut found = BTreeMap::new();
    if let Some(alias) = config.get("credential-alias") {
        found.insert("credential-alias".to_owned(), alias);
    }
    let mut tables = Vec::new();
    if let Some(registry) = config.get("registry") {
        tables.push(("registry".to_owned(), registry));
    }
    if let Some(Json::Object(registries)) = config.get("registries") {
        for (name, registry) in registries {
            tables.push((format!("registries.{name}"), registry));
        }
    }
    for (path, table) in tables {
        for key in PROVIDER_KEYS {
            if let Some(value) = table.get(key) {
                found.insert(format!("{path}.{key}"), value);
            }
        }
    }
    found
}

/// `--config` arguments that give the `[env]` entry `name` the empty value,
/// without `force`, so the operator's own variable of that name still wins.
/// The override must have the entry's shape: cargo refuses to merge a string
/// with a table.
fn blank(name: &str, value: &Json) -> Result<Vec<String>, String> {
    let bare = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    if !bare {
        return Err(format!(
            "this directory's cargo configuration sets the variable {name:?} in `[env]`; the checker cannot override a name with characters other than letters, digits, `_` and `-`"
        ));
    }
    let settings = match value {
        Json::String(_) => vec![format!("env.{name}=''")],
        // `relative` would turn the empty value into the current directory.
        _ => vec![
            format!("env.{name}.value=''"),
            format!("env.{name}.force=false"),
            format!("env.{name}.relative=false"),
        ],
    };
    Ok(settings
        .into_iter()
        .flat_map(|s| ["--config".to_owned(), s])
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json(text: &str) -> Json {
        Json::parse(text).unwrap()
    }

    #[test]
    fn a_provider_only_the_operator_set_is_accepted() {
        for config in [
            r#"{"registry":{"credential-provider":["p"]}}"#,
            r#"{"registry":{"global-credential-providers":["p"]}}"#,
            r#"{"registries":{"a":{"credential-provider":"p"}}}"#,
            r#"{"credential-alias":{"cargo:token":["p"]}}"#,
        ] {
            let c = json(config);
            assert!(compare(&c, &c).is_ok(), "{config}");
            assert!(compare(&c, &json("{}")).is_err(), "{config}");
        }
    }

    #[test]
    fn a_provider_added_to_the_operators_list_is_refused() {
        let here = json(r#"{"registry":{"global-credential-providers":["mine","theirs"]}}"#);
        let own = json(r#"{"registry":{"global-credential-providers":["mine"]}}"#);
        let e = compare(&here, &own).unwrap_err();
        assert!(e.contains("registry.global-credential-providers"), "{e}");
    }

    #[test]
    fn a_registry_without_a_provider_is_accepted() {
        let here = json(r#"{"registries":{"a":{"index":"sparse+https://a/"}},"net":{}}"#);
        let none: [String; 0] = [];
        assert_eq!(compare(&here, &json("{}")).unwrap().overrides, none);
    }

    #[test]
    fn env_entries_are_blanked_in_their_own_shape() {
        let here = json(r#"{"env":{"A":"x","B":{"value":"y","force":true},"OWN":"z"}}"#);
        let own = json(r#"{"env":{"OWN":"z"}}"#);
        let vetted = compare(&here, &own).unwrap();
        let settings: Vec<&str> = vetted
            .overrides
            .iter()
            .map(String::as_str)
            .filter(|s| *s != "--config")
            .collect();
        assert_eq!(
            settings,
            [
                "env.A=''",
                "env.B.value=''",
                "env.B.force=false",
                "env.B.relative=false"
            ]
        );
    }

    #[test]
    fn an_env_name_that_is_not_a_bare_key_is_refused() {
        assert!(compare(&json(r#"{"env":{"A.B":"x"}}"#), &json("{}")).is_err());
    }
}
