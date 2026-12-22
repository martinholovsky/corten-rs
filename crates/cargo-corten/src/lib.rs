//! Library behind the `cargo corten` subcommand.
//!
//! `cargo corten check` runs `cargo check` with Clippy as the workspace
//! compiler, flags and a lint configuration the checker supplies itself, and
//! overrides the ways the checked repository could weaken them
//! (`docs/spec.md` section 10, `AGENTS.md` rule 3). The crate README lists
//! what is neutralised today and what is not.

pub mod dep_policy;
pub mod deps;
pub mod driver;
pub mod explain;
pub mod fix;
pub mod json;
pub mod profile;
pub mod provenance;
pub mod repo_config;
pub use corten_sha256 as sha256;

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Separator cargo uses between flags in `CARGO_ENCODED_RUSTFLAGS`.
const ENCODED_FLAG_SEPARATOR: &str = "\u{1f}";

/// Variables removed from the child's environment. `CARGO_ENCODED_RUSTFLAGS`
/// already outranks them; removing them keeps the child's environment honest
/// about which flags it builds with.
const REMOVED_ENV: &[&str] = &[
    "RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC",
    "CLIPPY_ARGS",
];

/// Set to the empty string. An empty value overrides a `[build]
/// rustc-workspace-wrapper` in any `.cargo/config.toml` the checked repository
/// or its ancestors carry; such a wrapper could drop the injected flags
/// (measured, see the README).
const EMPTIED_ENV: &[&str] = &["RUSTC_WORKSPACE_WRAPPER"];

/// Variables cargo would let a repository's `[env]` table override with
/// `force = true`, pinned through `--config`, which outranks configuration
/// files (measured, see the README).
const PINNED_CONFIG_ENV: &[&str] = &["CLIPPY_CONF_DIR", "RUSTC_BOOTSTRAP"];

/// `RUSTC_BOOTSTRAP=-1` makes nightly features fail on every channel.
const RUSTC_BOOTSTRAP_OFF: &str = "-1";

/// Where the checker finds the toolchain it drives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// The `cargo` binary to run.
    pub cargo: PathBuf,
    /// The `rustc` binary cargo must use, overriding any `[build] rustc` in
    /// the checked repository's configuration.
    pub rustc: PathBuf,
    /// The `clippy-driver` that compiles workspace crates.
    pub clippy_driver: PathBuf,
}

/// Why the toolchain could not be located.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolchainError {
    /// `CARGO` is unset, so this was not started as `cargo corten`.
    CargoUnknown,
    /// `RUSTC` is unset and no `rustc` sits beside the `cargo` binary.
    RustcNotBesideCargo(PathBuf),
    /// No `clippy-driver` sits beside the `cargo` binary.
    ClippyDriverNotBesideCargo(PathBuf),
}

impl fmt::Display for ToolchainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CargoUnknown => write!(
                f,
                "CARGO is not set; run this as `cargo corten`, or set CARGO to the cargo binary"
            ),
            Self::RustcNotBesideCargo(path) => write!(
                f,
                "RUSTC is not set and {} does not exist; set RUSTC to the rustc binary",
                path.display()
            ),
            Self::ClippyDriverNotBesideCargo(path) => write!(
                f,
                "{} does not exist; install the clippy component for this toolchain",
                path.display()
            ),
        }
    }
}

impl std::error::Error for ToolchainError {}

fn sibling(cargo: &Path, name: &str) -> PathBuf {
    cargo.with_file_name(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

impl Toolchain {
    /// Locates the toolchain from the operator's environment.
    ///
    /// `CARGO` (set by cargo when it runs a subcommand) names cargo. `RUSTC`
    /// names rustc when the operator set it; otherwise the `rustc` beside
    /// cargo is used. `clippy-driver` is always the one beside cargo. Nothing
    /// is read from the checked repository.
    ///
    /// # Errors
    ///
    /// Returns [`ToolchainError`] when cargo, rustc or clippy-driver cannot be
    /// located.
    pub fn from_env(
        cargo: Option<OsString>,
        rustc: Option<OsString>,
    ) -> Result<Self, ToolchainError> {
        let cargo = PathBuf::from(cargo.ok_or(ToolchainError::CargoUnknown)?);
        let rustc = if let Some(rustc) = rustc {
            PathBuf::from(rustc)
        } else {
            let rustc = sibling(&cargo, "rustc");
            if !rustc.is_file() {
                return Err(ToolchainError::RustcNotBesideCargo(rustc));
            }
            rustc
        };
        let clippy_driver = sibling(&cargo, "clippy-driver");
        if !clippy_driver.is_file() {
            return Err(ToolchainError::ClippyDriverNotBesideCargo(clippy_driver));
        }
        Ok(Self {
            cargo,
            rustc,
            clippy_driver,
        })
    }
}

/// A rustc release as `rustc -vV` reports it. A pre-release (`-beta`,
/// `-nightly`) orders below the release of the same number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RustcVersion {
    /// Major version.
    pub major: u64,
    /// Minor version.
    pub minor: u64,
    /// Patch version.
    pub patch: u64,
    /// `false` for a beta or nightly of this number, `true` for the release.
    pub is_release: bool,
}

/// The oldest rustc the checker drives. Measured 2026-11-09 with the same
/// checker and driver: on rustc 1.97.1 the test harness's
/// `#[allow(dead_code)]` collides with the profile's `-F dead_code` (E0453),
/// so every binary crate is falsely rejected; 1.98.0 and 1.99.1 accept it.
pub const MIN_RUSTC: RustcVersion = RustcVersion {
    major: 1,
    minor: 98,
    patch: 0,
    is_release: true,
};

/// Why the toolchain's rustc is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RustcVersionError {
    /// The output of `rustc -vV` has no `release:` line the checker can read.
    Unreadable,
    /// The release is older than [`MIN_RUSTC`]; holds the release as printed.
    TooOld(String),
}

impl fmt::Display for RustcVersionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let min = MIN_RUSTC;
        match self {
            Self::Unreadable => write!(
                f,
                "could not read the rustc release from `rustc -vV`; refusing to check with an unknown compiler"
            ),
            Self::TooOld(found) => write!(
                f,
                "rustc {found} is older than {}.{}.{}, the oldest the checker supports \
                 (older releases falsely reject every binary crate); update with `rustup update stable`",
                min.major, min.minor, min.patch
            ),
        }
    }
}

impl std::error::Error for RustcVersionError {}

/// Reads the `release:` line of `rustc -vV` output, such as `1.99.1` or
/// `1.101.0-nightly`. Returns the parsed version and the release as printed.
#[must_use]
pub fn parse_rustc_release(verbose_version: &str) -> Option<(RustcVersion, &str)> {
    let release = verbose_version
        .lines()
        .find_map(|line| line.strip_prefix("release: "))?
        .trim();
    let (numbers, pre) = match release.split_once('-') {
        Some((numbers, pre)) if !pre.is_empty() => (numbers, true),
        Some(_) => return None,
        None => (release, false),
    };
    let mut parts = numbers.split('.').map(str::parse::<u64>);
    let version = RustcVersion {
        major: parts.next()?.ok()?,
        minor: parts.next()?.ok()?,
        patch: parts.next()?.ok()?,
        is_release: !pre,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((version, release))
}

/// Refuses a rustc older than [`MIN_RUSTC`], or one whose release cannot be
/// read (fail closed).
///
/// # Errors
///
/// Returns [`RustcVersionError`] for an unreadable or too old release.
pub fn check_rustc_version(verbose_version: &str) -> Result<RustcVersion, RustcVersionError> {
    let (version, printed) =
        parse_rustc_release(verbose_version).ok_or(RustcVersionError::Unreadable)?;
    if version < MIN_RUSTC {
        return Err(RustcVersionError::TooOld(printed.to_owned()));
    }
    Ok(version)
}

/// Every flag the profile passes to rustc and clippy-driver, in order.
#[must_use]
pub fn profile_rustflags() -> Vec<&'static str> {
    let mut flags = profile::CODEGEN_FLAGS.to_vec();
    for lint in profile::FORBIDDEN_RUSTC_LINTS
        .iter()
        .chain(profile::FORBIDDEN_CLIPPY_LINTS)
    {
        flags.push("-F");
        flags.push(lint);
    }
    flags
}

/// The configuration directory cannot be passed to cargo safely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfDirError(pub PathBuf);

impl fmt::Display for ConfDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "configuration directory {} must be UTF-8 without quotes or line breaks",
            self.0.display()
        )
    }
}

impl std::error::Error for ConfDirError {}

/// `--config` arguments that pin `name` to `value`, overriding a forced
/// `[env]` entry in any configuration file.
fn pin_env(name: &str, value: &str) -> [String; 4] {
    [
        "--config".to_owned(),
        format!("env.{name}.value='{value}'"),
        "--config".to_owned(),
        format!("env.{name}.force=true"),
    ]
}

/// A cargo command with the checker's environment and `--config` pins,
/// before the subcommand: `cargo --config ... <args>`.
fn pinned_cargo(toolchain: &Toolchain, conf_dir: &Path) -> Result<Command, ConfDirError> {
    pinned_cargo_with(toolchain, conf_dir, RUSTC_BOOTSTRAP_OFF)
}

/// [`pinned_cargo`] with `RUSTC_BOOTSTRAP` forced to `bootstrap`. Forced
/// either way, so a repository's `[env]` table cannot set it.
fn pinned_cargo_with(
    toolchain: &Toolchain,
    conf_dir: &Path,
    bootstrap: &str,
) -> Result<Command, ConfDirError> {
    let conf = conf_dir
        .to_str()
        .filter(|s| !s.contains(['\'', '\n', '\r']))
        .ok_or_else(|| ConfDirError(conf_dir.to_path_buf()))?;
    let mut cmd = Command::new(&toolchain.cargo);
    for name in PINNED_CONFIG_ENV {
        let value = if *name == "CLIPPY_CONF_DIR" {
            conf
        } else {
            bootstrap
        };
        cmd.args(pin_env(name, value));
    }
    for name in REMOVED_ENV {
        cmd.env_remove(name);
    }
    for name in EMPTIED_ENV {
        cmd.env(name, "");
    }
    cmd.env("RUSTC", &toolchain.rustc);
    // clippy-driver wraps every crate, not only workspace members, so a local
    // path dependency outside the workspace is linted too. Clippy turns itself
    // off for crates built with --cap-lints allow (registry and git
    // dependencies). Setting the variable also overrides a configured
    // `[build] rustc-wrapper`.
    cmd.env("RUSTC_WRAPPER", &toolchain.clippy_driver);
    cmd.env("CLIPPY_CONF_DIR", conf_dir);
    cmd.env("RUSTC_BOOTSTRAP", bootstrap);
    // Highest-precedence flag source in cargo: it replaces RUSTFLAGS and every
    // `rustflags` key in configuration rather than adding to them.
    cmd.env(
        "CARGO_ENCODED_RUSTFLAGS",
        profile_rustflags().join(ENCODED_FLAG_SEPARATOR),
    );
    Ok(cmd)
}

/// One argument, so a path beginning with `-` cannot be read as a flag.
fn manifest_arg(path: &Path) -> OsString {
    let mut arg = OsString::from("--manifest-path=");
    arg.push(path);
    arg
}

/// The `cargo check` invocation that builds a crate under the Corten profile,
/// with Clippy reading its configuration from `conf_dir` (which must hold the
/// checker's `clippy.toml`).
///
/// The command inherits stdio; the caller runs it and reads its status.
/// With `sandbox`, cargo runs inside `corten-sandbox` from vendored sources
/// (`--locked --offline`), as [`build_command`] does, so build scripts and
/// procedural macros are confined during a check too.
///
/// # Errors
///
/// Returns [`ConfDirError`] if `conf_dir` cannot be written into a TOML
/// literal string.
pub fn check_command(
    toolchain: &Toolchain,
    manifest_path: Option<&Path>,
    conf_dir: &Path,
    sandbox: Option<&BuildSandbox>,
) -> Result<Command, ConfDirError> {
    let inner = pinned_cargo(toolchain, conf_dir)?;
    let mut cmd = match sandbox {
        None => inner,
        Some(s) => sandboxed(&inner, s, conf_dir),
    };
    cmd.args(["check", "--workspace", "--all-targets"]);
    if sandbox.is_some() {
        cmd.args(["--locked", "--offline"]);
    }
    if let Some(path) = manifest_path {
        cmd.arg(manifest_arg(path));
    }
    Ok(cmd)
}

/// The compile pass `cargo corten fix` reads suggestions from: `cargo check`
/// with Clippy and JSON messages on standard output, writing to `target_dir`
/// (its flags differ from the check's, so sharing artifacts would rebuild
/// both). It judges nothing: the profile's `forbid`s are left out, because
/// one refused crate stops cargo before it reaches the crates that depend on
/// it. The fixable lints are forced on over any in-source `allow`, and every
/// other lint is capped at a warning over any in-source `deny`.
/// `[build] warnings = "deny"` needs no override: cargo does not apply it
/// with JSON messages (measured on 1.99.1, 2026-12-22).
/// With `sandbox`, it runs there, as [`check_command`] does.
///
/// # Errors
///
/// As [`check_command`].
pub fn fix_command(
    toolchain: &Toolchain,
    manifest_path: Option<&Path>,
    conf_dir: &Path,
    target_dir: &Path,
    sandbox: Option<&BuildSandbox>,
) -> Result<Command, ConfDirError> {
    let mut inner = pinned_cargo(toolchain, conf_dir)?;
    let mut flags = vec!["--cap-lints", "warn"];
    for lint in fix::FIXABLE {
        flags.push("--force-warn");
        flags.push(lint);
    }
    inner.env(
        "CARGO_ENCODED_RUSTFLAGS",
        flags.join(ENCODED_FLAG_SEPARATOR),
    );
    let mut cmd = match sandbox {
        None => inner,
        Some(s) => sandboxed(&inner, s, conf_dir),
    };
    cmd.args(["check", "--workspace", "--all-targets"])
        .args(["--message-format=json", "--target-dir"])
        .arg(target_dir);
    if sandbox.is_some() {
        cmd.args(["--locked", "--offline"]);
    }
    if let Some(path) = manifest_path {
        cmd.arg(manifest_arg(path));
    }
    Ok(cmd)
}

/// Where a hermetic build may read and write (Linux, `corten-sandbox`).
///
/// Where a sandboxed check or build runs. Dependencies are vendored into
/// the target directory first (`cargo vendor`, outside the sandbox), so the sandboxed cargo reads only
/// the workspace, the vendored sources and the toolchain, uses a private
/// `CARGO_HOME` inside the target directory, and never sees the user's
/// `~/.cargo`, where a build script could otherwise plant a program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSandbox {
    /// The `corten-sandbox` binary.
    pub sandbox: PathBuf,
    /// The toolchain root (cargo, rustc, clippy-driver and their libraries).
    pub toolchain_root: PathBuf,
    /// The workspace being built (read-only).
    pub workspace_root: PathBuf,
    /// Further read-only paths: local path dependencies outside the
    /// workspace, and the `Cargo.toml` files cargo reads above them to find
    /// their own workspace.
    pub local_paths: Vec<PathBuf>,
    /// The target directory (read-write; holds the private cargo home and
    /// the temporary directory).
    pub target_dir: PathBuf,
    /// Outside the target directory and read-only in the sandbox: the
    /// vendored sources and the source-replacement configuration. In the
    /// target directory, a dependency's build script could rewrite another
    /// dependency's vendored source after cargo had checked its checksums,
    /// and the build used the rewritten code (measured; F5 in
    /// docs/gates/phase-6.md).
    pub vendor_root: PathBuf,
    /// The source-replacement configuration `cargo vendor` printed, in
    /// [`BuildSandbox::vendor_root`].
    pub vendor_config: PathBuf,
}

impl BuildSandbox {
    /// The private `CARGO_HOME`.
    #[must_use]
    pub fn cargo_home(&self) -> PathBuf {
        self.target_dir.join("corten-home")
    }

    /// The private temporary directory.
    #[must_use]
    pub fn tmp_dir(&self) -> PathBuf {
        self.target_dir.join("corten-tmp")
    }

    /// Empties the private `CARGO_HOME` before a sandboxed pass, so nothing
    /// a build script wrote there in one pass (configuration, for example)
    /// reaches the next.
    ///
    /// # Errors
    ///
    /// The I/O error, with the path.
    pub fn fresh_cargo_home(&self) -> Result<(), String> {
        let home = self.cargo_home();
        match std::fs::remove_dir_all(&home) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", home.display())),
        }
        std::fs::create_dir_all(&home).map_err(|e| format!("{}: {e}", home.display()))
    }
}

/// `inner` run inside `corten-sandbox` with the grants a cargo run needs:
/// the system directories, execute on the toolchain, read-only on the
/// workspace and `conf_dir`, read-write on the target directory, no network.
/// `inner`'s environment carries over, with a private `TMPDIR` and
/// `CARGO_HOME`, and cargo reads the vendored sources through
/// `--config <vendor_config>`.
fn sandboxed(inner: &Command, s: &BuildSandbox, conf_dir: &Path) -> Command {
    let mut outer = Command::new(&s.sandbox);
    outer
        .arg("--system")
        .arg("--exec")
        .arg(&s.toolchain_root)
        .arg("--ro")
        .arg(&s.workspace_root)
        .arg("--ro")
        .arg(conf_dir);
    for path in &s.local_paths {
        outer.arg("--ro").arg(path);
    }
    outer.arg("--ro").arg(&s.vendor_root);
    outer
        // cargo reads /proc/self and random bytes, and gives children
        // /dev/null; it reads nothing else of the host (strace, 2026-10-27).
        .args(["--ro", "/proc", "--ro", "/dev/urandom", "--rw", "/dev/null"])
        .arg("--rw")
        .arg(&s.target_dir)
        .arg("--")
        .arg(inner.get_program())
        .args(inner.get_args())
        .arg("--config")
        .arg(&s.vendor_config);
    for (key, value) in inner.get_envs() {
        match value {
            Some(v) => outer.env(key, v),
            None => outer.env_remove(key),
        };
    }
    outer.env("TMPDIR", s.tmp_dir());
    outer.env("CARGO_HOME", s.cargo_home());
    outer
}

/// The second pass: `cargo check` with `corten-driver` (rustc on a pinned
/// nightly, with Corten's own lints registered) as the compiler and only
/// [`profile::FORBIDDEN_CORTEN_LINTS`] as flags. It writes to
/// `target_dir`, apart from the first pass's artifacts, which a different
/// compiler built. The checked code is held to stable's feature gates by
/// the driver, which passes `-Zallow-features=` (an empty allow-list) for
/// every primary package; `RUSTC_BOOTSTRAP` is forced empty here, not `-1`,
/// because `-1` also reached dependencies, and `proc-macro2`'s build script
/// probes the nightly without it, then fails to compile under it (E0554), so
/// any program using a derive failed this pass (spec section 8, question
/// 22). The first pass, on the stable toolchain, still pins `-1`.
/// With `sandbox`, it runs there; `sandbox.local_paths` must also grant the
/// driver and its sysroot. With `library_dir`, the loader's library path
/// ([`driver::library_path_var`]) is set to exactly that directory: a
/// prebuilt driver finds the pinned nightly's `librustc_driver` there.
///
/// # Errors
///
/// As [`check_command`].
pub fn lint_command(
    toolchain: &Toolchain,
    manifest_path: Option<&Path>,
    conf_dir: &Path,
    driver: &Path,
    target_dir: &Path,
    sandbox: Option<&BuildSandbox>,
    library_dir: Option<&Path>,
) -> Result<Command, ConfDirError> {
    let mut inner = pinned_cargo_with(toolchain, conf_dir, "")?;
    inner.env("RUSTC", driver);
    if let Some(dir) = library_dir {
        inner.env(driver::library_path_var(), dir);
    }
    // Empty overrides a configured `[build] rustc-wrapper` as well.
    inner.env("RUSTC_WRAPPER", "");
    let mut flags = Vec::new();
    for lint in profile::FORBIDDEN_CORTEN_LINTS {
        flags.push("-F");
        flags.push(lint);
    }
    inner.env(
        "CARGO_ENCODED_RUSTFLAGS",
        flags.join(ENCODED_FLAG_SEPARATOR),
    );
    let mut cmd = match sandbox {
        None => inner,
        Some(s) => sandboxed(&inner, s, conf_dir),
    };
    cmd.args(["check", "--workspace", "--all-targets", "--target-dir"])
        .arg(target_dir);
    if sandbox.is_some() {
        cmd.args(["--locked", "--offline"]);
    }
    if let Some(path) = manifest_path {
        cmd.arg(manifest_arg(path));
    }
    Ok(cmd)
}

/// `cargo build --workspace --release --locked --offline` under the profile.
/// With `sandbox`, cargo runs inside `corten-sandbox`: no network, the
/// toolchain, registry cache and sources read-only, only the target
/// directory writable. Build scripts and procedural macros run inside it.
///
/// # Errors
///
/// As [`check_command`].
pub fn build_command(
    toolchain: &Toolchain,
    manifest_path: Option<&Path>,
    conf_dir: &Path,
    sandbox: Option<&BuildSandbox>,
) -> Result<Command, ConfDirError> {
    let inner = pinned_cargo(toolchain, conf_dir)?;
    let mut cmd = match sandbox {
        None => inner,
        Some(s) => sandboxed(&inner, s, conf_dir),
    };
    cmd.args(["build", "--workspace", "--release", "--locked", "--offline"]);
    if let Some(path) = manifest_path {
        cmd.arg(manifest_arg(path));
    }
    Ok(cmd)
}

/// `cargo vendor --versioned-dirs DIR`, outside the sandbox: copies every
/// dependency's source into `vendor_dir` and prints the source-replacement
/// configuration for the sandboxed, offline run. With `locked`, a lock file
/// that needs updating is an error (a build); without it, cargo writes the
/// lock file as a plain `cargo check` would (a check).
///
/// # Errors
///
/// As [`check_command`].
pub fn vendor_command(
    toolchain: &Toolchain,
    manifest_path: Option<&Path>,
    conf_dir: &Path,
    vendor_dir: &Path,
    locked: bool,
    vetted: &repo_config::Vetted,
) -> Result<Command, ConfDirError> {
    let mut cmd = pinned_cargo(toolchain, conf_dir)?;
    cmd.args(vetted.overrides());
    cmd.arg("vendor");
    if locked {
        cmd.arg("--locked");
    }
    // --respect-source-config: vendor from the same sources a plain build of
    // this repository would use (mirrors, directory sources).
    cmd.args(["--versioned-dirs", "--respect-source-config"])
        .arg(vendor_dir);
    if let Some(path) = manifest_path {
        cmd.arg(manifest_arg(path));
    }
    Ok(cmd)
}

/// The `cargo metadata` invocation the dependency policy reads, under the
/// same environment as the check. It runs outside the sandbox, so it needs
/// `vetted`: the repository's configuration was read first, names no
/// credential provider, and its `[env]` entries are blanked here.
///
/// # Errors
///
/// As [`check_command`].
pub fn metadata_command(
    toolchain: &Toolchain,
    manifest_path: Option<&Path>,
    conf_dir: &Path,
    vetted: &repo_config::Vetted,
) -> Result<Command, ConfDirError> {
    let mut cmd = pinned_cargo(toolchain, conf_dir)?;
    cmd.args(vetted.overrides());
    cmd.args(["metadata", "--format-version", "1"]);
    if let Some(path) = manifest_path {
        cmd.arg(manifest_arg(path));
    }
    Ok(cmd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    /// What the command does with one environment variable.
    #[derive(Debug, PartialEq)]
    enum EnvSetting<'a> {
        Inherited,
        Removed,
        Set(&'a OsStr),
    }

    fn env_of<'a>(cmd: &'a Command, key: &str) -> EnvSetting<'a> {
        match cmd.get_envs().find(|(k, _)| *k == OsStr::new(key)) {
            None => EnvSetting::Inherited,
            Some((_, None)) => EnvSetting::Removed,
            Some((_, Some(v))) => EnvSetting::Set(v),
        }
    }

    fn vv(release: &str) -> String {
        format!(
            "rustc {release} (58cf8f9c3 2026-10-13)\nbinary: rustc\nhost: x86_64-unknown-linux-gnu\nrelease: {release}\nLLVM version: 21.1.2\n"
        )
    }

    #[test]
    fn rustc_older_than_the_minimum_is_refused() {
        // Measured: 1.97.1 falsely rejects every binary crate (E0453).
        assert_eq!(
            check_rustc_version(&vv("1.97.1")),
            Err(RustcVersionError::TooOld("1.97.1".to_owned()))
        );
        // A nightly of the minimum predates the release.
        assert!(matches!(
            check_rustc_version(&vv("1.98.0-nightly")),
            Err(RustcVersionError::TooOld(_))
        ));
        assert!(check_rustc_version(&vv("0.200.0")).is_err());
    }

    #[test]
    fn rustc_at_or_above_the_minimum_is_accepted() {
        for release in ["1.98.0", "1.98.1", "1.99.1", "1.101.0-nightly", "2.0.0"] {
            assert!(check_rustc_version(&vv(release)).is_ok(), "{release}");
        }
    }

    #[test]
    fn unreadable_rustc_release_is_refused() {
        for out in [
            String::new(),
            "rustc 1.99.1\n".to_owned(),
            vv("1.99"),
            vv("1.99.1.0"),
            vv("1.99.x"),
            vv("1.99.1-"),
        ] {
            assert_eq!(
                check_rustc_version(&out),
                Err(RustcVersionError::Unreadable),
                "{out:?}"
            );
        }
    }

    fn toolchain() -> Toolchain {
        Toolchain {
            cargo: PathBuf::from("/tc/bin/cargo"),
            rustc: PathBuf::from("/tc/bin/rustc"),
            clippy_driver: PathBuf::from("/tc/bin/clippy-driver"),
        }
    }

    fn command(manifest: Option<&Path>) -> Command {
        check_command(&toolchain(), manifest, Path::new("/conf"), None).unwrap()
    }

    /// The lint pass forces `RUSTC_BOOTSTRAP` empty (still forced, so a
    /// repository cannot set it), not `-1`, which broke every dependency that
    /// probes the nightly (`proc-macro2`); the first pass keeps `-1`.
    #[test]
    fn the_lint_pass_forces_an_empty_rustc_bootstrap() {
        let lint = lint_command(
            &toolchain(),
            None,
            Path::new("/conf"),
            Path::new("/drv/corten-driver"),
            Path::new("/t"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            env_of(&lint, "RUSTC_BOOTSTRAP"),
            EnvSetting::Set(OsStr::new(""))
        );
        let args: Vec<_> = lint.get_args().collect();
        assert!(
            args.contains(&OsStr::new("env.RUSTC_BOOTSTRAP.value=''")),
            "{args:?}"
        );
        assert!(
            args.contains(&OsStr::new("env.RUSTC_BOOTSTRAP.force=true")),
            "{args:?}"
        );
        assert_eq!(
            env_of(&command(None), "RUSTC_BOOTSTRAP"),
            EnvSetting::Set(OsStr::new("-1")),
            "the first pass keeps -1"
        );
    }

    /// A prebuilt driver's loader path is set to exactly the directory given,
    /// and left alone when none is (a local build finds its libraries itself).
    #[test]
    fn the_lint_pass_sets_the_loader_path_only_when_given() {
        let lint = |dir: Option<&Path>| {
            lint_command(
                &toolchain(),
                None,
                Path::new("/conf"),
                Path::new("/drv/corten-driver"),
                Path::new("/t"),
                None,
                dir,
            )
            .unwrap()
        };
        assert_eq!(
            env_of(
                &lint(Some(Path::new("/nightly/lib"))),
                driver::library_path_var()
            ),
            EnvSetting::Set(OsStr::new("/nightly/lib"))
        );
        assert_eq!(
            env_of(&lint(None), driver::library_path_var()),
            EnvSetting::Inherited
        );
    }

    #[test]
    fn injects_profile_flags_as_encoded_rustflags() {
        let cmd = command(None);
        let EnvSetting::Set(flags) = env_of(&cmd, "CARGO_ENCODED_RUSTFLAGS") else {
            panic!("CARGO_ENCODED_RUSTFLAGS not set");
        };
        let flags: Vec<_> = flags.to_str().unwrap().split('\u{1f}').collect();
        assert_eq!(flags, profile_rustflags());
        for needle in [
            "unsafe_code",
            "unused_must_use",
            "clippy::disallowed_methods",
            "clippy::arithmetic_side_effects",
            "overflow-checks=on",
        ] {
            assert!(flags.contains(&needle), "{needle} missing from {flags:?}");
        }
        let forbids = flags.iter().filter(|f| **f == "-F").count();
        assert_eq!(
            forbids,
            profile::FORBIDDEN_RUSTC_LINTS.len() + profile::FORBIDDEN_CLIPPY_LINTS.len()
        );
    }

    #[test]
    fn overrides_wrappers_and_toolchain_and_removes_flag_variables() {
        let cmd = command(None);
        for name in EMPTIED_ENV {
            assert_eq!(
                env_of(&cmd, name),
                EnvSetting::Set(OsStr::new("")),
                "{name}"
            );
        }
        for name in REMOVED_ENV {
            assert_eq!(env_of(&cmd, name), EnvSetting::Removed, "{name}");
        }
        for (name, value) in [
            ("RUSTC", "/tc/bin/rustc"),
            ("RUSTC_WRAPPER", "/tc/bin/clippy-driver"),
            ("CLIPPY_CONF_DIR", "/conf"),
            ("RUSTC_BOOTSTRAP", "-1"),
        ] {
            assert_eq!(
                env_of(&cmd, name),
                EnvSetting::Set(OsStr::new(value)),
                "{name}"
            );
        }
    }

    #[test]
    fn pins_env_through_config_and_keeps_manifest_path_one_argument() {
        let cmd = command(Some(Path::new("-evil/Cargo.toml")));
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(
            args,
            [
                "--config",
                "env.CLIPPY_CONF_DIR.value='/conf'",
                "--config",
                "env.CLIPPY_CONF_DIR.force=true",
                "--config",
                "env.RUSTC_BOOTSTRAP.value='-1'",
                "--config",
                "env.RUSTC_BOOTSTRAP.force=true",
                "check",
                "--workspace",
                "--all-targets",
                "--manifest-path=-evil/Cargo.toml"
            ]
        );
    }

    #[test]
    fn conf_dir_that_breaks_toml_is_refused() {
        for bad in ["/a'b", "/a\nb"] {
            assert!(
                check_command(&toolchain(), None, Path::new(bad), None).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn toolchain_requires_cargo() {
        assert_eq!(
            Toolchain::from_env(None, Some("rustc".into())),
            Err(ToolchainError::CargoUnknown)
        );
    }

    #[test]
    fn missing_sibling_rustc_is_an_error() {
        let tc = Toolchain::from_env(Some("/nowhere/cargo".into()), None);
        assert!(matches!(tc, Err(ToolchainError::RustcNotBesideCargo(_))));
    }

    #[test]
    fn missing_clippy_driver_is_an_error() {
        let tc = Toolchain::from_env(Some("/nowhere/cargo".into()), Some("/x/rustc".into()));
        assert!(matches!(
            tc,
            Err(ToolchainError::ClippyDriverNotBesideCargo(_))
        ));
    }

    #[test]
    fn clippy_toml_parses_as_toml_shaped_lists() {
        // Every entry is one line of the form { path = "...", reason = "..." }.
        let entries = profile::CLIPPY_TOML
            .lines()
            .filter(|l| l.trim_start().starts_with("{ path"))
            .count();
        assert!(entries > 60, "{entries}");
    }
}
