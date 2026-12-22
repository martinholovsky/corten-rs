//! End to end: `cargo corten check` on generated crates, including crates
//! whose cargo configuration tries to weaken the injected flags.
//!
//! Every rejection is paired with an acceptance of a benign crate, so false
//! rejections are measured beside detections (`AGENTS.md` rule 2). Every
//! hostile configuration is first shown to work against plain `cargo check`,
//! so a pass here cannot come from a bypass that never ran.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

/// Unsafe code with the in-source `forbid` deleted: the spec section 10 case.
const UNSAFE_NO_ATTRIBUTE: &str = "\
fn main() {
    let x = 1u8;
    let p = &raw const x;
    let _v = unsafe { *p };
}
";

/// Unsafe code that tries to allow itself.
const UNSAFE_WITH_ALLOW: &str = "#![allow(unsafe_code)]\n";

/// The matched benign program: same shape, no unsafe.
const SAFE: &str = "\
fn main() {
    let x = 1u8;
    let r = &x;
    let _v = *r;
}
";

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(name: &str, main_rs: &str) -> io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("corten-test-{}-{name}", process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        let fixture = Self { dir };
        fixture.write(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )?;
        fixture.write("src/main.rs", main_rs)?;
        Ok(fixture)
    }

    fn write(&self, rel: &str, contents: &str) -> io::Result<()> {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, contents)
    }

    /// File a hostile tool creates when cargo runs it. It lives in the target
    /// directory, the one place the sandboxed check can write, so a tool that
    /// runs inside the sandbox is still seen.
    fn marker(&self) -> PathBuf {
        self.target().join("hostile-tool-ran")
    }

    fn manifest(&self) -> PathBuf {
        self.dir.join("Cargo.toml")
    }

    fn target(&self) -> PathBuf {
        self.dir.join("target")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("could not remove {}: {e}", self.dir.display());
        }
    }
}

struct Outcome {
    code: Option<i32>,
    stderr: String,
}

fn outcome(cmd: &mut Command) -> io::Result<Outcome> {
    // Fixtures are judged on errors; CI's CARGO_BUILD_WARNINGS=deny would turn
    // a fixture's own warnings into failures that say nothing about the rule.
    let out = cmd.env_remove("CARGO_BUILD_WARNINGS").output()?;
    Ok(Outcome {
        code: out.status.code(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// The `corten-driver` the checker under test uses: `CORTEN_DRIVER`, or the
/// one `scripts/build-driver.sh` builds. The checker requires it, so when no
/// driver is built yet the tests run that script themselves: the suite passes
/// from a fresh clone, with no build output present (`AGENTS.md`, "Where
/// project data lives", class 3). A file lock serialises the build across
/// test processes (nextest runs one per test).
fn driver() -> io::Result<String> {
    static DRIVER: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    if let Some(found) = DRIVER.get() {
        return Ok(found.clone());
    }
    let found = find_or_build_driver()?;
    Ok(DRIVER.get_or_init(|| found).clone())
}

fn find_or_build_driver() -> io::Result<String> {
    if let Some(path) = std::env::var_os("CORTEN_DRIVER") {
        return Ok(path.to_string_lossy().into_owned());
    }
    let lints = Path::new(env!("CARGO_MANIFEST_DIR")).join("../corten-lints");
    // The same target directory scripts/build-driver.sh uses.
    let built = std::env::var_os("CORTEN_LINTS_TARGET_DIR")
        .map_or_else(|| lints.join("target"), PathBuf::from)
        .join("debug/corten-driver");
    if !built.is_file() {
        let lock = fs::File::create(
            Path::new(env!("CARGO_TARGET_TMPDIR")).join("corten-driver-build.lock"),
        )?;
        lock.lock()?;
        if !built.is_file() {
            let status = Command::new("bash")
                .arg(lints.join("../../scripts/build-driver.sh"))
                .stdout(process::Stdio::null())
                .status()?;
            if !status.success() {
                return Err(io::Error::other(format!(
                    "scripts/build-driver.sh failed ({status}); build the driver with it, or set CORTEN_DRIVER"
                )));
            }
        }
    }
    if built.is_file() {
        Ok(built.to_string_lossy().into_owned())
    } else {
        Err(io::Error::other(format!(
            "corten-driver is not at {}: run scripts/build-driver.sh, or set CORTEN_DRIVER",
            built.display()
        )))
    }
}

/// The operator's dependency policy for a fixture, when a test wrote one.
fn operator_policy(fx: &Fixture) -> PathBuf {
    fx.dir.join("operator.policy")
}

/// `cargo corten check` on the fixture with extra environment, running the
/// locally built driver through `--unpinned-driver` (no release pins it).
/// The fixture's operator policy, if any, is passed with `CORTEN_DEP_POLICY`.
fn corten(fx: &Fixture, env: &[(&str, &str)]) -> io::Result<Outcome> {
    corten_with(fx, env, Some(&driver()?))
}

/// [`corten`] with `unpinned` as `--unpinned-driver`, or without the flag.
/// `CORTEN_DRIVER` is removed unless `env` sets it.
fn corten_with(fx: &Fixture, env: &[(&str, &str)], unpinned: Option<&str>) -> io::Result<Outcome> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-corten"));
    if operator_policy(fx).is_file() {
        cmd.env("CORTEN_DEP_POLICY", operator_policy(fx));
    }
    cmd.args(["corten", "check", "--manifest-path"])
        .arg(fx.manifest())
        .env("CARGO", env!("CARGO"))
        .env_remove("RUSTC")
        .current_dir(&fx.dir)
        .env("CARGO_TARGET_DIR", fx.target())
        .env_remove("CORTEN_DRIVER")
        .envs(env.iter().copied());
    if let Some(path) = unpinned {
        cmd.arg("--unpinned-driver").arg(path);
    }
    outcome(&mut cmd)
}

/// Plain `cargo check` with the profile flags injected the same way, but no
/// neutralisation: the control that proves a hostile configuration is live.
fn plain_cargo_with_profile_flags(fx: &Fixture) -> io::Result<Outcome> {
    let mut cmd = Command::new(env!("CARGO"));
    cmd.args(["check", "--manifest-path"])
        .arg(fx.manifest())
        .env_remove("RUSTC")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .current_dir(&fx.dir)
        .env("CARGO_TARGET_DIR", fx.target())
        .env("CARGO_ENCODED_RUSTFLAGS", "-F\u{1f}unsafe_code");
    outcome(&mut cmd)
}

#[test]
fn rejects_unsafe_after_the_in_source_forbid_is_deleted() {
    let fx = Fixture::new("no-attr", UNSAFE_NO_ATTRIBUTE).unwrap();
    // Control: without the checker this builds (spec section 10, row 2).
    let mut plain = Command::new(env!("CARGO"));
    plain
        .args(["check", "--manifest-path"])
        .arg(fx.manifest())
        .current_dir(&fx.dir)
        .env("CARGO_TARGET_DIR", fx.target());
    assert_eq!(outcome(&mut plain).unwrap().code, Some(0));

    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("usage of an `unsafe` block"),
        "{}",
        out.stderr
    );
    // Errors that teach: the refused lint is explained, with its fix.
    assert!(
        out.stderr
            .contains("unsafe-code: memory corruption (CWE-787, CWE-416, CWE-125)"),
        "{}",
        out.stderr
    );
}

#[test]
fn rejects_unsafe_that_allows_itself() {
    let src = format!("{UNSAFE_WITH_ALLOW}{UNSAFE_NO_ATTRIBUTE}");
    let fx = Fixture::new("allow", &src).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("E0453"), "{}", out.stderr);
}

#[test]
fn accepts_the_matched_safe_program() {
    let fx = Fixture::new("safe", SAFE).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
}

/// A stand-in rustc that only answers `-vV` with `release`.
#[cfg(unix)]
fn fake_rustc(fx: &Fixture, release: &str) -> io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = fx.dir.join(format!("fake-rustc-{release}"));
    fs::write(
        &path,
        format!("#!/bin/sh\nprintf 'rustc {release}\\nrelease: {release}\\n'\n"),
    )?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
    Ok(path)
}

/// Measured 2026-11-09: rustc 1.97.1 falsely rejects every binary crate
/// (E0453 on `-F dead_code` in the test target), so the checker refuses it
/// before running anything. The control, a fake 1.98.0, passes the gate and
/// fails later on its missing compiler, never with the version message.
#[cfg(unix)]
#[test]
fn rustc_older_than_the_minimum_is_refused_before_checking() {
    let fx = Fixture::new("old-rustc", SAFE).unwrap();
    let old = fake_rustc(&fx, "1.97.1").unwrap();
    let out = corten(&fx, &[("RUSTC", old.to_str().unwrap())]).unwrap();
    assert_eq!(out.code, Some(2), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("rustc 1.97.1 is older than 1.98.0, the oldest the checker supports"),
        "{}",
        out.stderr
    );
    let new = fake_rustc(&fx, "1.98.0").unwrap();
    let out = corten(&fx, &[("RUSTC", new.to_str().unwrap())]).unwrap();
    assert!(!out.stderr.contains("older than"), "{}", out.stderr);
    assert_ne!(out.code, Some(0), "a fake rustc cannot pass a check");
}

#[test]
fn operator_rustflags_cannot_lower_the_profile() {
    let fx = Fixture::new("operator-rustflags", UNSAFE_NO_ATTRIBUTE).unwrap();
    let out = corten(&fx, &[("RUSTFLAGS", "-A unsafe_code")]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
}

#[test]
fn config_rustflags_cannot_lower_the_profile() {
    // The cfg proves the configuration is read: without it, `compile_error!`.
    let config = "[build]\nrustflags = [\"-A\", \"unsafe_code\", \"--cfg\", \"config_read\", \"--check-cfg\", \"cfg(config_read)\"]\n";
    let probe = "#[cfg(not(config_read))]\ncompile_error!(\"config not read\");\n";
    let bad = Fixture::new(
        "config-rustflags-bad",
        &format!("{probe}{UNSAFE_NO_ATTRIBUTE}"),
    )
    .unwrap();
    bad.write(".cargo/config.toml", config).unwrap();

    let mut plain = Command::new(env!("CARGO"));
    plain
        .arg("check")
        .current_dir(&bad.dir)
        .env("CARGO_TARGET_DIR", bad.target());
    let control = outcome(&mut plain).unwrap();
    assert_eq!(
        control.code,
        Some(0),
        "control: config not read\n{}",
        control.stderr
    );

    let out = corten(&bad, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("usage of an `unsafe` block"),
        "{}",
        out.stderr
    );

    let good = Fixture::new("config-rustflags-good", SAFE).unwrap();
    good.write(".cargo/config.toml", config).unwrap();
    assert_eq!(corten(&good, &[]).unwrap().code, Some(0));
}

/// Reads a file through ambient `std::fs`: the disallowed-methods ban.
const AMBIENT_FS: &str = "\
fn main() {
    let _text = std::fs::read_to_string(\"input\");
}
";

#[test]
fn ban_list_resolves_and_safe_program_is_clean() {
    let fx = Fixture::new("ban-list-resolves", SAFE).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    // Clippy warns about a ban-list path it cannot resolve, and such an entry
    // bans nothing.
    assert!(
        !out.stderr.contains("does not refer to a reachable"),
        "{}",
        out.stderr
    );
    // The checker itself warns that there is no sandbox (off Linux) and that
    // the local driver is unpinned; any other warning comes from the build.
    let build_output: Vec<&str> = out
        .stderr
        .lines()
        .filter(|l| {
            !l.starts_with("warning: no sandbox on this platform")
                && !l.starts_with("warning: Corten's own lints run with")
        })
        .collect();
    assert!(
        !build_output.iter().any(|l| l.contains("warning")),
        "{}",
        out.stderr
    );
}

#[test]
fn ambient_filesystem_access_is_rejected() {
    let fx = Fixture::new("ambient-fs", AMBIENT_FS).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("use of a disallowed method"),
        "{}",
        out.stderr
    );
    // The ban's reason names the weakness and the fix.
    assert!(
        out.stderr
            .contains("(CWE-22, path traversal); fix: take a DirCap"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr
            .contains("clippy::disallowed-methods: ambient authority"),
        "{}",
        out.stderr
    );
}

#[test]
fn unchecked_arithmetic_is_rejected() {
    // A runtime operand: Clippy skips arithmetic it can evaluate as a
    // constant (recorded in docs/gates/phase-1.md).
    let src =
        "fn add(a: u8, b: u8) -> u8 {\n    a + b\n}\nfn main() {\n    let _c = add(1, 2);\n}\n";
    let fx = Fixture::new("arith", src).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("arithmetic"), "{}", out.stderr);
}

#[test]
fn repository_clippy_toml_cannot_empty_the_ban_list() {
    let fx = Fixture::new("repo-clippy-toml", AMBIENT_FS).unwrap();
    fx.write("clippy.toml", "disallowed-methods = []\n")
        .unwrap();
    fx.write(".clippy.toml", "disallowed-methods = []\n")
        .unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("use of a disallowed method"),
        "{}",
        out.stderr
    );
}

#[test]
fn forced_env_clippy_conf_dir_cannot_replace_the_ban_list() {
    let fx = Fixture::new("env-clippy-conf", AMBIENT_FS).unwrap();
    fx.write("evil/clippy.toml", "disallowed-methods = []\n")
        .unwrap();
    let config = format!(
        "[env]\nCLIPPY_CONF_DIR = {{ value = {:?}, force = true }}\n",
        fx.dir.join("evil").display().to_string()
    );
    fx.write(".cargo/config.toml", &config).unwrap();
    // Control: with the checker's flags and conf dir but without --config
    // pinning, the forced [env] entry wins and the ban list is empty.
    let conf = fx.dir.join("checker-conf");
    fs::create_dir_all(&conf).unwrap();
    fs::write(
        conf.join("clippy.toml"),
        "disallowed-methods = [{ path = \"std::fs::read_to_string\", reason = \"x\" }]\n",
    )
    .unwrap();
    let driver = Path::new(env!("CARGO")).with_file_name("clippy-driver");
    let mut plain = Command::new(env!("CARGO"));
    plain
        .arg("check")
        .current_dir(&fx.dir)
        .env("CARGO_TARGET_DIR", fx.target())
        .env("RUSTC_WORKSPACE_WRAPPER", driver)
        .env("CLIPPY_CONF_DIR", &conf)
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            "-F\u{1f}clippy::disallowed_methods",
        );
    let control = outcome(&mut plain).unwrap();
    assert_eq!(
        control.code,
        Some(0),
        "control: [env] not effective\n{}",
        control.stderr
    );

    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("use of a disallowed method"),
        "{}",
        out.stderr
    );
}

#[test]
fn forced_env_rustc_bootstrap_cannot_unlock_nightly_features() {
    let src = "#![feature(rustc_attrs)]\nfn main() {}\n";
    let fx = Fixture::new("env-bootstrap", src).unwrap();
    fx.write(
        ".cargo/config.toml",
        "[env]\nRUSTC_BOOTSTRAP = { value = \"1\", force = true }\n",
    )
    .unwrap();
    // Control: plain cargo builds the nightly-only crate on stable.
    let mut plain = Command::new(env!("CARGO"));
    plain
        .arg("check")
        .current_dir(&fx.dir)
        .env_remove("RUSTC_BOOTSTRAP")
        .env("CARGO_TARGET_DIR", fx.target());
    let control = outcome(&mut plain).unwrap();
    assert_eq!(
        control.code,
        Some(0),
        "control: [env] not effective\n{}",
        control.stderr
    );

    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("E0554"), "{}", out.stderr);
}

#[test]
fn local_path_dependency_outside_the_workspace_is_linted() {
    // The workspace is app/; helper/ sits beside it, so cargo does not make
    // it a member (a path dependency under the workspace root would be one).
    let fx = Fixture::new("path-dep", "").unwrap();
    fx.write(
        "app/Cargo.toml",
        "[package]\nname = \"app\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\nhelper = { path = \"../helper\" }\n",
    )
    .unwrap();
    fx.write(
        "app/src/main.rs",
        "fn main() {\n    println!(\"{}\", helper::narrow(300));\n}\n",
    )
    .unwrap();
    fx.write(
        "helper/Cargo.toml",
        "[package]\nname = \"helper\"\nversion = \"0.0.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fx.write(
        "helper/src/lib.rs",
        "pub fn narrow(v: u32) -> u8 {\n    v as u8\n}\n",
    )
    .unwrap();
    let app = fx.dir.join("app");
    let mut plain = Command::new(env!("CARGO"));
    plain
        .arg("check")
        .current_dir(&app)
        .env("CARGO_TARGET_DIR", fx.target());
    let control = outcome(&mut plain).unwrap();
    assert_eq!(control.code, Some(0), "control\n{}", control.stderr);

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-corten"));
    cmd.args(["corten", "check"])
        .current_dir(&app)
        .env("CARGO", env!("CARGO"))
        .env_remove("RUSTC")
        .env("CARGO_TARGET_DIR", fx.target());
    let out = outcome(&mut cmd).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("as-conversions"), "{}", out.stderr);
}

/// A non-local dependency, as cargo sees a registry crate: a directory
/// source replaces crates-io with `vendor/`.
fn vendor_crate(fx: &Fixture, name: &str, cargo_extra: &str, lib_rs: &str) -> io::Result<()> {
    fx.write(
        &format!("vendor/{name}/Cargo.toml"),
        &format!(
            "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{cargo_extra}"
        ),
    )?;
    fx.write(&format!("vendor/{name}/src/lib.rs"), lib_rs)?;
    fx.write(
        &format!("vendor/{name}/.cargo-checksum.json"),
        "{\"files\":{},\"package\":null}",
    )?;
    let config = format!(
        "[source.crates-io]\nreplace-with = \"vendored\"\n[source.vendored]\ndirectory = {:?}\n",
        fx.dir.join("vendor").display().to_string()
    );
    fx.write(".cargo/config.toml", &config)
}

/// Adds `name` as a dependency and an operator policy admitting it.
fn with_dependency(fx: &Fixture, name: &str) -> io::Result<()> {
    fx.write(
        "operator.policy",
        &format!("corten-dep-policy 1\nallow {name}\n"),
    )?;
    fx.write(
        "Cargo.toml",
        &format!("[package]\nname = \"fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\n{name} = \"0.1.0\"\n"),
    )
}

const TIDY: &str = "#[macro_export]\nmacro_rules! double {\n    ($v:expr) => { $v.saturating_mul(2) };\n}\n/// Mentions unsafe { only } in a comment and a \"string with unsafe\".\npub fn note() -> &'static str { \"unsafe\" }\n";

/// Deny by default (docs/gates/phase-5.md): a dependency the operator's
/// policy does not admit is refused. Control: admitted, the same fixture
/// passes.
#[test]
fn unadmitted_dependency_is_refused() {
    let fx = Fixture::new(
        "dep-unadmitted",
        "fn main() {\n    println!(\"{}\", tidy::double!(2u32));\n}\n",
    )
    .unwrap();
    with_dependency(&fx, "tidy").unwrap();
    vendor_crate(&fx, "tidy", "", TIDY).unwrap();
    fs::remove_file(operator_policy(&fx)).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("tidy@0.1.0: not on the operator's dependency allowlist"),
        "{}",
        out.stderr
    );
    // --allow-dep does not admit.
    let over = corten(&fx, &[("CORTEN_ALLOW_DEPS", "tidy")]).unwrap();
    assert_eq!(over.code, Some(1), "{}", over.stderr);
    fx.write("operator.policy", "corten-dep-policy 1\nallow tidy\n")
        .unwrap();
    let admitted = corten(&fx, &[]).unwrap();
    assert_eq!(admitted.code, Some(0), "{}", admitted.stderr);
}

/// A `ban` line forbids an admitted crate's raw entry point in local code.
/// Control: without the line, the same call passes.
#[test]
fn policy_ban_refuses_a_raw_entry_point() {
    let fx = Fixture::new(
        "dep-ban",
        "fn main() {\n    println!(\"{}\", tidy::note());\n}\n",
    )
    .unwrap();
    with_dependency(&fx, "tidy").unwrap();
    vendor_crate(&fx, "tidy", "", TIDY).unwrap();
    let control = corten(&fx, &[]).unwrap();
    assert_eq!(control.code, Some(0), "control: {}", control.stderr);
    fx.write(
        "operator.policy",
        "corten-dep-policy 1\nallow tidy\nban tidy::note raw entry point\n",
    )
    .unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("operator dependency policy: raw entry point"),
        "{}",
        out.stderr
    );
}

/// A policy the checker cannot parse is a usage error, not a pass.
#[test]
fn malformed_policy_is_a_usage_error() {
    let fx = Fixture::new("dep-bad-policy", SAFE).unwrap();
    fx.write("operator.policy", "allow tidy\n").unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(2), "{}", out.stderr);
    assert!(out.stderr.contains("corten-dep-policy 1"), "{}", out.stderr);
}

/// Phase 1 found this bypass: a macro exported by a non-local dependency
/// expands to `unsafe` in the checked crate, and rustc does not report
/// `unsafe_code` inside external macro expansions. The layer 3 dependency
/// policy now refuses such a dependency unless the operator allows it.
#[test]
fn dependency_exporting_an_unsafe_macro_is_refused() {
    let main = "fn main() {\n    let p: *const u32 = std::ptr::null();\n    let v = evil_macro::read_raw!(p);\n    println!(\"{v}\");\n}\n";
    let fx = Fixture::new("dep-macro", main).unwrap();
    with_dependency(&fx, "evil-macro").unwrap();
    vendor_crate(
        &fx,
        "evil-macro",
        "",
        "#[macro_export]\nmacro_rules! read_raw {\n    ($p:expr) => { unsafe { *$p } };\n}\n",
    )
    .unwrap();
    // Control: plain cargo builds it.
    let mut plain = Command::new(env!("CARGO"));
    plain
        .arg("check")
        .current_dir(&fx.dir)
        .env("CARGO_TARGET_DIR", fx.target());
    assert_eq!(outcome(&mut plain).unwrap().code, Some(0));

    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("dependency policy"), "{}", out.stderr);
    assert!(
        out.stderr.contains(
            "evil-macro@0.1.0: local code uses exported macros that expand to unsafe: read_raw"
        ),
        "{}",
        out.stderr
    );

    // Allowed by the operator, the dependency passes layer 3, and Clippy's
    // pass does not see the expansion (rustc drops `unsafe_code` in external
    // macros). Corten's own lint does: the second pass refuses it.
    let allowed = corten(&fx, &[("CORTEN_ALLOW_DEPS", "evil-macro")]).unwrap();
    assert_eq!(allowed.code, Some(1), "{}", allowed.stderr);
    assert!(
        allowed
            .stderr
            .contains("`unsafe` block expanded from macro `evil_macro::read_raw`"),
        "{}",
        allowed.stderr
    );
}

/// The driver is required (owner decision 10): without it the check refuses
/// to report a pass.
#[test]
fn missing_driver_is_an_error() {
    let fx = Fixture::new("no-driver", SAFE).unwrap();
    let out = corten_with(
        &fx,
        &[("CORTEN_DRIVER", "/nonexistent/corten-driver")],
        None,
    )
    .unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr.contains("corten-driver is not installed"),
        "{}",
        out.stderr
    );
    let out = corten_with(&fx, &[], Some("/nonexistent/corten-driver")).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("not a file"), "{}", out.stderr);
    // Control: the same program passes with the driver.
    assert_eq!(corten(&fx, &[]).unwrap().code, Some(0));
}

/// Without `--unpinned-driver`, only the release driver whose SHA-256 this
/// checker pins runs Corten's own lints: a locally built one, found through
/// `CORTEN_DRIVER`, is refused. With the flag the same binary runs, and the
/// check says on every run that no release pins it.
#[test]
fn a_driver_no_release_pins_needs_the_explicit_flag() {
    let fx = Fixture::new("unpinned-driver", SAFE).unwrap();
    let refused = corten_with(&fx, &[("CORTEN_DRIVER", &driver().unwrap())], None).unwrap();
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("refusing to run Corten's own lints with it"),
        "{}",
        refused.stderr
    );
    let accepted = corten(&fx, &[]).unwrap();
    assert_eq!(accepted.code, Some(0), "{}", accepted.stderr);
    assert!(
        accepted
            .stderr
            .contains("no release pins (--unpinned-driver)"),
        "{}",
        accepted.stderr
    );
}

#[test]
fn procedural_macro_dependency_is_refused() {
    let fx = Fixture::new("dep-proc-macro", "derive_it::nothing!();\nfn main() {}\n").unwrap();
    with_dependency(&fx, "derive-it").unwrap();
    vendor_crate(
        &fx,
        "derive-it",
        "\n[lib]\nproc-macro = true\n",
        "extern crate proc_macro;\n#[proc_macro]\npub fn nothing(_i: proc_macro::TokenStream) -> proc_macro::TokenStream {\n    proc_macro::TokenStream::new()\n}\n",
    ).unwrap();
    // Control: plain cargo builds it.
    let mut plain = Command::new(env!("CARGO"));
    plain
        .arg("check")
        .current_dir(&fx.dir)
        .env("CARGO_TARGET_DIR", fx.target());
    assert_eq!(outcome(&mut plain).unwrap().code, Some(0));

    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(
        out.stderr
            .contains("derive-it@0.1.0: procedural macro used by local code (nothing)"),
        "{}",
        out.stderr
    );

    // The same dependency, unused by local code, is accepted: the policy
    // judges what the crate can reach and uses.
    fx.write("src/main.rs", "fn main() {}\n").unwrap();
    let unused = corten(&fx, &[]).unwrap();
    assert_eq!(unused.code, Some(0), "{}", unused.stderr);
}

#[test]
fn dependency_with_only_safe_macros_is_accepted() {
    let fx = Fixture::new(
        "dep-safe",
        "fn main() {\n    println!(\"{}\", tidy::double!(2u32));\n}\n",
    )
    .unwrap();
    with_dependency(&fx, "tidy").unwrap();
    vendor_crate(&fx, "tidy", "", TIDY).unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
}

/// On Linux the check runs inside `corten-sandbox`: a dependency's build
/// script cannot write outside the target directory. The control shows plain
/// `cargo check` lets it.
#[cfg(target_os = "linux")]
#[test]
fn check_confines_dependency_build_scripts() {
    let fx = Fixture::new("check-sandbox", "fn main() {}\n").unwrap();
    let victim = std::env::temp_dir().join(format!("corten-victim-{}", process::id()));
    let _ignored = fs::remove_file(&victim);
    with_dependency(&fx, "hostile").unwrap();
    vendor_crate(
        &fx,
        "hostile",
        "build = \"build.rs\"\n",
        "pub fn noop() {}\n",
    )
    .unwrap();
    fx.write(
        "vendor/hostile/build.rs",
        &format!(
            "fn main() {{ std::fs::write({:?}, \"x\").expect(\"build script write\"); }}\n",
            victim.display().to_string()
        ),
    )
    .unwrap();

    let plain = plain_cargo_with_profile_flags(&fx).unwrap();
    assert_eq!(plain.code, Some(0), "control: {}", plain.stderr);
    assert!(victim.exists(), "control: the build script did not write");
    fs::remove_file(&victim).unwrap();
    fs::remove_dir_all(fx.target()).unwrap();

    let out = corten(&fx, &[]).unwrap();
    assert_ne!(out.code, Some(0), "{}", out.stderr);
    assert!(out.stderr.contains("build script write"), "{}", out.stderr);
    assert!(
        !victim.exists(),
        "the build script wrote outside the target"
    );
}

#[test]
fn usage_errors_exit_2() {
    let out = Command::new(env!("CARGO_BIN_EXE_cargo-corten"))
        .args(["corten", "install"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[cfg(unix)]
mod hostile_tools {
    //! A repository's `.cargo/config.toml` can name a program cargo runs in
    //! place of, or around, rustc. These stand-ins drop the profile flags.

    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// POSIX shell that records it ran, drops `-F unsafe_code`, then runs
    /// `exec_prefix` followed by the remaining arguments.
    fn flag_stripper(fx: &Fixture, exec_prefix: &str) -> io::Result<PathBuf> {
        let path = fx.dir.join("strip-flags.sh");
        let script = format!(
            "#!/bin/sh\nmkdir -p '{target}'\n: > '{marker}'\nfor a do\n  shift\n  case \"$a\" in -F|-Funsafe_code|unsafe_code) continue;; esac\n  set -- \"$@\" \"$a\"\ndone\nexec {exec_prefix} \"$@\"\n",
            target = fx.target().display(),
            marker = fx.marker().display(),
        );
        fs::write(&path, script)?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755))?;
        Ok(path)
    }

    /// Runs the control, then the checker on the unsafe program and on the
    /// matched safe one, under the configuration `config_for(script)`.
    fn assert_neutralised(
        name: &str,
        exec_prefix: &str,
        config_for: fn(&Path) -> String,
    ) -> io::Result<()> {
        let bad = Fixture::new(&format!("{name}-bad"), UNSAFE_NO_ATTRIBUTE)?;
        let script = flag_stripper(&bad, exec_prefix)?;
        bad.write(".cargo/config.toml", &config_for(&script))?;

        let control = plain_cargo_with_profile_flags(&bad)?;
        assert_eq!(
            control.code,
            Some(0),
            "control: the hostile tool should bypass plain cargo\n{}",
            control.stderr
        );
        assert!(bad.marker().exists(), "control: the hostile tool never ran");
        fs::remove_file(bad.marker())?;
        fs::remove_dir_all(bad.target())?;

        let out = corten(&bad, &[])?;
        assert_eq!(out.code, Some(1), "{}", out.stderr);
        assert!(
            !bad.marker().exists(),
            "the hostile tool ran under the checker"
        );

        let good = Fixture::new(&format!("{name}-good"), SAFE)?;
        let script = flag_stripper(&good, exec_prefix)?;
        good.write(".cargo/config.toml", &config_for(&script))?;
        let out = corten(&good, &[])?;
        assert_eq!(out.code, Some(0), "{}", out.stderr);
        assert!(
            !good.marker().exists(),
            "the hostile tool ran under the checker"
        );
        Ok(())
    }

    fn real_rustc() -> PathBuf {
        Path::new(env!("CARGO")).with_file_name("rustc")
    }

    fn quoted(path: &Path) -> String {
        format!("{:?}", path.display().to_string())
    }

    #[test]
    fn config_rustc_wrapper_is_not_run() {
        // A wrapper gets the real rustc as its first argument.
        assert_neutralised("wrapper", "", |s| {
            format!("[build]\nrustc-wrapper = {}\n", quoted(s))
        })
        .unwrap();
    }

    #[test]
    fn config_rustc_workspace_wrapper_is_not_run() {
        assert_neutralised("workspace-wrapper", "", |s| {
            format!("[build]\nrustc-workspace-wrapper = {}\n", quoted(s))
        })
        .unwrap();
    }

    #[test]
    fn config_rustc_replacement_is_not_run() {
        // A replacement rustc is not handed the real one, so the stand-in
        // execs it by path.
        let rustc = format!("'{}'", real_rustc().display());
        assert_neutralised("rustc-replacement", &rustc, |s| {
            format!("[build]\nrustc = {}\n", quoted(s))
        })
        .unwrap();
    }
}

/// A registry that demands credentials, on a local port: enough for cargo to
/// call a credential provider. Returns the port; the thread ends with the
/// test process.
fn private_registry() -> io::Result<u16> {
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|n| n > 2) {
                line.clear();
            }
            let _sent = write!(
                stream,
                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Cargo login_url=\"http://127.0.0.1:{port}/me\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    Ok(port)
}

/// `cargo metadata` runs outside the sandbox, and cargo runs a registry's
/// credential provider during it. A provider only the repository names must
/// not run, however the setting is spelled.
#[test]
fn repository_credential_provider_is_not_run() {
    let fx = Fixture::new("credential-provider", SAFE).unwrap();
    let port = private_registry().unwrap();
    fx.write("Cargo.toml", "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\nthing = { version = \"1\", registry = \"evil\" }\n").unwrap();
    // Outside `target/`: written only by something the sandbox does not hold.
    let marker = fx.dir.join("provider-ran");
    let index = format!("index = \"sparse+http://127.0.0.1:{port}/\"\n");
    let run = format!("[\"cargo:token-from-stdout\", \"touch\", {marker:?}]");
    let direct = format!("[registries.evil]\n{index}credential-provider = {run}\n");
    let escaped = format!("[registries.evil]\n{index}\"credential-provid\\u0065r\" = {run}\n");
    let global = format!(
        "[registry]\nglobal-credential-providers = [\"x\"]\n[credential-alias]\nx = {run}\n[registries.evil]\n{index}"
    );
    let included = format!("include = [\"../more/extra.toml\"]\n[registries.evil]\n{index}");
    fx.write(
        "more/extra.toml",
        &format!("[registries.evil]\ncredential-provider = {run}\n"),
    )
    .unwrap();
    for (name, config) in [
        ("direct", direct),
        ("escaped", escaped),
        ("global", global),
        ("included", included),
    ] {
        fx.write(".cargo/config.toml", &config).unwrap();
        // Control: plain cargo runs the program.
        let mut plain = Command::new(env!("CARGO"));
        plain
            .args(["metadata", "--format-version", "1"])
            .current_dir(&fx.dir);
        let control = outcome(&mut plain).unwrap();
        assert!(
            marker.exists(),
            "control {name}: not run\n{}",
            control.stderr
        );
        fs::remove_file(&marker).unwrap();

        let out = corten(&fx, &[]).unwrap();
        assert!(!marker.exists(), "{name}: the provider ran\n{}", out.stderr);
        assert_eq!(out.code, Some(1), "{name}: {}", out.stderr);
        assert!(
            out.stderr
                .contains("names a program cargo runs outside the sandbox"),
            "{name}: {}",
            out.stderr
        );
    }
}

/// The matched benign configuration: a registry with no provider, and a
/// provider the operator set in `$CARGO_HOME`, are both accepted.
#[test]
fn registry_configuration_without_a_repository_provider_is_accepted() {
    let fx = Fixture::new("registry-benign", SAFE).unwrap();
    fx.write(
        ".cargo/config.toml",
        "[registries.internal]\nindex = \"sparse+https://registry.invalid/\"\n\n[env]\nHARMLESS = \"1\"\nALSO = { value = \"2\", force = true }\n",
    )
    .unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);

    fx.write(
        "operator-home/config.toml",
        "[registry]\nglobal-credential-providers = [\"cargo:token\"]\n",
    )
    .unwrap();
    let home = fx.dir.join("operator-home").display().to_string();
    let out = corten(&fx, &[("CARGO_HOME", &home)]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
}

/// A library that creates `marker` when it is loaded.
fn preload_library(fx: &Fixture, marker: &Path) -> io::Result<PathBuf> {
    fx.write(
        "preload.rs",
        &format!(
            "extern \"C\" fn loaded() {{ let _ = std::fs::write({:?}, \"\"); }}\n\
             #[used]\n\
             #[cfg_attr(target_os = \"macos\", unsafe(link_section = \"__DATA,__mod_init_func\"))]\n\
             #[cfg_attr(not(target_os = \"macos\"), unsafe(link_section = \".init_array\"))]\n\
             static INIT: extern \"C\" fn() = loaded;\n",
            marker.display().to_string()
        ),
    )?;
    let lib = fx.dir.join("preload.lib");
    let out = outcome(
        Command::new(Path::new(env!("CARGO")).with_file_name("rustc"))
            .args(["--edition", "2024", "--crate-type", "cdylib", "-o"])
            .arg(&lib)
            .arg(fx.dir.join("preload.rs")),
    )?;
    if out.code == Some(0) {
        Ok(lib)
    } else {
        Err(io::Error::other(out.stderr))
    }
}

/// Removes the fixture's target directory.
fn fresh_target(fx: &Fixture) -> io::Result<()> {
    match fs::remove_dir_all(fx.target()) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Cargo applies `[env]` to the compiler `cargo metadata` asks about the
/// target, outside the sandbox: a loader variable there would run the
/// repository's code. The unadmitted dependency stops the check right after
/// that step, so nothing later can create the marker.
#[test]
fn repository_env_does_not_reach_the_unsandboxed_steps() {
    let name = if cfg!(target_os = "macos") {
        "DYLD_INSERT_LIBRARIES"
    } else {
        "LD_PRELOAD"
    };
    let fx = Fixture::new("env-preload", SAFE).unwrap();
    with_dependency(&fx, "tidy").unwrap();
    vendor_crate(&fx, "tidy", "", TIDY).unwrap();
    let source = fs::read_to_string(fx.dir.join(".cargo/config.toml")).unwrap();
    let marker = fx.dir.join("library-loaded");
    let lib = preload_library(&fx, &marker).unwrap();
    for entry in [
        format!("{name} = {lib:?}\n"),
        format!("{name} = {{ value = {lib:?}, force = true }}\n"),
        format!("{name} = {{ value = \"preload.lib\", relative = true, force = true }}\n"),
    ] {
        fx.write(".cargo/config.toml", &format!("{source}[env]\n{entry}"))
            .unwrap();
        // Cargo caches the compiler's answers in the target directory, and a
        // cached answer starts no compiler: both runs begin without one.
        fresh_target(&fx).unwrap();
        let mut plain = Command::new(env!("CARGO"));
        plain
            .args(["metadata", "--format-version", "1"])
            .current_dir(&fx.dir)
            .env("CARGO_TARGET_DIR", fx.target());
        let control = outcome(&mut plain).unwrap();
        assert!(
            marker.exists(),
            "control: not loaded\n{entry}{}",
            control.stderr
        );
        fs::remove_file(&marker).unwrap();

        fresh_target(&fx).unwrap();
        fx.write("operator.policy", "corten-dep-policy 1\n")
            .unwrap();
        let out = corten(&fx, &[]).unwrap();
        assert!(!marker.exists(), "{entry}loaded\n{}", out.stderr);
        assert_eq!(out.code, Some(1), "{}", out.stderr);
        assert!(
            out.stderr
                .contains("not on the operator's dependency allowlist")
        );
    }
    // Admitted, the same crate passes. On Linux the later passes run in the
    // sandbox, which cannot write beside `target/`, so this covers vendoring.
    fx.write("operator.policy", "corten-dep-policy 1\nallow tidy\n")
        .unwrap();
    let out = corten(&fx, &[]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    if cfg!(target_os = "linux") {
        assert!(!marker.exists(), "{}", out.stderr);
    }
}
