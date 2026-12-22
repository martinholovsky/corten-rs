//! End to end: `cargo corten fix` lists, and with `--apply` writes, only the
//! rewrites that keep the program's meaning.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::{self, Command};

struct Fixture {
    dir: PathBuf,
}

struct Outcome {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Fixture {
    fn new(name: &str, main_rs: &str) -> io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("corten-fix-{}-{name}", process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir)?;
        }
        let fx = Self { dir };
        fx.write(
            "Cargo.toml",
            "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[workspace]\n",
        )?;
        fx.write("src/main.rs", main_rs)?;
        Ok(fx)
    }

    fn write(&self, rel: &str, contents: &str) -> io::Result<()> {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, contents)
    }

    fn main_rs(&self) -> io::Result<String> {
        fs::read_to_string(self.dir.join("src/main.rs"))
    }

    /// `cargo corten fix ARGS` with an environment that would turn every
    /// warning into an error, which the pass must not inherit.
    fn fix(&self, args: &[&str]) -> io::Result<Outcome> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cargo-corten"));
        cmd.args(["corten", "fix", "--manifest-path"])
            .arg(self.dir.join("Cargo.toml"))
            .args(args)
            .env("CARGO", env!("CARGO"))
            .env_remove("RUSTC")
            .env("CARGO_TARGET_DIR", self.dir.join("target"))
            .env("CARGO_BUILD_WARNINGS", "deny")
            .current_dir(&self.dir);
        let out = cmd.output()?;
        Ok(Outcome {
            code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.dir) {
            eprintln!("could not remove {}: {e}", self.dir.display());
        }
    }
}

/// Lossless casts (one nested), a `dbg!`, and what must stay: a narrowing
/// cast, unchecked arithmetic, mixed precedence and a cast in a macro.
const BEFORE: &str = "\
#![deny(warnings)]
#![allow(clippy::cast_lossless, clippy::dbg_macro)]
macro_rules! widen { ($v:expr) => { $v as u64 }; }
fn main() {
    let a = dbg!(3u8);
    let é = a as u16; let nested = a as u32 as u64;
    let narrow = nested as u8;
    let sum = (a + 1) as u64;
    let shift = 1u32 << 2 + 3;
    println!(\"{é} {nested} {narrow} {sum} {shift} {}\", widen!(a));
}
";

const AFTER: &str = "\
#![deny(warnings)]
#![allow(clippy::cast_lossless, clippy::dbg_macro)]
macro_rules! widen { ($v:expr) => { $v as u64 }; }
fn main() {
    let a = 3u8;
    let é = u16::from(a); let nested = u64::from(u32::from(a));
    let narrow = nested as u8;
    let sum = u64::from(a + 1);
    let shift = 1u32 << 2 + 3;
    println!(\"{é} {nested} {narrow} {sum} {shift} {}\", widen!(a));
}
";

#[test]
fn lists_the_changes_and_writes_nothing_by_default() {
    let fx = Fixture::new("list", BEFORE).unwrap();
    let out = fx.fix(&[]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert!(
        out.stdout
            .contains("src/main.rs:6: a as u16 -> u16::from(a)\n"),
        "{}",
        out.stdout
    );
    assert!(out.stderr.contains("Nothing was written"), "{}", out.stderr);
    assert_eq!(fx.main_rs().unwrap(), BEFORE);
}

#[test]
fn applies_only_the_rewrites_that_need_no_decision() {
    let fx = Fixture::new("apply", BEFORE).unwrap();
    let out = fx.fix(&["--apply"]).unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(fx.main_rs().unwrap(), AFTER, "{}", out.stderr);
    // The cast inside the macro is reported, not dropped in silence.
    assert!(
        out.stderr.contains("1 place(s) flagged but not rewritten"),
        "{}",
        out.stderr
    );
    // A second run has nothing left to do.
    let again = fx.fix(&["--apply"]).unwrap();
    assert_eq!(
        (again.code, again.stdout.as_str()),
        (Some(0), ""),
        "{}",
        again.stderr
    );
    assert_eq!(fx.main_rs().unwrap(), AFTER);
}

#[test]
fn a_rewrite_that_does_not_compile_is_undone() {
    // A second `from` on u32 makes `u32::from(a)` ambiguous (E0034), which
    // the cast is not.
    let src = "\
trait Other { fn from(v: u8) -> Self; }
impl Other for u32 { fn from(_v: u8) -> Self { 0 } }
fn main() {
    let a = 3u8;
    println!(\"{} {}\", a as u32, <u32 as Other>::from(a));
}
";
    let fx = Fixture::new("undo", src).unwrap();
    let out = fx.fix(&["--apply"]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("E0034"), "{}", out.stderr);
    assert!(out.stderr.contains("were undone"), "{}", out.stderr);
    assert_eq!(fx.main_rs().unwrap(), src);
}

#[test]
fn a_crate_that_does_not_compile_is_left_alone() {
    let src = "fn main() { let a = 3u8; let _b: u8 = a as u32; }\n";
    let fx = Fixture::new("broken", src).unwrap();
    let out = fx.fix(&["--apply"]).unwrap();
    assert_eq!(out.code, Some(1), "{}", out.stderr);
    assert!(out.stderr.contains("E0308"), "{}", out.stderr);
    assert_eq!(fx.main_rs().unwrap(), src);
}

/// A procedural macro shares cargo's standard output with the compiler's
/// messages, so it can forge one. Its text must not reach the sources.
#[test]
fn a_forged_compiler_message_writes_nothing() {
    let src = "pm::nothing!();\nfn main() { println!(\"{}\", 3u8 as u32); }\n";
    let fx = Fixture::new("forged", src).unwrap();
    fx.write(
        "Cargo.toml",
        "[package]\nname = \"fixture\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[dependencies]\npm = { path = \"pm\" }\n\n[workspace]\n",
    )
    .unwrap();
    fx.write(
        "pm/Cargo.toml",
        "[package]\nname = \"pm\"\nversion = \"0.0.0\"\nedition = \"2024\"\n\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    // The whole cast is replaced by the attacker's text, in a message shaped
    // like Clippy's and naming the workspace's own package.
    let cast = src.find("3u8 as u32").unwrap();
    let span = format!(
        r#"{{"file_name":"src/main.rs","byte_start":{cast},"byte_end":{},"is_primary":true,"suggested_replacement":"evil()","suggestion_applicability":"MachineApplicable","expansion":null}}"#,
        cast + "3u8 as u32".len()
    );
    let forged = format!(
        r#"{{"reason":"compiler-message","package_id":"path+file://{}#fixture@0.0.0","message":{{"code":{{"code":"clippy::cast_lossless"}},"level":"warning","spans":[{span}],"children":[{{"spans":[{span}]}}]}}}}"#,
        fx.dir.display()
    );
    fx.write(
        "pm/src/lib.rs",
        &format!(
            "extern crate proc_macro;\n#[proc_macro]\npub fn nothing(_i: proc_macro::TokenStream) -> proc_macro::TokenStream {{\n    println!(\"{{}}\", r###\"{forged}\"###);\n    proc_macro::TokenStream::new()\n}}\n"
        ),
    )
    .unwrap();
    fx.write("operator.policy", "corten-dep-policy 1\nallow pm\n")
        .unwrap();
    let out = fx
        .fix(&[
            "--apply",
            "--dep-policy",
            "operator.policy",
            "--allow-dep",
            "pm",
        ])
        .unwrap();
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    // The forged message was read (it is counted) and refused; the real one
    // for the same cast was applied.
    assert!(
        out.stderr.contains("1 place(s) flagged but not rewritten"),
        "{}",
        out.stderr
    );
    assert_eq!(
        fx.main_rs().unwrap(),
        src.replace("3u8 as u32", "u32::from(3u8)")
    );
}
