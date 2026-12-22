# cargo-corten

`cargo corten check` builds a crate under the Corten profile, with flags and a Clippy configuration the checker supplies itself (spec section 10, layer 2). The profile is in [`src/profile.rs`](src/profile.rs):

- `-C overflow-checks=on`;
- forbidden rustc lints: `unsafe_code`, `unused_must_use`, and since Phase 6 `dead_code` and `deprecated`;
- forbidden Clippy lints: `disallowed_methods`, `disallowed_types`, `arithmetic_side_effects`, `as_conversions`, `let_underscore_must_use`, `mem_forget`, and since Phase 6 `precedence`, `float_cmp`, `float_cmp_const`, `dbg_macro`, `todo`, `unimplemented`, `eq_op`, `absurd_extreme_comparisons`, `impossible_comparisons`, `redundant_comparisons`, `overly_complex_bool_expr`, `nonminimal_bool`, `short_circuit_statement` (aids for the CWEs in `docs/gates/phase-6.md`; they move no bucket);
- a Clippy configuration banning ambient filesystem, environment, process, network and clock APIs, `catch_unwind`, and the APIs that skip a destructor. This is a denylist over `std`, so it can miss an API; the closed prelude (`corten-std`) is the deny-by-default answer.

"Forbidden" means `-F`: an in-source `allow` or `expect` cannot lower it (E0453). The Clippy toolchain component is required. The checker runs `rustc -vV` first and refuses a release older than **1.98.0**, or one it cannot read (exit 2): on 1.97.1 the test harness's `#[allow(dead_code)]` collides with `-F dead_code`, so every binary crate is falsely rejected (measured 2026-11-09; 1.98.0 and 1.99.1 accept it).

```console
$ cargo install --path crates/cargo-corten --locked
$ cargo corten check                         # in the crate to check
$ cargo corten check --manifest-path path/to/Cargo.toml
$ cargo corten fix                           # list safe rewrites; --apply writes them
$ cargo corten build --sbom sbom.json --provenance provenance.json   # Linux
```

It runs `cargo check --workspace --all-targets` with `clippy-driver` wrapping every crate. Clippy disables itself for registry and git dependencies (built with `--cap-lints allow`), so only the workspace and local path dependencies are linted. The checker writes its `clippy.toml` into a fresh private directory (`create_dir`, mode 0700) and removes it afterwards. Exit status: 0 the build passed, 1 it failed (a profile rule or an ordinary compile error; they are not told apart yet), 2 usage or environment error.

Errors teach: each ban's reason names the weakness with its CWE and the fix, and after a refused pass the checker prints, for every forbidden lint that fired (rustc, Clippy or `corten-driver`), the weakness it guards against and how to fix it ([`src/explain.rs`](src/explain.rs); a test fails when a forbidden lint has no entry). To find them it reads cargo's standard error and passes it through line by line.

## Safe rewrites (`cargo corten fix`)

`cargo corten fix` lists the changes that need no decision from the author, one `FILE:LINE: OLD -> NEW` per line on standard output, and writes them only with `--apply`:

- a cast that loses nothing, `x as u64` to `u64::from(x)` (`clippy::cast_lossless`);
- a `dbg!(x)` left in, to `x` (`clippy::dbg_macro`).

Not rewritten, on purpose: a cast that can lose its value (`try_from`) and unchecked arithmetic (`checked_add`), because both return a `Result` or an `Option` and what happens on overflow is the author's choice; and mixed operator precedence, because Clippy's fix adds the parentheses that silence CWE-783 without anyone reading the expression. A cast inside a macro is counted and left to the author, and some casts that lose nothing are not offered because Clippy suggests nothing for them: `u8 as usize`, `u8 as char`, and a cast in a constant, where `From` cannot be called.

It applies the same dependency policy and, on Linux, the same sandbox as `check`; the checker itself writes the sources, outside the sandbox. A procedural macro can print to the stream the compiler's messages arrive on, so a message is used only as a location: the replacement must equal the one derived from the source text, and the file must be a `.rs` file inside the workspace and outside the target directory ([`src/fix.rs`](src/fix.rs)). A forged message can therefore choose which `as` or `dbg!` text is rewritten, never what is written. After each pass the crate is compiled again, and a pass that no longer compiles is undone. Exit status: 0 finished, with or without changes; 1 refused or did not compile; 2 usage or environment error. It is not a check: run `cargo corten check` after it.

## Dependency policy (layer 3)

Before building, the subcommands read `cargo metadata` and refuse:

- a reachable dependency (a direct dependency of a local package, or one a reachable package re-exports) that the operator's dependency policy does not admit: **dependencies are refused by default** (since 2026-10-28, [`docs/gates/phase-5.md`](../../docs/gates/phase-5.md));
- a package on the ban list ([`src/deps.rs`](src/deps.rs): backtracking regex engines, `libxml`);
- a reachable dependency (a direct dependency of a local package, or one it re-exports) that exports a `macro_rules!` whose expansion can contain `unsafe`, or a proc macro, when the local code mentions that macro;
- any package the scan cannot read within its limits (fail closed).

The operator's dependency policy is a file passed with `--dep-policy FILE` or `CORTEN_DEP_POLICY` ([`src/dep_policy.rs`](src/dep_policy.rs)):

```text
corten-dep-policy 1
allow serde                  # admit a crate (or NAME@VERSION)
ban my_db::query raw SQL     # forbid an admitted crate's raw entry point in local code
ban-type my_db::RawClient raw client
```

Admission does not exempt a crate from the other checks. Each `ban` joins the checker's `disallowed-methods` (and `ban-type` its `disallowed-types`), which the profile forbids, so the operator closes the raw entry points of the crates it admits: a database crate's string-query function, a shell runner, an async runtime's join handle that returns a panic as a value. Every E claim that rests on the prelude or on a checker ban assumes those lines are complete (`docs/tcb.md`). Parsing is strict; a malformed policy is a usage error (exit 2).

`--allow-dep NAME` (repeatable) or `CORTEN_ALLOW_DEPS=a,b` accepts a package refused for its macros or by the ban list, after review; it does not admit a package. Nothing is read from the checked repository. On the corpus this refuses no benign program (0 of 174). A name the ban list does not know passes (docs/gates/phase-3.md).

## Hermetic build (`cargo corten build`, Linux) and the sandboxed check

1. The profile check and the dependency policy, as above.
2. `cargo vendor --locked --respect-source-config` into a private directory under the user's cache, `$XDG_CACHE_HOME/corten/vendor/<hash of the target directory>` (`~/.cache` when `XDG_CACHE_HOME` is unset), outside the sandbox and with network access. The only other command with network access is `cargo metadata`, which the policy check runs first. The directory is outside `target/` and read-only in the sandbox, so a build script cannot rewrite another dependency's vendored source (measured before this change: it could, and the build used the rewritten code). Every component is created with mode 0700 and refused on reuse if it is a symlink, has another owner than `$HOME`, or is writable by group or others; a lock serializes runs against the same target directory. The path is stable per target directory because build scripts record absolute source paths: a new path on every run rebuilt every dependency on every check (measured: 68 s and 78 crates compiled on a repeat check, against 2 s and none). The directory is kept between runs, one per target directory; delete `~/.cache/corten/vendor` (or `$XDG_CACHE_HOME/corten/vendor`) to reclaim the space.
3. `cargo build --release --locked --offline` from the vendored sources, inside `corten-sandbox` (Landlock): no network; read and execute on the system directories and the toolchain; read-only on the workspace, the checker's configuration, the vendored sources, `/proc` and `/dev/urandom`; read-write on `/dev/null` and `target/`. `CARGO_HOME` and `TMPDIR` are private directories under `target/`; `CARGO_HOME` is emptied before each sandboxed pass, so nothing a build script writes there in one pass reaches the next. Build scripts and proc macros run in here.
4. `--sbom FILE`: CycloneDX 1.5 of every package in the graph. `--provenance FILE`: an unsigned in-toto v1 statement with a SLSA v1 predicate: SHA-256 of each built binary, of `Cargo.lock`, `rustc -vV`, the profile flags, and whether the build was sandboxed. Sign it in CI (layer 4).

`cargo corten check` takes the same path on Linux: steps 1 to 3 with `cargo check --workspace --all-targets --locked --offline` in the sandbox. Its vendor step runs without `--locked`, so it may write `Cargo.lock` as plain `cargo check` would. Local path dependencies outside the workspace, and the `Cargo.toml` files above them (cargo reads those for inherited fields), are granted read-only. The checker's configuration directory is read-only inside the sandbox, so a build script cannot rewrite the ban list.

`corten-sandbox` is found through `CORTEN_SANDBOX` or beside the `cargo-corten` binary; on Linux, without it, every subcommand refuses. It refuses to start where the kernel allows hard links to other users' files (`fs.protected_hardlinks` not 1; `docs/tcb.md` section 2), and while the process holds a descriptor above 2 without close-on-exec: wrap the call in `scripts/close-leaked-fds.sh` when the parent leaks some (the GitHub runner does). Off Linux, `build` refuses to run unconfined, and `check` and `fix` run with a warning. `scripts/hermetic-smoke.sh` tests it end to end: a benign build's digest equals `sha256sum`'s, and a dependency build script that opens a TCP connection or writes outside `target/` fails (each with a control under plain cargo).

## What it overrides

A repository can carry cargo configuration that changes what rustc receives. Cargo reads `.cargo/config.toml` from the **current directory** and every ancestor, then `$CARGO_HOME`; not from the `--manifest-path` directory. The checker sets the child's environment so none of it can weaken the profile:

| Source | How it could weaken the profile | What the checker does | Test |
| --- | --- | --- | --- |
| `RUSTFLAGS`, `[build] rustflags`, `[target.*] rustflags` | Add `-A unsafe_code` | Sets `CARGO_ENCODED_RUSTFLAGS`, which replaces all of them; removes `RUSTFLAGS` and `CARGO_BUILD_RUSTFLAGS` | `operator_rustflags_cannot_lower_the_profile`, `config_rustflags_cannot_lower_the_profile` |
| `[build] rustc-wrapper` | A wrapper drops `-F unsafe_code` before calling rustc | Sets `RUSTC_WRAPPER` to the toolchain's `clippy-driver` | `config_rustc_wrapper_is_not_run` |
| `[build] rustc-workspace-wrapper` | Same, for workspace members only | Sets `RUSTC_WORKSPACE_WRAPPER` to the empty string | `config_rustc_workspace_wrapper_is_not_run` |
| `clippy.toml` or `.clippy.toml` in the repository | An empty ban list | Sets `CLIPPY_CONF_DIR` to the checker's own directory | `repository_clippy_toml_cannot_empty_the_ban_list` |
| `[env] CLIPPY_CONF_DIR = { value = "...", force = true }` | Points Clippy at the repository's own (empty) ban list; cargo sets `[env]` for every compiler it runs, overriding the checker's variable | Pins it with `--config env.CLIPPY_CONF_DIR.value=... --config env.CLIPPY_CONF_DIR.force=true`, which outranks configuration files | `forced_env_clippy_conf_dir_cannot_replace_the_ban_list` |
| `[env] RUSTC_BOOTSTRAP = { value = "1", force = true }` | Enables nightly features on stable, such as `allow_internal_unsafe` | Pins `RUSTC_BOOTSTRAP=-1` the same way | `forced_env_rustc_bootstrap_cannot_unlock_nightly_features` |
| `credential-provider`, `global-credential-providers` or `[credential-alias]` | Cargo runs the named program during `cargo metadata` and `cargo vendor`, outside the sandbox | Asks cargo for the merged configuration first and refuses one of these settings unless the operator's own configuration (read from `/`, so `$CARGO_HOME`) has the same value | `repository_credential_provider_is_not_run` |
| Any other `[env]` entry, such as `LD_PRELOAD` | Cargo applies it to the compiler `cargo metadata` starts, outside the sandbox, so a loader variable runs the repository's code there | Blanks each entry the operator did not set, for `cargo metadata` and `cargo vendor` only; refuses a name it cannot override | `repository_env_does_not_reach_the_unsandboxed_steps` |
| A banned call in a local path dependency outside the workspace | Clippy ran on workspace members only | `clippy-driver` wraps every crate | `local_path_dependency_outside_the_workspace_is_linted` |
| `[build] rustc` | A replacement rustc ignores the flags | Sets `RUSTC` to the operator's `RUSTC`, or the `rustc` beside the running `cargo` | `config_rustc_replacement_is_not_run` |

`[target.*] rustflags` is covered by cargo's documented precedence (`CARGO_ENCODED_RUSTFLAGS` first, the sources mutually exclusive) and has no test of its own yet.

Each hostile-configuration test first shows the configuration bypasses plain `cargo check` with the same flags (the control), then that the checker rejects the bad program and still accepts the matched safe one. Removing the wrapper overrides makes all three wrapper tests fail, and restricting `clippy-driver` to workspace members makes the path-dependency test fail (both mutation-checked 2026-10-26).

Measured on cargo 1.99.1, 2026-10-26: `--config 'env.CLIPPY_CONF_DIR={value=...,force=true}'` (an inline table) did not override the repository's forced entry; the dotted keys `env.CLIPPY_CONF_DIR.value` and `env.CLIPPY_CONF_DIR.force` did.

Measured on cargo 1.99.1, 2026-10-26: with `[build] rustc-wrapper` pointing at a script that drops `-F`, `CARGO_ENCODED_RUSTFLAGS="-F unsafe_code" cargo check` built an unsafe block; adding `RUSTC_WRAPPER=` made it fail with E0453.

The merged configuration comes from `cargo config get`, so included files, parent directories and escaped key names are read as cargo reads them. It is an unstable subcommand: the checker sets `RUSTC_BOOTSTRAP=1` for it alone, and stops when it cannot read the answer. Measured 2026-12-22: the same output on cargo 1.97.1, 1.99.0, 1.100.1 and a nightly, and on 1.99.1 it started no compiler and no provider. Until this change, both settings ran the repository's program with the operator's privileges (measured with plain cargo on macOS and Linux, and with the checker on macOS).

A side effect: a repository that sets a credential provider for its own private registry is refused until the operator moves that setting to `$CARGO_HOME/config.toml`.

A side effect: an operator's own wrapper, such as `sccache`, is not used under the checker.

## Corten's own lints (second pass)

A passing check runs a second `cargo check` with `corten-driver` as the compiler and only `-F corten_*` flags ([`src/profile.rs`](src/profile.rs) `FORBIDDEN_CORTEN_LINTS`), into `target/corten-lints`, in the sandbox on Linux; `build` runs it before building. The driver is required (owner decision 10), and without it both subcommands fail. It is part of the trusted base, so the checker accepts two kinds (owner decision 2026-11-22):

- **A release binary**, found through `CORTEN_DRIVER` or beside `cargo-corten`, only when its SHA-256 is the one [`driver-pins.txt`](driver-pins.txt) pins for the host target (compiled into the checker; first pinned in v0.2.0; v0.2.1 pins the same binaries and attaches none, so download them from v0.2.0). Its library path points at the machine that built it, so the checker asks rustup for the pinned nightly's sysroot, with automatic installation off, and runs the driver with `LD_LIBRARY_PATH` (Linux) or `DYLD_LIBRARY_PATH` (macOS) set to exactly its `lib` directory. A missing nightly is reported with the command that installs it (`rustup toolchain install NIGHTLY --profile minimal`); the checker downloads nothing.
- **A driver you built** with `scripts/build-driver.sh`, which installs the nightly pinned in [`crates/corten-lints`](../corten-lints) and prints the binary's path ([`docs/gates/phase-3b.md`](../../docs/gates/phase-3b.md)), passed as `--unpinned-driver PATH`. A command-line flag, so a checked repository cannot set it, and warned on every run.

## What it does not cover yet

These are known gaps, not claims. Each needs a test before it can be called handled.

- **The toolchain is chosen by the checked repository.** Run as `cargo corten`, the rustup proxy has already picked the toolchain from the repository's `rust-toolchain.toml`, and rustup documents a `path` key there that names a custom toolchain. Neither the key nor its effect on the checker has been tested here.
- **Off Linux, build scripts and proc macros run unsandboxed during `check`**, with the operator's privileges; the checker warns. On Linux they run in the sandbox (`check_confines_dependency_build_scripts`).
- **Build scripts of workspace crates are linted too** (measured: `std::env::var` in a `build.rs` is rejected), so a build script that reads its environment or files does not pass. Corten's spec does not allow unrestricted build scripts; whether to exempt them is open.
- **`unsafe` produced by a macro from an allowlisted dependency is not reported.** Measured: rustc does not report `unsafe_code` inside expansions of external macros. The dependency policy refuses such a dependency (`dependency_exporting_an_unsafe_macro_is_refused`, `procedural_macro_dependency_is_refused`), so the bypass remains only for packages the operator allows.
- **A repository's `[env]` table can still set other variables for the compiler**, for example `LD_PRELOAD` or `DYLD_INSERT_LIBRARIES`, which run code inside rustc. Only `CLIPPY_CONF_DIR` and `RUSTC_BOOTSTRAP` are pinned in the compile passes. Like build scripts, this is code execution by the checked repository; on Linux the sandbox contains it, elsewhere nothing does. The two steps that run outside the sandbox do not get these entries (see "What it overrides").
- **Registry and git dependencies** are compiled by cargo with `--cap-lints allow` (cargo's documented behaviour for non-local packages; not measured here), so the profile does not reach their code. Layer 3 governs which ones may be used; it does not lint them.
