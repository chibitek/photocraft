#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]
//! `chieos-photo`: the chieOS Photo name for the headless CLI. Same program as `photocraft-cli`,
//! which stays as a compatibility alias for existing scripts.

fn main() {
    // `args_os`, not `args`: a non-Unicode argument must reach clap, not panic (issue #1108).
    let code = photocraft_cli::run(std::env::args_os().skip(1), &mut std::io::stdout(), &mut std::io::stderr());
    std::process::exit(code);
}
