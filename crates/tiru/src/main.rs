//! The command-line program. Everything but the command line is in the library.
// files, the environment and the clock belong here
#![allow(clippy::disallowed_methods)]

#[cfg(not(target_arch = "wasm32"))]
mod cli;

#[cfg(not(target_arch = "wasm32"))]
fn main() -> std::process::ExitCode {
    cli::main(std::env::args_os().skip(1))
}

// the browser build has no command line: it calls the functions in browser.rs
#[cfg(target_arch = "wasm32")]
use tiru as _;
#[cfg(target_arch = "wasm32")]
fn main() {}
