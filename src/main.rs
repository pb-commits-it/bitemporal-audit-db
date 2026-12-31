//! `bt-audit` CLI entrypoint: one positional command per process, fixed ASCII protocol.

#![forbid(unsafe_code)]

mod domain;
#[cfg(test)]
mod fuzz;
mod hash;
mod query;
mod snapshot;
mod store;

use std::env;
use std::io::{self, Write};
use std::process::ExitCode;

fn run() -> Result<String, domain::ErrCode> {
    let raw_args: Vec<_> = env::args_os().skip(1).collect();
    let cmd = domain::parse_args(&raw_args)?;
    store::execute(cmd)
}

fn main() -> ExitCode {
    match run() {
        Ok(out) => {
            let mut stdout = io::stdout().lock();
            if stdout.write_all(out.as_bytes()).is_err() || stdout.flush().is_err() {
                return ExitCode::from(4);
            }
            ExitCode::SUCCESS
        }
        Err(code) => {
            let mut stderr = io::stderr().lock();
            let _ = writeln!(stderr, "ERR {}", code.as_str());
            let _ = stderr.flush();
            ExitCode::from(code.exit_code() as u8)
        }
    }
}
