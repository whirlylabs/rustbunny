//! What the programs share on the command line.

use std::process::ExitCode;

/// The exit code for a program's result; a problem is reported as "program: problem".
pub fn finish(program: &str, result: Result<(), String>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("{program}: {problem}");
            ExitCode::FAILURE
        }
    }
}
