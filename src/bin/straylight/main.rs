#![forbid(unsafe_code)]

mod args;
mod commands;
mod progress;
mod render;
mod theme;

use clap::Parser;

fn main() {
    let cli = args::Cli::parse();
    if let Err(e) = commands::execute(cli) {
        eprintln!("{} {}", theme::red_bold_stderr("Error:"), e);
        std::process::exit(1);
    }
}
