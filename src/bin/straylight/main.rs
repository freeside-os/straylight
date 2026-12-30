#![forbid(unsafe_code)]

mod args;
mod commands;
mod progress;
mod render;

use clap::Parser;
use console::style;

fn main() {
    let cli = args::Cli::parse();
    if let Err(e) = commands::execute(cli) {
        eprintln!("{} {}", style("Error:").red().bold(), e);
        std::process::exit(1);
    }
}
