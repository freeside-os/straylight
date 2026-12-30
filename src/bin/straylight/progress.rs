use crate::theme;
use console::Term;
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Duration;
use straylight::adapters::varlink::ProgressEvent;

const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

fn spinner_style(with_counts: bool) -> ProgressStyle {
    let tpl = if with_counts {
        "{spinner:.cyan} [{pos}/{len}] {msg}"
    } else {
        "{spinner:.cyan} {msg}"
    };
    ProgressStyle::with_template(tpl)
        .unwrap_or_else(|_| ProgressStyle::default_spinner())
        .tick_strings(SPINNER_FRAMES)
}

fn make_spinner(initial_msg: &str) -> ProgressBar {
    let bar = ProgressBar::new_spinner();
    bar.set_style(spinner_style(false));
    bar.set_message(initial_msg.to_string());
    bar.enable_steady_tick(Duration::from_millis(80));
    bar
}

/// Stream `ProgressEvent`s on an animated stderr spinner.
///
/// Pass `start_immediately = false` for Polkit-authenticated RPCs so the spinner
/// only starts after authorization completes and the first event arrives (avoiding
/// terminal clobbering of `pkttyagent` password prompts).
pub fn run_with_progress<T, F>(
    initial_msg: &str,
    start_immediately: bool,
    op: F,
) -> Result<T, String>
where
    F: FnOnce(&mut dyn FnMut(ProgressEvent)) -> Result<T, String>,
{
    let is_tty = Term::stderr().is_term();
    let mut pb = if is_tty && start_immediately {
        Some(make_spinner(initial_msg))
    } else {
        None
    };
    let mut showing_counts = false;

    let mut on_progress = |ev: ProgressEvent| {
        if is_tty {
            let bar = pb.get_or_insert_with(|| make_spinner(initial_msg));
            let has_counts = ev.current.is_some() && ev.total.is_some();
            if has_counts != showing_counts {
                bar.set_style(spinner_style(has_counts));
                showing_counts = has_counts;
            }
            if let (Some(c), Some(t)) = (ev.current, ev.total) {
                bar.set_length(t);
                bar.set_position(c);
            } else {
                bar.set_length(0);
            }
            bar.set_message(format!(
                "{} {}",
                theme::violet_stderr(&ev.phase),
                ev.message
            ));
        } else if let (Some(c), Some(t)) = (ev.current, ev.total) {
            eprintln!("  [{}/{}] {}: {}", c, t, ev.phase, ev.message);
        } else {
            eprintln!("  {}: {}", ev.phase, ev.message);
        }
    };

    let res = op(&mut on_progress);

    if let Some(bar) = pb {
        bar.finish_and_clear();
    }

    res
}

pub fn run_with_spinner<T, F>(initial_msg: &str, op: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String>,
{
    let is_tty = Term::stderr().is_term();
    let bar = if is_tty {
        Some(make_spinner(initial_msg))
    } else {
        None
    };

    let res = op();

    if let Some(bar) = bar {
        bar.finish_and_clear();
    }

    res
}
