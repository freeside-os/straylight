use console::Term;
use indicatif::{ProgressBar, ProgressStyle};
use std::time::Duration;
use straylight::adapters::varlink::ProgressEvent;

pub fn run_with_progress<T, F>(op: F) -> Result<T, String>
where
    F: FnOnce(&mut dyn FnMut(ProgressEvent)) -> Result<T, String>,
{
    let is_tty = Term::stderr().is_term();
    let mut pb: Option<ProgressBar> = None;

    let mut on_progress = |ev: ProgressEvent| {
        if is_tty {
            let bar = pb.get_or_insert_with(|| {
                let bar = ProgressBar::new_spinner();
                bar.set_style(
                    ProgressStyle::with_template("{spinner:.cyan} [{pos}/{len}] {msg}")
                        .unwrap_or_else(|_| ProgressStyle::default_spinner()),
                );
                bar.enable_steady_tick(Duration::from_millis(80));
                bar
            });
            if let (Some(c), Some(t)) = (ev.current, ev.total) {
                bar.set_length(t);
                bar.set_position(c);
            } else {
                bar.set_length(0);
            }
            bar.set_message(format!("{}: {}", ev.phase, ev.message));
        } else if let (Some(c), Some(t)) = (ev.current, ev.total) {
            println!("  [{}/{}] {}: {}", c, t, ev.phase, ev.message);
        } else {
            println!("  {}: {}", ev.phase, ev.message);
        }
    };

    let res = op(&mut on_progress);

    if let Some(bar) = pb {
        bar.finish_and_clear();
    }

    res
}
