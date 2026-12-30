use console::{colors_enabled, colors_enabled_stderr, style};

#[derive(Clone, Copy)]
struct PaletteColor {
    rgb: (u8, u8, u8),
    ansi256: u8,
}

const CYAN: PaletteColor = PaletteColor {
    rgb: (0x47, 0xe5, 0xff),
    ansi256: 81,
};
const VIOLET: PaletteColor = PaletteColor {
    rgb: (0x9b, 0x72, 0xff),
    ansi256: 141,
};
const GREEN: PaletteColor = PaletteColor {
    rgb: (0x4a, 0xde, 0x80),
    ansi256: 78,
};
const YELLOW: PaletteColor = PaletteColor {
    rgb: (0xfb, 0xbf, 0x24),
    ansi256: 221,
};
const RED: PaletteColor = PaletteColor {
    rgb: (0xf8, 0x71, 0x71),
    ansi256: 203,
};
const MUTED: PaletteColor = PaletteColor {
    rgb: (0x98, 0xa6, 0xbd),
    ansi256: 246,
};
const STRONG: PaletteColor = PaletteColor {
    rgb: (0xf5, 0xf8, 0xff),
    ansi256: 255,
};

fn supports_truecolor() -> bool {
    std::env::var("COLORTERM")
        .map(|v| {
            let lower = v.to_ascii_lowercase();
            lower.contains("truecolor") || lower.contains("24bit")
        })
        .unwrap_or(false)
}

fn paint_with(
    text: &str,
    color: PaletteColor,
    bold: bool,
    enabled: bool,
    truecolor: bool,
) -> String {
    if !enabled {
        return text.to_string();
    }
    if truecolor {
        let (r, g, b) = color.rgb;
        if bold {
            format!("\x1b[1;38;2;{};{};{}m{}\x1b[0m", r, g, b, text)
        } else {
            format!("\x1b[38;2;{};{};{}m{}\x1b[0m", r, g, b, text)
        }
    } else {
        let styled = style(text).force_styling(true).color256(color.ansi256);
        if bold {
            styled.bold().to_string()
        } else {
            styled.to_string()
        }
    }
}

fn paint(text: &str, color: PaletteColor, bold: bool) -> String {
    paint_with(text, color, bold, colors_enabled(), supports_truecolor())
}

fn paint_stderr(text: &str, color: PaletteColor, bold: bool) -> String {
    paint_with(
        text,
        color,
        bold,
        colors_enabled_stderr(),
        supports_truecolor(),
    )
}

pub fn cyan(s: &str) -> String {
    paint(s, CYAN, false)
}

pub fn cyan_bold(s: &str) -> String {
    paint(s, CYAN, true)
}

pub fn violet_bold(s: &str) -> String {
    paint(s, VIOLET, true)
}

pub fn violet_stderr(s: &str) -> String {
    paint_stderr(s, VIOLET, false)
}

pub fn green(s: &str) -> String {
    paint(s, GREEN, false)
}

pub fn green_bold(s: &str) -> String {
    paint(s, GREEN, true)
}

pub fn yellow(s: &str) -> String {
    paint(s, YELLOW, false)
}

pub fn yellow_bold(s: &str) -> String {
    paint(s, YELLOW, true)
}

pub fn red(s: &str) -> String {
    paint(s, RED, false)
}

pub fn red_bold(s: &str) -> String {
    paint(s, RED, true)
}

pub fn red_bold_stderr(s: &str) -> String {
    paint_stderr(s, RED, true)
}

pub fn muted(s: &str) -> String {
    paint(s, MUTED, false)
}

pub fn strong(s: &str) -> String {
    paint(s, STRONG, true)
}

pub fn section_header(title: &str) -> String {
    format!("{} {}", violet_bold("//"), strong(title))
}

pub fn brand_header(icon: &str, title: &str, meta: Option<&str>) -> String {
    match meta {
        Some(m) if !m.is_empty() => format!("{} {}  {}", icon, strong(title), muted(m)),
        _ => format!("{} {}", icon, strong(title)),
    }
}

pub fn kv_row(label: &str, width: usize, value: &str) -> String {
    format!(
        "  {} {}",
        strong(&format!("{:<width$}", label, width = width)),
        value
    )
}

pub fn gen_label_tag(label: Option<&str>) -> String {
    match label {
        Some(lbl) if !lbl.is_empty() => format!(" {}", violet_bold(&format!("[{}]", lbl))),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_paint_with_disabled_truecolor_and_ansi256() {
        assert_eq!(paint_with("ok", CYAN, true, false, true), "ok");
        assert_eq!(
            paint_with("ok", CYAN, false, true, true),
            "\x1b[38;2;71;229;255mok\x1b[0m"
        );
        assert_eq!(
            paint_with("ok", VIOLET, true, true, true),
            "\x1b[1;38;2;155;114;255mok\x1b[0m"
        );
        let fallback = paint_with("ok", GREEN, true, true, false);
        assert_eq!(console::strip_ansi_codes(&fallback), "ok");
        assert_ne!(fallback, "ok");
    }

    #[test]
    fn test_theme_layout_helpers() {
        assert_eq!(
            console::strip_ansi_codes(&section_header("Generation")),
            "// Generation"
        );
        assert_eq!(
            console::strip_ansi_codes(&brand_header("→", "Sync Plan", Some("(dry run)"))),
            "→ Sync Plan  (dry run)"
        );
        assert_eq!(
            console::strip_ansi_codes(&kv_row("Target", 11, "main")),
            "  Target      main"
        );
        assert_eq!(
            console::strip_ansi_codes(&gen_label_tag(Some("stable"))),
            " [stable]"
        );
        assert_eq!(gen_label_tag(None), "");
        assert_eq!(gen_label_tag(Some("")), "");
    }
}
