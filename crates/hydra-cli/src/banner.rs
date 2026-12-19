//! Terminal-only startup banner for `hydra init` and `hydra serve`.
//!
//! Owner-approved branding: the wide-spaced solid-block MR HYDRA logo
//! in Rust Orange, followed by version, tagline, one status tick per
//! startup step that has *actually* passed, and a `--help` footer —
//! all on **stderr**, so stdout (`hydra check` JSON) is never
//! polluted. The sequence is padded to a smooth 1.80 s total, but the
//! padding only ever delays a tick that is already earned; a tick is
//! never shown before its step passes, and slower startup is never
//! artificially extended.
//!
//! When stderr is not a real terminal, `NO_COLOR` is set, or
//! `TERM=dumb`, the banner is completely silent with zero delay
//! (scripts, pipes, and tests stay instant). No new dependencies:
//! TTY detection is `std::io::IsTerminal`, timing is `std::time`,
//! styling is a raw ANSI 256-colour escape.

use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

/// Total intended boot-sequence duration in a real terminal.
pub const TOTAL_DURATION: Duration = Duration::from_millis(1800);
/// Reveal interval per tick: 3 ticks x 600 ms = [`TOTAL_DURATION`].
pub const STEP_DURATION: Duration = Duration::from_millis(600);
/// Number of status ticks in the sequence.
pub const STEP_COUNT: usize = 3;

/// Rust Orange (ANSI 256-colour palette index 208) for the logo.
pub const RUST_ORANGE: &str = "\x1b[38;5;208m";
const RESET: &str = "\x1b[0m";

/// The 5-line solid-block MR HYDRA logo (3 spaces between letters,
/// 6 spaces between MR and HYDRA). Trailing spaces are part of the
/// approved artwork — do not trim.
pub const LOGO_LINES: [&str; 5] = [
    "  ███    ███   ██████       ██   ██   ██   ██   ██████    ██████     █████  ",
    "  ████  ████   ██   ██      ██   ██    ██ ██    ██   ██   ██   ██   ██   ██ ",
    "  ██ ████ ██   ██████       ███████     ███     ██   ██   ██████    ███████ ",
    "  ██  ██  ██   ██  ██       ██   ██     ███     ██   ██   ██  ██    ██   ██ ",
    "  ██      ██   ██   ██      ██   ██     ███     ██████    ██   ██   ██   ██ ",
];

/// Tagline under the version line.
pub const TAGLINE: &str = "Policy firewall • Signed audit • Fail-closed";

/// Status ticks, in the order their startup steps pass.
pub const TICK_LINES: [&str; STEP_COUNT] = [
    "✓ Policies loaded",
    "✓ Signed log ready",
    "✓ Agent Constitution Active",
];

/// Footer pointing at per-command help.
pub const FOOTER: &str = "Run `hydra --help` to inspect flags for a specific command";

/// `Mr-Hydra <version>` line (version from the workspace package).
pub fn version_line() -> String {
    format!("Mr-Hydra {}", env!("CARGO_PKG_VERSION"))
}

/// The complete plain (unstyled) banner text: logo, version, tagline,
/// all three ticks, and footer, ending with a newline. The animated
/// terminal rendering writes these same lines (logo in Rust Orange,
/// revealed step by step); this is the canonical exact text.
pub fn full_text() -> String {
    let mut out = String::new();
    for line in LOGO_LINES {
        out.push_str(line);
        out.push('\n');
    }
    out.push('\n');
    out.push_str(&version_line());
    out.push('\n');
    out.push_str(TAGLINE);
    out.push_str("\n\n");
    for tick in TICK_LINES {
        out.push_str(tick);
        out.push('\n');
    }
    out.push('\n');
    out.push_str(FOOTER);
    out.push('\n');
    out
}

/// Whether colour output is suppressed by the environment:
/// `NO_COLOR` present (any value) or `TERM=dumb`.
fn colors_suppressed() -> bool {
    std::env::var_os("NO_COLOR").is_some()
        || std::env::var("TERM").is_ok_and(|t| t.eq_ignore_ascii_case("dumb"))
}

/// Whether the banner should animate: stderr is a real terminal and
/// colour is not suppressed. Everywhere else it stays silent.
pub fn detect_enabled() -> bool {
    std::io::stderr().is_terminal() && !colors_suppressed()
}

/// Startup banner writing to `W` (stderr in production). Construction
/// prints the header (logo + version + tagline) when enabled. Each
/// `show_*` call reveals the next tick only after its step passed,
/// padded to the [`STEP_DURATION`] schedule. [`finish`](Self::finish)
/// reveals any remaining ticks and prints the footer. When disabled,
/// every method is a no-op: nothing written, no time passes. Write
/// failures are ignored — a broken terminal never fails the command.
pub struct StartupBanner<W: Write> {
    writer: W,
    enabled: bool,
    started: Option<Instant>,
    shown: usize,
}

impl<W: Write> StartupBanner<W> {
    /// Begin a banner on `writer`, animated only when
    /// [`detect_enabled`] passes for stderr.
    pub fn begin(writer: W) -> Self {
        Self::with_enabled(writer, detect_enabled())
    }

    /// Begin with an explicit enabled flag (tests drive the animated
    /// path against an in-memory writer this way).
    pub fn with_enabled(writer: W, enabled: bool) -> Self {
        let mut banner = Self {
            writer,
            enabled,
            started: None,
            shown: 0,
        };
        if banner.enabled {
            banner.started = Some(Instant::now());
            let _ = banner.write_header();
        }
        banner
    }

    /// Whether this banner will render (and pace) anything.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    fn write_header(&mut self) -> std::io::Result<()> {
        for line in LOGO_LINES {
            writeln!(self.writer, "{RUST_ORANGE}{line}{RESET}")?;
        }
        writeln!(self.writer)?;
        writeln!(self.writer, "{}", version_line())?;
        writeln!(self.writer, "{TAGLINE}")?;
        writeln!(self.writer)?;
        self.writer.flush()
    }

    /// Reveal the next tick, padding until its scheduled reveal time
    /// ([`STEP_DURATION`] per tick from banner start). No-op when
    /// disabled or when all ticks are already shown.
    fn show_next(&mut self) {
        if !self.enabled || self.shown >= STEP_COUNT {
            return;
        }
        if let Some(started) = self.started {
            let due = STEP_DURATION * u32::try_from(self.shown + 1).unwrap_or(u32::MAX);
            let wait = started
                .checked_add(due)
                .and_then(|d| d.checked_duration_since(Instant::now()));
            if let Some(wait) = wait {
                std::thread::sleep(wait);
            }
        }
        let _ = writeln!(self.writer, "{}", TICK_LINES[self.shown]);
        let _ = self.writer.flush();
        self.shown += 1;
    }

    /// Tick 1: the policy stack loaded and validated.
    pub fn show_policies_loaded(&mut self) {
        self.show_next();
    }

    /// Tick 2: the signed audit log/key material is ready.
    pub fn show_signed_log_ready(&mut self) {
        self.show_next();
    }

    /// Tick 3: the agent constitution (fail-closed policy) is active.
    pub fn show_agent_constitution_active(&mut self) {
        self.show_next();
    }

    /// Reveal any remaining ticks (still padded to schedule, so the
    /// total stays 1.80 s), then print the footer.
    pub fn finish(&mut self) {
        if !self.enabled {
            return;
        }
        while self.shown < STEP_COUNT {
            self.show_next();
        }
        let _ = writeln!(self.writer, "\n{FOOTER}");
        let _ = self.writer.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The owner-approved artwork, verbatim (trailing spaces included).
    const EXPECTED_LOGO: [&str; 5] = [
        "  ███    ███   ██████       ██   ██   ██   ██   ██████    ██████     █████  ",
        "  ████  ████   ██   ██      ██   ██    ██ ██    ██   ██   ██   ██   ██   ██ ",
        "  ██ ████ ██   ██████       ███████     ███     ██   ██   ██████    ███████ ",
        "  ██  ██  ██   ██  ██       ██   ██     ███     ██   ██   ██  ██    ██   ██ ",
        "  ██      ██   ██   ██      ██   ██     ███     ██████    ██   ██   ██   ██ ",
    ];

    #[test]
    fn logo_matches_owner_artwork_exactly() {
        assert_eq!(LOGO_LINES, EXPECTED_LOGO);
        for (i, line) in LOGO_LINES.iter().enumerate() {
            assert!(
                line.ends_with(' '),
                "logo line {i} must keep trailing space"
            );
            assert_eq!(
                line.chars().count(),
                EXPECTED_LOGO[i].chars().count(),
                "logo line {i} width drifted"
            );
        }
    }

    #[test]
    fn tick_and_footer_wording_is_exact() {
        assert_eq!(TICK_LINES[0], "✓ Policies loaded");
        assert_eq!(TICK_LINES[1], "✓ Signed log ready");
        assert_eq!(TICK_LINES[2], "✓ Agent Constitution Active");
        assert_eq!(
            FOOTER,
            "Run `hydra --help` to inspect flags for a specific command"
        );
        assert_eq!(TAGLINE, "Policy firewall • Signed audit • Fail-closed");
        assert_eq!(
            version_line(),
            format!("Mr-Hydra {}", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn full_text_assembles_exact_layout() {
        let expected = concat!(
            "  ███    ███   ██████       ██   ██   ██   ██   ██████    ██████     █████  \n",
            "  ████  ████   ██   ██      ██   ██    ██ ██    ██   ██   ██   ██   ██   ██ \n",
            "  ██ ████ ██   ██████       ███████     ███     ██   ██   ██████    ███████ \n",
            "  ██  ██  ██   ██  ██       ██   ██     ███     ██   ██   ██  ██    ██   ██ \n",
            "  ██      ██   ██   ██      ██   ██     ███     ██████    ██   ██   ██   ██ \n",
            "\n",
            "Mr-Hydra 1.0.2\n",
            "Policy firewall • Signed audit • Fail-closed\n",
            "\n",
            "✓ Policies loaded\n",
            "✓ Signed log ready\n",
            "✓ Agent Constitution Active\n",
            "\n",
            "Run `hydra --help` to inspect flags for a specific command\n",
        );
        assert_eq!(full_text(), expected);
        assert_eq!(LOGO_LINES.len(), 5);
        assert_eq!(STEP_DURATION * 3, TOTAL_DURATION);
        assert_eq!(TOTAL_DURATION, Duration::from_millis(1800));
    }

    #[test]
    fn disabled_banner_writes_nothing_and_never_waits() {
        let start = Instant::now();
        let mut out: Vec<u8> = Vec::new();
        {
            let mut banner = StartupBanner::with_enabled(&mut out, false);
            assert!(!banner.is_enabled());
            banner.show_policies_loaded();
            banner.show_signed_log_ready();
            banner.show_agent_constitution_active();
            banner.finish();
        }
        assert!(
            out.is_empty(),
            "disabled banner wrote: {:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "disabled banner waited {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn enabled_banner_renders_orange_logo_ticks_and_footer() {
        let mut out: Vec<u8> = Vec::new();
        {
            let start = Instant::now();
            let mut banner = StartupBanner::with_enabled(&mut out, true);
            assert!(banner.is_enabled());
            banner.show_policies_loaded();
            banner.show_signed_log_ready();
            banner.show_agent_constitution_active();
            let elapsed = start.elapsed();
            assert!(
                elapsed >= Duration::from_millis(1700),
                "ticks must pace to ~1.80s, got {elapsed:?}"
            );
            assert!(
                elapsed < Duration::from_secs(5),
                "banner overran its schedule: {elapsed:?}"
            );
            banner.finish();
        }
        let text = String::from_utf8(out).expect("banner output is UTF-8");
        // Exact plain text (ANSI colour stripped) equals full_text().
        let plain = text.replace(RUST_ORANGE, "").replace(RESET, "");
        assert_eq!(plain, full_text());
        assert!(
            text.contains(RUST_ORANGE),
            "logo must render in Rust Orange"
        );
        for tick in TICK_LINES {
            assert!(text.contains(tick), "missing tick: {tick}");
        }
        assert!(text.contains(FOOTER));
        // Order: logo first, footer last.
        let footer_at = text.rfind(FOOTER).expect("footer present");
        let last_tick_at = text.rfind(TICK_LINES[2]).expect("last tick present");
        assert!(last_tick_at < footer_at);
    }
}
