use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use mask_core::{Level, Masker, RequestMap, Tier};
use mask_proxy::MaskConfig;

use crate::{key, terms};

/// what the proxy needs to mask traffic
pub fn proxy_config() -> Result<MaskConfig, String> {
    let mut config = MaskConfig::new(masker(false)?);
    config.cache = Some(key::cache_dir()?.join("pins.redb"));
    Ok(config)
}

fn masker(no_env: bool) -> Result<Masker, String> {
    let terms = if no_env {
        Vec::new()
    } else {
        terms::from_env()
    };
    Masker::new(key::load()?, terms).map_err(|e| e.to_string())
}

fn read(path: &Path) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {}, {e}", path.display()))?;
    String::from_utf8(bytes).map_err(|_| format!("{} is not utf-8 text", path.display()))
}

/// `mask redact`, masked text on stdout
pub fn redact(file: Option<PathBuf>, no_env: bool) -> Result<ExitCode, String> {
    let text = match file {
        Some(path) => read(&path)?,
        None => {
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("cannot read stdin, {e}"))?;
            text
        }
    };
    let mut map = RequestMap::new();
    let masked = masker(no_env)?
        .mask(&text, Level::Std, &mut map)
        .map_err(|e| e.to_string())?;
    std::io::stdout()
        .write_all(masked.text.as_bytes())
        .map_err(|e| format!("cannot write stdout, {e}"))?;
    Ok(ExitCode::SUCCESS)
}

fn line_col(text: &str, at: usize) -> (usize, usize) {
    let head = &text[..at];
    let line = head.matches('\n').count() + 1;
    let col = head.rsplit('\n').next().unwrap_or("").chars().count() + 1;
    (line, col)
}

// one line, cut to fit a table cell
fn cell(s: &str, max: usize) -> String {
    let flat: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if flat.chars().count() <= max {
        return flat;
    }
    let head: String = flat.chars().take(max - 2).collect();
    format!("{head}..")
}

/// `mask check`, a table of findings per file. Exit 1 if anything turned up.
pub fn check(files: Vec<PathBuf>, no_env: bool) -> Result<ExitCode, String> {
    let masker = masker(no_env)?;
    let color = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let paint = |code: &str, s: &str| {
        if color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_owned()
        }
    };
    let mut out = std::io::stdout().lock();
    let mut total = 0;
    for path in &files {
        let text = read(path)?;
        let mut map = RequestMap::new();
        let masked = masker
            .mask(&text, Level::Std, &mut map)
            .map_err(|e| format!("{}, {e}", path.display()))?;
        total += masked.hits.len();
        let mut rows = vec![paint("1", &path.display().to_string())];
        for h in &masked.hits {
            let (line, col) = line_col(&text, h.span.start);
            let hue = match h.span.tier {
                Tier::Secret => "31",
                Tier::Dict => "36",
                Tier::Pii => "33",
                Tier::Model => "35",
            };
            let at = format!("{:>9}", format!("{line}:{col}"));
            let kind = format!("{:<8}", h.span.kind.name());
            rows.push(format!(
                "  {}  {}  {:<24}  {} {} {}",
                paint("2", &at),
                paint(hue, &kind),
                cell(h.span.rule, 24),
                cell(&text[h.span.start..h.span.end], 40),
                paint("2", "->"),
                cell(&h.fake, 40),
            ));
        }
        if masked.hits.is_empty() {
            rows.push(paint("2", "  clean"));
        }
        writeln!(out, "{}", rows.join("\n")).map_err(|e| e.to_string())?;
    }
    let n = files.len();
    let plural = if n == 1 { "" } else { "s" };
    writeln!(out, "{total} found in {n} file{plural}").map_err(|e| e.to_string())?;
    Ok(if total == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}
