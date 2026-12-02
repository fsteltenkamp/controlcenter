use std::path::PathBuf;

use ratatui::style::Color;

#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub name: &'static str,
    pub accent: Color,
    pub dim: Color,
    pub border: Color,
    pub text: Color,
    pub danger: Color,
    pub warn: Color,
    pub ok: Color,
    pub selection_bg: Color,
}

pub const DARK: Theme = Theme {
    name: "dark",
    accent: Color::Rgb(61, 214, 198),
    dim: Color::Rgb(144, 166, 185),
    border: Color::Rgb(60, 80, 98),
    text: Color::Rgb(237, 246, 251),
    danger: Color::Rgb(251, 113, 133),
    warn: Color::Rgb(245, 182, 77),
    ok: Color::Rgb(110, 231, 183),
    selection_bg: Color::Rgb(18, 42, 54),
};

pub const DRACULA: Theme = Theme {
    name: "dracula",
    accent: Color::Rgb(139, 233, 253),
    dim: Color::Rgb(98, 114, 164),
    border: Color::Rgb(68, 71, 90),
    text: Color::Rgb(248, 248, 242),
    danger: Color::Rgb(255, 85, 85),
    warn: Color::Rgb(241, 250, 140),
    ok: Color::Rgb(80, 250, 123),
    selection_bg: Color::Rgb(68, 71, 90),
};

pub const NORD: Theme = Theme {
    name: "nord",
    accent: Color::Rgb(136, 192, 208),
    dim: Color::Rgb(76, 86, 106),
    border: Color::Rgb(59, 66, 82),
    text: Color::Rgb(236, 239, 244),
    danger: Color::Rgb(191, 97, 106),
    warn: Color::Rgb(235, 203, 139),
    ok: Color::Rgb(163, 190, 140),
    selection_bg: Color::Rgb(67, 76, 94),
};

pub const GRUVBOX: Theme = Theme {
    name: "gruvbox",
    accent: Color::Rgb(131, 165, 152),
    dim: Color::Rgb(146, 131, 116),
    border: Color::Rgb(80, 73, 69),
    text: Color::Rgb(235, 219, 178),
    danger: Color::Rgb(251, 73, 52),
    warn: Color::Rgb(250, 189, 47),
    ok: Color::Rgb(184, 187, 38),
    selection_bg: Color::Rgb(60, 56, 54),
};

pub const ALL: &[Theme] = &[DARK, DRACULA, NORD, GRUVBOX];

/// The theme that is not ours: it follows whatever Omarchy has set for the
/// desktop, and keeps following it while the program runs.
pub const OMARCHY: &str = "omarchy";

pub fn by_name(name: &str) -> Theme {
    let lower = name.trim().to_ascii_lowercase();
    if lower == OMARCHY {
        return omarchy();
    }
    for t in ALL {
        if t.name == lower {
            return *t;
        }
    }
    DARK
}

/// The built-in themes, then Omarchy's — but only on a machine that has one,
/// or `t` would land on a theme that is just `dark` under another name.
pub fn next(current: &str) -> Theme {
    let mut names: Vec<&str> = ALL.iter().map(|t| t.name).collect();
    if omarchy_available() {
        names.push(OMARCHY);
    }
    let idx = names.iter().position(|n| *n == current).unwrap_or(0);
    by_name(names[(idx + 1) % names.len()])
}

/// What a fresh config starts on: the desktop's own colours where there are
/// any, so the program looks like the terminal it opens in.
pub fn default_name() -> &'static str {
    if omarchy_available() {
        OMARCHY
    } else {
        DARK.name
    }
}

/// `omarchy-theme-set` builds the next theme beside this directory and renames
/// it into place, so this one path always holds the current palette and a
/// change of theme is a change of this file's contents. Omarchy writes it under
/// `$HOME/.local/state` whatever `XDG_STATE_HOME` says, so this does too.
fn omarchy_colors_path() -> Option<PathBuf> {
    Some(crate::platform::home()?.join(".local/state/omarchy/current/theme/colors.toml"))
}

fn omarchy_available() -> bool {
    omarchy_colors_path().is_some_and(|p| p.is_file())
}

fn read_omarchy() -> Option<String> {
    std::fs::read_to_string(omarchy_colors_path()?).ok()
}

/// The Omarchy theme as it is now. Without a readable palette it keeps its name
/// and borrows `dark`'s colours, so that it is still the theme being followed
/// and picks the palette up the moment one appears — a theme switch replaces
/// the directory, and a read can fall between the two.
fn omarchy() -> Theme {
    read_omarchy()
        .and_then(|raw| from_omarchy(&raw))
        .unwrap_or(Theme { name: OMARCHY, ..DARK })
}

/// Watches the Omarchy palette for the theme switches made while we run.
/// Comparing the file's contents rather than its mtime is what catches a
/// switch between two themes generated in the same second, and the file is a
/// few hundred bytes read once a tick.
#[derive(Default)]
pub struct OmarchyWatch {
    seen: Option<String>,
}

impl OmarchyWatch {
    /// The new theme when the palette changed since the last call, else None.
    pub fn poll(&mut self) -> Option<Theme> {
        let raw = read_omarchy()?;
        if self.seen.as_deref() == Some(raw.as_str()) {
            return None;
        }
        let theme = from_omarchy(&raw);
        self.seen = Some(raw);
        theme
    }
}

/// Reads an Omarchy `colors.toml` into a theme. The fallbacks are the ones
/// `omarchy-theme-color` applies, so a theme written before the semantic names
/// existed (only `color0`..`color15`, or `bg`/`fg`) comes out the way the rest
/// of the desktop draws it.
fn from_omarchy(raw: &str) -> Option<Theme> {
    let table: toml::Table = raw.parse().ok()?;
    let get = |key: &str| table.get(key).and_then(|v| v.as_str()).and_then(parse_hex);
    let first = |keys: &[&str]| keys.iter().find_map(|k| get(k));

    let background = first(&["background", "bg", "color0"])?;
    let foreground = first(&["foreground", "fg", "color7"])?;
    let lighter_background = first(&["lighter_background", "lighter_bg", "color0"]).unwrap_or(background);
    let dark_foreground = first(&["dark_foreground", "dark_fg", "color8"]).unwrap_or(foreground);
    let muted = first(&["muted", "color8"]).unwrap_or(dark_foreground);
    let selection = first(&["selection", "selection_background", "color8", "color0"]).unwrap_or(background);
    let yellow = first(&["yellow", "color3"]);
    let accent = first(&["accent", "blue", "color4"]).unwrap_or(foreground);

    let rgb = |(r, g, b): (u8, u8, u8)| Color::Rgb(r, g, b);
    Some(Theme {
        name: OMARCHY,
        accent: rgb(accent),
        dim: rgb(muted),
        // `lighter_background` is the shade every Omarchy template uses for an
        // inactive frame; it is the one colour here that is about the
        // background rather than drawn on it.
        border: rgb(lighter_background),
        text: rgb(foreground),
        danger: rgb(first(&["red", "color1"]).unwrap_or(foreground)),
        warn: rgb(yellow.or(first(&["orange"])).unwrap_or(foreground)),
        ok: rgb(first(&["green", "color2"]).unwrap_or(foreground)),
        selection_bg: rgb(selection),
    })
}

fn parse_hex(s: &str) -> Option<(u8, u8, u8)> {
    let hex = s.trim().strip_prefix('#')?;
    if hex.len() != 6 || !hex.is_ascii() {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&hex[i..i + 2], 16).ok();
    Some((byte(0)?, byte(2)?, byte(4)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_semantic_palette() {
        let t = from_omarchy(
            r##"
mode = "dark"
accent = "#81a1c1"
selection = "#434c5e"
muted = "#4c566a"
background = "#2e3440"
lighter_background = "#3b4252"
foreground = "#d8dee9"
red = "#bf616a"
yellow = "#ebcb8b"
green = "#a3be8c"
"##,
        )
        .unwrap();
        assert_eq!(t.name, OMARCHY);
        assert_eq!(t.accent, Color::Rgb(0x81, 0xa1, 0xc1));
        assert_eq!(t.dim, Color::Rgb(0x4c, 0x56, 0x6a));
        assert_eq!(t.border, Color::Rgb(0x3b, 0x42, 0x52));
        assert_eq!(t.text, Color::Rgb(0xd8, 0xde, 0xe9));
        assert_eq!(t.danger, Color::Rgb(0xbf, 0x61, 0x6a));
        assert_eq!(t.warn, Color::Rgb(0xeb, 0xcb, 0x8b));
        assert_eq!(t.ok, Color::Rgb(0xa3, 0xbe, 0x8c));
        assert_eq!(t.selection_bg, Color::Rgb(0x43, 0x4c, 0x5e));
    }

    #[test]
    fn falls_back_to_ansi_names() {
        let t = from_omarchy(
            r##"
color0 = "#000000"
color1 = "#ff0000"
color2 = "#00ff00"
color3 = "#ffff00"
color4 = "#0000ff"
color7 = "#cccccc"
color8 = "#555555"
"##,
        )
        .unwrap();
        assert_eq!(t.accent, Color::Rgb(0, 0, 0xff));
        assert_eq!(t.dim, Color::Rgb(0x55, 0x55, 0x55));
        assert_eq!(t.border, Color::Rgb(0, 0, 0));
        assert_eq!(t.text, Color::Rgb(0xcc, 0xcc, 0xcc));
        assert_eq!(t.danger, Color::Rgb(0xff, 0, 0));
        assert_eq!(t.selection_bg, Color::Rgb(0x55, 0x55, 0x55));
    }

    #[test]
    fn short_names_and_missing_colours() {
        let t = from_omarchy("bg = \"#101010\"\nfg = \"#eeeeee\"\n").unwrap();
        assert_eq!(t.text, Color::Rgb(0xee, 0xee, 0xee));
        assert_eq!(t.accent, t.text);
        assert_eq!(t.danger, t.text);
        assert_eq!(t.selection_bg, Color::Rgb(0x10, 0x10, 0x10));
    }

    #[test]
    fn refuses_what_is_not_a_palette() {
        assert!(from_omarchy("").is_none());
        assert!(from_omarchy("background = \"rgb(1,2,3)\"\nforeground = \"#ffffff\"").is_none());
        assert!(from_omarchy("not toml at all [").is_none());
        assert_eq!(parse_hex("#ABCDEF"), Some((0xab, 0xcd, 0xef)));
        assert_eq!(parse_hex("#abc"), None);
        assert_eq!(parse_hex("#ééé"), None);
    }

    #[test]
    fn the_name_survives_without_a_palette() {
        assert_eq!(by_name("Omarchy").name, OMARCHY);
        assert_eq!(by_name("nord").name, "nord");
        assert_eq!(by_name("nonsense").name, "dark");
    }
}
