use ratatui::style::{Color, Modifier, Style};
use serde::Deserialize;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u32);

impl Rgb {
    pub fn parts(self) -> [u32; 3] {
        [self.0 >> 16 & 255, self.0 >> 8 & 255, self.0 & 255]
    }

    pub fn mix(self, other: Rgb, t: f32) -> Rgb {
        let (a, b) = (self.parts(), other.parts());
        let m = |i: usize| (a[i] as f32 + (b[i] as f32 - a[i] as f32) * t.clamp(0.0, 1.0)).round() as u32;
        Rgb(m(0) << 16 | m(1) << 8 | m(2))
    }

    pub fn parse(s: &str) -> Option<Rgb> {
        let s = s.trim_start_matches('#');
        (s.len() == 6).then(|| u32::from_str_radix(s, 16).ok().map(Rgb)).flatten()
    }
}

impl From<Rgb> for Color {
    fn from(c: Rgb) -> Color {
        Color::Rgb((c.0 >> 16 & 255) as u8, (c.0 >> 8 & 255) as u8, (c.0 & 255) as u8)
    }
}

impl<'de> Deserialize<'de> for Rgb {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Rgb::parse(&s).ok_or_else(|| serde::de::Error::custom(format!("expected #rrggbb, got {s:?}")))
    }
}

fn contrast(a: Rgb, b: Rgb) -> f32 {
    let light = |c: Rgb| {
        let [r, g, b] = c.parts().map(|v| {
            let v = v as f32 / 255.0;
            if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
        });
        0.2126 * r + 0.7152 * g + 0.0722 * b
    };
    let (a, b) = (light(a), light(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

fn readable(color: Rgb, toward: Rgb, on: Rgb) -> Rgb {
    const ENOUGH: f32 = 4.5;
    let (white, black) = (Rgb(0xffffff), Rgb(0));
    let pole = if contrast(white, on) > contrast(black, on) { white } else { black };
    let steps = |from: Rgb, to: Rgb| (0..=20).map(move |i| from.mix(to, i as f32 / 20.0));
    steps(color, toward).chain(steps(toward, pole)).find(|c| contrast(*c, on) >= ENOUGH).unwrap_or(pole)
}

#[derive(Clone, Debug, Deserialize)]
pub struct Theme {
    pub name: String,
    pub background: Rgb,
    pub surface: Rgb,
    pub text: Rgb,
    pub accent: Rgb,
    pub second: Rgb,
    pub dim: Rgb,
    pub select: Rgb,
    pub select_text: Rgb,
    pub ansi: [Rgb; 16],
}

const BUILTIN: &[&str] = &[
    include_str!("../assets/themes/crt-orange.toml"),
    include_str!("../assets/themes/amber.toml"),
    include_str!("../assets/themes/aurora.toml"),
    include_str!("../assets/themes/dos-blue.toml"),
    include_str!("../assets/themes/mono.toml"),
    include_str!("../assets/themes/rose-pink.toml"),
    include_str!("../assets/themes/fuchsia.toml"),
    include_str!("../assets/themes/crimson-red.toml"),
    include_str!("../assets/themes/solar-yellow.toml"),
];

pub fn all(extra_dir: Option<&Path>) -> Vec<Theme> {
    let mut themes: Vec<Theme> =
        BUILTIN.iter().map(|s| toml::from_str(s).expect("built-in theme is valid")).collect();
    let mut dirs = vec![crate::config::config_dir().join("themes")];
    if let Some(d) = extra_dir {
        dirs.push(d.to_path_buf());
    }
    for path in dirs.iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten().map(|e| e.path()) {
        if path.extension().is_none_or(|e| e != "toml") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Ok(t) = toml::from_str::<Theme>(&text)
        {
            match themes.iter_mut().find(|o| o.name.eq_ignore_ascii_case(&t.name)) {
                Some(old) => *old = t,
                None => themes.push(t),
            }
        }
    }
    themes
}

impl Theme {
    pub fn all_names() -> Vec<String> {
        all(None).into_iter().map(|t| t.name).collect()
    }

    pub fn load(name: &str, extra_dir: Option<&Path>) -> Theme {
        let mut themes = all(extra_dir);
        let idx = themes.iter().position(|t| t.name.eq_ignore_ascii_case(name)).unwrap_or(0);
        let mut t = themes.swap_remove(idx);
        t.text = readable(t.text, t.text, t.surface);
        t.dim = readable(t.dim, t.text, t.surface);
        t.select_text = readable(t.select_text, t.select_text, t.select);
        t
    }

    pub fn base(&self) -> Style {
        Style::new().fg(self.text.into()).bg(self.surface.into())
    }

    pub fn border(&self, focused: bool) -> Style {
        let fg = if focused { self.accent } else { self.dim };
        Style::new().fg(fg.into()).bg(self.surface.into())
    }

    pub fn title(&self, focused: bool) -> Style {
        let fg = if focused { self.accent } else { self.second };
        Style::new().fg(fg.into()).bg(self.surface.into()).add_modifier(Modifier::BOLD)
    }

    pub fn dimmed(&self) -> Style {
        Style::new().fg(self.dim.into()).bg(self.surface.into())
    }

    pub fn accent(&self) -> Style {
        Style::new().fg(self.accent.into()).bg(self.surface.into()).add_modifier(Modifier::BOLD)
    }

    pub fn selected(&self) -> Style {
        Style::new().fg(self.select_text.into()).bg(self.select.into()).add_modifier(Modifier::BOLD)
    }

    pub fn soft_selected(&self) -> Style {
        Style::new().fg(self.text.into()).bg(self.surface.mix(self.accent, 0.28).into())
    }

    pub fn bar(&self) -> Style {
        Style::new().fg(self.text.into()).bg(self.background.mix(self.accent, 0.16).into())
    }

    pub fn badge_ok(&self) -> Style {
        Style::new().fg(self.ansi[10].into()).bg(self.background.mix(self.accent, 0.16).into()).add_modifier(Modifier::BOLD)
    }

    pub fn badge_warn(&self) -> Style {
        Style::new().fg(self.ansi[11].into()).bg(self.background.mix(self.accent, 0.16).into()).add_modifier(Modifier::BOLD)
    }

    pub fn badge_err(&self) -> Style {
        Style::new().fg(self.ansi[9].into()).bg(self.background.mix(self.accent, 0.16).into()).add_modifier(Modifier::BOLD)
    }

    pub fn error(&self) -> Style {
        Style::new().fg(self.ansi[9].into()).bg(self.surface.into()).add_modifier(Modifier::BOLD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_themes_load_with_readable_contrast() {
        let names = Theme::all_names();
        for expected in [
            "CRT-Orange",
            "Amber",
            "Aurora",
            "DOS-Blue",
            "Paper-White",
            "Rose-Pink",
            "Fuchsia",
            "Crimson-Red",
            "Solar-Yellow",
        ] {
            assert!(
                names.iter().any(|n| n == expected),
                "missing built-in theme {expected} in {names:?}"
            );
            let t = Theme::load(expected, None);
            assert!(contrast(t.text, t.surface) >= 4.5, "{expected} text contrast too low");
            assert!(contrast(t.dim, t.surface) >= 4.5, "{expected} dim contrast too low");
            assert!(contrast(t.select_text, t.select) >= 4.5, "{expected} select contrast too low");
        }
    }
}
