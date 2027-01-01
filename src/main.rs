mod clipboard;
mod config;
mod gitapi;
mod input;
mod render;
mod ssh;
mod theme;
mod ui;
mod vault;

use anyhow::Result;
use config::Config;
use render::open_display;
use std::{path::PathBuf, time::Duration};
use theme::Theme;
use ui::App;

struct Cli {
    tui: bool,
    no_crt: bool,
    install_desktop: bool,
    repo: Option<PathBuf>,
    theme: Option<String>,
    screenshot: Option<PathBuf>,
}

fn parse_cli() -> Result<Option<Cli>> {
    let mut cli = Cli {
        tui: false,
        no_crt: false,
        install_desktop: false,
        repo: None,
        theme: None,
        screenshot: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                let theme_list = Theme::all_names().join(", ");
                println!(
                    "n7ssh {}\nRetro CRT SSH & SFTP manager inspired by Nexus-7, backed by Git + encrypted vault.\n\n\
                     USAGE:\n  n7ssh [OPTIONS]\n\n\
                     OPTIONS:\n  \
                       --tui                 Run inside the current terminal (no CRT window)\n  \
                       --no-crt              Disable CRT glow, scanlines, and vignette\n  \
                       --repo <PATH>         Override Git inventory/vault repository path\n  \
                       --theme <NAME>        Theme ({theme_list})\n  \
                       --screenshot <FILE>   Render one CRT frame to a PPM image and exit\n  \
                       --install-desktop     Install app icon and .desktop entry into ~/.local/share\n  \
                       -V, --version         Print version\n  \
                       -h, --help            Print help",
                    env!("CARGO_PKG_VERSION")
                );
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("n7ssh {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            "--tui" => cli.tui = true,
            "--no-crt" => cli.no_crt = true,
            "--install-desktop" => cli.install_desktop = true,
            "--repo" => {
                let v = args.next().ok_or_else(|| anyhow::anyhow!("--repo requires a path"))?;
                cli.repo = Some(PathBuf::from(v));
            }
            "--theme" => {
                let v = args.next().ok_or_else(|| anyhow::anyhow!("--theme requires a name"))?;
                cli.theme = Some(v);
            }
            "--screenshot" => {
                let v = args.next().ok_or_else(|| anyhow::anyhow!("--screenshot requires a path"))?;
                cli.screenshot = Some(PathBuf::from(v));
            }
            other => anyhow::bail!("unknown option: {other} (try --help)"),
        }
    }
    Ok(Some(cli))
}

fn render_headless_screenshot(path: &std::path::Path, cfg: &Config) -> Result<()> {
    let w = cfg.window_width.max(640) as usize;
    let h = cfg.window_height.max(400) as usize;
    let extra = cfg.repo_dir.join("themes");
    let theme = Theme::load(&cfg.theme, Some(&extra));
    let raster = render::raster::Raster::new(w, h, &theme, cfg);
    let mut term = ratatui::Terminal::new(raster)?;
    let waker = std::sync::Arc::new(|| {});
    let mut app = App::new(cfg.clone(), waker)?;
    term.draw(|f| app.draw(f, true))?;
    term.backend_mut().compose();
    let b = term.backend();
    let mut ppm = Vec::with_capacity(32 + b.w * b.h * 3);
    ppm.extend_from_slice(format!("P6\n{} {}\n255\n", b.w, b.h).as_bytes());
    for &p in &b.out {
        ppm.push((p >> 16 & 255) as u8);
        ppm.push((p >> 8 & 255) as u8);
        ppm.push((p & 255) as u8);
    }
    std::fs::write(path, ppm)?;
    Ok(())
}

/// libxkbcommon fails parsing X11's iso8859-1 Compose table when LANG/LC_CTYPE
/// lacks a UTF-8 suffix (e.g. LANG=en_IN). Normalizing LC_CTYPE to C.UTF-8 on the
/// main thread before winit opens X11/Wayland avoids noisy startup errors.
#[cfg(target_os = "linux")]
fn ensure_utf8_locale_for_xkb() {
    let lc_all = std::env::var("LC_ALL").unwrap_or_default();
    if !lc_all.is_empty() {
        return;
    }
    let effective = std::env::var("LC_CTYPE")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var("LANG").ok())
        .unwrap_or_default();
    if !effective.to_ascii_lowercase().contains("utf") {
        // SAFETY: called at startup on the single main thread before any worker threads spawn.
        unsafe {
            std::env::set_var("LC_CTYPE", "C.UTF-8");
        }
    }
}

fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    ensure_utf8_locale_for_xkb();

    let Some(cli) = parse_cli()? else {
        return Ok(());
    };
    if cli.install_desktop {
        let desktop = render::icon::install_desktop_entry()?;
        println!("Installed desktop icon and entry at {}", desktop.display());
        return Ok(());
    }
    let mut cfg = Config::load();
    if cli.no_crt {
        cfg.crt_effect = false;
    }
    if let Some(repo) = cli.repo {
        cfg.repo_dir = repo;
    }
    if let Some(theme_name) = cli.theme {
        cfg.theme = theme_name;
    }

    if let Some(shot_path) = cli.screenshot {
        return render_headless_screenshot(&shot_path, &cfg);
    }

    // Windows: this is a console-subsystem binary, so opening the CRT
    // window would leave its empty console window behind it. Detach from
    // the console for the GUI path only (--tui/--help/--screenshot above
    // keep it). Launched from a terminal, that terminal stays open and
    // nothing else changes.
    #[cfg(windows)]
    if !cli.tui {
        unsafe extern "system" {
            fn FreeConsole() -> i32;
        }
        unsafe {
            FreeConsole();
        }
    }

    let extra_themes = cfg.repo_dir.join("themes");
    let initial_theme = Theme::load(&cfg.theme, Some(&extra_themes));
    let mut display = open_display(cli.tui, &initial_theme, &cfg)?;
    let waker = display.waker();
    let is_crt = display.is_crt();
    let mut app = App::new(cfg, waker)?;

    // Initial paint
    display.draw(&mut |f| app.draw(f, is_crt))?;

    while !app.should_quit {
        let events = display.poll(Duration::from_millis(250))?;
        let mut need_draw = !events.is_empty();
        for ev in events {
            app.handle_event(ev);
        }
        if app.tick() {
            need_draw = true;
        }
        if app.dirty_config {
            app.dirty_config = false;
            display.configure(&app.theme, &app.cfg)?;
            need_draw = true;
        }
        if need_draw && !app.should_quit {
            display.draw(&mut |f| app.draw(f, is_crt))?;
        }
    }

    Ok(())
}
