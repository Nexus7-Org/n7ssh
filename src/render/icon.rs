//! Procedural Nexus-7 CRT icon renderer, PNG/ICO encoders, and Linux desktop installer.

use anyhow::Result;
use flate2::{Compression, write::ZlibEncoder};
use std::{io::Write, path::PathBuf};

/// Vector SVG version of the N7-SSH CRT icon (used for scalable desktop icons).
pub const ICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <defs>
    <radialGradient id="crtGlow" cx="50%" cy="46%" r="55%">
      <stop offset="0%" stop-color="#2a160a"/>
      <stop offset="100%" stop-color="#0f0804"/>
    </radialGradient>
    <filter id="phosphor" x="-20%" y="-20%" width="140%" height="140%">
      <feGaussianBlur stdDeviation="4" result="blur"/>
      <feMerge>
        <feMergeNode in="blur"/>
        <feMergeNode in="SourceGraphic"/>
      </feMerge>
    </filter>
  </defs>
  <rect x="14" y="14" width="228" height="228" rx="34" fill="#1b1410" stroke="#4d382a" stroke-width="6"/>
  <rect x="38" y="40" width="180" height="156" rx="18" fill="url(#crtGlow)" stroke="#f5791f" stroke-width="5"/>
  <rect x="52" y="54" width="152" height="8" rx="3" fill="#f5791f" opacity="0.7"/>
  <g filter="url(#phosphor)" stroke="#ffbe78" stroke-width="15" stroke-linecap="round" stroke-linejoin="round" fill="none">
    <path d="M66 150 V82 L108 150 V82"/>
    <path d="M126 82 H170 L138 150"/>
  </g>
  <rect x="174" y="136" width="22" height="16" rx="3" fill="#ffb066" filter="url(#phosphor)"/>
  <circle cx="202" cy="216" r="7" fill="#2fe08a"/>
</svg>
"##;

fn sd_rounded_box(px: f32, py: f32, bx: f32, by: f32, r: f32) -> f32 {
    let qx = px.abs() - bx + r;
    let qy = py.abs() - by + r;
    qx.max(0.0).hypot(qy.max(0.0)) + qx.max(qy).min(0.0) - r
}

fn sd_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let pax = px - ax;
    let pay = py - ay;
    let bax = bx - ax;
    let bay = by - ay;
    let denom = (bax * bax + bay * bay).max(1e-8);
    let h = ((pax * bax + pay * bay) / denom).clamp(0.0, 1.0);
    (pax - bax * h).hypot(pay - bay * h)
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t.clamp(0.0, 1.0)
}

fn mix_rgb(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    [lerp(a[0], b[0], t), lerp(a[1], b[1], t), lerp(a[2], b[2], t)]
}

/// Renders an anti-aliased RGBA8888 icon of `size x size` pixels.
pub fn icon_rgba(size: u32) -> Vec<u8> {
    let mut out = vec![0u8; (size * size * 4) as usize];
    let inv = 1.0 / size as f32;
    let aa = (1.5 * inv).max(0.004);

    let bezel_dark = [27.0, 20.0, 16.0];
    let bezel_light = [46.0, 34.0, 27.0];
    let rim_hi = [86.0, 62.0, 46.0];
    let screen_edge = [14.0, 8.0, 5.0];
    let screen_core = [38.0, 20.0, 10.0];
    let border_orange = [245.0, 121.0, 31.0];
    let phosphor_core = [255.0, 198.0, 130.0];
    let phosphor_glow = [245.0, 121.0, 31.0];
    let led_green = [47.0, 224.0, 138.0];

    for y in 0..size {
        for x in 0..size {
            let u = (x as f32 + 0.5) * inv;
            let v = (y as f32 + 0.5) * inv;

            let d_bezel = sd_rounded_box(u - 0.5, v - 0.5, 0.445, 0.445, 0.13);
            let alpha = ((aa - d_bezel) / (2.0 * aa)).clamp(0.0, 1.0);
            if alpha <= 0.0 {
                continue;
            }

            let grad = (1.0 - (u + v) * 0.5).clamp(0.0, 1.0);
            let mut rgb = mix_rgb(bezel_dark, bezel_light, grad);

            // Subtle metallic bezel rim
            let rim_t = (1.0 - (d_bezel + 0.012).abs() / (0.012 + aa)).clamp(0.0, 1.0);
            rgb = mix_rgb(rgb, rim_hi, rim_t * 0.85);

            // Inner CRT glass area
            let d_screen = sd_rounded_box(u - 0.5, v - 0.465, 0.35, 0.305, 0.07);
            if d_screen < aa {
                let st = ((aa - d_screen) / (2.0 * aa)).clamp(0.0, 1.0);
                let dist_center = ((u - 0.5).hypot((v - 0.465) * 1.15) / 0.46).clamp(0.0, 1.0);
                let mut scr = mix_rgb(screen_core, screen_edge, dist_center);

                // Subtle CRT scanlines
                let scan = 0.90 + 0.10 * ((v * 28.0 * std::f32::consts::PI).cos());
                scr = [scr[0] * scan, scr[1] * scan, scr[2] * scan];

                // Top status strip inside CRT screen
                let d_bar = sd_rounded_box(u - 0.5, v - 0.228, 0.295, 0.016, 0.008);
                if d_bar < aa {
                    let bt = ((aa - d_bar) / (2.0 * aa)).clamp(0.0, 1.0);
                    scr = mix_rgb(scr, border_orange, bt * 0.72);
                }

                // "N" strokes
                let d_n1 = sd_segment(u, v, 0.265, 0.33, 0.265, 0.59);
                let d_n2 = sd_segment(u, v, 0.265, 0.33, 0.425, 0.59);
                let d_n3 = sd_segment(u, v, 0.425, 0.33, 0.425, 0.59);
                // "7" strokes
                let d_7a = sd_segment(u, v, 0.495, 0.33, 0.665, 0.33);
                let d_7b = sd_segment(u, v, 0.665, 0.33, 0.545, 0.59);
                // Terminal cursor block "_"
                let d_cur = sd_rounded_box(u - 0.725, v - 0.558, 0.042, 0.032, 0.01);

                let d_glyph = d_n1.min(d_n2).min(d_n3).min(d_7a).min(d_7b) - 0.029;
                let d_emblem = d_glyph.min(d_cur);

                if d_emblem < 0.09 {
                    let glow = (-d_emblem.max(0.0) * 32.0).exp() * 0.55;
                    scr = mix_rgb(scr, phosphor_glow, glow);
                }
                if d_emblem < aa {
                    let gt = ((aa - d_emblem) / (2.0 * aa)).clamp(0.0, 1.0);
                    scr = mix_rgb(scr, phosphor_core, gt);
                }

                // Glowing orange screen frame
                let border_t = (1.0 - (d_screen + 0.010).abs() / (0.010 + aa)).clamp(0.0, 1.0);
                scr = mix_rgb(scr, border_orange, border_t * 0.95);

                rgb = mix_rgb(rgb, scr, st);
            }

            // Bottom-right power LED on bezel
            let d_led = (u - 0.795).hypot(v - 0.845) - 0.026;
            if d_led < 0.05 {
                let lg = (-d_led.max(0.0) * 45.0).exp() * 0.45;
                rgb = mix_rgb(rgb, led_green, lg);
            }
            if d_led < aa {
                let lt = ((aa - d_led) / (2.0 * aa)).clamp(0.0, 1.0);
                rgb = mix_rgb(rgb, led_green, lt);
            }

            let idx = ((y * size + x) * 4) as usize;
            out[idx] = rgb[0].round().clamp(0.0, 255.0) as u8;
            out[idx + 1] = rgb[1].round().clamp(0.0, 255.0) as u8;
            out[idx + 2] = rgb[2].round().clamp(0.0, 255.0) as u8;
            out[idx + 3] = (alpha * 255.0).round().clamp(0.0, 255.0) as u8;
        }
    }
    out
}

#[cfg(feature = "window")]
pub fn window_icon() -> Option<winit::window::Icon> {
    let size = 64u32;
    winit::window::Icon::from_rgba(icon_rgba(size), size, size).ok()
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// Encodes an RGBA8888 pixel buffer into a standard PNG byte stream.
pub fn encode_png(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut png = Vec::with_capacity(rgba.len() / 2 + 128);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    png_chunk(&mut png, b"IHDR", &ihdr);

    let stride = (size * 4) as usize;
    let mut raw = Vec::with_capacity((stride + 1) * size as usize);
    for row in rgba.chunks_exact(stride) {
        raw.push(0); // filter type 0 (None)
        raw.extend_from_slice(row);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    let _ = encoder.write_all(&raw);
    let compressed = encoder.finish().unwrap_or_default();
    png_chunk(&mut png, b"IDAT", &compressed);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

/// Encodes PNG-compressed multi-resolution ICO data (usable for Windows `.exe` resources).
#[allow(dead_code)]
pub fn encode_ico(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<(u32, Vec<u8>)> = sizes
        .iter()
        .map(|&s| (s, encode_png(s, &icon_rgba(s))))
        .collect();
    let count = images.len() as u16;
    let mut out = Vec::new();
    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // type 1 = icon
    out.extend_from_slice(&count.to_le_bytes());

    let mut offset = 6 + (images.len() * 16) as u32;
    for (s, png) in &images {
        let dim = if *s >= 256 { 0u8 } else { *s as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0); // color count
        out.push(0); // reserved
        out.extend_from_slice(&1u16.to_le_bytes()); // planes
        out.extend_from_slice(&32u16.to_le_bytes()); // bpp
        out.extend_from_slice(&(png.len() as u32).to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        offset += png.len() as u32;
    }
    for (_, png) in &images {
        out.extend_from_slice(png);
    }
    out
}

/// Installs the N7-SSH icon and `.desktop` launcher entry into `~/.local/share`
/// so desktop app menus and Wayland/X11 docks display the application icon.
pub fn install_desktop_entry() -> Result<PathBuf> {
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::home_dir().join(".local").join("share"));

    let svg_dir = data.join("icons").join("hicolor").join("scalable").join("apps");
    let png_dir = data.join("icons").join("hicolor").join("256x256").join("apps");
    let apps_dir = data.join("applications");
    std::fs::create_dir_all(&svg_dir)?;
    std::fs::create_dir_all(&png_dir)?;
    std::fs::create_dir_all(&apps_dir)?;

    std::fs::write(svg_dir.join("n7ssh.svg"), ICON_SVG)?;
    let png = encode_png(256, &icon_rgba(256));
    std::fs::write(png_dir.join("n7ssh.png"), png)?;

    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok())
        .unwrap_or_else(|| "n7ssh".to_string());
    let desktop = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=n7ssh\n\
         Comment=Retro CRT SSH & SFTP Manager\n\
         Exec=\"{exe}\"\n\
         Icon=n7ssh\n\
         Terminal=false\n\
         Categories=System;Network;TerminalEmulator;\n\
         StartupWMClass=n7ssh\n"
    );
    let desktop_path = apps_dir.join("n7ssh.desktop");
    std::fs::write(&desktop_path, desktop)?;
    Ok(desktop_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_rgba_png_and_ico_assets() {
        let rgba64 = icon_rgba(64);
        assert_eq!(rgba64.len(), 64 * 64 * 4);
        // Corners should be transparent outside the rounded bezel, center opaque.
        assert_eq!(rgba64[3], 0);
        let center = ((32 * 64 + 32) * 4) as usize;
        assert_eq!(rgba64[center + 3], 255);

        let png = encode_png(64, &rgba64);
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(png.ends_with(b"IEND\xae\x42\x60\x82"));

        let ico = encode_ico(&[32, 64]);
        assert_eq!(&ico[0..4], &[0, 0, 1, 0]);
        assert_eq!(u16::from_le_bytes([ico[4], ico[5]]), 2);

        #[cfg(feature = "window")]
        assert!(window_icon().is_some());
    }

    #[test]
    #[ignore]
    fn write_icon_assets_to_repo() {
        let png = encode_png(256, &icon_rgba(256));
        std::fs::write("assets/n7ssh.png", png).unwrap();
        let ico = encode_ico(&[32, 64, 256]);
        std::fs::write("assets/n7ssh.ico", ico).unwrap();
        std::fs::write("assets/n7ssh.svg", ICON_SVG).unwrap();
    }
}
