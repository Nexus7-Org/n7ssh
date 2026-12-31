//! Ratatui backend that paints cells into a pixel frame and applies the Nexus-7 CRT effect.
use crate::{config::Config, render::font::Font, theme::Theme};
use ratatui::{
    backend::{Backend, ClearType, WindowSize},
    buffer::Cell,
    layout::{Position, Size},
    style::{Color, Modifier},
};
use std::convert::Infallible;

const BLOCK: usize = 4;
const REACH: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PxRect {
    pub x0: usize,
    pub y0: usize,
    pub x1: usize,
    pub y1: usize,
}

impl PxRect {
    fn union(self, o: PxRect) -> PxRect {
        PxRect {
            x0: self.x0.min(o.x0),
            y0: self.y0.min(o.y0),
            x1: self.x1.max(o.x1),
            y1: self.y1.max(o.y1),
        }
    }

    fn area(self) -> usize {
        (self.x1 - self.x0) * (self.y1 - self.y0)
    }
}

#[derive(Clone, Copy, Default)]
struct Fx {
    glow: bool,
    scanlines: bool,
    vignette: bool,
}

pub struct Raster {
    pub w: usize,
    pub h: usize,
    pub font: Font,
    font_size: u16,
    theme: Theme,
    fx: Fx,
    scene: Vec<u32>,
    pub out: Vec<u32>,
    low: Vec<[u16; 3]>,
    glow: Vec<[u16; 3]>,
    tmp: Vec<[u32; 3]>,
    vx: Vec<u32>,
    vy: Vec<u32>,
    inset: Vec<usize>,
    damage: Vec<PxRect>,
}

impl Raster {
    pub fn new(w: usize, h: usize, theme: &Theme, cfg: &Config) -> Raster {
        let mut r = Raster {
            w: 0,
            h: 0,
            font: Font::load(cfg.font_size, h),
            font_size: cfg.font_size,
            theme: theme.clone(),
            fx: Fx::default(),
            scene: vec![],
            out: vec![],
            low: vec![],
            glow: vec![],
            tmp: vec![],
            vx: vec![],
            vy: vec![],
            inset: vec![],
            damage: vec![],
        };
        r.configure(w, h, theme, cfg);
        r
    }

    pub fn configure(&mut self, w: usize, h: usize, theme: &Theme, cfg: &Config) {
        let w = w.max(320);
        let h = h.max(200);
        if (w, h) != (self.w, self.h) || cfg.font_size != self.font_size {
            self.font = Font::load(cfg.font_size, h);
            self.font_size = cfg.font_size;
            (self.w, self.h) = (w, h);
            self.scene = vec![0; w * h];
            self.out = vec![0; w * h];
            let n = w.div_ceil(BLOCK) * h.div_ceil(BLOCK);
            self.low = vec![[0; 3]; n];
            self.glow = vec![[0; 3]; n];
            self.tmp = vec![[0; 3]; n];
        }
        self.theme = theme.clone();
        self.fx = Fx {
            glow: cfg.crt_effect && cfg.glow,
            scanlines: cfg.crt_effect && cfg.scanlines,
            vignette: cfg.crt_effect && cfg.vignette,
        };
        let falloff = |i: usize, n: usize| {
            let d = (i as f32 / n as f32 - 0.5).abs() * 2.0;
            ((1.0 - 0.28 * d.powi(4)) * 256.0) as u32
        };
        self.vx = (0..w).map(|x| if self.fx.vignette { falloff(x, w) } else { 256 }).collect();
        self.vy = (0..h).map(|y| if self.fx.vignette { falloff(y, h) } else { 256 }).collect();
        let radius = if self.fx.vignette { self.font.h as f32 * 0.9 } else { 0.0 };
        self.inset = (0..h)
            .map(|y| {
                let dy = radius - (y.min(h - 1 - y) as f32 + 0.5);
                if dy > 0.0 {
                    (radius - (radius * radius - dy * dy).max(0.0).sqrt()) as usize
                } else {
                    0
                }
            })
            .collect();
        self.scene.fill(self.theme.background.0);
        self.damage_all();
    }

    pub fn damage_all(&mut self) {
        self.damage = vec![PxRect { x0: 0, y0: 0, x1: self.w, y1: self.h }];
    }

    pub fn cols(&self) -> u16 {
        (self.w / self.font.w) as u16
    }

    pub fn rows(&self) -> u16 {
        (self.h / self.font.h) as u16
    }

    pub fn origin(&self) -> (usize, usize) {
        ((self.w % self.font.w) / 2, (self.h % self.font.h) / 2)
    }

    pub fn cell_at(&self, px: usize, py: usize) -> (u16, u16) {
        let (ox, oy) = self.origin();
        let c = (px.saturating_sub(ox) / self.font.w) as u16;
        let r = (py.saturating_sub(oy) / self.font.h) as u16;
        (c.min(self.cols().saturating_sub(1)), r.min(self.rows().saturating_sub(1)))
    }

    #[inline]
    fn resolve(&self, c: Color, fallback: u32) -> u32 {
        match c {
            Color::Rgb(r, g, b) => (r as u32) << 16 | (g as u32) << 8 | b as u32,
            Color::Indexed(i) if (i as usize) < 16 => self.theme.ansi[i as usize].0,
            _ => fallback,
        }
    }

    fn paint(&mut self, col: u16, row: u16, cell: &Cell) {
        let (cw, ch) = (self.font.w, self.font.h);
        let (ox, oy) = self.origin();
        let (px, py) = (ox + col as usize * cw, oy + row as usize * ch);
        if px + cw > self.w || py + ch > self.h {
            return;
        }
        let mut fg = self.resolve(cell.fg, self.theme.text.0);
        let mut bg = match cell.bg {
            Color::Reset => self.theme.background.0,
            c => self.resolve(c, self.theme.surface.0),
        };
        if cell.modifier.contains(Modifier::REVERSED) {
            std::mem::swap(&mut fg, &mut bg);
        }
        for y in py..py + ch {
            self.scene[y * self.w + px..][..cw].fill(bg);
        }
        let c = cell.symbol().chars().next().unwrap_or(' ');
        if c != ' ' {
            let bold = cell.modifier.contains(Modifier::BOLD);
            let w = self.w;
            for (y, &bits) in self.font.glyph(c, bold).iter().take(ch).enumerate() {
                let mut bits = bits;
                let line = (py + y) * w + px;
                while bits != 0 {
                    let b = bits.trailing_zeros() as usize;
                    if b < cw {
                        self.scene[line + cw - 1 - b] = fg;
                    }
                    bits &= bits - 1;
                }
            }
        }
        let mut rule = |y: usize| {
            let t = (ch / 16).max(1);
            for yy in y..(y + t).min(ch) {
                self.scene[(py + yy) * self.w + px..][..cw].fill(fg);
            }
        };
        if cell.modifier.contains(Modifier::UNDERLINED) {
            rule(ch - ch / 8);
        }
        if cell.modifier.contains(Modifier::CROSSED_OUT) {
            rule(ch / 2);
        }
        self.add_damage(PxRect { x0: px, y0: py, x1: px + cw, y1: py + ch });
    }

    fn add_damage(&mut self, r: PxRect) {
        if let Some(last) = self.damage.last_mut() {
            let u = last.union(r);
            if u.area() <= last.area() + r.area() + 4 * self.font.w * self.font.h {
                *last = u;
                return;
            }
        }
        self.damage.push(r);
    }

    pub fn compose(&mut self) -> Vec<PxRect> {
        let mut rects = std::mem::take(&mut self.damage);
        if rects.len() > 24 {
            let all = rects.iter().copied().reduce(PxRect::union);
            rects = all.into_iter().collect();
        }
        let mut done: Vec<PxRect> = Vec::with_capacity(rects.len());
        for r in rects {
            done.push(if self.fx.glow { self.update_glow(r) } else { r });
        }
        done.retain(|r| r.x0 < r.x1 && r.y0 < r.y1);
        for r in &done {
            self.filter(*r);
        }
        done
    }

    fn update_glow(&mut self, r: PxRect) -> PxRect {
        let (w, h) = (self.w, self.h);
        let (bw, bh) = (w.div_ceil(BLOCK), h.div_ceil(BLOCK));
        let (bx0, by0, bx1, by1) = (r.x0 / BLOCK, r.y0 / BLOCK, r.x1.div_ceil(BLOCK), r.y1.div_ceil(BLOCK));
        for by in by0..by1 {
            for bx in bx0..bx1 {
                let (x1, y1) = (((bx + 1) * BLOCK).min(w), ((by + 1) * BLOCK).min(h));
                let mut sum = [0u32; 3];
                for y in by * BLOCK..y1 {
                    for &p in &self.scene[y * w + bx * BLOCK..y * w + x1] {
                        sum[0] += p >> 16 & 255;
                        sum[1] += p >> 8 & 255;
                        sum[2] += p & 255;
                    }
                }
                self.low[by * bw + bx] = sum.map(|v| v as u16);
            }
        }
        let gx0 = bx0.saturating_sub(REACH);
        let gy0 = by0.saturating_sub(REACH);
        let gx1 = (bx1 + REACH).min(bw);
        let gy1 = (by1 + REACH).min(bh);
        const K: [u32; 2 * REACH + 1] = [1, 2, 3, 4, 3, 2, 1];
        let ty0 = gy0.saturating_sub(REACH);
        let ty1 = (gy1 + REACH).min(bh);
        let gw = gx1 - gx0;
        let need = gw * (ty1 - ty0);
        if self.tmp.len() < need {
            self.tmp.resize(need, [0; 3]);
        }
        for y in ty0..ty1 {
            let line = &self.low[y * bw..(y + 1) * bw];
            let tmp_row = (y - ty0) * gw;
            for x in gx0..gx1 {
                let mut acc = [0u32; 3];
                for (i, &k) in K.iter().enumerate() {
                    let v = line[(x + i).saturating_sub(REACH).min(bw - 1)];
                    acc[0] += v[0] as u32 * k;
                    acc[1] += v[1] as u32 * k;
                    acc[2] += v[2] as u32 * k;
                }
                self.tmp[tmp_row + x - gx0] = acc;
            }
        }
        for y in gy0..gy1 {
            let dst_row = y * bw + gx0;
            for x in 0..gw {
                let mut acc = [0u32; 3];
                for (i, &k) in K.iter().enumerate() {
                    let yy = (y + i).saturating_sub(REACH).min(bh - 1);
                    let v = self.tmp[(yy - ty0) * gw + x];
                    acc[0] += v[0] * k;
                    acc[1] += v[1] * k;
                    acc[2] += v[2] * k;
                }
                self.glow[dst_row + x] = [(acc[0] >> 8) as u16, (acc[1] >> 8) as u16, (acc[2] >> 8) as u16];
            }
        }
        PxRect {
            x0: (gx0 * BLOCK).saturating_sub(BLOCK),
            y0: (gy0 * BLOCK).saturating_sub(BLOCK),
            x1: (gx1 * BLOCK + BLOCK).min(w),
            y1: (gy1 * BLOCK + BLOCK).min(h),
        }
    }

    fn filter(&mut self, r: PxRect) {
        let w = self.w;
        let mut out = std::mem::take(&mut self.out);
        let rows = &mut out[r.y0 * w..r.y1 * w];
        let threads = if r.area() > 200_000 {
            std::thread::available_parallelism().map_or(1, |n| n.get().min(4))
        } else {
            1
        };
        if threads == 1 {
            self.filter_rows(r, r.y0, rows);
        } else {
            let per = (r.y1 - r.y0).div_ceil(threads);
            std::thread::scope(|s| {
                for (i, chunk) in rows.chunks_mut(per * w).enumerate() {
                    let this = &*self;
                    s.spawn(move || this.filter_rows(r, r.y0 + i * per, chunk));
                }
            });
        }
        self.out = out;
    }

    fn filter_rows(&self, r: PxRect, y0: usize, rows: &mut [u32]) {
        let w = self.w;
        let (bw, bh) = (w.div_ceil(BLOCK), self.h.div_ceil(BLOCK));
        let mut soft = if self.fx.glow { vec![[0u32; 3]; bw + 1] } else { Vec::new() };
        let (b0, b1) = ((r.x0 / BLOCK).saturating_sub(1), (r.x1 / BLOCK + 1).min(bw));
        let line_h = (self.font.h / 16).max(1);

        // Fast path when CRT effects are off: direct memcpy of damaged spans
        if !self.fx.glow && !self.fx.scanlines && !self.fx.vignette {
            for (i, line) in rows.chunks_exact_mut(w).enumerate() {
                let y = y0 + i;
                let src = &self.scene[y * w..(y + 1) * w];
                line[r.x0..r.x1].copy_from_slice(&src[r.x0..r.x1]);
            }
            return;
        }

        for (i, line) in rows.chunks_exact_mut(w).enumerate() {
            let y = y0 + i;
            let src = &self.scene[y * w..(y + 1) * w];
            let mut gain = self.vy[y];
            if self.fx.scanlines && (y / line_h) % 3 == 2 {
                gain = (gain * 176) >> 8;
            }
            if self.fx.glow {
                // BLOCK == 4 -> 2 * BLOCK == 8, so signed div/rem by 8 reduces to arithmetic shift & mask
                let pos = (2 * y + 1) as isize - BLOCK as isize;
                let by = (pos >> 3).max(0) as usize;
                let fy = (pos & 7) as u32;
                let ify = 8 - fy;
                let top = by * bw;
                let bot = (by + 1).min(bh - 1) * bw;
                for x in b0..b1 {
                    let (a, b) = (self.glow[top + x], self.glow[bot + x]);
                    soft[x] = [
                        (a[0] as u32 * ify + b[0] as u32 * fy) >> 3,
                        (a[1] as u32 * ify + b[1] as u32 * fy) >> 3,
                        (a[2] as u32 * ify + b[2] as u32 * fy) >> 3,
                    ];
                }
                soft[b1] = soft[b1 - 1];
            }
            let inset = self.inset[y];
            let x_lo = r.x0.max(inset);
            let x_hi = r.x1.min(w.saturating_sub(inset));
            if r.x0 < x_lo {
                line[r.x0..x_lo.min(r.x1)].fill(0);
            }
            if x_hi < r.x1 {
                line[x_hi.max(r.x0)..r.x1].fill(0);
            }
            if self.fx.glow {
                for x in x_lo..x_hi {
                    let p = src[x];
                    let pos = (2 * x + 1) as isize - BLOCK as isize;
                    let bx = (pos >> 3).max(0) as usize;
                    let fx = (pos & 7) as u32;
                    let ifx = 8 - fx;
                    let (a, b) = (soft[bx], soft[bx + 1]);
                    let cr = (p >> 16 & 255) + (((a[0] * ifx + b[0] * fx) * 58) >> 14);
                    let cg = (p >> 8 & 255) + (((a[1] * ifx + b[1] * fx) * 58) >> 14);
                    let cb = (p & 255) + (((a[2] * ifx + b[2] * fx) * 58) >> 14);
                    let k = gain * self.vx[x];
                    let r8 = ((cr * k) >> 16).min(255);
                    let g8 = ((cg * k) >> 16).min(255);
                    let b8 = ((cb * k) >> 16).min(255);
                    line[x] = (r8 << 16) | (g8 << 8) | b8;
                }
            } else {
                for x in x_lo..x_hi {
                    let p = src[x];
                    let k = gain * self.vx[x];
                    let r8 = (((p >> 16 & 255) * k) >> 16).min(255);
                    let g8 = (((p >> 8 & 255) * k) >> 16).min(255);
                    let b8 = (((p & 255) * k) >> 16).min(255);
                    line[x] = (r8 << 16) | (g8 << 8) | b8;
                }
            }
        }
    }
}

impl Backend for Raster {
    type Error = Infallible;

    fn draw<'a, I>(&mut self, content: I) -> Result<(), Self::Error>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        for (x, y, cell) in content {
            self.paint(x, y, cell);
        }
        Ok(())
    }

    fn hide_cursor(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn show_cursor(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn get_cursor_position(&mut self) -> Result<Position, Self::Error> {
        Ok(Position::new(0, 0))
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, _: P) -> Result<(), Self::Error> {
        Ok(())
    }

    fn clear(&mut self) -> Result<(), Self::Error> {
        self.scene.fill(self.theme.background.0);
        self.damage_all();
        Ok(())
    }

    fn clear_region(&mut self, _: ClearType) -> Result<(), Self::Error> {
        self.clear()
    }

    fn size(&self) -> Result<Size, Self::Error> {
        Ok(Size::new(self.cols(), self.rows()))
    }

    fn window_size(&mut self) -> Result<WindowSize, Self::Error> {
        Ok(WindowSize {
            columns_rows: Size::new(self.cols(), self.rows()),
            pixels: Size::new(self.w as u16, self.h as u16),
        })
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, theme::Theme};
    use std::time::Instant;

    #[test]
    fn raster_compose_full_and_single_cell_are_fast_and_bounds_safe() {
        let theme = Theme::load("CRT-Orange", None);
        let mut cfg = Config::default();
        cfg.crt_effect = true;
        let mut r = Raster::new(1440, 860, &theme, &cfg);

        // Full-frame CRT compose (exercises x=0..w, y=0..h, vignette, scanlines, glow)
        let t0 = Instant::now();
        let full = r.compose();
        let full_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(!full.is_empty());

        // Single-keystroke cell damage compose (typical interactive SSH typing)
        let mut cell = Cell::default();
        cell.set_char('A');
        let t1 = Instant::now();
        for i in 0..50u16 {
            r.paint(10 + (i % 40), 10, &cell);
            let rects = r.compose();
            assert!(!rects.is_empty());
        }
        let per_key_ms = (t1.elapsed().as_secs_f64() * 1000.0) / 50.0;
        eprintln!("[perf] 1440x860 CRT full_compose={full_ms:.2}ms single_key_compose={per_key_ms:.3}ms");
        assert!(per_key_ms < 5.0, "single keystroke compose too slow: {per_key_ms:.2}ms");

        // Also test --no-crt fast memcpy path
        cfg.crt_effect = false;
        r.configure(1440, 860, &theme, &cfg);
        let no_crt = r.compose();
        assert!(!no_crt.is_empty());
    }
}
