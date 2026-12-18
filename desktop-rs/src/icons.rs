use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use gpui::{AssetSource, Image, ImageFormat, Result as GpuiResult, SharedString};

pub struct TachyonAssetSource;

impl AssetSource for TachyonAssetSource {
    fn load(&self, path: &str) -> GpuiResult<Option<Cow<'static, [u8]>>> {
        let svg: &'static str = match path {
            "icons/bolt.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 2 4 14h7l-1 8 10-12h-7l1-8z"/></svg>"#
            }
            "icons/power.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/></svg>"#
            }
            "icons/route.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="4" r="2"/><circle cx="18" cy="4" r="2"/><circle cx="12" cy="20" r="2"/><path d="M6 6v3a4 4 0 0 0 4 4h4a4 4 0 0 0 4-4V6"/><path d="M12 13v5"/></svg>"#
            }
            "icons/server.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><circle cx="7" cy="7" r="1"/><circle cx="7" cy="17" r="1"/></svg>"#
            }
            "icons/activity.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12h4l3-7 4 14 3-7h4"/></svg>"#
            }
            "icons/sliders.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="4" y1="6" x2="20" y2="6"/><line x1="4" y1="12" x2="20" y2="12"/><line x1="4" y1="18" x2="20" y2="18"/><circle cx="9" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="10" cy="18" r="2"/></svg>"#
            }
            "icons/globe.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a14 14 0 0 1 0 18"/><path d="M12 3a14 14 0 0 0 0 18"/></svg>"#
            }
            "icons/lock.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#
            }
            "icons/refresh.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36"/><polyline points="21 3 21 9 15 9"/></svg>"#
            }
            "icons/search.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>"#
            }
            "icons/plus.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>"#
            }
            "icons/trash.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6"/><path d="M14 11v6"/></svg>"#
            }
            "icons/copy.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>"#
            }
            "icons/folder.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 19a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h5l2 3h9a2 2 0 0 1 2 2z"/></svg>"#
            }
            "icons/check.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>"#
            }
            "icons/close.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>"#
            }
            "icons/min.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><line x1="5" y1="12" x2="19" y2="12"/></svg>"#
            }
            "icons/max.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><rect x="5" y="5" width="14" height="14" rx="1.5"/></svg>"#
            }
            "icons/sun.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>"#
            }
            "icons/moon.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3a7 7 0 0 0 9.79 9.79z"/></svg>"#
            }
            "icons/chevron_down.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>"#
            }
            "icons/chevron_right.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="9 18 15 12 9 6"/></svg>"#
            }
            "icons/shield.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>"#
            }
            "icons/qr.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M14 14h3v3h-3zM18 18h3v3h-3zM14 19h2v2M19 14h2v2"/></svg>"#
            }
            "icons/heart.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M19.5 12.57 12 20l-7.5-7.43A5 5 0 1 1 12 6a5 5 0 1 1 7.5 6.57Z"/></svg>"#
            }
            "icons/filter.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M4 6h16M7 12h10M10 18h4"/></svg>"#
            }
            "icons/edit.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z"/></svg>"#
            }
            "icons/ext.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M7 17 17 7"/><path d="M9 7h8v8"/></svg>"#
            }
            "icons/restore.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><rect x="4" y="8" width="11" height="11" rx="1.5"/><path d="M8 8V6.5A1.5 1.5 0 0 1 9.5 5h8A1.5 1.5 0 0 1 19 6.5v8A1.5 1.5 0 0 1 17.5 16H15"/></svg>"#
            }
            "icons/tray.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4v10"/><polyline points="8 10 12 14 16 10"/><path d="M4 16v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>"#
            }
            "icons/info.svg" => {
                r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>"#
            }
            _ => return gpui_kit::assets::Assets.load(path),
        };
        Ok(Some(Cow::Borrowed(svg.as_bytes())))
    }

    fn list(&self, path: &str) -> GpuiResult<Vec<SharedString>> {
        gpui_kit::assets::Assets.list(path)
    }
}

static FLAG_IMAGE_CACHE: OnceLock<Mutex<HashMap<String, Option<Arc<Image>>>>> = OnceLock::new();

pub fn flag_image(cc: &str) -> Option<Arc<Image>> {
    let clean = cc.trim().to_ascii_lowercase();
    if clean.is_empty() || clean == "auto" || clean == "xx" {
        return None;
    }
    let cache = FLAG_IMAGE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(found) = guard.get(&clean)
    {
        return found.clone();
    }
    let img = render_flag_png(&clean)
        .map(|png_bytes| Arc::new(Image::from_bytes(ImageFormat::Png, png_bytes)));
    if let Ok(mut guard) = cache.lock() {
        guard.insert(clean, img.clone());
    }
    img
}

pub fn render_flag_png(cc: &str) -> Option<Vec<u8>> {
    use image::{ImageEncoder, Rgba, RgbaImage, codecs::png::PngEncoder};

    const W: u32 = 24;
    const H: u32 = 18;

    const WHITE: [u8; 4] = [248, 248, 250, 255];
    const PURE_WHITE: [u8; 4] = [255, 255, 255, 255];
    const BLACK: [u8; 4] = [20, 20, 24, 255];
    const RED: [u8; 4] = [213, 43, 30, 255];
    const CRIMSON: [u8; 4] = [200, 16, 46, 255];
    const MAROON: [u8; 4] = [141, 27, 61, 255];
    const BLUE: [u8; 4] = [0, 57, 166, 255];
    const NAVY: [u8; 4] = [1, 33, 105, 255];
    const SKY: [u8; 4] = [0, 163, 224, 255];
    const AZURE: [u8; 4] = [0, 114, 206, 255];
    const GREEN: [u8; 4] = [0, 146, 70, 255];
    const DKGREEN: [u8; 4] = [0, 106, 68, 255];
    const LTGREEN: [u8; 4] = [74, 166, 87, 255];
    const YELLOW: [u8; 4] = [254, 204, 2, 255];
    const GOLD: [u8; 4] = [252, 209, 22, 255];
    const ORANGE: [u8; 4] = [255, 136, 62, 255];
    const BROWN: [u8; 4] = [139, 90, 43, 255];
    const TEAL: [u8; 4] = [0, 153, 181, 255];
    const GREY: [u8; 4] = [165, 170, 178, 255];
    const PURPLE: [u8; 4] = [128, 0, 128, 255];

    struct FlagCanvas(RgbaImage);

    impl FlagCanvas {
        fn new() -> Self {
            Self(RgbaImage::new(W, H))
        }
        fn px(&mut self, x: u32, y: u32, col: [u8; 4]) {
            if x < W && y < H {
                self.0.put_pixel(x, y, Rgba(col));
            }
        }
        fn rect(&mut self, x0: u32, y0: u32, x1: u32, y1: u32, col: [u8; 4]) {
            for y in y0.min(H)..y1.min(H) {
                for x in x0.min(W)..x1.min(W) {
                    self.0.put_pixel(x, y, Rgba(col));
                }
            }
        }
        fn fill(&mut self, col: [u8; 4]) {
            self.rect(0, 0, W, H, col);
        }
        fn h2(&mut self, top: [u8; 4], bot: [u8; 4]) {
            self.rect(0, 0, W, 9, top);
            self.rect(0, 9, W, H, bot);
        }
        fn h3(&mut self, c1: [u8; 4], c2: [u8; 4], c3: [u8; 4]) {
            self.rect(0, 0, W, 6, c1);
            self.rect(0, 6, W, 12, c2);
            self.rect(0, 12, W, H, c3);
        }
        fn h3_w(&mut self, c1: [u8; 4], c2: [u8; 4], c3: [u8; 4]) {
            self.rect(0, 0, W, 4, c1);
            self.rect(0, 4, W, 14, c2);
            self.rect(0, 14, W, H, c3);
        }
        fn h4(&mut self, c1: [u8; 4], c2: [u8; 4], c3: [u8; 4], c4: [u8; 4]) {
            self.rect(0, 0, W, 4, c1);
            self.rect(0, 4, W, 9, c2);
            self.rect(0, 9, W, 14, c3);
            self.rect(0, 14, W, H, c4);
        }
        fn h5(&mut self, c1: [u8; 4], c2: [u8; 4], c3: [u8; 4], c4: [u8; 4], c5: [u8; 4]) {
            self.rect(0, 0, W, 3, c1);
            self.rect(0, 3, W, 6, c2);
            self.rect(0, 6, W, 12, c3);
            self.rect(0, 12, W, 15, c4);
            self.rect(0, 15, W, H, c5);
        }
        fn v2(&mut self, left: [u8; 4], right: [u8; 4]) {
            self.rect(0, 0, 12, H, left);
            self.rect(12, 0, W, H, right);
        }
        fn v3(&mut self, c1: [u8; 4], c2: [u8; 4], c3: [u8; 4]) {
            self.rect(0, 0, 8, H, c1);
            self.rect(8, 0, 16, H, c2);
            self.rect(16, 0, W, H, c3);
        }
        fn stripes(&mut self, count: u32, even: [u8; 4], odd: [u8; 4]) {
            for y in 0..H {
                let idx = (y * count) / H;
                let col = if idx.is_multiple_of(2) { even } else { odd };
                self.rect(0, y, W, y + 1, col);
            }
        }
        fn disc(&mut self, cx: i32, cy: i32, r2: i32, col: [u8; 4]) {
            for y in 0..H {
                for x in 0..W {
                    let dx = x as i32 - cx;
                    let dy = y as i32 - cy;
                    if dx * dx + dy * dy <= r2 {
                        self.0.put_pixel(x, y, Rgba(col));
                    }
                }
            }
        }
        fn crescent(
            &mut self,
            cx: i32,
            cy: i32,
            r2_out: i32,
            r2_in: i32,
            dx_cut: i32,
            col: [u8; 4],
        ) {
            for y in 0..H {
                for x in 0..W {
                    let dx1 = x as i32 - cx;
                    let dy1 = y as i32 - cy;
                    let dx2 = x as i32 - (cx + dx_cut);
                    if dx1 * dx1 + dy1 * dy1 <= r2_out && dx2 * dx2 + dy1 * dy1 > r2_in {
                        self.0.put_pixel(x, y, Rgba(col));
                    }
                }
            }
        }
        fn emblem(&mut self, col: [u8; 4]) {
            self.rect(10, 7, 14, 11, col);
        }
        fn star(&mut self, cx: u32, cy: u32, col: [u8; 4]) {
            self.px(cx, cy, col);
            self.px(cx.saturating_sub(1), cy, col);
            self.px(cx + 1, cy, col);
            self.px(cx, cy.saturating_sub(1), col);
            self.px(cx, cy + 1, col);
        }
        fn nordic(&mut self, bg: [u8; 4], outer: [u8; 4], inner: Option<[u8; 4]>) {
            self.fill(bg);
            self.rect(6, 0, 11, H, outer);
            self.rect(0, 6, W, 12, outer);
            if let Some(in_col) = inner {
                self.rect(7, 0, 10, H, in_col);
                self.rect(0, 7, W, 11, in_col);
            }
        }
        fn cross(&mut self, bg: [u8; 4], outer: [u8; 4], inner: Option<[u8; 4]>) {
            self.fill(bg);
            self.rect(9, 0, 15, H, outer);
            self.rect(0, 6, W, 12, outer);
            if let Some(in_col) = inner {
                self.rect(10, 0, 14, H, in_col);
                self.rect(0, 7, W, 11, in_col);
            }
        }
        fn saltire(&mut self, bg: [u8; 4], col: [u8; 4], thresh: i32) {
            self.fill(bg);
            for y in 0..H {
                for x in 0..W {
                    let d1 = ((x as i32 * H as i32) - (y as i32 * W as i32)).abs();
                    let d2 = (((W - 1 - x) as i32 * H as i32) - (y as i32 * W as i32)).abs();
                    if d1 < thresh || d2 < thresh {
                        self.0.put_pixel(x, y, Rgba(col));
                    }
                }
            }
        }
        fn chevron(&mut self, col: [u8; 4], apex_x: u32) {
            for y in 0..H {
                let dist_mid = (y as i32 - 9).unsigned_abs();
                let max_x = apex_x.saturating_sub((dist_mid * apex_x) / 9);
                for x in 0..max_x.min(W) {
                    self.0.put_pixel(x, y, Rgba(col));
                }
            }
        }
        fn serrated_hoist(&mut self, left_col: [u8; 4], right_col: [u8; 4]) {
            self.fill(right_col);
            for y in 0..H {
                let tooth = ((y % 4) as i32 - 2).unsigned_abs();
                let end_x = 5 + tooth;
                self.rect(0, y, end_x, y + 1, left_col);
            }
        }
        fn diag_bl_tr(
            &mut self,
            tl: [u8; 4],
            br: [u8; 4],
            band: Option<[u8; 4]>,
            border: Option<[u8; 4]>,
        ) {
            for y in 0..H {
                for x in 0..W {
                    let d = (x as i32 * H as i32) - ((H - 1 - y) as i32 * W as i32);
                    let col = if let Some(b) = band
                        && d.abs() < 42
                    {
                        b
                    } else if let Some(ed) = border
                        && d.abs() < 64
                    {
                        ed
                    } else if d < 0 {
                        tl
                    } else {
                        br
                    };
                    self.0.put_pixel(x, y, Rgba(col));
                }
            }
        }
        fn diag_tl_br(
            &mut self,
            tr: [u8; 4],
            bl: [u8; 4],
            band: Option<[u8; 4]>,
            border: Option<[u8; 4]>,
        ) {
            for y in 0..H {
                for x in 0..W {
                    let d = (x as i32 * H as i32) - (y as i32 * W as i32);
                    let col = if let Some(b) = band
                        && d.abs() < 42
                    {
                        b
                    } else if let Some(ed) = border
                        && d.abs() < 64
                    {
                        ed
                    } else if d > 0 {
                        tr
                    } else {
                        bl
                    };
                    self.0.put_pixel(x, y, Rgba(col));
                }
            }
        }
        fn union_jack_rect(&mut self, rw: u32, rh: u32) {
            self.rect(0, 0, rw, rh, NAVY);
            let white_t = ((rw * rh) / 9) as i32;
            let red_t = ((rw * rh) / 19) as i32;
            for y in 0..rh {
                for x in 0..rw {
                    let d1 = ((x as i32 * rh as i32) - (y as i32 * rw as i32)).abs();
                    let d2 = (((rw - 1 - x) as i32 * rh as i32) - (y as i32 * rw as i32)).abs();
                    if d1 < white_t || d2 < white_t {
                        self.px(x, y, PURE_WHITE);
                    }
                    if d1 < red_t || d2 < red_t {
                        self.px(x, y, CRIMSON);
                    }
                }
            }
            let cx = rw / 2;
            let cy = rh / 2;
            let wh_x = (rw / 8).max(1);
            let wh_y = (rh / 6).max(1);
            let rd_x = (rw / 12).max(1);
            let rd_y = (rh / 9).max(1);
            self.rect(cx - wh_x, 0, cx + wh_x, rh, PURE_WHITE);
            self.rect(0, cy - wh_y, rw, cy + wh_y, PURE_WHITE);
            self.rect(cx - rd_x, 0, cx + rd_x, rh, CRIMSON);
            self.rect(0, cy - rd_y, rw, cy + rd_y, CRIMSON);
        }
        fn union_canton(&mut self, bg: [u8; 4]) {
            self.fill(bg);
            self.union_jack_rect(12, 9);
        }
        fn french_canton(&mut self, bg: [u8; 4]) {
            self.fill(bg);
            self.rect(0, 0, 3, 7, BLUE);
            self.rect(3, 0, 6, 7, PURE_WHITE);
            self.rect(6, 0, 9, 7, RED);
        }
    }

    let clean = cc.trim().to_ascii_lowercase();
    let code = if clean == "uk" { "gb" } else { clean.as_str() };
    if code.is_empty() || code == "auto" || code == "xx" {
        return None;
    }

    let mut f = FlagCanvas::new();
    match code {
        // Europe & CIS
        "ru" => f.h3(WHITE, BLUE, RED),
        "nl" => f.h3([174, 28, 40, 255], PURE_WHITE, [33, 70, 139, 255]),
        "de" => f.h3(BLACK, [221, 0, 0, 255], [255, 206, 0, 255]),
        "ee" => f.h3(AZURE, BLACK, WHITE),
        "lt" => f.h3([253, 185, 19, 255], DKGREEN, [193, 39, 45, 255]),
        "lv" => {
            f.fill([158, 48, 57, 255]);
            f.rect(0, 7, W, 11, PURE_WHITE);
        }
        "at" => f.h3([237, 41, 57, 255], PURE_WHITE, [237, 41, 57, 255]),
        "hu" => f.h3([206, 41, 57, 255], PURE_WHITE, [71, 112, 80, 255]),
        "bg" => f.h3(PURE_WHITE, [0, 150, 110, 255], [214, 38, 18, 255]),
        "am" => f.h3([217, 0, 18, 255], [0, 51, 160, 255], [242, 168, 0, 255]),
        "az" => {
            f.h3([0, 181, 226, 255], [239, 51, 64, 255], [80, 158, 47, 255]);
            f.crescent(11, 9, 5, 3, 1, PURE_WHITE);
            f.px(13, 9, PURE_WHITE);
        }
        "uz" => {
            f.h3(TEAL, PURE_WHITE, [30, 181, 58, 255]);
            f.rect(0, 5, W, 6, RED);
            f.rect(0, 12, W, 13, RED);
            f.crescent(4, 3, 4, 2, 1, PURE_WHITE);
        }
        "es" => {
            f.h3_w([170, 21, 27, 255], [241, 191, 0, 255], [170, 21, 27, 255]);
            f.rect(6, 7, 9, 11, [170, 21, 27, 255]);
        }
        "pl" => f.h2(WHITE, [220, 20, 60, 255]),
        "ua" => f.h2([0, 87, 183, 255], [255, 215, 0, 255]),
        "sg" => {
            f.h2([239, 51, 64, 255], WHITE);
            f.crescent(5, 4, 6, 4, 1, PURE_WHITE);
            f.px(7, 3, PURE_WHITE);
            f.px(8, 5, PURE_WHITE);
        }
        "by" => {
            f.rect(0, 0, W, 12, [200, 49, 62, 255]);
            f.rect(0, 12, W, H, LTGREEN);
            f.rect(0, 0, 3, H, WHITE);
        }
        "fr" => f.v3([0, 38, 84, 255], PURE_WHITE, [237, 41, 57, 255]),
        "it" => f.v3(GREEN, PURE_WHITE, [206, 43, 55, 255]),
        "be" => f.v3(BLACK, [253, 218, 36, 255], [239, 51, 64, 255]),
        "ro" => f.v3([0, 43, 127, 255], GOLD, [206, 17, 38, 255]),
        "md" => {
            f.v3([0, 43, 127, 255], GOLD, [206, 17, 38, 255]);
            f.rect(10, 6, 14, 12, BROWN);
            f.rect(11, 7, 13, 10, GOLD);
            f.px(12, 8, RED);
        }
        "ie" => f.v3([22, 155, 98, 255], PURE_WHITE, ORANGE),
        "ca" => {
            f.rect(0, 0, 6, H, [255, 0, 0, 255]);
            f.rect(6, 0, 18, H, PURE_WHITE);
            f.rect(18, 0, W, H, [255, 0, 0, 255]);
            f.rect(9, 5, 15, 13, [255, 0, 0, 255]);
        }
        "fi" => f.nordic(PURE_WHITE, [0, 47, 108, 255], None),
        "se" => f.nordic([0, 106, 167, 255], YELLOW, None),
        "dk" => f.nordic(CRIMSON, PURE_WHITE, None),
        "no" | "bv" | "sj" => f.nordic([186, 12, 47, 255], PURE_WHITE, Some([0, 32, 91, 255])),
        "is" => f.nordic(BLUE, PURE_WHITE, Some(CRIMSON)),
        "fo" => f.nordic(PURE_WHITE, BLUE, Some(CRIMSON)),
        "ax" => f.nordic(BLUE, YELLOW, Some(CRIMSON)),
        "ch" => {
            f.fill([218, 41, 28, 255]);
            f.rect(10, 3, 14, 15, PURE_WHITE);
            f.rect(6, 7, 18, 11, PURE_WHITE);
        }
        "ge" => {
            f.cross(PURE_WHITE, RED, None);
            f.star(4, 3, RED);
            f.star(19, 3, RED);
            f.star(4, 14, RED);
            f.star(19, 14, RED);
        }
        "gb" => f.union_jack_rect(W, H),
        "us" | "um" => {
            f.stripes(9, [178, 34, 52, 255], PURE_WHITE);
            f.rect(0, 0, 11, 10, [60, 59, 110, 255]);
            for sy in [2u32, 5, 8] {
                for sx in [2u32, 5, 8] {
                    f.px(sx, sy, PURE_WHITE);
                }
            }
        }
        "cz" => {
            f.h2(PURE_WHITE, [215, 20, 26, 255]);
            f.chevron([17, 69, 126, 255], 12);
        }
        "tr" => {
            f.fill([227, 10, 23, 255]);
            f.crescent(9, 9, 25, 16, 2, PURE_WHITE);
            f.rect(14, 8, 17, 11, PURE_WHITE);
        }
        "kz" => {
            f.fill([0, 175, 202, 255]);
            f.rect(1, 1, 3, 17, GOLD);
            f.disc(12, 9, 16, GOLD);
        }
        "jp" => {
            f.fill(PURE_WHITE);
            f.disc(12, 9, 25, [188, 0, 45, 255]);
        }
        "kr" => {
            f.fill(PURE_WHITE);
            for y in 0..H {
                for x in 0..W {
                    let dx = x as i32 - 12;
                    let dy = y as i32 - 9;
                    if dx * dx + dy * dy <= 20 {
                        let col = if dy < 0 {
                            [205, 46, 58, 255]
                        } else {
                            [0, 71, 160, 255]
                        };
                        f.px(x, y, col);
                    }
                }
            }
            f.rect(3, 2, 6, 4, BLACK);
            f.rect(18, 2, 21, 4, BLACK);
            f.rect(3, 14, 6, 16, BLACK);
            f.rect(18, 14, 21, 16, BLACK);
        }
        "hk" => {
            f.fill([222, 41, 16, 255]);
            f.disc(12, 9, 16, PURE_WHITE);
        }
        "ae" => {
            f.h3([0, 115, 47, 255], PURE_WHITE, BLACK);
            f.rect(0, 0, 6, H, RED);
        }
        "il" => {
            f.fill(PURE_WHITE);
            f.rect(0, 2, W, 5, [0, 56, 184, 255]);
            f.rect(0, 13, W, 16, [0, 56, 184, 255]);
            f.rect(10, 7, 14, 11, [0, 56, 184, 255]);
        }
        "in" => {
            f.h3([255, 153, 51, 255], PURE_WHITE, [19, 136, 8, 255]);
            f.emblem([0, 0, 128, 255]);
        }
        "br" => {
            f.fill([0, 156, 59, 255]);
            for y in 3..15u32 {
                let dy = (y as i32 - 9).unsigned_abs();
                let span = 12u32.saturating_sub(dy * 2);
                for x in (12 - span)..(12 + span) {
                    f.px(x, y, [255, 223, 0, 255]);
                }
            }
            f.rect(9, 6, 15, 12, [0, 39, 118, 255]);
        }
        "au" | "hm" => {
            f.union_canton([0, 0, 139, 255]);
            f.star(6, 13, PURE_WHITE);
            f.star(18, 5, PURE_WHITE);
            f.star(16, 10, PURE_WHITE);
            f.star(20, 11, PURE_WHITE);
            f.star(18, 14, PURE_WHITE);
        }
        "eu" => {
            f.fill([0, 51, 153, 255]);
            for &(sx, sy) in &[
                (12u32, 3u32),
                (15, 4),
                (17, 6),
                (18, 9),
                (17, 12),
                (15, 14),
                (12, 15),
                (9, 14),
                (7, 12),
                (6, 9),
                (7, 6),
                (9, 4),
            ] {
                f.rect(sx, sy, sx + 2, sy + 2, [255, 204, 0, 255]);
            }
        }

        // Remaining European, Balkan & Caucasus
        "ad" => {
            f.v3(BLUE, GOLD, CRIMSON);
            f.emblem(BROWN);
        }
        "al" => {
            f.fill(RED);
            f.rect(10, 5, 14, 13, BLACK);
            f.rect(8, 7, 16, 10, BLACK);
        }
        "ba" => {
            f.fill(NAVY);
            for y in 0..H {
                let end_x = 18;
                let start_x = 8 + (y * 10) / H;
                if start_x < end_x {
                    f.rect(start_x, y, end_x, y + 1, GOLD);
                }
                if y % 3 == 1 && start_x >= 2 {
                    f.px(start_x - 2, y, PURE_WHITE);
                }
            }
        }
        "cy" => {
            f.fill(PURE_WHITE);
            f.rect(9, 6, 15, 11, ORANGE);
            f.rect(9, 13, 15, 14, DKGREEN);
        }
        "gg" => f.cross(PURE_WHITE, RED, Some(GOLD)),
        "gi" => {
            f.rect(0, 0, W, 12, PURE_WHITE);
            f.rect(0, 12, W, H, RED);
            f.rect(9, 5, 15, 12, RED);
            f.rect(11, 13, 13, 16, GOLD);
        }
        "gr" => {
            f.stripes(9, AZURE, PURE_WHITE);
            f.rect(0, 0, 10, 10, AZURE);
            f.rect(4, 0, 6, 10, PURE_WHITE);
            f.rect(0, 4, 10, 6, PURE_WHITE);
        }
        "hr" => {
            f.h3(RED, PURE_WHITE, BLUE);
            f.rect(10, 5, 14, 11, CRIMSON);
            f.px(11, 6, PURE_WHITE);
            f.px(13, 6, PURE_WHITE);
            f.px(12, 8, PURE_WHITE);
        }
        "im" => {
            f.fill(RED);
            f.star(12, 9, PURE_WHITE);
            f.rect(10, 7, 14, 11, GOLD);
            f.px(12, 9, RED);
        }
        "je" => {
            f.saltire(PURE_WHITE, RED, 36);
            f.rect(10, 1, 14, 4, GOLD);
        }
        "li" => {
            f.h2(BLUE, RED);
            f.rect(3, 2, 6, 5, GOLD);
        }
        "lu" => f.h3(RED, PURE_WHITE, SKY),
        "mc" => f.h2(CRIMSON, PURE_WHITE),
        "me" => {
            f.fill(CRIMSON);
            f.rect(0, 0, W, 1, GOLD);
            f.rect(0, H - 1, W, H, GOLD);
            f.rect(0, 0, 1, H, GOLD);
            f.rect(W - 1, 0, W, H, GOLD);
            f.emblem(GOLD);
        }
        "mk" => {
            f.fill(RED);
            for y in 0..H {
                for x in 0..W {
                    let dx = (x as i32 - 12).abs();
                    let dy = (y as i32 - 9).abs();
                    if dx <= 1 || dy <= 1 || (dx * 3 - dy * 4).abs() <= 2 {
                        f.px(x, y, YELLOW);
                    }
                }
            }
            f.disc(12, 9, 10, YELLOW);
        }
        "mt" => {
            f.v2(PURE_WHITE, CRIMSON);
            f.star(4, 3, GREY);
        }
        "pt" => {
            f.rect(0, 0, 9, H, DKGREEN);
            f.rect(9, 0, W, H, RED);
            f.disc(9, 9, 12, GOLD);
            f.rect(8, 7, 11, 11, PURE_WHITE);
        }
        "rs" => {
            f.h3(CRIMSON, BLUE, PURE_WHITE);
            f.rect(6, 5, 10, 12, PURE_WHITE);
            f.rect(7, 6, 9, 11, GOLD);
        }
        "si" => {
            f.h3(PURE_WHITE, BLUE, RED);
            f.rect(5, 4, 8, 8, BLUE);
            f.px(6, 6, PURE_WHITE);
        }
        "sk" => {
            f.h3(PURE_WHITE, BLUE, RED);
            f.rect(6, 5, 10, 12, CRIMSON);
            f.rect(7, 6, 9, 10, PURE_WHITE);
        }
        "sm" => {
            f.h2(PURE_WHITE, SKY);
            f.emblem(GOLD);
        }
        "va" => {
            f.v2(GOLD, PURE_WHITE);
            f.rect(16, 6, 20, 12, GOLD);
            f.rect(17, 8, 19, 10, GREY);
        }

        // Asia & Middle East
        "af" => {
            f.h3(BLACK, RED, DKGREEN);
            f.v3(BLACK, RED, DKGREEN);
            f.emblem(PURE_WHITE);
        }
        "bd" => {
            f.fill(DKGREEN);
            f.disc(10, 9, 25, RED);
        }
        "bh" => f.serrated_hoist(PURE_WHITE, CRIMSON),
        "bn" => {
            f.diag_tl_br(YELLOW, YELLOW, Some(BLACK), Some(PURE_WHITE));
            f.emblem(RED);
        }
        "bt" => {
            f.diag_bl_tr(GOLD, ORANGE, None, None);
            f.disc(12, 9, 9, PURE_WHITE);
        }
        "cc" => {
            f.fill(DKGREEN);
            f.disc(5, 5, 7, GOLD);
            f.crescent(13, 9, 12, 8, 2, GOLD);
            f.px(19, 5, GOLD);
            f.px(21, 9, GOLD);
            f.px(19, 13, GOLD);
        }
        "cn" => {
            f.fill(RED);
            f.star(5, 5, YELLOW);
            f.px(9, 2, YELLOW);
            f.px(10, 4, YELLOW);
            f.px(10, 7, YELLOW);
            f.px(9, 9, YELLOW);
        }
        "cx" => {
            f.diag_tl_br(DKGREEN, BLUE, None, None);
            f.disc(12, 9, 9, GOLD);
            f.px(5, 13, PURE_WHITE);
            f.px(7, 14, PURE_WHITE);
        }
        "id" => f.h2(RED, PURE_WHITE),
        "io" => {
            f.stripes(9, PURE_WHITE, AZURE);
            f.union_jack_rect(12, 9);
            f.rect(17, 6, 19, 13, GREEN);
        }
        "iq" => {
            f.h3(RED, PURE_WHITE, BLACK);
            f.rect(8, 8, 16, 10, DKGREEN);
        }
        "ir" => {
            f.h3(DKGREEN, PURE_WHITE, RED);
            f.emblem(RED);
        }
        "jo" => {
            f.h3(BLACK, PURE_WHITE, DKGREEN);
            f.chevron(CRIMSON, 11);
            f.star(4, 9, PURE_WHITE);
        }
        "kg" => {
            f.fill(RED);
            f.disc(12, 9, 18, YELLOW);
            f.rect(11, 6, 13, 12, RED);
        }
        "kh" => {
            f.h3_w(BLUE, RED, BLUE);
            f.rect(8, 6, 16, 12, PURE_WHITE);
            f.px(10, 5, PURE_WHITE);
            f.px(12, 4, PURE_WHITE);
            f.px(14, 5, PURE_WHITE);
        }
        "kp" => {
            f.fill(BLUE);
            f.rect(0, 3, W, 15, PURE_WHITE);
            f.rect(0, 4, W, 14, CRIMSON);
            f.disc(8, 9, 12, PURE_WHITE);
            f.star(8, 9, CRIMSON);
        }
        "kw" => {
            f.h3(DKGREEN, PURE_WHITE, CRIMSON);
            f.rect(0, 0, 7, H, BLACK);
            for y in 0..4u32 {
                f.rect(y * 2, y, 8, y + 1, DKGREEN);
                f.rect(y * 2, H - 1 - y, 8, H - y, CRIMSON);
            }
        }
        "la" => {
            f.h3_w(CRIMSON, NAVY, CRIMSON);
            f.disc(12, 9, 12, PURE_WHITE);
        }
        "lb" => {
            f.h3_w(RED, PURE_WHITE, RED);
            f.rect(10, 6, 14, 11, DKGREEN);
            f.rect(11, 11, 13, 13, BROWN);
        }
        "lk" => {
            f.fill(GOLD);
            f.rect(1, 1, 5, H - 1, DKGREEN);
            f.rect(5, 1, 9, H - 1, ORANGE);
            f.rect(10, 1, W - 1, H - 1, MAROON);
            f.rect(14, 6, 19, 12, GOLD);
        }
        "mm" => {
            f.h3(GOLD, GREEN, RED);
            f.disc(12, 9, 12, PURE_WHITE);
        }
        "mn" => {
            f.v3(RED, BLUE, RED);
            f.rect(3, 5, 5, 13, GOLD);
        }
        "mo" => {
            f.fill(DKGREEN);
            f.disc(12, 10, 12, PURE_WHITE);
            f.px(12, 4, YELLOW);
        }
        "mv" => {
            f.fill(CRIMSON);
            f.rect(4, 3, W - 4, H - 3, DKGREEN);
            f.crescent(12, 9, 12, 8, 2, PURE_WHITE);
        }
        "my" => {
            f.stripes(11, RED, PURE_WHITE);
            f.rect(0, 0, 12, 10, NAVY);
            f.crescent(5, 5, 7, 4, 1, YELLOW);
            f.star(8, 5, YELLOW);
        }
        "np" => {
            f.fill([0, 0, 0, 0]);
            for y in 0..9u32 {
                let x_end = 2 + (y * 12) / 8;
                f.rect(0, y, x_end, y + 1, NAVY);
                if x_end > 2 {
                    f.rect(1, y, x_end - 1, y + 1, CRIMSON);
                }
            }
            for y in 8..H {
                let x_end = 2 + ((y - 8) * 14) / 9;
                f.rect(0, y, x_end, y + 1, NAVY);
                if x_end > 2 {
                    f.rect(1, y, x_end - 1, y + 1, CRIMSON);
                }
            }
            f.px(4, 5, PURE_WHITE);
            f.px(5, 13, PURE_WHITE);
        }
        "om" => {
            f.h3(PURE_WHITE, RED, DKGREEN);
            f.rect(0, 0, 7, H, RED);
            f.star(3, 3, PURE_WHITE);
        }
        "ph" => {
            f.h2(BLUE, RED);
            f.chevron(PURE_WHITE, 11);
            f.star(4, 9, GOLD);
            f.px(2, 3, GOLD);
            f.px(2, 14, GOLD);
        }
        "pk" => {
            f.fill(DKGREEN);
            f.rect(0, 0, 6, H, PURE_WHITE);
            f.crescent(14, 9, 16, 10, 2, PURE_WHITE);
            f.star(17, 7, PURE_WHITE);
        }
        "ps" => {
            f.h3(BLACK, PURE_WHITE, DKGREEN);
            f.chevron(RED, 11);
        }
        "qa" => f.serrated_hoist(PURE_WHITE, MAROON),
        "sa" => {
            f.fill(DKGREEN);
            f.rect(6, 6, 18, 9, PURE_WHITE);
            f.rect(7, 11, 17, 12, PURE_WHITE);
        }
        "sy" => {
            f.h3(RED, PURE_WHITE, BLACK);
            f.star(9, 9, GREEN);
            f.star(15, 9, GREEN);
        }
        "th" => f.h5(CRIMSON, PURE_WHITE, NAVY, PURE_WHITE, CRIMSON),
        "tj" => {
            f.h3_w(RED, PURE_WHITE, DKGREEN);
            f.emblem(GOLD);
        }
        "tl" => {
            f.fill(RED);
            f.chevron(YELLOW, 13);
            f.chevron(BLACK, 9);
            f.star(3, 9, PURE_WHITE);
        }
        "tm" => {
            f.fill(DKGREEN);
            f.rect(3, 0, 6, H, CRIMSON);
            f.rect(4, 2, 5, 16, GOLD);
            f.crescent(11, 6, 9, 6, 1, PURE_WHITE);
        }
        "tw" => {
            f.fill(RED);
            f.rect(0, 0, 12, 9, NAVY);
            f.disc(6, 4, 6, PURE_WHITE);
        }
        "vn" => {
            f.fill(RED);
            f.disc(12, 9, 14, YELLOW);
            f.star(12, 9, YELLOW);
        }
        "ye" => f.h3(RED, PURE_WHITE, BLACK),

        // Americas & Caribbean
        "ag" => {
            f.fill(RED);
            for y in 0..H {
                let inset = (y * 12) / H;
                if inset < 12 {
                    let col = if y < 7 {
                        BLACK
                    } else if y < 12 {
                        AZURE
                    } else {
                        PURE_WHITE
                    };
                    f.rect(inset, y, W - inset, y + 1, col);
                }
            }
            f.disc(12, 6, 6, GOLD);
        }
        "ai" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, WHITE);
            f.rect(17, 10, 19, 12, ORANGE);
        }
        "ar" => {
            f.h3(SKY, PURE_WHITE, SKY);
            f.emblem(GOLD);
        }
        "aw" => {
            f.fill(AZURE);
            f.rect(0, 12, W, 13, YELLOW);
            f.rect(0, 14, W, 15, YELLOW);
            f.star(5, 4, RED);
        }
        "bb" => {
            f.v3(NAVY, GOLD, NAVY);
            f.rect(11, 6, 13, 12, BLACK);
            f.px(10, 7, BLACK);
            f.px(14, 7, BLACK);
        }
        "bl" => {
            f.fill(PURE_WHITE);
            f.rect(9, 5, 15, 13, BLUE);
            f.rect(10, 6, 14, 11, RED);
            f.rect(11, 7, 13, 9, GOLD);
        }
        "bm" => {
            f.union_canton(CRIMSON);
            f.rect(16, 7, 20, 12, PURE_WHITE);
            f.rect(17, 9, 19, 11, GREEN);
        }
        "bo" => {
            f.h3(RED, YELLOW, DKGREEN);
            f.emblem(BROWN);
        }
        "bq" => {
            f.diag_bl_tr(GOLD, BLUE, Some(PURE_WHITE), None);
            f.disc(12, 9, 8, RED);
            f.disc(12, 9, 3, PURE_WHITE);
        }
        "bs" => {
            f.h3(TEAL, YELLOW, TEAL);
            f.chevron(BLACK, 11);
        }
        "bz" => {
            f.fill(BLUE);
            f.rect(0, 0, W, 2, RED);
            f.rect(0, H - 2, W, H, RED);
            f.disc(12, 9, 20, PURE_WHITE);
            f.emblem(GREEN);
        }
        "cl" => {
            f.h2(PURE_WHITE, RED);
            f.rect(0, 0, 10, 9, NAVY);
            f.star(5, 4, PURE_WHITE);
        }
        "co" => {
            f.h2(GOLD, BLUE);
            f.rect(0, 13, W, H, RED);
        }
        "cr" => f.h5(BLUE, PURE_WHITE, RED, PURE_WHITE, BLUE),
        "cu" => {
            f.stripes(5, BLUE, PURE_WHITE);
            f.chevron(RED, 11);
            f.star(4, 9, PURE_WHITE);
        }
        "cw" => {
            f.fill(NAVY);
            f.rect(0, 11, W, 13, GOLD);
            f.px(4, 3, PURE_WHITE);
            f.star(7, 6, PURE_WHITE);
        }
        "dm" => {
            f.cross(DKGREEN, YELLOW, Some(BLACK));
            f.rect(11, 0, 13, H, PURE_WHITE);
            f.rect(0, 8, W, 10, PURE_WHITE);
            f.disc(12, 9, 10, RED);
            f.px(12, 9, PURPLE);
        }
        "do" => {
            f.fill(BLUE);
            f.rect(12, 0, W, 9, CRIMSON);
            f.rect(0, 9, 12, H, CRIMSON);
            f.rect(10, 0, 14, H, PURE_WHITE);
            f.rect(0, 7, W, 11, PURE_WHITE);
            f.emblem(GREEN);
        }
        "ec" => {
            f.h2(GOLD, BLUE);
            f.rect(0, 13, W, H, RED);
            f.emblem(BROWN);
        }
        "fk" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, PURE_WHITE);
            f.rect(17, 8, 19, 10, BROWN);
        }
        "gd" => {
            f.fill(RED);
            f.rect(2, 2, W - 2, H - 2, YELLOW);
            f.chevron(DKGREEN, 12);
            f.disc(12, 9, 9, RED);
            f.px(12, 9, YELLOW);
        }
        "gf" => {
            f.diag_tl_br(DKGREEN, YELLOW, None, None);
            f.star(12, 9, RED);
        }
        "gl" => {
            f.h2(PURE_WHITE, CRIMSON);
            for y in 0..H {
                for x in 0..W {
                    let dx = x as i32 - 9;
                    let dy = y as i32 - 9;
                    if dx * dx + dy * dy <= 25 {
                        f.px(x, y, if y < 9 { CRIMSON } else { PURE_WHITE });
                    }
                }
            }
        }
        "gp" => {
            f.fill(BLACK);
            f.rect(0, 0, W, 5, BLUE);
            f.disc(12, 11, 14, YELLOW);
            f.rect(9, 10, 15, 13, GREEN);
        }
        "gs" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, AZURE);
            f.rect(17, 8, 19, 10, GOLD);
        }
        "gt" => {
            f.v3(SKY, PURE_WHITE, SKY);
            f.emblem(GREEN);
        }
        "gy" => {
            f.fill(DKGREEN);
            f.chevron(PURE_WHITE, 23);
            f.chevron(GOLD, 21);
            f.chevron(BLACK, 12);
            f.chevron(RED, 10);
        }
        "hn" => {
            f.h3(SKY, PURE_WHITE, SKY);
            f.px(9, 8, SKY);
            f.px(12, 9, SKY);
            f.px(15, 8, SKY);
            f.px(9, 10, SKY);
            f.px(15, 10, SKY);
        }
        "ht" => {
            f.h2(NAVY, RED);
            f.rect(9, 6, 15, 12, PURE_WHITE);
            f.emblem(GREEN);
        }
        "jm" => {
            f.fill(BLACK);
            for y in 0..H {
                for x in 0..W {
                    let d1 = (x as i32 * H as i32) - (y as i32 * W as i32);
                    let d2 = ((W - 1 - x) as i32 * H as i32) - (y as i32 * W as i32);
                    if (d1 > 0 && d2 < 0) || (d1 < 0 && d2 > 0) {
                        f.px(x, y, DKGREEN);
                    }
                    if d1.abs() < 40 || d2.abs() < 40 {
                        f.px(x, y, GOLD);
                    }
                }
            }
        }
        "kn" => {
            f.diag_bl_tr(GREEN, CRIMSON, Some(BLACK), Some(YELLOW));
            f.px(8, 12, PURE_WHITE);
            f.px(16, 5, PURE_WHITE);
        }
        "ky" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, AZURE);
            f.rect(17, 10, 19, 12, RED);
        }
        "lc" => {
            f.fill(SKY);
            for y in 3..15u32 {
                let half = ((y - 3) * 5) / 11;
                f.rect(12 - half, y, 13 + half, y + 1, PURE_WHITE);
                if half > 0 {
                    f.rect(13 - half, y + 1, 12 + half, y + 2, BLACK);
                }
            }
            for y in 10..15u32 {
                let half = y - 10;
                f.rect(12 - half, y, 13 + half, y + 1, GOLD);
            }
        }
        "mf" => {
            f.fill(BLUE);
            f.rect(0, 12, W, H, RED);
            f.rect(7, 3, 17, 12, PURE_WHITE);
            f.disc(12, 8, 6, GOLD);
        }
        "mq" => {
            f.h2(DKGREEN, BLACK);
            f.chevron(RED, 11);
        }
        "ms" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, SKY);
            f.rect(17, 9, 19, 12, BROWN);
        }
        "mx" => {
            f.v3(DKGREEN, PURE_WHITE, CRIMSON);
            f.emblem(BROWN);
        }
        "ni" => {
            f.h3(AZURE, PURE_WHITE, AZURE);
            f.emblem(GOLD);
        }
        "pa" => {
            f.fill(PURE_WHITE);
            f.rect(12, 0, W, 9, CRIMSON);
            f.rect(0, 9, 12, H, BLUE);
            f.star(6, 4, BLUE);
            f.star(18, 13, CRIMSON);
        }
        "pe" => f.v3(RED, PURE_WHITE, RED),
        "pm" => {
            f.fill(AZURE);
            f.rect(0, 0, 6, 6, RED);
            f.rect(0, 6, 6, 12, PURE_WHITE);
            f.rect(0, 12, 6, H, RED);
            f.rect(11, 7, 19, 12, GOLD);
            f.rect(13, 5, 17, 8, PURE_WHITE);
        }
        "pr" => {
            f.stripes(5, RED, PURE_WHITE);
            f.chevron(BLUE, 11);
            f.star(4, 9, PURE_WHITE);
        }
        "py" => {
            f.h3(RED, PURE_WHITE, BLUE);
            f.emblem(GOLD);
        }
        "sr" => {
            f.h5(DKGREEN, PURE_WHITE, RED, PURE_WHITE, DKGREEN);
            f.star(12, 9, YELLOW);
        }
        "sv" => {
            f.h3(BLUE, PURE_WHITE, BLUE);
            f.emblem(GOLD);
        }
        "sx" => {
            f.h2(RED, BLUE);
            f.chevron(PURE_WHITE, 11);
            f.star(4, 9, GOLD);
        }
        "tc" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, GOLD);
        }
        "tt" => f.diag_tl_br(RED, RED, Some(BLACK), Some(PURE_WHITE)),
        "uy" => {
            f.stripes(9, PURE_WHITE, AZURE);
            f.rect(0, 0, 10, 10, PURE_WHITE);
            f.disc(5, 5, 6, GOLD);
        }
        "vc" => {
            f.rect(0, 0, 6, H, BLUE);
            f.rect(6, 0, 18, H, GOLD);
            f.rect(18, 0, W, H, GREEN);
            f.px(10, 7, GREEN);
            f.px(14, 7, GREEN);
            f.px(12, 11, GREEN);
        }
        "ve" => {
            f.h3(GOLD, NAVY, CRIMSON);
            f.px(9, 9, PURE_WHITE);
            f.px(12, 8, PURE_WHITE);
            f.px(15, 9, PURE_WHITE);
        }
        "vg" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, DKGREEN);
            f.px(18, 9, GOLD);
        }
        "vi" => {
            f.fill(PURE_WHITE);
            f.rect(9, 5, 15, 12, GOLD);
            f.rect(4, 8, 6, 11, AZURE);
            f.rect(18, 8, 20, 11, AZURE);
        }

        // Africa
        "ao" => {
            f.h2(RED, BLACK);
            f.disc(12, 9, 8, GOLD);
            f.px(12, 9, BLACK);
        }
        "bf" => {
            f.h2(RED, DKGREEN);
            f.star(12, 9, YELLOW);
        }
        "bi" => {
            f.fill(PURE_WHITE);
            for y in 0..H {
                for x in 0..W {
                    let d1 = (x as i32 * H as i32) - (y as i32 * W as i32);
                    let d2 = ((W - 1 - x) as i32 * H as i32) - (y as i32 * W as i32);
                    if d1.abs() >= 36 && d2.abs() >= 36 {
                        let col = if (d1 > 0 && d2 < 0) || (d1 < 0 && d2 > 0) {
                            GREEN
                        } else {
                            RED
                        };
                        f.px(x, y, col);
                    }
                }
            }
            f.disc(12, 9, 14, PURE_WHITE);
            f.px(12, 7, RED);
            f.px(10, 10, RED);
            f.px(14, 10, RED);
        }
        "bj" => {
            f.h2(GOLD, RED);
            f.rect(0, 0, 9, H, DKGREEN);
        }
        "bw" => {
            f.fill(SKY);
            f.rect(0, 6, W, 12, PURE_WHITE);
            f.rect(0, 7, W, 11, BLACK);
        }
        "cd" => {
            f.diag_bl_tr(SKY, SKY, Some(CRIMSON), Some(GOLD));
            f.star(4, 4, GOLD);
        }
        "cf" => {
            f.h4(NAVY, PURE_WHITE, GREEN, YELLOW);
            f.rect(10, 0, 14, H, RED);
            f.px(4, 2, YELLOW);
        }
        "cg" => f.diag_bl_tr(GREEN, RED, Some(GOLD), None),
        "ci" => f.v3(ORANGE, PURE_WHITE, GREEN),
        "cm" => {
            f.v3(DKGREEN, RED, YELLOW);
            f.star(12, 9, YELLOW);
        }
        "cv" => {
            f.fill(NAVY);
            f.rect(0, 11, W, 14, PURE_WHITE);
            f.rect(0, 12, W, 13, RED);
            f.disc(8, 9, 9, GOLD);
            f.disc(8, 9, 4, NAVY);
        }
        "dj" => {
            f.h2(SKY, GREEN);
            f.chevron(PURE_WHITE, 11);
            f.star(4, 9, RED);
        }
        "dz" => {
            f.v2(DKGREEN, PURE_WHITE);
            f.crescent(12, 9, 16, 10, 2, RED);
            f.star(14, 9, RED);
        }
        "eg" => {
            f.h3(RED, PURE_WHITE, BLACK);
            f.emblem(GOLD);
        }
        "eh" => {
            f.h3(BLACK, PURE_WHITE, DKGREEN);
            f.chevron(RED, 11);
            f.crescent(14, 9, 7, 4, 1, RED);
        }
        "er" => {
            f.h2(GREEN, AZURE);
            f.chevron(RED, 22);
            f.disc(6, 9, 6, GOLD);
        }
        "et" => {
            f.h3(GREEN, GOLD, RED);
            f.disc(12, 9, 12, BLUE);
            f.star(12, 9, GOLD);
        }
        "ga" => f.h3(DKGREEN, GOLD, BLUE),
        "gh" => {
            f.h3(CRIMSON, GOLD, DKGREEN);
            f.star(12, 9, BLACK);
        }
        "gm" => {
            f.h3(CRIMSON, PURE_WHITE, DKGREEN);
            f.rect(0, 7, W, 11, NAVY);
        }
        "gn" => f.v3(RED, GOLD, DKGREEN),
        "gq" => {
            f.h3(GREEN, PURE_WHITE, RED);
            f.chevron(AZURE, 10);
            f.emblem(BROWN);
        }
        "gw" => {
            f.h2(GOLD, DKGREEN);
            f.rect(0, 0, 9, H, RED);
            f.star(4, 9, BLACK);
        }
        "ke" => {
            f.h3(BLACK, PURE_WHITE, DKGREEN);
            f.rect(0, 7, W, 11, CRIMSON);
            f.rect(10, 5, 14, 13, CRIMSON);
            f.rect(11, 7, 13, 11, PURE_WHITE);
        }
        "km" => {
            f.h4(GOLD, PURE_WHITE, RED, BLUE);
            f.chevron(DKGREEN, 11);
            f.crescent(4, 9, 6, 4, 1, PURE_WHITE);
        }
        "lr" => {
            f.stripes(11, CRIMSON, PURE_WHITE);
            f.rect(0, 0, 10, 9, NAVY);
            f.star(5, 4, PURE_WHITE);
        }
        "ls" => {
            f.h3(BLUE, PURE_WHITE, GREEN);
            f.emblem(BLACK);
        }
        "ly" => {
            f.h3_w(RED, BLACK, GREEN);
            f.crescent(11, 9, 10, 6, 1, PURE_WHITE);
            f.px(14, 9, PURE_WHITE);
        }
        "ma" => {
            f.fill(CRIMSON);
            f.star(12, 9, DKGREEN);
        }
        "mg" => {
            f.h2(RED, DKGREEN);
            f.rect(0, 0, 8, H, PURE_WHITE);
        }
        "ml" => f.v3(GREEN, GOLD, RED),
        "mr" => {
            f.fill(DKGREEN);
            f.rect(0, 0, W, 3, RED);
            f.rect(0, H - 3, W, H, RED);
            f.crescent(12, 10, 14, 9, 0, GOLD);
            f.px(12, 7, GOLD);
        }
        "mu" => f.h4(RED, NAVY, GOLD, GREEN),
        "mw" => {
            f.h3(BLACK, RED, DKGREEN);
            f.rect(9, 4, 15, 6, RED);
        }
        "mz" => {
            f.h3(DKGREEN, BLACK, GOLD);
            f.rect(0, 6, W, 7, PURE_WHITE);
            f.rect(0, 11, W, 12, PURE_WHITE);
            f.chevron(CRIMSON, 11);
            f.star(4, 9, GOLD);
        }
        "na" => {
            f.diag_bl_tr(BLUE, DKGREEN, Some(CRIMSON), Some(PURE_WHITE));
            f.disc(5, 4, 6, GOLD);
        }
        "ne" => {
            f.h3(ORANGE, PURE_WHITE, GREEN);
            f.disc(12, 9, 6, ORANGE);
        }
        "ng" => f.v3(DKGREEN, PURE_WHITE, DKGREEN),
        "re" => {
            f.fill(AZURE);
            for y in 9..H {
                let half = ((y - 9) * 12) / 8;
                f.rect(12 - half, y, 13 + half, y + 1, RED);
            }
            f.rect(11, 0, 13, 9, YELLOW);
            f.px(6, 3, YELLOW);
            f.px(18, 3, YELLOW);
        }
        "rw" => {
            f.rect(0, 0, W, 9, SKY);
            f.rect(0, 9, W, 13, GOLD);
            f.rect(0, 13, W, H, DKGREEN);
            f.disc(19, 4, 4, GOLD);
        }
        "sc" => {
            for y in 0..H {
                for x in 0..W {
                    let dy = (H - 1 - y) as i32;
                    let dx = x as i32;
                    let col = if dx * 3 < dy * 2 {
                        BLUE
                    } else if dx * 2 < dy * 3 {
                        YELLOW
                    } else if dy * 3 > dx {
                        RED
                    } else if dy * 5 > dx {
                        PURE_WHITE
                    } else {
                        DKGREEN
                    };
                    f.px(x, y, col);
                }
            }
        }
        "sd" => {
            f.h3(RED, PURE_WHITE, BLACK);
            f.chevron(DKGREEN, 11);
        }
        "sh" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, GOLD);
            f.rect(17, 9, 19, 11, AZURE);
        }
        "sl" => f.h3(LTGREEN, PURE_WHITE, AZURE),
        "sn" => {
            f.v3(DKGREEN, GOLD, RED);
            f.star(12, 9, DKGREEN);
        }
        "so" => {
            f.fill(SKY);
            f.star(12, 9, PURE_WHITE);
        }
        "ss" => {
            f.h3(BLACK, PURE_WHITE, DKGREEN);
            f.rect(0, 7, W, 11, RED);
            f.chevron(AZURE, 11);
            f.star(4, 9, GOLD);
        }
        "st" => {
            f.h3_w(GREEN, GOLD, GREEN);
            f.chevron(RED, 10);
            f.px(13, 9, BLACK);
            f.px(18, 9, BLACK);
        }
        "sz" => {
            f.h5(BLUE, GOLD, CRIMSON, GOLD, BLUE);
            f.rect(9, 7, 15, 11, BLACK);
            f.rect(12, 7, 15, 11, PURE_WHITE);
        }
        "td" => f.v3(NAVY, GOLD, CRIMSON),
        "tg" => {
            f.stripes(5, DKGREEN, GOLD);
            f.rect(0, 0, 10, 11, CRIMSON);
            f.star(5, 5, PURE_WHITE);
        }
        "tn" => {
            f.fill(RED);
            f.disc(12, 9, 18, PURE_WHITE);
            f.crescent(12, 9, 9, 5, 1, RED);
            f.px(14, 9, RED);
        }
        "tz" => f.diag_bl_tr(GREEN, SKY, Some(BLACK), Some(GOLD)),
        "ug" => {
            f.stripes(6, BLACK, GOLD);
            for y in 0..H {
                if ((y * 6) / H) % 3 == 2 {
                    f.rect(0, y, W, y + 1, RED);
                }
            }
            f.disc(12, 9, 9, PURE_WHITE);
            f.px(12, 9, RED);
        }
        "yt" => {
            f.fill(PURE_WHITE);
            f.rect(9, 5, 15, 13, AZURE);
            f.rect(10, 6, 14, 9, RED);
            f.px(12, 10, GOLD);
        }
        "za" => {
            f.h3(RED, PURE_WHITE, NAVY);
            f.rect(0, 7, W, 11, DKGREEN);
            f.chevron(PURE_WHITE, 13);
            f.chevron(DKGREEN, 11);
            f.chevron(GOLD, 8);
            f.chevron(BLACK, 6);
        }
        "zm" => {
            f.fill(DKGREEN);
            f.rect(15, 9, 18, H, RED);
            f.rect(18, 9, 21, H, BLACK);
            f.rect(21, 9, W, H, ORANGE);
            f.rect(17, 5, 22, 7, ORANGE);
        }
        "zw" => {
            f.stripes(7, DKGREEN, GOLD);
            f.rect(0, 5, W, 13, RED);
            f.rect(0, 7, W, 11, BLACK);
            f.chevron(BLACK, 11);
            f.chevron(PURE_WHITE, 10);
            f.star(4, 9, RED);
        }

        // Oceania & Territories
        "as" => {
            f.fill(NAVY);
            for y in 0..H {
                let d = (y as i32 - 9).abs() * 2;
                let start_x = d.min(W as i32) as u32;
                f.rect(start_x, y, W, y + 1, CRIMSON);
                if start_x + 2 < W {
                    f.rect(start_x + 2, y, W, y + 1, PURE_WHITE);
                }
            }
            f.rect(17, 7, 21, 11, BROWN);
        }
        "ck" => {
            f.union_canton(NAVY);
            for &(sx, sy) in &[
                (18u32, 6u32),
                (20, 8),
                (20, 11),
                (18, 13),
                (16, 11),
                (16, 8),
            ] {
                f.px(sx, sy, PURE_WHITE);
            }
        }
        "fj" => {
            f.union_canton(SKY);
            f.rect(16, 7, 20, 12, PURE_WHITE);
            f.rect(17, 8, 19, 10, RED);
        }
        "fm" => {
            f.fill(SKY);
            f.px(12, 4, PURE_WHITE);
            f.px(12, 13, PURE_WHITE);
            f.px(7, 9, PURE_WHITE);
            f.px(17, 9, PURE_WHITE);
        }
        "gu" => {
            f.fill(RED);
            f.rect(1, 1, W - 1, H - 1, NAVY);
            f.disc(12, 9, 12, SKY);
            f.rect(10, 10, 14, 12, GREEN);
        }
        "ki" => {
            f.h2(RED, AZURE);
            f.rect(0, 11, W, 13, PURE_WHITE);
            f.rect(0, 15, W, 16, PURE_WHITE);
            f.disc(12, 8, 10, GOLD);
            f.px(12, 3, GOLD);
        }
        "mh" => {
            f.fill(NAVY);
            f.diag_bl_tr(NAVY, NAVY, Some(ORANGE), Some(PURE_WHITE));
            f.star(5, 4, PURE_WHITE);
        }
        "mp" => {
            f.fill(AZURE);
            f.disc(12, 9, 10, GREY);
            f.star(12, 9, PURE_WHITE);
        }
        "nc" => {
            f.h3(BLUE, RED, DKGREEN);
            f.disc(8, 9, 12, GOLD);
            f.rect(7, 6, 9, 12, BLACK);
        }
        "nf" => {
            f.v3(DKGREEN, PURE_WHITE, DKGREEN);
            f.rect(11, 5, 13, 13, DKGREEN);
            f.rect(10, 8, 14, 11, DKGREEN);
        }
        "nr" => {
            f.fill(NAVY);
            f.rect(0, 8, W, 10, GOLD);
            f.star(6, 13, PURE_WHITE);
        }
        "nu" => {
            f.union_canton(GOLD);
            f.px(6, 4, GOLD);
            f.px(2, 4, GOLD);
            f.px(10, 4, GOLD);
            f.px(6, 1, GOLD);
            f.px(6, 7, GOLD);
        }
        "nz" => {
            f.union_canton(NAVY);
            for &(sx, sy) in &[(18u32, 4u32), (21, 7), (16, 8), (18, 13)] {
                f.px(sx, sy, RED);
            }
        }
        "pf" => {
            f.h3_w(RED, PURE_WHITE, RED);
            f.disc(12, 9, 12, GOLD);
            f.rect(10, 10, 14, 12, AZURE);
        }
        "pg" => {
            f.diag_tl_br(RED, BLACK, None, None);
            f.px(17, 5, GOLD);
            f.px(19, 6, GOLD);
            f.px(5, 10, PURE_WHITE);
            f.px(7, 13, PURE_WHITE);
            f.px(4, 14, PURE_WHITE);
        }
        "pn" => {
            f.union_canton(NAVY);
            f.rect(16, 7, 20, 12, AZURE);
            f.rect(17, 9, 19, 12, GREEN);
        }
        "pw" => {
            f.fill(SKY);
            f.disc(10, 9, 20, YELLOW);
        }
        "sb" => {
            f.diag_bl_tr(BLUE, DKGREEN, Some(GOLD), None);
            f.px(3, 3, PURE_WHITE);
            f.px(7, 3, PURE_WHITE);
            f.px(5, 5, PURE_WHITE);
            f.px(3, 7, PURE_WHITE);
            f.px(7, 7, PURE_WHITE);
        }
        "tf" => {
            f.french_canton(NAVY);
            f.rect(15, 7, 19, 13, PURE_WHITE);
            f.px(13, 14, PURE_WHITE);
            f.px(17, 15, PURE_WHITE);
            f.px(21, 14, PURE_WHITE);
        }
        "tk" => {
            f.fill(NAVY);
            f.rect(9, 12, 20, 14, GOLD);
            f.rect(12, 6, 18, 11, GOLD);
            f.px(4, 4, PURE_WHITE);
            f.px(7, 7, PURE_WHITE);
            f.px(4, 10, PURE_WHITE);
        }
        "to" => {
            f.fill(CRIMSON);
            f.rect(0, 0, 10, 9, PURE_WHITE);
            f.rect(4, 2, 6, 7, CRIMSON);
            f.rect(2, 4, 8, 5, CRIMSON);
        }
        "tv" => {
            f.union_canton(SKY);
            for &(sx, sy) in &[(14u32, 13u32), (17, 11), (19, 13), (21, 9), (21, 4)] {
                f.px(sx, sy, GOLD);
            }
        }
        "vu" => {
            f.h2(RED, GREEN);
            f.rect(0, 7, W, 11, BLACK);
            f.rect(0, 8, W, 10, GOLD);
            f.chevron(BLACK, 11);
            f.px(4, 9, GOLD);
        }
        "wf" => {
            f.french_canton(RED);
            f.rect(16, 7, 18, 11, PURE_WHITE);
            f.rect(14, 8, 20, 10, PURE_WHITE);
        }
        "ws" => {
            f.fill(CRIMSON);
            f.rect(0, 0, 11, 9, NAVY);
            f.px(5, 2, PURE_WHITE);
            f.px(3, 4, PURE_WHITE);
            f.px(7, 4, PURE_WHITE);
            f.px(5, 7, PURE_WHITE);
        }
        "aq" => {
            f.fill(SKY);
            f.disc(12, 9, 18, PURE_WHITE);
        }

        _ => return None,
    }

    let mut out = Vec::with_capacity(512);
    PngEncoder::new(&mut out)
        .write_image(f.0.as_raw(), W, H, image::ExtendedColorType::Rgba8)
        .ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::render_flag_png;
    use crate::state::ISO_COUNTRIES;

    #[test]
    fn renders_valid_png_for_all_250_iso_and_eu_codes() {
        for &(code, _, _) in ISO_COUNTRIES {
            let png = render_flag_png(code)
                .unwrap_or_else(|| panic!("render_flag_png returned None for {code}"));
            assert!(
                png.starts_with(b"\x89PNG\r\n\x1a\n"),
                "bad PNG header for {code}"
            );
            assert!(png.len() > 64, "suspiciously tiny PNG for {code}");
        }
        assert_eq!(render_flag_png("uk"), render_flag_png("gb"));
        assert_ne!(render_flag_png("ro"), render_flag_png("md"));
        assert!(render_flag_png("").is_none());
        assert!(render_flag_png("auto").is_none());
        assert!(render_flag_png("xx").is_none());
    }
}
