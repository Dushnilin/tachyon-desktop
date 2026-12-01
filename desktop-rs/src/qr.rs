//! Минимальный pure-Rust генератор QR-кодов (Byte mode, ECC Level L, PNG через `image`).

use anyhow::{Result, bail};
use image::{ImageFormat, Rgb, RgbImage};
use std::io::Cursor;

#[derive(Clone, Copy)]
struct VersionSpec {
    version: usize,
    size: usize,
    data_codewords: usize,
    ecc_codewords: usize,
    alignment_centers: &'static [usize],
}

// Поддерживаем версии 1..=14 (Byte mode, ECC Level L: до 458 байт — покрывает любые URI/подписки).
const VERSION_SPECS: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        size: 21,
        data_codewords: 19,
        ecc_codewords: 7,
        alignment_centers: &[],
    },
    VersionSpec {
        version: 2,
        size: 25,
        data_codewords: 34,
        ecc_codewords: 10,
        alignment_centers: &[6, 18],
    },
    VersionSpec {
        version: 3,
        size: 29,
        data_codewords: 55,
        ecc_codewords: 15,
        alignment_centers: &[6, 22],
    },
    VersionSpec {
        version: 4,
        size: 33,
        data_codewords: 80,
        ecc_codewords: 20,
        alignment_centers: &[6, 26],
    },
    VersionSpec {
        version: 5,
        size: 37,
        data_codewords: 108,
        ecc_codewords: 26,
        alignment_centers: &[6, 30],
    },
    VersionSpec {
        version: 6,
        size: 41,
        data_codewords: 136,
        ecc_codewords: 18,
        alignment_centers: &[6, 34],
    },
    VersionSpec {
        version: 7,
        size: 45,
        data_codewords: 156,
        ecc_codewords: 20,
        alignment_centers: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        size: 49,
        data_codewords: 194,
        ecc_codewords: 24,
        alignment_centers: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        size: 53,
        data_codewords: 232,
        ecc_codewords: 30,
        alignment_centers: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        size: 57,
        data_codewords: 274,
        ecc_codewords: 18,
        alignment_centers: &[6, 28, 50],
    },
    VersionSpec {
        version: 11,
        size: 61,
        data_codewords: 324,
        ecc_codewords: 20,
        alignment_centers: &[6, 30, 54],
    },
    VersionSpec {
        version: 12,
        size: 65,
        data_codewords: 370,
        ecc_codewords: 24,
        alignment_centers: &[6, 32, 58],
    },
    VersionSpec {
        version: 13,
        size: 69,
        data_codewords: 428,
        ecc_codewords: 26,
        alignment_centers: &[6, 34, 62],
    },
    VersionSpec {
        version: 14,
        size: 73,
        data_codewords: 461,
        ecc_codewords: 30,
        alignment_centers: &[6, 26, 46, 66],
    },
];

// (g1_blocks, g1_data_cw, g2_blocks, g2_data_cw) для версий 1..=14 ECC-L
const BLOCK_LAYOUTS: &[(usize, usize, usize, usize)] = &[
    (1, 19, 0, 0),
    (1, 34, 0, 0),
    (1, 55, 0, 0),
    (1, 80, 0, 0),
    (1, 108, 0, 0),
    (2, 68, 0, 0),
    (2, 78, 0, 0),
    (2, 97, 0, 0),
    (2, 116, 0, 0),
    (2, 68, 2, 69),
    (4, 81, 0, 0),
    (2, 92, 2, 93),
    (4, 107, 0, 0),
    (3, 115, 1, 116),
];

const GF_POLY: u16 = 0x11D;

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (GF_POLY & 0xFF) as u8;
        }
        b >>= 1;
    }
    res
}

fn rs_generator_poly(deg: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..deg {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &c) in poly.iter().enumerate() {
            next[i] ^= c;
            next[i + 1] ^= gf_mul(c, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], ecc_len: usize) -> Vec<u8> {
    let poly = rs_generator_poly(ecc_len);
    let mut rem = vec![0u8; ecc_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[ecc_len - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(poly.iter().skip(1)) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn push_bits(buf: &mut Vec<u8>, bit_len: &mut usize, val: u32, count: usize) {
    for i in (0..count).rev() {
        let bit = ((val >> i) & 1) as u8;
        let byte_idx = *bit_len / 8;
        let bit_idx = 7 - (*bit_len % 8);
        if byte_idx >= buf.len() {
            buf.push(0);
        }
        buf[byte_idx] |= bit << bit_idx;
        *bit_len += 1;
    }
}

fn build_codewords(payload: &[u8]) -> Result<(VersionSpec, Vec<u8>)> {
    let mut chosen = None;
    for (idx, spec) in VERSION_SPECS.iter().enumerate() {
        let count_bits = if spec.version <= 9 { 8 } else { 16 };
        let header_bits = 4 + count_bits;
        let cap_bytes = (spec.data_codewords * 8 - header_bits) / 8;
        if payload.len() <= cap_bytes {
            chosen = Some((idx, *spec, count_bits));
            break;
        }
    }
    let Some((ver_idx, spec, count_bits)) = chosen else {
        bail!("Слишком длинная строка для QR ({} байт)", payload.len());
    };

    let mut data = Vec::with_capacity(spec.data_codewords);
    let mut bit_len = 0usize;
    // Mode indicator: 0100 (Byte mode)
    push_bits(&mut data, &mut bit_len, 0b0100, 4);
    push_bits(&mut data, &mut bit_len, payload.len() as u32, count_bits);
    for &b in payload {
        push_bits(&mut data, &mut bit_len, u32::from(b), 8);
    }
    let max_bits = spec.data_codewords * 8;
    let term = (max_bits - bit_len).min(4);
    push_bits(&mut data, &mut bit_len, 0, term);
    while !bit_len.is_multiple_of(8) {
        push_bits(&mut data, &mut bit_len, 0, 1);
    }
    let mut pad_idx = 0usize;
    while data.len() < spec.data_codewords {
        data.push(if pad_idx.is_multiple_of(2) {
            0xEC
        } else {
            0x11
        });
        pad_idx += 1;
    }

    let (g1_blocks, g1_len, g2_blocks, g2_len) = BLOCK_LAYOUTS[ver_idx];
    let mut blocks: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(g1_blocks + g2_blocks);
    let mut offset = 0usize;
    for _ in 0..g1_blocks {
        let slice = data[offset..offset + g1_len].to_vec();
        offset += g1_len;
        let ecc = rs_remainder(&slice, spec.ecc_codewords);
        blocks.push((slice, ecc));
    }
    for _ in 0..g2_blocks {
        let slice = data[offset..offset + g2_len].to_vec();
        offset += g2_len;
        let ecc = rs_remainder(&slice, spec.ecc_codewords);
        blocks.push((slice, ecc));
    }

    let max_data_len = g1_len.max(g2_len);
    let mut interleaved =
        Vec::with_capacity(spec.data_codewords + blocks.len() * spec.ecc_codewords);
    for i in 0..max_data_len {
        for (d, _) in &blocks {
            if let Some(&b) = d.get(i) {
                interleaved.push(b);
            }
        }
    }
    for i in 0..spec.ecc_codewords {
        for (_, e) in &blocks {
            interleaved.push(e[i]);
        }
    }

    Ok((spec, interleaved))
}

struct QrMatrix {
    size: usize,
    modules: Vec<bool>,
    is_func: Vec<bool>,
}

impl QrMatrix {
    fn new(size: usize) -> Self {
        Self {
            size,
            modules: vec![false; size * size],
            is_func: vec![false; size * size],
        }
    }

    fn set_func(&mut self, x: usize, y: usize, val: bool) {
        let idx = y * self.size + x;
        self.modules[idx] = val;
        self.is_func[idx] = true;
    }

    fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    fn draw_finder(&mut self, cx: usize, cy: usize) {
        for dy in -4isize..=4 {
            for dx in -4isize..=4 {
                let x = cx as isize + dx;
                let y = cy as isize + dy;
                if x < 0 || y < 0 || x >= self.size as isize || y >= self.size as isize {
                    continue;
                }
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist <= 3;
                self.set_func(x as usize, y as usize, dark);
            }
        }
    }

    fn draw_alignment(&mut self, cx: usize, cy: usize) {
        for dy in -2isize..=2 {
            for dx in -2isize..=2 {
                let dist = dx.abs().max(dy.abs());
                self.set_func(
                    (cx as isize + dx) as usize,
                    (cy as isize + dy) as usize,
                    dist != 1,
                );
            }
        }
    }

    fn setup_function_patterns(&mut self, spec: &VersionSpec) {
        self.draw_finder(3, 3);
        self.draw_finder(self.size - 4, 3);
        self.draw_finder(3, self.size - 4);

        for i in 8..self.size - 8 {
            let dark = i % 2 == 0;
            self.set_func(i, 6, dark);
            self.set_func(6, i, dark);
        }

        let centers = spec.alignment_centers;
        for (iy, &cy) in centers.iter().enumerate() {
            for (ix, &cx) in centers.iter().enumerate() {
                let is_corner = (ix == 0 && iy == 0)
                    || (ix == 0 && iy == centers.len() - 1)
                    || (ix == centers.len() - 1 && iy == 0);
                if !is_corner {
                    self.draw_alignment(cx, cy);
                }
            }
        }

        // Резервируем форматные модули + dark module
        for i in 0..9 {
            if i != 6 {
                self.set_func(8, i, false);
                self.set_func(i, 8, false);
            }
        }
        for i in self.size - 8..self.size {
            self.set_func(i, 8, false);
            self.set_func(8, i, false);
        }
        self.set_func(8, self.size - 8, true);

        if spec.version >= 7 {
            for i in 0..6 {
                for j in 0..3 {
                    self.set_func(self.size - 11 + j, i, false);
                    self.set_func(i, self.size - 11 + j, false);
                }
            }
        }
    }

    fn draw_codewords(&mut self, codewords: &[u8]) {
        let mut bit_idx = 0usize;
        let total_bits = codewords.len() * 8;
        let mut x = self.size as isize - 1;
        let mut upward = true;
        while x > 0 {
            if x == 6 {
                x -= 1;
            }
            for i in 0..self.size {
                let y = if upward { self.size - 1 - i } else { i };
                for dx in [0isize, -1] {
                    let xx = (x + dx) as usize;
                    let idx = y * self.size + xx;
                    if !self.is_func[idx] {
                        let dark = if bit_idx < total_bits {
                            let byte = codewords[bit_idx / 8];
                            ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                        } else {
                            false
                        };
                        self.modules[idx] = dark;
                        bit_idx += 1;
                    }
                }
            }
            x -= 2;
            upward = !upward;
        }
    }

    fn draw_format_bits(&mut self, mask: u8) {
        // ECC Level L (01), 3-bit mask -> BCH(15, 5) + XOR 0x5412
        let data = ((0b01u32) << 3) | u32::from(mask & 7);
        let mut rem = data << 10;
        for i in (0..5).rev() {
            if ((rem >> (i + 10)) & 1) != 0 {
                rem ^= 0x537 << i;
            }
        }
        let bits = ((data << 10) | rem) ^ 0x5412;

        for i in 0..=5 {
            self.set_func(8, i, ((bits >> i) & 1) != 0);
        }
        self.set_func(8, 7, ((bits >> 6) & 1) != 0);
        self.set_func(8, 8, ((bits >> 7) & 1) != 0);
        self.set_func(7, 8, ((bits >> 8) & 1) != 0);
        for i in 9..15 {
            self.set_func(14 - i, 8, ((bits >> i) & 1) != 0);
        }

        for i in 0..8 {
            self.set_func(self.size - 1 - i, 8, ((bits >> i) & 1) != 0);
        }
        for i in 8..15 {
            self.set_func(8, self.size - 15 + i, ((bits >> i) & 1) != 0);
        }
        self.set_func(8, self.size - 8, true);
    }

    fn draw_version_bits(&mut self, version: usize) {
        if version < 7 {
            return;
        }
        let mut rem = version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        let bits = ((version as u32) << 12) | rem;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = self.size - 11 + (i % 3);
            let b = i / 3;
            self.set_func(a, b, dark);
            self.set_func(b, a, dark);
        }
    }

    fn apply_mask(&mut self, mask: u8) {
        for y in 0..self.size {
            for x in 0..self.size {
                let idx = y * self.size + x;
                if self.is_func[idx] {
                    continue;
                }
                let invert = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => ((x / 3) + (y / 2)) % 2 == 0,
                    5 => (x * y) % 2 + (x * y) % 3 == 0,
                    6 => ((x * y) % 2 + (x * y) % 3) % 2 == 0,
                    _ => ((x + y) % 2 + (x * y) % 3) % 2 == 0,
                };
                if invert {
                    self.modules[idx] = !self.modules[idx];
                }
            }
        }
    }

    fn penalty_score(&self) -> usize {
        let mut penalty = 0usize;
        // Правило 1: 5+ одинаковых модулей подряд
        for y in 0..self.size {
            let mut run_len = 0usize;
            let mut run_val = false;
            for x in 0..self.size {
                let v = self.get(x, y);
                if x == 0 || v != run_val {
                    if run_len >= 5 {
                        penalty += 3 + (run_len - 5);
                    }
                    run_val = v;
                    run_len = 1;
                } else {
                    run_len += 1;
                }
            }
            if run_len >= 5 {
                penalty += 3 + (run_len - 5);
            }
        }
        for x in 0..self.size {
            let mut run_len = 0usize;
            let mut run_val = false;
            for y in 0..self.size {
                let v = self.get(x, y);
                if y == 0 || v != run_val {
                    if run_len >= 5 {
                        penalty += 3 + (run_len - 5);
                    }
                    run_val = v;
                    run_len = 1;
                } else {
                    run_len += 1;
                }
            }
            if run_len >= 5 {
                penalty += 3 + (run_len - 5);
            }
        }
        // Правило 2: блоки 2x2
        for y in 0..self.size - 1 {
            for x in 0..self.size - 1 {
                let v = self.get(x, y);
                if v == self.get(x + 1, y) && v == self.get(x, y + 1) && v == self.get(x + 1, y + 1)
                {
                    penalty += 3;
                }
            }
        }
        penalty
    }
}

pub fn encode_qr_matrix(data: &str) -> Result<(usize, Vec<bool>)> {
    let (spec, codewords) = build_codewords(data.as_bytes())?;
    let mut best_score = usize::MAX;
    let mut best_modules = Vec::new();
    for mask in 0u8..8 {
        let mut m = QrMatrix::new(spec.size);
        m.setup_function_patterns(&spec);
        m.draw_codewords(&codewords);
        m.apply_mask(mask);
        m.draw_format_bits(mask);
        m.draw_version_bits(spec.version);
        let score = m.penalty_score();
        if score < best_score {
            best_score = score;
            best_modules = m.modules;
        }
    }
    Ok((spec.size, best_modules))
}

/// Генерирует PNG-изображение QR-кода (тихая зона 4 модуля, `module_px` пикселей на модуль).
pub fn encode_qr_png(data: &str, module_px: u32) -> Result<Vec<u8>> {
    let px = module_px.clamp(2, 16);
    let (size, modules) = encode_qr_matrix(data)?;
    let quiet = 4u32;
    let side = (size as u32 + quiet * 2) * px;
    let mut img = RgbImage::from_pixel(side, side, Rgb([255, 255, 255]));
    for y in 0..size {
        for x in 0..size {
            if modules[y * size + x] {
                let x0 = (x as u32 + quiet) * px;
                let y0 = (y as u32 + quiet) * px;
                for py in y0..y0 + px {
                    for px_i in x0..x0 + px {
                        img.put_pixel(px_i, py, Rgb([17, 19, 24]));
                    }
                }
            }
        }
    }
    let mut out = Vec::new();
    let mut cursor = Cursor::new(&mut out);
    img.write_to(&mut cursor, ImageFormat::Png)?;
    Ok(out)
}

fn format_bch(ecc_bits: u32, mask: u8) -> u32 {
    let data = ((ecc_bits & 3) << 3) | u32::from(mask & 7);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if ((rem >> (i + 10)) & 1) != 0 {
            rem ^= 0x537 << i;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn decode_mask_from_grid(size: usize, modules: &[bool]) -> Result<(u8, u8)> {
    let mut raw1 = 0u32;
    let get = |x: usize, y: usize| -> u32 { u32::from(modules[y * size + x]) };
    for i in 0..=5 {
        raw1 |= get(8, i) << i;
    }
    raw1 |= get(8, 7) << 6;
    raw1 |= get(8, 8) << 7;
    raw1 |= get(7, 8) << 8;
    for i in 9..15 {
        raw1 |= get(14 - i, 8) << i;
    }

    let mut raw2 = 0u32;
    for i in 0..8 {
        raw2 |= get(size - 1 - i, 8) << i;
    }
    for i in 8..15 {
        raw2 |= get(8, size - 15 + i) << i;
    }

    let mut best = (0u8, 0u8, u32::MAX);
    for ecc in 0..4u8 {
        for mask in 0..8u8 {
            let candidate = format_bch(u32::from(ecc), mask);
            let d1 = (raw1 ^ candidate).count_ones();
            let d2 = (raw2 ^ candidate).count_ones();
            let dist = d1.min(d2);
            if dist < best.2 {
                best = (ecc, mask, dist);
            }
        }
    }
    if best.2 > 3 {
        bail!("Не удалось распознать форматные биты QR");
    }
    Ok((best.0, best.1))
}

fn read_bits(data: &[u8], bit_pos: &mut usize, count: usize) -> Option<u32> {
    if *bit_pos + count > data.len() * 8 {
        return None;
    }
    let mut v = 0u32;
    for _ in 0..count {
        let byte = data[*bit_pos / 8];
        let bit = (byte >> (7 - (*bit_pos % 8))) & 1;
        v = (v << 1) | u32::from(bit);
        *bit_pos += 1;
    }
    Some(v)
}

/// Декодирует QR-код из PNG-изображения (поддерживает версии 1..=14 ECC-L).
pub fn decode_qr_png(bytes: &[u8]) -> Result<String> {
    let img = image::load_from_memory(bytes)
        .map_err(|e| anyhow::anyhow!("Некорректное изображение QR: {e}"))?
        .to_luma8();
    let (w, h) = img.dimensions();
    if w < 21 || h < 21 {
        bail!("Изображение слишком мало для QR");
    }
    let is_dark = |x: u32, y: u32| -> bool { img.get_pixel(x, y)[0] < 128 };

    let mut min_x = w;
    let mut min_y = h;
    let mut max_x = 0u32;
    let mut max_y = 0u32;
    for y in 0..h {
        for x in 0..w {
            if is_dark(x, y) {
                min_x = min_x.min(x);
                min_y = min_y.min(y);
                max_x = max_x.max(x);
                max_y = max_y.max(y);
            }
        }
    }
    if min_x >= max_x || min_y >= max_y {
        bail!("QR-матрица не найдена на изображении");
    }
    let span_w = (max_x - min_x + 1) as f64;
    let span_h = (max_y - min_y + 1) as f64;

    let mut top_finder_px = 0u32;
    for x in min_x..=max_x {
        if is_dark(x, min_y) {
            top_finder_px += 1;
        } else {
            break;
        }
    }
    if top_finder_px < 7 {
        bail!("Не найден верхний левый маркер QR");
    }
    let est_size = (span_w / (f64::from(top_finder_px) / 7.0)).round() as isize;

    let (ver_idx, spec) = VERSION_SPECS
        .iter()
        .enumerate()
        .min_by_key(|(_, s)| (s.size as isize - est_size).abs())
        .ok_or_else(|| anyhow::anyhow!("Неподдерживаемый размер QR"))?;

    let mod_w = span_w / spec.size as f64;
    let mod_h = span_h / spec.size as f64;
    let mut modules = vec![false; spec.size * spec.size];
    for y in 0..spec.size {
        let py = (min_y as f64 + (y as f64 + 0.5) * mod_h)
            .floor()
            .clamp(0.0, (h - 1) as f64) as u32;
        for x in 0..spec.size {
            let px = (min_x as f64 + (x as f64 + 0.5) * mod_w)
                .floor()
                .clamp(0.0, (w - 1) as f64) as u32;
            modules[y * spec.size + x] = is_dark(px, py);
        }
    }

    let (ecc_bits, mask) = decode_mask_from_grid(spec.size, &modules)?;
    if ecc_bits != 0b01 {
        bail!("Поддерживается декодирование QR только с уровнем коррекции L");
    }

    let mut qm = QrMatrix::new(spec.size);
    qm.setup_function_patterns(spec);
    qm.modules = modules;
    qm.apply_mask(mask);

    let (g1_blocks, g1_len, g2_blocks, g2_len) = BLOCK_LAYOUTS[ver_idx];
    let total_cw = spec.data_codewords + (g1_blocks + g2_blocks) * spec.ecc_codewords;
    let mut raw_cw = vec![0u8; total_cw];
    let mut bit_idx = 0usize;
    let mut x = spec.size as isize - 1;
    let mut upward = true;
    while x > 0 && bit_idx < total_cw * 8 {
        if x == 6 {
            x -= 1;
        }
        for i in 0..spec.size {
            let y = if upward { spec.size - 1 - i } else { i };
            for dx in [0isize, -1] {
                let xx = (x + dx) as usize;
                let idx = y * spec.size + xx;
                if !qm.is_func[idx] && bit_idx < total_cw * 8 {
                    if qm.modules[idx] {
                        raw_cw[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
                    }
                    bit_idx += 1;
                }
            }
        }
        x -= 2;
        upward = !upward;
    }

    let total_blocks = g1_blocks + g2_blocks;
    let mut block_data: Vec<Vec<u8>> = Vec::with_capacity(total_blocks);
    for b in 0..total_blocks {
        let len = if b < g1_blocks { g1_len } else { g2_len };
        block_data.push(Vec::with_capacity(len));
    }
    let max_len = g1_len.max(g2_len);
    let mut cw_pos = 0usize;
    for i in 0..max_len {
        for (b_idx, buf) in block_data.iter_mut().enumerate() {
            let target_len = if b_idx < g1_blocks { g1_len } else { g2_len };
            if i < target_len && cw_pos < raw_cw.len() {
                buf.push(raw_cw[cw_pos]);
                cw_pos += 1;
            }
        }
    }
    let mut data = Vec::with_capacity(spec.data_codewords);
    for buf in block_data {
        data.extend_from_slice(&buf);
    }

    let mut pos = 0usize;
    let mode = read_bits(&data, &mut pos, 4).ok_or_else(|| anyhow::anyhow!("Пустой QR-поток"))?;
    match mode {
        0b0100 => {
            let count_bits = if spec.version <= 9 { 8 } else { 16 };
            let len = read_bits(&data, &mut pos, count_bits)
                .ok_or_else(|| anyhow::anyhow!("Повреждённый заголовок длины QR"))?
                as usize;
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                let b = read_bits(&data, &mut pos, 8)
                    .ok_or_else(|| anyhow::anyhow!("Обрезанный поток байтов QR"))?
                    as u8;
                out.push(b);
            }
            String::from_utf8(out).map_err(|e| anyhow::anyhow!("Некорректный UTF-8 в QR: {e}"))
        }
        0b0010 => {
            const ALNUM: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
            let count_bits = if spec.version <= 9 { 9 } else { 11 };
            let mut rem = read_bits(&data, &mut pos, count_bits)
                .ok_or_else(|| anyhow::anyhow!("Повреждённая длина QR"))?
                as usize;
            let mut out = String::with_capacity(rem);
            while rem >= 2 {
                let pair = read_bits(&data, &mut pos, 11)
                    .ok_or_else(|| anyhow::anyhow!("Обрезанные данные QR"))?
                    as usize;
                out.push(char::from(ALNUM[(pair / 45).min(44)]));
                out.push(char::from(ALNUM[pair % 45]));
                rem -= 2;
            }
            if rem == 1 {
                let single = read_bits(&data, &mut pos, 6)
                    .ok_or_else(|| anyhow::anyhow!("Обрезанный символ QR"))?
                    as usize;
                out.push(char::from(ALNUM[single.min(44)]));
            }
            Ok(out)
        }
        _ => bail!("Неподдерживаемый режим QR ({mode:#06b})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_vless_and_subscription_to_png() {
        let png1 = encode_qr_png("vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality#TestNode", 6)
            .expect("vless qr");
        assert!(png1.starts_with(&[0x89, b'P', b'N', b'G']));

        let png2 = encode_qr_png("https://example.org/sub/abcdef123456", 5).expect("https qr");
        assert!(png2.starts_with(&[0x89, b'P', b'N', b'G']));

        let (sz, mods) = encode_qr_matrix("https://example.org").expect("matrix");
        assert!(sz >= 21);
        assert_eq!(mods.len(), sz * sz);
    }

    #[test]
    fn roundtrips_short_and_ticket_qr_png() {
        let payloads = [
            "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=tcp&security=reality#Node1",
            "tachyon://ticket/eyJ2IjoxLCJzb3VyY2UiOiJkZXNrdG9wIiwibmFtZSI6IlRhY2h5b24iLCJzdWJzY3JpcHRpb25zIjpbeyJuYW1lIjoiU3ViMSIsInVybCI6Imh0dHBzOi8vZXhhbXBsZS5vcmcvc3ViIiwiaW50ZXJ2YWxfbWluIjozNjB9XX0",
        ];
        for p in payloads {
            let png = encode_qr_png(p, 4).expect("encode qr png");
            let decoded = decode_qr_png(&png).expect("decode qr png");
            assert_eq!(decoded, p);
        }
    }
}
