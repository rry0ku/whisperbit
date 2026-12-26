//! Content-adaptive S-UNIWARD embedding cost map (Holub, Fridrich & Denemark 2014).
//!
//! Uses Daubechies-8 (`db8`) 1D low-pass (`h`) and high-pass (`g`) wavelet
//! filters to compute separable 2D directional residuals (`LH`, `HL`, `HH`).
//! Smooth/flat regions receive high embedding cost, while noisy/textured regions
//! receive low cost so [`crate::stc::stc_embed`] concentrates changes where
//! they are hardest to model statistically.

/// Wet cost assigned to saturated boundary values (`0` or max value).
pub const WET_COST: f64 = 1.0e6;

/// Daubechies-8 (`db8`, 16 taps) decomposition low-pass filter coefficients.
const DB8_LO_D: [f64; 16] = [
    -0.0001174767841248,
    0.0006754494064506,
    -0.0003917403733770,
    -0.0048703529934520,
    0.0087460940474061,
    0.0139810279173995,
    -0.0440882539307952,
    -0.0173693010018083,
    0.1287474266204837,
    0.0004724845739124,
    -0.2840155429615709,
    -0.0158291052563816,
    0.5853546836541907,
    0.6756307362972904,
    0.3128715909143031,
    0.0544158422431049,
];

fn db8_hi_d() -> [f64; 16] {
    let mut g = [0.0f64; 16];
    for i in 0usize..16 {
        let sign = if i.is_multiple_of(2) { -1.0 } else { 1.0 };
        g[i] = sign * DB8_LO_D[15 - i];
    }
    g
}

#[inline]
fn reflect_index(idx: isize, len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    let l = len as isize;
    let mut i = idx;
    while i < 0 || i >= l {
        if i < 0 {
            i = -i - 1;
        } else {
            i = 2 * l - i - 1;
        }
    }
    i as usize
}

/// Apply 1D convolution with reflection padding along rows (`horizontal = true`) or columns.
fn convolve_1d(
    src: &[f64],
    width: usize,
    height: usize,
    kernel: &[f64; 16],
    horizontal: bool,
) -> Vec<f64> {
    let mut dst = vec![0.0f64; width * height];
    let half = 8isize;
    if horizontal {
        for y in 0..height {
            let row = y * width;
            for x in 0..width {
                let mut acc = 0.0f64;
                for (k, &w) in kernel.iter().enumerate() {
                    let sx = reflect_index(x as isize + k as isize - half, width);
                    acc += w * src[row + sx];
                }
                dst[row + x] = acc;
            }
        }
    } else {
        for y in 0..height {
            let row = y * width;
            for x in 0..width {
                let mut acc = 0.0f64;
                for (k, &w) in kernel.iter().enumerate() {
                    let sy = reflect_index(y as isize + k as isize - half, height);
                    acc += w * src[sy * width + x];
                }
                dst[row + x] = acc;
            }
        }
    }
    dst
}

/// Compute per-pixel S-UNIWARD embedding costs for a single channel plane.
///
/// `plane` must have length `width * height`. Returns a `Vec<f64>` of the same length.
pub fn suniward_costs(plane: &[f64], width: usize, height: usize, max_val: f64) -> Vec<f64> {
    let n = width * height;
    if n == 0 || plane.len() != n {
        return vec![1.0; plane.len()];
    }

    let g = db8_hi_d();
    let h_lo = convolve_1d(plane, width, height, &DB8_LO_D, true);
    let h_hi = convolve_1d(plane, width, height, &g, true);

    // Three directional subbands: LH, HL, HH
    let lh = convolve_1d(&h_lo, width, height, &g, false);
    let hl = convolve_1d(&h_hi, width, height, &DB8_LO_D, false);
    let hh = convolve_1d(&h_hi, width, height, &g, false);

    let mut costs = vec![0.0f64; n];
    for i in 0..n {
        let v = plane[i];
        if v <= 0.0 || v >= max_val {
            costs[i] = WET_COST;
        } else {
            // Inverse residual activity: textured regions have large |W|, giving low cost.
            costs[i] = (1.0 / (1.0 + lh[i].abs()))
                + (1.0 / (1.0 + hl[i].abs()))
                + (1.0 / (1.0 + hh[i].abs()));
        }
    }
    costs
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn textured_region_has_lower_cost_than_flat_region() {
        let w = 32usize;
        let h = 32usize;
        let mut plane = vec![128.0f64; w * h];
        // Make right half high-contrast checkerboard texture
        for y in 0..h {
            for x in (w / 2)..w {
                plane[y * w + x] = if (x + y) % 2 == 0 { 60.0 } else { 200.0 };
            }
        }
        let costs = suniward_costs(&plane, w, h, 255.0);
        let costs_ref = &costs;
        let flat_avg: f64 = (4..h - 4)
            .flat_map(|y| (4..(w / 2 - 4)).map(move |x| costs_ref[y * w + x]))
            .sum::<f64>();
        let tex_avg: f64 = (4..h - 4)
            .flat_map(|y| ((w / 2 + 4)..(w - 4)).map(move |x| costs_ref[y * w + x]))
            .sum::<f64>();
        assert!(
            tex_avg < flat_avg * 0.6,
            "expected textured region to have lower cost (tex={tex_avg:.2}, flat={flat_avg:.2})"
        );
    }
}
