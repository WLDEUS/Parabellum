//! Page size and transform math (pure; every input comes from the document).

use super::{DPI, MAX_PIXELS, MAX_SIDE};

/// Rectangle in PDF points, origin at the bottom left (same layout as `CGRect`).
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

/// Used when the document gives no usable page box.
const A4: Rect = Rect {
    x: 0.0,
    y: 0.0,
    w: 595.0,
    h: 842.0,
};

/// `x' = a·x + c·y + tx`, `y' = b·x + d·y + ty` (same layout as `CGAffineTransform`).
#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(C)]
pub struct Affine {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: f64,
    pub tx: f64,
    pub ty: f64,
}

/// Bitmap size and page → bitmap transform (bitmap origin at the bottom left, as in CoreGraphics).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    pub width: u32,
    pub height: u32,
    pub transform: Affine,
}

impl Rect {
    /// Positive size, finite and plausible coordinates.
    fn normalized(self) -> Option<Rect> {
        let r = Rect {
            x: self.x.min(self.x + self.w),
            y: self.y.min(self.y + self.h),
            w: self.w.abs(),
            h: self.h.abs(),
        };
        let sane = |v: f64| v.is_finite() && v.abs() <= 1e7;
        (sane(self.x) && sane(self.y) && sane(self.w) && sane(self.h) && r.w >= 1e-3 && r.h >= 1e-3)
            .then_some(r)
    }

    fn intersection(self, o: Rect) -> Option<Rect> {
        let (x, y) = (self.x.max(o.x), self.y.max(o.y));
        Rect {
            x,
            y,
            w: (self.x + self.w).min(o.x + o.w) - x,
            h: (self.y + self.h).min(o.y + o.h) - y,
        }
        .non_empty()
    }

    fn non_empty(self) -> Option<Rect> {
        (self.w > 0.0 && self.h > 0.0)
            .then_some(self)
            .and_then(Rect::normalized)
    }
}

/// Crop box limited to the media box; A4 when neither makes sense.
pub fn page_box(media: Rect, crop: Rect) -> Rect {
    match (media.normalized(), crop.normalized()) {
        (Some(m), Some(c)) => m.intersection(c).unwrap_or(m),
        (Some(r), None) | (None, Some(r)) => r,
        (None, None) => A4,
    }
}

/// Places a page box on a bitmap at [`DPI`], smaller when a limit requires it. `rotation` is the
/// clockwise `/Rotate` of the page; anything but a quarter turn counts as 0.
pub fn place(r: Rect, rotation: i32) -> Placement {
    let turn = rotation.rem_euclid(360);
    let (w, h) = if turn == 90 || turn == 270 {
        (r.h, r.w)
    } else {
        (r.w, r.h)
    };
    let side = f64::from(MAX_SIDE);
    let scale = (f64::from(DPI) / 72.0)
        .min(side / w.max(h))
        .min((f64::from(MAX_PIXELS) / (w * h)).sqrt());
    let px = |v: f64| (v * scale).round().clamp(1.0, side) as u32;
    let (mut width, mut height) = (px(w), px(h));
    // Rounding up can pass the limit by a fraction of a line.
    while width * height > MAX_PIXELS {
        if width > height {
            width -= 1;
        } else {
            height -= 1;
        }
    }
    let (sx, sy) = (f64::from(width) / w, f64::from(height) / h);
    let (x1, y1) = (r.x + r.w, r.y + r.h);
    let t = |a, b, c, d, tx, ty| Affine { a, b, c, d, tx, ty };
    let transform = match turn {
        90 => t(0.0, -sy, sx, 0.0, -r.y * sx, x1 * sy),
        180 => t(-sx, 0.0, 0.0, -sy, x1 * sx, y1 * sy),
        270 => t(0.0, sy, -sx, 0.0, y1 * sx, -r.x * sy),
        _ => t(sx, 0.0, 0.0, sy, -r.x * sx, -r.y * sy),
    };
    Placement {
        width,
        height,
        transform,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rect(x: f64, y: f64, w: f64, h: f64) -> Rect {
        Rect { x, y, w, h }
    }

    fn at(p: &Placement, x: f64, y: f64) -> (i64, i64) {
        let t = p.transform;
        (
            (t.a * x + t.c * y + t.tx).round() as i64,
            (t.b * x + t.d * y + t.ty).round() as i64,
        )
    }

    #[test]
    fn every_rotation_maps_the_corners() {
        // Letter page with a shifted origin: 1700 × 2200 px.
        let r = rect(10.0, 20.0, 612.0, 792.0);
        let bottom_left = |rot| {
            let p = place(r, rot);
            (p.width, p.height, at(&p, 10.0, 20.0), at(&p, 622.0, 812.0))
        };
        assert_eq!(bottom_left(0), (1700, 2200, (0, 0), (1700, 2200)));
        // Clockwise quarter turn: the bottom left corner goes to the top left.
        assert_eq!(bottom_left(90), (2200, 1700, (0, 1700), (2200, 0)));
        assert_eq!(bottom_left(180), (1700, 2200, (1700, 2200), (0, 0)));
        assert_eq!(bottom_left(270), (2200, 1700, (2200, 0), (0, 1700)));
        assert_eq!(bottom_left(-90), bottom_left(270));
        assert_eq!(bottom_left(450), bottom_left(90));
        assert_eq!(bottom_left(45), bottom_left(0));
        assert_eq!(bottom_left(i32::MIN).0, 1700);
    }

    #[test]
    fn size_limits_always_hold() {
        let sizes = [1e-3, 0.5, 1.0, 72.0, 612.0, 1247.1, 1800.0, 14_400.0, 1e7];
        for w in sizes {
            for h in sizes {
                for rot in [0, 90] {
                    let p = place(rect(-5.0, 3.0, w, h), rot);
                    assert!((1..=MAX_SIDE).contains(&p.width), "{w}x{h}: {p:?}");
                    assert!((1..=MAX_SIDE).contains(&p.height), "{w}x{h}: {p:?}");
                    assert!(p.width * p.height <= MAX_PIXELS, "{w}x{h}: {p:?}");
                }
            }
        }
    }

    #[test]
    fn silly_boxes_fall_back() {
        let ok = rect(0.0, 0.0, 612.0, 792.0);
        let nan = rect(f64::NAN, 0.0, 1.0, 1.0);
        let inf = rect(0.0, 0.0, f64::INFINITY, 1.0);
        let empty = rect(0.0, 0.0, 0.0, 0.0);
        for bad in [nan, inf, empty, rect(1e9, 0.0, 10.0, 10.0)] {
            assert_eq!(page_box(bad, bad), A4);
            assert_eq!(page_box(ok, bad), ok);
            assert_eq!(page_box(bad, ok), ok);
        }
        // Crop box limited to the media box; ignored when outside; reversed corners accepted.
        assert_eq!(
            page_box(ok, rect(600.0, 700.0, 100.0, 100.0)),
            rect(600.0, 700.0, 12.0, 92.0)
        );
        assert_eq!(page_box(ok, rect(5000.0, 0.0, 10.0, 10.0)), ok);
        assert_eq!(page_box(rect(612.0, 792.0, -612.0, -792.0), ok), ok);
    }
}
