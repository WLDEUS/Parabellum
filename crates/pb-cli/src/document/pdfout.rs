//! Minimal PDF 1.4 writer: one image per page, nothing else. Every byte comes from the pixels and from
//! constants; no metadata, name or date.

use super::DPI;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::fs::File;
use std::io::{self, BufWriter, Seek, SeekFrom, Write};

/// Digits kept free for the length of an image stream, written once it is known.
const LENGTH_WIDTH: usize = 10;

#[derive(Debug)]
pub enum PageError<E> {
    /// The pixels could not be read.
    Source(E),
    /// The page does not fit in the size limit; it was removed from the file.
    Full,
    Io(io::Error),
}

/// Counts what is written and refuses to pass `limit`.
struct Sink {
    file: BufWriter<File>,
    pos: u64,
    limit: u64,
    full: bool,
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.full || self.pos + buf.len() as u64 > self.limit {
            self.full = true;
            return Err(io::ErrorKind::StorageFull.into());
        }
        let n = self.file.write(buf)?;
        self.pos += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Sink {
    /// Overwrites already written bytes.
    fn patch(&mut self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(at))?;
        self.file.write_all(bytes)?;
        self.file.seek(SeekFrom::Start(self.pos))?;
        Ok(())
    }

    /// Forgets everything after `pos`.
    fn rewind(&mut self, pos: u64) -> io::Result<()> {
        self.file.flush()?;
        self.file.get_ref().set_len(pos)?;
        self.file.seek(SeekFrom::Start(pos))?;
        self.pos = pos;
        self.full = false;
        Ok(())
    }
}

pub struct PdfWriter {
    sink: Sink,
    cap: u64,
    /// Offsets of the page objects: 3 per page (image, contents, page), numbered from 3.
    offsets: Vec<u64>,
}

/// Room for the page tree, the catalog, the cross-reference table and the trailer.
fn tail_size(pages: usize) -> u64 {
    512 + pages as u64 * 80
}

/// Pixels to points, exact with two decimals (72 / 200 = 0.36).
fn points(px: u32) -> String {
    let hundredths = u64::from(px) * 7200 / u64::from(DPI);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

impl PdfWriter {
    /// `file` is empty and positioned at 0; the finished PDF never exceeds `cap` bytes.
    pub fn new(file: File, cap: u64) -> io::Result<Self> {
        let mut sink = Sink {
            file: BufWriter::with_capacity(256 * 1024, file),
            pos: 0,
            limit: cap,
            full: false,
        };
        sink.write_all(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")?;
        Ok(Self {
            sink,
            cap,
            offsets: Vec::new(),
        })
    }

    pub fn pages(&self) -> usize {
        self.offsets.len() / 3
    }

    /// Adds a page; `next_row` fills one row of `width` RGB pixels at a time, top to bottom.
    pub fn add_page<E>(
        &mut self,
        width: u32,
        height: u32,
        next_row: impl FnMut(&mut [u8]) -> Result<(), E>,
    ) -> Result<(), PageError<E>> {
        let start = self.sink.pos;
        let known = self.offsets.len();
        self.sink.limit = self.cap.saturating_sub(tail_size(self.pages() + 1));
        let r = self.write_page(width, height, next_row);
        if matches!(r, Err(PageError::Source(_))) {
            return r;
        }
        if self.sink.full {
            self.offsets.truncate(known);
            self.sink.rewind(start).map_err(PageError::Io)?;
            return Err(PageError::Full);
        }
        r
    }

    /// Starts the next page object and returns its number.
    fn begin_object(&mut self) -> usize {
        self.offsets.push(self.sink.pos);
        self.offsets.len() + 2
    }

    fn write_page<E>(
        &mut self,
        width: u32,
        height: u32,
        mut next_row: impl FnMut(&mut [u8]) -> Result<(), E>,
    ) -> Result<(), PageError<E>> {
        let io = PageError::Io;
        let image = self.begin_object();
        write!(
            self.sink,
            "{image} 0 obj\n<< /Type /XObject /Subtype /Image /Width {width} /Height {height} \
             /ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /DecodeParms \
             << /Predictor 15 /Colors 3 /BitsPerComponent 8 /Columns {width} >> /Length "
        )
        .map_err(io)?;
        let length_at = self.sink.pos;
        write!(self.sink, "{:LENGTH_WIDTH$} >>\nstream\n", "").map_err(io)?;
        let data_at = self.sink.pos;
        {
            let mut z = ZlibEncoder::new(&mut self.sink, Compression::fast());
            let len = width as usize * 3;
            let mut row = vec![0u8; len];
            let mut previous = vec![0u8; len];
            let mut filter = RowFilter::new(len);
            for _ in 0..height {
                next_row(&mut row).map_err(PageError::Source)?;
                z.write_all(filter.encode(&previous, &row)).map_err(io)?;
                std::mem::swap(&mut row, &mut previous);
            }
            z.finish().map_err(io)?;
        }
        let length = self.sink.pos - data_at;
        write!(self.sink, "\nendstream\nendobj\n").map_err(io)?;
        self.sink
            .patch(length_at, format!("{length:<LENGTH_WIDTH$}").as_bytes())
            .map_err(io)?;

        let (w, h) = (points(width), points(height));
        let contents = self.begin_object();
        let draw = format!("q {w} 0 0 {h} 0 0 cm /I Do Q");
        write!(
            self.sink,
            "{contents} 0 obj\n<< /Length {} >>\nstream\n{draw}\nendstream\nendobj\n",
            draw.len()
        )
        .map_err(io)?;
        let page = self.begin_object();
        write!(
            self.sink,
            "{page} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {w} {h}] \
             /Resources << /XObject << /I {image} 0 R >> >> /Contents {contents} 0 R >>\nendobj\n"
        )
        .map_err(io)
    }

    /// Writes the end of the file and flushes it to disk; returns its size.
    pub fn finish(mut self) -> io::Result<u64> {
        self.sink.limit = self.cap;
        let pages_at = self.sink.pos;
        write!(
            self.sink,
            "2 0 obj\n<< /Type /Pages /Count {} /Kids [",
            self.pages()
        )?;
        for i in 0..self.pages() {
            write!(self.sink, " {} 0 R", 5 + 3 * i)?;
        }
        write!(self.sink, " ] >>\nendobj\n")?;
        let catalog_at = self.sink.pos;
        write!(
            self.sink,
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        )?;
        let xref_at = self.sink.pos;
        let size = self.offsets.len() + 3;
        write!(self.sink, "xref\n0 {size}\n0000000000 65535 f \n")?;
        for at in [catalog_at, pages_at].iter().chain(&self.offsets) {
            writeln!(self.sink, "{at:010} 00000 n ")?;
        }
        write!(
            self.sink,
            "trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n"
        )?;
        self.sink.file.flush()?;
        self.sink.file.get_ref().sync_all()?;
        Ok(self.sink.pos)
    }
}

/// PNG row filters None, Sub and Up: keeps the one with the smallest sum of absolute values.
struct RowFilter {
    none: Vec<u8>,
    sub: Vec<u8>,
    up: Vec<u8>,
}

impl RowFilter {
    fn new(len: usize) -> Self {
        let tagged = |tag| {
            let mut v = vec![0u8; len + 1];
            v[0] = tag;
            v
        };
        Self {
            none: tagged(0),
            sub: tagged(1),
            up: tagged(2),
        }
    }

    /// Filter byte followed by the filtered row.
    fn encode(&mut self, previous: &[u8], row: &[u8]) -> &[u8] {
        self.none[1..].copy_from_slice(row);
        for (i, out) in self.sub[1..].iter_mut().enumerate() {
            *out = row[i].wrapping_sub(if i < 3 { 0 } else { row[i - 3] });
        }
        for ((out, a), b) in self.up[1..].iter_mut().zip(row).zip(previous) {
            *out = a.wrapping_sub(*b);
        }
        let cost = |v: &[u8]| -> u32 {
            v[1..]
                .iter()
                .map(|b| u32::from((*b as i8).unsigned_abs()))
                .sum()
        };
        let (n, s, u) = (cost(&self.none), cost(&self.sub), cost(&self.up));
        if u <= s && u <= n {
            &self.up
        } else if s <= n {
            &self.sub
        } else {
            &self.none
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::testpdf;
    use super::*;

    /// Gradient, flat areas and noise, so that every filter is used.
    fn pixels(w: u32, h: u32) -> Vec<u8> {
        let mut seed = 1u32;
        (0..w * h * 3)
            .map(|i| {
                let (x, y) = (i / 3 % w, i / 3 / w);
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                match y % 4 {
                    0 => (x * 2) as u8,
                    1 => (seed >> 16) as u8,
                    2 => (i % 3 * 90) as u8,
                    _ => (y * 5) as u8,
                }
            })
            .collect()
    }

    fn write(cap: u64, pages: &[(u32, u32, Vec<u8>)]) -> (Vec<u8>, usize) {
        let mut f = tempfile::tempfile().unwrap();
        let mut w = PdfWriter::new(f.try_clone().unwrap(), cap).unwrap();
        for (pw, ph, data) in pages {
            let mut rows = data.chunks(*pw as usize * 3);
            let r = w.add_page::<()>(*pw, *ph, |row| {
                row.copy_from_slice(rows.next().unwrap());
                Ok(())
            });
            match r {
                Ok(()) => {}
                Err(PageError::Full) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        let n = w.pages();
        let size = w.finish().unwrap();
        let mut out = Vec::new();
        f.seek(SeekFrom::Start(0)).unwrap();
        io::Read::read_to_end(&mut f, &mut out).unwrap();
        assert_eq!(out.len() as u64, size);
        (out, n)
    }

    #[test]
    fn pixels_survive_a_round_trip() {
        let pages = [
            (1, 1, vec![1, 2, 3]),
            (61, 40, pixels(61, 40)),
            (200, 100, vec![255; 60_000]),
        ];
        let (out, n) = write(u64::MAX, &pages);
        assert_eq!(n, 3);
        let read = testpdf::read(&out).unwrap();
        assert_eq!(read.len(), 3);
        for ((w, h, data), p) in pages.iter().zip(&read) {
            assert_eq!((p.width, p.height), (*w, *h));
            assert!(p.rgb == *data, "{w}x{h}: pixels differ");
            assert_eq!(p.media_box, (points(*w), points(*h)));
        }
        assert_eq!(read[2].media_box, ("72.00".into(), "36.00".into()));
    }

    #[test]
    fn size_cap_drops_the_page_that_does_not_fit() {
        let one = (61, 40, pixels(61, 40));
        let (full, _) = write(u64::MAX, &[one.clone(), one.clone()]);
        for cap in [full.len() as u64 - 1, full.len() as u64 * 3 / 4] {
            let (out, n) = write(cap, &[one.clone(), one.clone()]);
            assert_eq!(n, 1);
            assert!(out.len() as u64 <= cap);
            assert_eq!(testpdf::read(&out).unwrap().len(), 1);
        }
        let mut w = PdfWriter::new(tempfile::tempfile().unwrap(), 100).unwrap();
        assert!(matches!(
            w.add_page::<()>(1, 1, |_| Ok(())),
            Err(PageError::Full)
        ));
        assert_eq!(w.pages(), 0);
    }
}
