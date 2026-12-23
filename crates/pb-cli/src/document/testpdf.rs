//! Strict reader of the PDFs written by `pdfout` (tests only; also included by
//! `tests/document_sandbox.rs`).

use std::io::Read;

/// Each of the two users reads only a part of it.
#[allow(dead_code)]
pub struct Page {
    pub width: u32,
    pub height: u32,
    /// Width and height as written.
    pub media_box: (String, String),
    pub rgb: Vec<u8>,
}

impl Page {
    #[allow(dead_code)]
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 3] {
        let i = (y as usize * self.width as usize + x as usize) * 3;
        [self.rgb[i], self.rgb[i + 1], self.rgb[i + 2]]
    }
}

fn find(data: &[u8], what: &str) -> Result<usize, String> {
    data.windows(what.len())
        .position(|w| w == what.as_bytes())
        .ok_or_else(|| format!("missing {what:?}"))
}

/// Text between `before` and `after`.
fn between<'a>(text: &'a str, before: &str, after: &str) -> Result<&'a str, String> {
    let (_, rest) = text
        .split_once(before)
        .ok_or_else(|| format!("missing {before:?} in {text:?}"))?;
    let (v, _) = rest
        .split_once(after)
        .ok_or_else(|| format!("missing {after:?} in {text:?}"))?;
    Ok(v.trim())
}

fn number<T: std::str::FromStr>(s: &str) -> Result<T, String> {
    s.trim().parse().map_err(|_| format!("not a number: {s:?}"))
}

/// Dictionary text and stream of object `n`, found through the cross-reference table.
fn object<'a>(pdf: &'a [u8], xref: &[usize], n: usize) -> Result<(String, &'a [u8]), String> {
    let at = *xref.get(n).ok_or_else(|| format!("no object {n}"))?;
    let body = pdf.get(at..).ok_or("offset past the end")?;
    let head = format!("{n} 0 obj\n");
    if !body.starts_with(head.as_bytes()) {
        return Err(format!("offset {at} is not object {n}"));
    }
    let body = &body[head.len()..];
    let end = find(body, "\nendobj\n")?;
    match find(body, ">>\nstream\n") {
        Ok(s) if s < end => {
            let dict = String::from_utf8_lossy(&body[..s + 2]).into_owned();
            let len: usize = number(between(&dict, "/Length ", ">>")?)?;
            let data = &body[s + 10..];
            if data.len() < len || !data[len..].starts_with(b"\nendstream\nendobj\n") {
                return Err(format!("wrong /Length in object {n}"));
            }
            Ok((dict, &data[..len]))
        }
        _ => Ok((String::from_utf8_lossy(&body[..end]).into_owned(), &[])),
    }
}

fn image(dict: &str, stream: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let width: u32 = number(between(dict, "/Width ", "/")?)?;
    let height: u32 = number(between(dict, "/Height ", "/")?)?;
    let mut raw = Vec::new();
    flate2::read::ZlibDecoder::new(stream)
        .read_to_end(&mut raw)
        .map_err(|e| format!("inflate: {e}"))?;
    let len = width as usize * 3;
    if raw.len() != (len + 1) * height as usize {
        return Err(format!("{} bytes for {width}x{height}", raw.len()));
    }
    let mut rgb: Vec<u8> = Vec::with_capacity(len * height as usize);
    for line in raw.chunks(len + 1) {
        let start = rgb.len();
        for (i, v) in line[1..].iter().enumerate() {
            let base = match line[0] {
                0 => 0,
                1 if i >= 3 => rgb[start + i - 3],
                2 if start > 0 => rgb[start + i - len],
                1 | 2 => 0,
                f => return Err(format!("filter {f}")),
            };
            rgb.push(v.wrapping_add(base));
        }
    }
    Ok((width, height, rgb))
}

pub fn read(pdf: &[u8]) -> Result<Vec<Page>, String> {
    if !pdf.starts_with(b"%PDF-1.4\n") || !pdf.ends_with(b"\n%%EOF\n") {
        return Err("not a complete PDF".into());
    }
    let tail = String::from_utf8_lossy(&pdf[pdf.len().saturating_sub(100)..]).into_owned();
    let xref_at: usize = number(between(&tail, "startxref\n", "\n")?)?;
    let table = std::str::from_utf8(pdf.get(xref_at..).ok_or("startxref past the end")?)
        .map_err(|e| e.to_string())?;
    let size: usize = number(between(table, "xref\n0 ", "\n")?)?;
    let entries = &table[table.find("0000000000 65535 f \n").ok_or("no free entry")?..];
    let mut xref = Vec::new();
    for i in 0..size {
        let e = entries.get(i * 20..i * 20 + 20).ok_or("short xref")?;
        if i > 0 && !e.ends_with(" 00000 n \n") {
            return Err(format!("bad xref entry {e:?}"));
        }
        xref.push(number(&e[..10])?);
    }
    let trailer = &entries[size * 20..];
    if !trailer.starts_with(&format!("trailer\n<< /Size {size} /Root 1 0 R >>\n")) {
        return Err(format!("bad trailer {trailer:?}"));
    }
    let (catalog, _) = object(pdf, &xref, 1)?;
    if catalog != "<< /Type /Catalog /Pages 2 0 R >>" {
        return Err(format!("bad catalog {catalog:?}"));
    }
    let (tree, _) = object(pdf, &xref, 2)?;
    let kids: Vec<&str> = between(&tree, "/Kids [", "]")?
        .split(" 0 R")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if number::<usize>(between(&tree, "/Count ", "/")?)? != kids.len() || size != 3 + 3 * kids.len()
    {
        return Err(format!("bad page count {tree:?}"));
    }
    let mut pages = Vec::new();
    for k in kids {
        let (page, _) = object(pdf, &xref, number(k)?)?;
        let (w, h) = between(&page, "/MediaBox [0 0 ", "]")?
            .split_once(' ')
            .ok_or("bad MediaBox")?;
        let contents = number(between(&page, "/Contents ", " 0 R")?)?;
        let (_, draw) = object(pdf, &xref, contents)?;
        if draw != format!("q {w} 0 0 {h} 0 0 cm /I Do Q").as_bytes() {
            return Err("bad contents".into());
        }
        let (dict, stream) = object(pdf, &xref, number(between(&page, "/I ", " 0 R")?)?)?;
        let (width, height, rgb) = image(&dict, stream)?;
        pages.push(Page {
            width,
            height,
            media_box: (w.into(), h.into()),
            rgb,
        });
    }
    Ok(pages)
}
