//! PDF pages to pixels with CoreGraphics (already part of macOS: nothing to install or update). Runs
//! only inside the worker's sandbox.

use super::geometry::{page_box, place, Affine, Rect};
use super::{FLAG_ANNOTATIONS, MAX_PAGES, MAX_TOTAL_PAGES, TAG_END, TAG_HEADER, TAG_PAGE};
use ffi::*;
use std::ffi::{c_void, CStr};
use std::io::{self, Write};
use std::marker::PhantomData;
use std::ptr::{self, NonNull};

mod ffi {
    use super::{Affine, Rect};
    use std::os::raw::{c_char, c_int, c_void};

    /// `CGFloat` is a C double on every 64-bit Mac; `Rect` and `Affine` are `repr(C)` doubles laid out
    /// like `CGRect` and `CGAffineTransform`. `Ref`: any CoreGraphics / CoreFoundation object.
    pub type Ref = *mut c_void;
    pub type ReleaseData = extern "C" fn(*mut c_void, *const c_void, usize);

    pub const MEDIA_BOX: c_int = 0; // kCGPDFMediaBox
    pub const CROP_BOX: c_int = 1; // kCGPDFCropBox
    pub const ALPHA_NONE_SKIP_LAST: u32 = 5; // kCGImageAlphaNoneSkipLast, default byte order: R G B X
    pub const INTERPOLATION_HIGH: c_int = 3; // kCGInterpolationHigh

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        pub static kCGColorSpaceSRGB: *const c_void;

        pub fn CGDataProviderCreateWithData(
            info: *mut c_void,
            data: *const c_void,
            size: usize,
            release: Option<ReleaseData>,
        ) -> Ref;
        pub fn CGDataProviderRelease(provider: Ref);

        pub fn CGPDFDocumentCreateWithProvider(provider: Ref) -> Ref;
        pub fn CGPDFDocumentRelease(document: Ref);
        pub fn CGPDFDocumentIsUnlocked(document: Ref) -> bool;
        pub fn CGPDFDocumentUnlockWithPassword(document: Ref, password: *const c_char) -> bool;
        pub fn CGPDFDocumentGetNumberOfPages(document: Ref) -> usize;
        /// Page owned by the document; numbered from 1.
        pub fn CGPDFDocumentGetPage(document: Ref, number: usize) -> Ref;

        pub fn CGPDFPageGetBoxRect(page: Ref, which: c_int) -> Rect;
        pub fn CGPDFPageGetRotationAngle(page: Ref) -> c_int;
        /// Dictionary owned by the page.
        pub fn CGPDFPageGetDictionary(page: Ref) -> Ref;
        pub fn CGPDFDictionaryGetArray(dict: Ref, key: *const c_char, value: *mut Ref) -> bool;
        pub fn CGPDFDictionaryGetName(
            dict: Ref,
            key: *const c_char,
            value: *mut *const c_char,
        ) -> bool;
        pub fn CGPDFArrayGetCount(array: Ref) -> usize;
        pub fn CGPDFArrayGetDictionary(array: Ref, index: usize, value: *mut Ref) -> bool;

        pub fn CGColorSpaceCreateWithName(name: *const c_void) -> Ref;
        pub fn CGColorSpaceCreateDeviceRGB() -> Ref;
        pub fn CGColorSpaceRelease(space: Ref);

        pub fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: Ref,
            bitmap_info: u32,
        ) -> Ref;
        pub fn CGContextRelease(context: Ref);
        pub fn CGContextSetRGBFillColor(context: Ref, r: f64, g: f64, b: f64, a: f64);
        pub fn CGContextFillRect(context: Ref, rect: Rect);
        pub fn CGContextSetInterpolationQuality(context: Ref, quality: c_int);
        pub fn CGContextConcatCTM(context: Ref, transform: Affine);
        pub fn CGContextDrawPDFPage(context: Ref, page: Ref);
        pub fn CGContextFlush(context: Ref);
    }
}

#[derive(Debug)]
pub enum RenderError {
    Protected,
    Invalid,
    Pipe(io::Error),
}

impl From<io::Error> for RenderError {
    fn from(e: io::Error) -> Self {
        Self::Pipe(e)
    }
}

/// Owned CoreGraphics object, released on drop.
struct Owned {
    object: NonNull<c_void>,
    release: unsafe extern "C" fn(Ref),
}

impl Owned {
    /// Takes the result of a `Create` function and its matching release function.
    fn new(object: Ref, release: unsafe extern "C" fn(Ref)) -> Option<Self> {
        NonNull::new(object).map(|object| Self { object, release })
    }

    fn get(&self) -> Ref {
        self.object.as_ptr()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: `new` received a +1 reference of the type `release` expects, released only here.
        unsafe { (self.release)(self.get()) }
    }
}

/// Open document. CoreGraphics reads `'a`'s bytes until the document is released. Fields drop in order:
/// the document first, then its provider.
struct Document<'a> {
    document: Owned,
    _provider: Owned,
    _data: PhantomData<&'a [u8]>,
}

impl<'a> Document<'a> {
    fn open(data: &'a [u8]) -> Result<Self, RenderError> {
        // SAFETY: `data` outlives the provider (lifetime `'a`); CoreGraphics only reads it, and no
        // release callback is needed for borrowed bytes.
        let provider = unsafe {
            CGDataProviderCreateWithData(ptr::null_mut(), data.as_ptr().cast(), data.len(), None)
        };
        let provider = Owned::new(provider, CGDataProviderRelease).ok_or(RenderError::Invalid)?;
        // SAFETY: valid provider.
        let document = unsafe { CGPDFDocumentCreateWithProvider(provider.get()) };
        let document = Owned::new(document, CGPDFDocumentRelease).ok_or(RenderError::Invalid)?;
        // SAFETY: valid document and NUL-terminated password. An empty password opens documents that
        // are only protected against changes.
        let unlocked = unsafe {
            CGPDFDocumentIsUnlocked(document.get())
                || CGPDFDocumentUnlockWithPassword(document.get(), c"".as_ptr())
        };
        if !unlocked {
            return Err(RenderError::Protected);
        }
        Ok(Self {
            document,
            _provider: provider,
            _data: PhantomData,
        })
    }

    fn page_count(&self) -> usize {
        // SAFETY: valid document.
        unsafe { CGPDFDocumentGetNumberOfPages(self.document.get()) }
    }

    fn page(&self, number: usize) -> Option<Page<'_>> {
        // SAFETY: valid document; the page stays valid as long as it (borrowed by `Page`).
        let page = unsafe { CGPDFDocumentGetPage(self.document.get(), number) };
        NonNull::new(page).map(|page| Page {
            page,
            _document: PhantomData,
        })
    }
}

struct Page<'d> {
    page: NonNull<c_void>,
    _document: PhantomData<&'d ()>,
}

impl Page<'_> {
    /// Annotations or form fields that `CGContextDrawPDFPage` leaves out, links aside.
    fn has_annotations(&self) -> bool {
        let mut annots: Ref = ptr::null_mut();
        // SAFETY: valid page; dictionary and array belong to it, both are null-checked, and the
        // out-pointer is a valid local.
        let count = unsafe {
            let dict = CGPDFPageGetDictionary(self.page.as_ptr());
            if dict.is_null()
                || !CGPDFDictionaryGetArray(dict, c"Annots".as_ptr(), &mut annots)
                || annots.is_null()
            {
                return false;
            }
            CGPDFArrayGetCount(annots)
        };
        (0..count).any(|i| {
            let mut entry: Ref = ptr::null_mut();
            let mut name = ptr::null();
            // SAFETY: valid array and index below its count; `entry` and `name` are only read when the
            // call that fills them succeeds with a non-null value, a NUL-terminated string for `name`.
            unsafe {
                if !CGPDFArrayGetDictionary(annots, i, &mut entry) || entry.is_null() {
                    return false;
                }
                if !CGPDFDictionaryGetName(entry, c"Subtype".as_ptr(), &mut name) || name.is_null()
                {
                    return true;
                }
                !matches!(CStr::from_ptr(name).to_bytes(), b"Link" | b"Popup")
            }
        })
    }

    /// Draws the page on a white background and sends its frame.
    fn send(&self, space: &Owned, out: &mut impl Write) -> Result<(), RenderError> {
        let page = self.page.as_ptr();
        // SAFETY: valid page.
        let (media, crop, rotation) = unsafe {
            (
                CGPDFPageGetBoxRect(page, MEDIA_BOX),
                CGPDFPageGetBoxRect(page, CROP_BOX),
                CGPDFPageGetRotationAngle(page),
            )
        };
        let p = place(page_box(media, crop), rotation);
        let (width, height) = (p.width as usize, p.height as usize);
        let bytes_per_row = width * 4;
        let mut pixels = vec![0xFFu8; bytes_per_row * height];
        // SAFETY: `pixels` holds height × bytes_per_row bytes and outlives the context.
        let context = unsafe {
            CGBitmapContextCreate(
                pixels.as_mut_ptr().cast(),
                width,
                height,
                8,
                bytes_per_row,
                space.get(),
                ALPHA_NONE_SKIP_LAST,
            )
        };
        let context = Owned::new(context, CGContextRelease).ok_or(RenderError::Invalid)?;
        let c = context.get();
        // SAFETY: valid context and page.
        unsafe {
            CGContextSetRGBFillColor(c, 1.0, 1.0, 1.0, 1.0);
            CGContextFillRect(
                c,
                Rect {
                    x: 0.0,
                    y: 0.0,
                    w: width as f64,
                    h: height as f64,
                },
            );
            CGContextSetInterpolationQuality(c, INTERPOLATION_HIGH);
            CGContextConcatCTM(c, p.transform);
            CGContextDrawPDFPage(c, page);
            CGContextFlush(c);
        }
        // Nothing may write to `pixels` while it is read.
        drop(context);

        let flags = if self.has_annotations() {
            FLAG_ANNOTATIONS
        } else {
            0
        };
        out.write_all(&[TAG_PAGE, flags])?;
        out.write_all(&p.width.to_le_bytes())?;
        out.write_all(&p.height.to_le_bytes())?;
        let mut rgb = vec![0u8; width * 3];
        for row in pixels.chunks_exact(bytes_per_row) {
            for (to, from) in rgb.chunks_exact_mut(3).zip(row.chunks_exact(4)) {
                to.copy_from_slice(&from[..3]);
            }
            out.write_all(&rgb)?;
        }
        Ok(())
    }
}

fn color_space() -> Option<Owned> {
    // SAFETY: the name is a constant exported by CoreGraphics; both functions return a +1 reference or
    // null.
    unsafe {
        Owned::new(
            CGColorSpaceCreateWithName(kCGColorSpaceSRGB),
            CGColorSpaceRelease,
        )
        .or_else(|| Owned::new(CGColorSpaceCreateDeviceRGB(), CGColorSpaceRelease))
    }
}

/// Sends every page of `data` (up to [`MAX_PAGES`]). An error always falls between two frames.
pub fn render(data: &[u8], out: &mut impl Write) -> Result<(), RenderError> {
    let document = Document::open(data)?;
    let total = document.page_count().min(MAX_TOTAL_PAGES as usize) as u32;
    if total == 0 {
        return Err(RenderError::Invalid);
    }
    let space = color_space().ok_or(RenderError::Invalid)?;
    out.write_all(&[TAG_HEADER])?;
    out.write_all(&total.to_le_bytes())?;
    for number in 1..=total.min(MAX_PAGES) {
        // A page that cannot be read is an error: a blank one would hide that something is missing.
        document
            .page(number as usize)
            .ok_or(RenderError::Invalid)?
            .send(&space, out)?;
    }
    out.write_all(&[TAG_END])?;
    Ok(())
}
