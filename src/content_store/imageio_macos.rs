//! Intentional mirror: keep proxy-harness and proxy-node-server ImageIO implementations in sync.
//! Native primary-frame conversion. Only Create/Copy results are owned.
use std::ffi::{c_char, c_void};
use std::ptr::null;

type Ref = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    static kCFBooleanTrue: Ref;
    static kCFNull: Ref;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;
    fn CFRelease(value: Ref);
    fn CFEqual(a: Ref, b: Ref) -> u8;
    fn CFDataCreate(allocator: Ref, bytes: *const u8, size: isize) -> Ref;
    fn CFDataCreateMutable(allocator: Ref, capacity: isize) -> Ref;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFStringCreateWithCString(allocator: Ref, bytes: *const c_char, encoding: u32) -> Ref;
    fn CFNumberCreate(allocator: Ref, kind: isize, value: Ref) -> Ref;
    fn CFNumberGetValue(number: Ref, kind: isize, value: *mut i32) -> u8;
    fn CFDictionaryGetValue(dict: Ref, key: Ref) -> Ref;
    fn CFDictionaryCreateMutable(allocator: Ref, capacity: isize, keys: Ref, values: Ref) -> Ref;
    fn CFDictionarySetValue(dict: Ref, key: Ref, value: Ref);
}

#[link(name = "ImageIO", kind = "framework")]
unsafe extern "C" {
    static kCGImagePropertyHasAlpha: Ref;
    static kCGImagePropertyExifDictionary: Ref;
    static kCGImagePropertyExifUserComment: Ref;
    static kCGImagePropertyPixelWidth: Ref;
    static kCGImagePropertyPixelHeight: Ref;
    static kCGImagePropertyGPSDictionary: Ref;
    static kCGImageDestinationMergeMetadata: Ref;
    static kCGImageMetadataShouldExcludeGPS: Ref;
    static kCGImageDestinationLossyCompressionQuality: Ref;
    static kCGImageDestinationImageMaxPixelSize: Ref;
    fn CGImageSourceCreateWithData(data: Ref, options: Ref) -> Ref;
    fn CGImageSourceGetCount(source: Ref) -> usize;
    fn CGImageSourceGetPrimaryImageIndex(source: Ref) -> usize;
    fn CGImageSourceCopyPropertiesAtIndex(source: Ref, index: usize, options: Ref) -> Ref;
    fn CGImageDestinationCreateWithData(data: Ref, kind: Ref, count: usize, options: Ref) -> Ref;
    fn CGImageDestinationAddImageFromSource(dest: Ref, source: Ref, index: usize, options: Ref);
    fn CGImageDestinationFinalize(dest: Ref) -> bool;
}

struct Owned(Ref);
impl Owned {
    fn new(value: Ref) -> Result<Self, String> {
        if value.is_null() {
            return Err("unsupported image format or corrupt HEIF".into());
        }
        Ok(Self(value))
    }
    fn string(value: &std::ffi::CStr) -> Result<Self, String> {
        // kCFStringEncodingASCII
        Self::new(unsafe { CFStringCreateWithCString(null(), value.as_ptr(), 0x600) })
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0) }
    }
}

pub(super) fn is_heif(data: &[u8], filename: &str, mime: &str) -> bool {
    if data.len() >= 16 && &data[4..8] == b"ftyp" {
        let size = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
        let end = if size == 0 {
            data.len()
        } else {
            size.min(data.len())
        };
        if end >= 16 {
            let major = &data[8..12];
            if matches!(major, b"avif" | b"avis") {
                return false;
            }
            let mut heif = matches!(
                major,
                b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1"
            );
            for brand in data[16..end].as_chunks::<4>().0 {
                match brand {
                    b"avif" | b"avis" => return false,
                    b"heic" | b"heix" | b"hevc" | b"hevx" => heif = true,
                    _ => (),
                }
            }
            if heif {
                return true;
            }
            if matches!(
                major,
                b"isom" | b"iso2" | b"mp41" | b"mp42" | b"qt  " | b"M4V "
            ) {
                return false;
            }
        }
    }
    let ext = filename.rsplit('.').next().unwrap_or_default();
    ext.eq_ignore_ascii_case("heic")
        || ext.eq_ignore_ascii_case("heif")
        || mime.eq_ignore_ascii_case("image/heic")
        || mime.eq_ignore_ascii_case("image/heif")
}

pub(super) fn encode(
    data: &[u8],
    limit: usize,
) -> Result<(Vec<u8>, &'static str, &'static str), String> {
    if data.len() > limit {
        return Err("HEIF exceeds the attachment size limit".into());
    }
    // ImageIO owns the property values. Keep the source and properties alive through finalize.
    unsafe {
        let input = Owned::new(CFDataCreate(null(), data.as_ptr(), data.len() as isize))?;
        let source = Owned::new(CGImageSourceCreateWithData(input.0, null()))?;
        let count = CGImageSourceGetCount(source.0);
        if count == 0 {
            return Err("unsupported image format or empty HEIF".into());
        }
        let index = CGImageSourceGetPrimaryImageIndex(source.0).min(count - 1);
        let props = Owned::new(CGImageSourceCopyPropertiesAtIndex(source.0, index, null()))?;
        let dimension = |key| {
            let number = CFDictionaryGetValue(props.0, key);
            let mut pixels = 0;
            if !number.is_null() {
                CFNumberGetValue(number, 3, &mut pixels);
            }
            pixels
        };
        let width = dimension(kCGImagePropertyPixelWidth);
        let height = dimension(kCGImagePropertyPixelHeight);
        if width <= 0 || height <= 0 || i64::from(width) * i64::from(height) > 100_000_000 {
            return Err("Invalid HEIF dimensions".into());
        }
        let exif = CFDictionaryGetValue(props.0, kCGImagePropertyExifDictionary);
        let screenshot = !exif.is_null() && {
            let comment = CFDictionaryGetValue(exif, kCGImagePropertyExifUserComment);
            !comment.is_null() && CFEqual(comment, Owned::string(c"Screenshot")?.0) != 0
        };
        let lossless =
            screenshot || CFDictionaryGetValue(props.0, kCGImagePropertyHasAlpha) == kCFBooleanTrue;
        for (png, quality, edge) in [
            (true, 1.0_f64, 4096_i32),
            (false, 0.88, 4096),
            (false, 0.75, 3072),
            (false, 0.65, 2048),
            (false, 0.55, 1024),
        ] {
            if png && !lossless {
                continue;
            }
            let kind = Owned::string(if png { c"public.png" } else { c"public.jpeg" })?;
            let output = Owned::new(CFDataCreateMutable(null(), 0))?;
            // kCFNumberFloat64Type and kCFNumberSInt32Type respectively.
            let compression = Owned::new(CFNumberCreate(null(), 6, (&raw const quality).cast()))?;
            let bound = Owned::new(CFNumberCreate(null(), 3, (&raw const edge).cast()))?;
            let options = Owned::new(CFDictionaryCreateMutable(
                null(),
                0,
                &raw const kCFTypeDictionaryKeyCallBacks,
                &raw const kCFTypeDictionaryValueCallBacks,
            ))?;
            CFDictionarySetValue(options.0, kCGImageDestinationMergeMetadata, kCFBooleanTrue);
            CFDictionarySetValue(options.0, kCGImagePropertyGPSDictionary, kCFNull);
            CFDictionarySetValue(options.0, kCGImageMetadataShouldExcludeGPS, kCFBooleanTrue);
            if !png {
                CFDictionarySetValue(
                    options.0,
                    kCGImageDestinationLossyCompressionQuality,
                    compression.0,
                );
            }
            if width.max(height) > edge {
                CFDictionarySetValue(options.0, kCGImageDestinationImageMaxPixelSize, bound.0);
            }
            let dest = Owned::new(CGImageDestinationCreateWithData(
                output.0,
                kind.0,
                1,
                null(),
            ))?;
            CGImageDestinationAddImageFromSource(dest.0, source.0, index, options.0);
            if !CGImageDestinationFinalize(dest.0) {
                continue;
            }
            let size = CFDataGetLength(output.0) as usize;
            if (1..=limit).contains(&size) {
                let bytes = std::slice::from_raw_parts(CFDataGetBytePtr(output.0), size).to_vec();
                return Ok(if png {
                    (bytes, "png", "image/png")
                } else {
                    (bytes, "jpg", "image/jpeg")
                });
            }
        }
    }
    Err("Could not encode HEIF within the attachment size limit".into())
}
