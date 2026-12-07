//! Cross-platform hardware UUID lookup (`IOPlatformUUID` on macOS,
//! `/etc/machine-id` on Linux, `None` fallback elsewhere).

#[cfg(target_os = "macos")]
#[allow(non_camel_case_types)]
mod iokit {
    use std::ffi::c_void;

    pub type CFTypeRef = *const c_void;
    pub type CFStringRef = *const c_void;
    pub type CFAllocatorRef = *const c_void;
    pub type IOOptionBits = u32;
    pub type io_service_t = u32;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        pub static kIOMainPortDefault: u32;
        pub fn IOServiceGetMatchingService(port: u32, matching: CFTypeRef) -> io_service_t;
        pub fn IOServiceMatching(name: *const i8) -> CFTypeRef;
        pub fn IORegistryEntryCreateCFProperty(
            entry: io_service_t,
            key: CFStringRef,
            allocator: CFAllocatorRef,
            options: IOOptionBits,
        ) -> CFTypeRef;
        pub fn IOObjectRelease(object: io_service_t) -> u32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        pub static kCFAllocatorDefault: CFAllocatorRef;
        pub fn CFStringGetCString(
            string: CFStringRef,
            buffer: *mut i8,
            buffer_size: isize,
            encoding: u32,
        ) -> bool;
        pub fn CFRelease(cf: CFTypeRef);
        fn CFStringCreateWithCString(
            alloc: CFAllocatorRef,
            c_str: *const i8,
            encoding: u32,
        ) -> CFStringRef;
    }

    pub fn cf_string(s: &[u8]) -> CFStringRef {
        unsafe { CFStringCreateWithCString(kCFAllocatorDefault, s.as_ptr() as *const i8, 0x0600) }
    }
}

#[cfg(target_os = "macos")]
pub fn hardware_uuid() -> Option<String> {
    use std::ffi::CStr;
    unsafe {
        let class_name = b"IOPlatformExpertDevice\0";
        let matching = iokit::IOServiceMatching(class_name.as_ptr() as *const i8);
        if matching.is_null() {
            return None;
        }
        let service = iokit::IOServiceGetMatchingService(iokit::kIOMainPortDefault, matching);
        if service == 0 {
            return None;
        }
        let key = iokit::cf_string(b"IOPlatformUUID\0");
        let value =
            iokit::IORegistryEntryCreateCFProperty(service, key, iokit::kCFAllocatorDefault, 0);
        iokit::CFRelease(key);
        iokit::IOObjectRelease(service);
        if value.is_null() {
            return None;
        }
        let mut buf = [0i8; 128];
        let ok = iokit::CFStringGetCString(value, buf.as_mut_ptr(), buf.len() as isize, 0x0600);
        iokit::CFRelease(value);
        if !ok {
            return None;
        }
        CStr::from_ptr(buf.as_ptr())
            .to_str()
            .ok()
            .map(|s| s.to_string())
    }
}

#[cfg(target_os = "linux")]
pub fn hardware_uuid() -> Option<String> {
    for candidate in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
        if let Ok(raw) = std::fs::read_to_string(candidate) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn hardware_uuid() -> Option<String> {
    None
}
