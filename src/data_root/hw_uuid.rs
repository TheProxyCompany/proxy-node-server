//! Portable machine-id lookup (`/etc/machine-id` or `/var/lib/dbus/machine-id`
//! on Linux, `None` fallback elsewhere).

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

#[cfg(not(target_os = "linux"))]
pub fn hardware_uuid() -> Option<String> {
    None
}
