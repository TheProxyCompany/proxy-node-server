//! Network and tailnet hostname detectors for the Proxy Pages OPSEC lint gate.

use std::net::{IpAddr, Ipv4Addr};

use super::{OpsecViolation, is_host_char, push_violation, strip_ascii_quotes};

pub(super) fn scan_ipv4_addresses(
    file: &str,
    line_no: usize,
    line: &str,
    out: &mut Vec<OpsecViolation>,
) {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if start > 0 && (bytes[start - 1] == b'.' || bytes[start - 1].is_ascii_alphanumeric()) {
            continue;
        }
        let raw = &line[start..i];
        let trimmed = raw.trim_end_matches('.');
        let trimmed_end = start + trimmed.len();
        if trimmed_end < bytes.len() && bytes[trimmed_end].is_ascii_alphanumeric() {
            continue;
        }
        if trimmed.matches('.').count() != 3 {
            continue;
        }
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            if crate::is_cgnat_ip(IpAddr::V4(ip)) {
                push_violation(out, "tailscale_ip", file, line_no, line, start, trimmed_end);
            } else if ip.is_private() {
                push_violation(
                    out,
                    "private_lan_ip",
                    file,
                    line_no,
                    line,
                    start,
                    trimmed_end,
                );
            }
        }
    }
}

pub(super) fn scan_tailscale_ipv6(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    out: &mut Vec<OpsecViolation>,
) {
    let bytes = lower.as_bytes();
    let needle = "fd7a:115c:a1e0:";
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(needle) {
        let start = pos + rel;
        let left_ok = start == 0 || !bytes[start - 1].is_ascii_hexdigit();
        let mut end = start + needle.len();
        while end < bytes.len() && (bytes[end].is_ascii_hexdigit() || bytes[end] == b':') {
            end += 1;
        }
        if left_ok {
            push_violation(out, "tailscale_ip", file, line_no, line, start, end);
        }
        pos = end;
    }
}

pub(super) fn scan_tailnet_hosts(
    file: &str,
    line_no: usize,
    line: &str,
    lower: &str,
    out: &mut Vec<OpsecViolation>,
) {
    let bytes = lower.as_bytes();
    let mut pos = 0;
    while let Some(rel) = lower[pos..].find(".ts.net") {
        let suffix_start = pos + rel;
        let suffix_end = suffix_start + ".ts.net".len();
        let right_ok = suffix_end == bytes.len() || !is_host_char(bytes[suffix_end]);
        if right_ok && suffix_start > 0 && is_host_char(bytes[suffix_start - 1]) {
            let mut start = suffix_start;
            while start > 0 && is_host_char(bytes[start - 1]) {
                start -= 1;
            }
            let host = strip_ascii_quotes(&line[start..suffix_end]);
            if host.len() > ".ts.net".len() {
                push_violation(
                    out,
                    "internal_fleet_host",
                    file,
                    line_no,
                    line,
                    start,
                    suffix_end,
                );
            }
        }
        pos = suffix_end;
    }
}
