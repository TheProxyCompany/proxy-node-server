use std::fs::File;
use std::io::{self, Error, Read, Seek, SeekFrom};
use std::path::Path;

use flate2::read::DeflateDecoder;

use crate::chat_import::SNIFF_HEAD_BYTES;

const MAX_ENTRY_BYTES: usize = 128 << 20;
const MAX_ARCHIVE_BYTES: usize = 256 << 20;
const MAX_SNIFF_BYTES: usize = 1 << 20;
const MAX_DIRECTORY_BYTES: usize = 16 << 20;

pub(super) fn read_bounded_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| {
            file.take(MAX_ENTRY_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|err| format!("reading {}: {err}", path.display()))?;
    if bytes.len() > MAX_ENTRY_BYTES {
        return Err(format!(
            "{}: JSON file exceeds {MAX_ENTRY_BYTES} bytes",
            path.display()
        ));
    }
    Ok(bytes)
}

pub(super) enum ZipProbe {
    Head,
    Complete,
}

pub(super) fn zip_contains(
    path: &Path,
    accept: impl FnMut(&str) -> bool,
    probe: ZipProbe,
    mut matches: impl FnMut(&str, &[u8]) -> bool,
) -> bool {
    File::open(path)
        .and_then(|mut file| {
            walk(
                &mut file,
                accept,
                matches!(probe, ZipProbe::Head),
                |name, data| Ok(matches(name, &data)),
            )
        })
        .unwrap_or(false)
}

pub(super) fn read_zip_entries_from_path(
    path: &Path,
    accept: impl FnMut(&str) -> bool,
    mut visit: impl FnMut(&str, &[u8]) -> Result<(), String>,
) -> Result<bool, String> {
    let mut matched = false;
    File::open(path)
        .and_then(|mut file| {
            walk(&mut file, accept, false, |name, data| {
                visit(name, &data).map_err(|err| Error::other(format!("{name}: {err}")))?;
                matched = true;
                Ok(false)
            })
        })
        .map_err(|err| format!("{}: {err}", path.display()))?;
    Ok(matched)
}

fn central_directory(reader: &mut (impl Read + Seek)) -> io::Result<(Vec<u8>, usize, u64)> {
    let length = reader.seek(SeekFrom::End(0))?;
    let tail_start = length.saturating_sub(65_557);
    reader.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0; (length - tail_start) as usize];
    reader.read_exact(&mut tail)?;
    let footer = tail.windows(22).enumerate().rev().find(|(index, bytes)| {
        bytes.starts_with(b"PK\x05\x06") && index + 22 + short(bytes, 20) == tail.len()
    });
    let (index, footer) =
        footer.ok_or_else(|| Error::other("ZIP central directory footer not found"))?;
    let offset = u64::from(word(footer, 16));
    let size = word(footer, 12) as usize;
    if size > MAX_DIRECTORY_BYTES || offset + size as u64 > tail_start + index as u64 {
        return Err(Error::other("ZIP central directory out of bounds"));
    }
    reader.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; size];
    reader.read_exact(&mut bytes)?;
    Ok((bytes, short(footer, 10), offset))
}

fn walk(
    reader: &mut (impl Read + Seek),
    mut accept: impl FnMut(&str) -> bool,
    sniff: bool,
    mut visit: impl FnMut(&str, Vec<u8>) -> io::Result<bool>,
) -> io::Result<bool> {
    let (directory, count, directory_offset) = central_directory(reader)?;
    let mut rest = directory.as_slice();
    let mut remaining = if sniff {
        MAX_SNIFF_BYTES
    } else {
        MAX_ARCHIVE_BYTES
    };
    for _ in 0..count {
        let invalid = || Error::other("invalid ZIP central directory entry");
        let header = rest
            .get(..46)
            .filter(|bytes| bytes.starts_with(b"PK\x01\x02"))
            .ok_or_else(invalid)?;
        let name_end = 46 + short(header, 28);
        let name = String::from_utf8_lossy(rest.get(46..name_end).ok_or_else(invalid)?);
        rest = rest
            .get(name_end + short(header, 30) + short(header, 32)..)
            .ok_or_else(invalid)?;
        if name.ends_with('/') || !accept(&name) {
            continue;
        }
        let decoded = entry_payload(reader, header, directory_offset, remaining, sniff)
            .map_err(|err| Error::other(format!("{name}: {err}")))?;
        remaining -= decoded.len();
        if visit(&name, decoded)? {
            return Ok(true);
        }
        if sniff && remaining == 0 {
            break;
        }
    }
    Ok(false)
}

fn entry_payload(
    reader: &mut (impl Read + Seek),
    header: &[u8],
    directory_offset: u64,
    remaining: usize,
    sniff: bool,
) -> io::Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(word(header, 42).into()))?;
    let mut local = [0; 30];
    reader.read_exact(&mut local)?;
    if !local.starts_with(b"PK\x03\x04") {
        return Err(Error::other("invalid ZIP local header"));
    }
    let skip = short(&local, 26) + short(&local, 28);
    let start = reader.seek(SeekFrom::Current(skip as i64))?;
    let compressed = u64::from(word(header, 20));
    if start + compressed > directory_offset {
        return Err(Error::other("ZIP entry payload out of bounds"));
    }
    let declared = word(header, 24) as usize;
    let limit = remaining.min(MAX_ENTRY_BYTES);
    if !sniff && declared > limit {
        return Err(Error::other("ZIP extraction byte limit exceeded"));
    }
    let mut input = reader.take(if sniff {
        compressed.min((SNIFF_HEAD_BYTES * 2) as u64)
    } else {
        compressed
    });
    let mut decoder;
    let payload: &mut dyn Read = match short(header, 10) {
        0 => &mut input,
        8 => {
            decoder = DeflateDecoder::new(input);
            &mut decoder
        }
        method => {
            return Err(Error::other(format!(
                "unsupported ZIP compression method {method}"
            )));
        }
    };
    let read_limit = if sniff {
        SNIFF_HEAD_BYTES.min(remaining)
    } else {
        limit + 1
    };
    let mut data = Vec::with_capacity(declared.min(1 << 20).min(read_limit));
    payload.take(read_limit as u64).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(Error::other("ZIP extraction byte limit exceeded"));
    }
    if !sniff && data.len() != declared {
        return Err(Error::other("ZIP entry length mismatch"));
    }
    Ok(data)
}

fn short(bytes: &[u8], offset: usize) -> usize {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]]) as usize
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
