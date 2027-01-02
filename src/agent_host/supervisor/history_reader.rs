use std::io::BufRead;

use serde_json::{Value, json};

use super::{HostError, HostEvent};

/// Largest stored event that history readers receive whole. Matches the peer response limit.
pub(super) const MAX_HISTORY_EVENT_BYTES: usize = 2 * 1024 * 1024;

/// One record read from an event log.
pub(super) enum HistoryRecord {
    /// A whole event, ending at a newline.
    Event(HostEvent),
    /// An event above the cap. Its header survives and its payload is skipped
    /// without ever being held in memory. `terminated` reports whether the
    /// record ended at a newline or the file stopped mid record.
    Omitted { event: HostEvent, terminated: bool },
    /// The file ended inside a record. A caller that repairs a torn tail truncates it.
    Torn,
}

/// Scans until a newline or EOF without allocating, returning `(bytes_consumed, found_newline)`.
fn skip_to_newline(reader: &mut impl BufRead) -> Result<(usize, bool), std::io::Error> {
    let mut skipped = 0usize;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            return Ok((skipped, false));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let consumed = pos + 1;
            reader.consume(consumed);
            return Ok((skipped + consumed, true));
        }
        let len = buf.len();
        reader.consume(len);
        skipped += len;
    }
}

/// Reads one event. An oversized one is skipped without loading it, and a small
/// placeholder keeps its sequence so readers can move past it.
pub(super) fn read_history_event(
    reader: &mut impl BufRead,
) -> Result<Option<HistoryRecord>, HostError> {
    let mut line = Vec::new();
    let limit = MAX_HISTORY_EVENT_BYTES as u64 + 1;
    if std::io::Read::take(&mut *reader, limit).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if line.len() <= MAX_HISTORY_EVENT_BYTES {
        if !line.ends_with(b"\n") {
            return Ok(Some(HistoryRecord::Torn));
        }
        return Ok(Some(HistoryRecord::Event(serde_json::from_slice(&line)?)));
    }
    if line.ends_with(b"\n") {
        return Ok(Some(HistoryRecord::Event(serde_json::from_slice(&line)?)));
    }
    let (skipped, terminated) = skip_to_newline(reader)?;
    // HostEvent writes its sequence and agent id before the payload.
    let head = String::from_utf8_lossy(&line[..line.len().min(1024)]);
    let header = head
        .split_once(",\"event\":")
        .and_then(|(fields, _)| serde_json::from_str::<Value>(&format!("{fields}}}")).ok());
    let (sequence, agent_id) = header
        .as_ref()
        .and_then(|h| Some((h["sequence"].as_u64()?, h["agent_id"].as_str()?)))
        .ok_or_else(|| HostError::Invalid("oversized event has no readable header".into()))?;
    Ok(Some(HistoryRecord::Omitted {
        event: HostEvent {
            sequence,
            agent_id: agent_id.into(),
            event: json!({"type":"host_event_omitted","reason":"too_large","bytes":line.len() + skipped}),
        },
        terminated,
    }))
}

#[cfg(test)]
mod history_tests {
    use std::fs::{File, OpenOptions};
    use std::io::{BufReader, Write};

    use super::*;
    use crate::agent_host::supervisor::event_log::read_log;

    fn line(sequence: u64, text: &str) -> String {
        let event = HostEvent {
            sequence,
            agent_id: "proxy".into(),
            event: json!({"type":"tool_execution_end","text":text}),
        };
        format!("{}\n", serde_json::to_string(&event).unwrap())
    }

    fn read(reader: &mut std::io::Cursor<Vec<u8>>) -> Option<HistoryRecord> {
        read_history_event(reader).unwrap()
    }

    fn event_of(record: HistoryRecord) -> HostEvent {
        match record {
            HistoryRecord::Event(event) => event,
            HistoryRecord::Omitted { event, .. } => event,
            HistoryRecord::Torn => panic!("record was torn"),
        }
    }

    #[test]
    fn an_oversized_event_keeps_its_place_without_its_payload() {
        let big = line(2, &"x".repeat(MAX_HISTORY_EVENT_BYTES + 10));
        let log = format!("{}{big}{}", line(1, "a"), line(3, "b"));
        let mut reader = std::io::Cursor::new(log.into_bytes());
        let mut next = || read(&mut reader).map(event_of);
        assert_eq!(next().unwrap().event["text"], "a");
        let omitted = next().unwrap();
        assert_eq!((omitted.sequence, omitted.agent_id.as_str()), (2, "proxy"));
        assert_eq!(omitted.event["type"], "host_event_omitted");
        assert_eq!(omitted.event["bytes"], big.len());
        assert_eq!(next().unwrap().event["text"], "b");
        assert!(next().is_none());
    }

    #[test]
    fn a_record_without_its_newline_is_reported_as_torn() {
        let mut reader = std::io::Cursor::new(line(1, "a").into_bytes());
        let mut short = std::io::Cursor::new(b"{\"sequence\":1}".to_vec());
        assert!(matches!(read(&mut reader), Some(HistoryRecord::Event(_))));
        assert!(matches!(read(&mut short), Some(HistoryRecord::Torn)));
    }

    #[test]
    fn torn_oversized_record_reports_unterminated_and_truncates_on_boot() {
        let valid_prefix = format!(
            "{}\n",
            serde_json::to_string(&HostEvent {
                sequence: 1,
                agent_id: "proxy".into(),
                event: json!({"type":"host_instance_registered","creator_id":"creator"}),
            })
            .unwrap()
        );
        let mut torn_big = line(2, &"z".repeat(MAX_HISTORY_EVENT_BYTES + 64));
        torn_big.pop(); // strip trailing newline to simulate crash mid-write
        let mut cursor = std::io::Cursor::new(torn_big.as_bytes().to_vec());
        match read(&mut cursor) {
            Some(HistoryRecord::Omitted { terminated, .. }) => assert!(!terminated),
            _ => panic!("expected unterminated Omitted record"),
        }

        let dir = std::env::temp_dir().join(format!("torn-big-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(valid_prefix.as_bytes()).unwrap();
            file.write_all(torn_big.as_bytes()).unwrap();
            file.sync_all().unwrap();
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let log = read_log(file, "proxy", true).unwrap();
        assert_eq!(log.sequence, 1);
        assert_eq!(log.bytes, valid_prefix.len() as u64);
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            valid_prefix.len() as u64
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Run by hand against a real log: HISTORY_LOG=path HISTORY_OFFSET=n cargo test real_log -- --ignored --nocapture
    #[test]
    #[ignore]
    fn real_log_oversized_event() {
        let mut file = File::open(std::env::var("HISTORY_LOG").unwrap()).unwrap();
        let offset = std::env::var("HISTORY_OFFSET").unwrap().parse().unwrap();
        std::io::Seek::seek(&mut file, std::io::SeekFrom::Start(offset)).unwrap();
        let mut reader = BufReader::with_capacity(1 << 20, file);
        for _ in 0..2 {
            let start = std::time::Instant::now();
            let event = event_of(read_history_event(&mut reader).unwrap().unwrap());
            println!(
                "seq {} type {} bytes {} in {:?}",
                event.sequence,
                event.event["type"],
                event.event["bytes"],
                start.elapsed()
            );
        }
    }
}

#[cfg(test)]
mod boot_read_tests {
    use super::*;
    use crate::agent_host::supervisor::event_log::read_log;
    use serde_json::json;
    use std::fs::{File, OpenOptions};
    use std::io::Write;

    fn record(sequence: u64, event: Value) -> String {
        format!(
            "{}\n",
            serde_json::to_string(&HostEvent {
                sequence,
                agent_id: "proxy".into(),
                event,
            })
            .unwrap()
        )
    }

    /// The real boot read, driven with the shape of row that stopped the fleet:
    /// one tool output far above the cap, surrounded by ordinary events.
    #[test]
    fn the_boot_read_survives_a_giant_tool_output() {
        let dir = std::env::temp_dir().join(format!("boot-read-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.jsonl");
        {
            let mut file = File::create(&path).unwrap();
            file.write_all(
                record(
                    1,
                    json!({"type":"host_instance_registered","creator_id":"creator"}),
                )
                .as_bytes(),
            )
            .unwrap();
            let text = "y".repeat(64 * 1024 * 1024);
            file.write_all(record(2, json!({"type":"tool_execution_end","text":text})).as_bytes())
                .unwrap();
            file.write_all(record(3, json!({"type":"input_result","status":"done"})).as_bytes())
                .unwrap();
            file.sync_all().unwrap();
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size > 64 * 1024 * 1024, "fixture kept the giant row");

        let started = std::time::Instant::now();
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .unwrap();
        let log = read_log(file, "proxy", true).unwrap();
        let elapsed = started.elapsed();

        assert_eq!(log.sequence, 3, "every record kept its place");
        assert_eq!(
            log.bytes, size,
            "byte accounting reached the end of the file"
        );
        let omitted = log
            .recent
            .iter()
            .find(|event| event.sequence == 2)
            .expect("the giant row is still addressable");
        assert_eq!(omitted.event["type"], "host_event_omitted");
        assert!(omitted.event["bytes"].as_u64().unwrap() > 64 * 1024 * 1024);
        assert!(
            omitted.event.get("text").is_none(),
            "the payload stayed on disk"
        );
        assert!(log.recent.iter().any(|event| event.sequence == 3));
        println!("boot read of {size} bytes took {elapsed:?} and kept no payload");
        std::fs::remove_dir_all(&dir).ok();
    }
}
