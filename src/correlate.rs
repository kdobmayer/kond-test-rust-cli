use crate::export::OutputFormat;
use crate::record::LogRecord;
use serde::Serialize;
use std::collections::HashMap;
use std::io::{self, Write};

pub const SOURCE_FIELD: &str = "__logalyzer_source_file";

/// A group of log records sharing the same correlation key value.
#[derive(Debug, Serialize)]
pub struct CorrelationGroup {
    pub key_value: String,
    pub records: Vec<LogRecord>,
}

/// Group records by `key_field`, sort each group by timestamp, and sort groups
/// by the earliest timestamp in the group (alphabetically for groups without timestamps).
pub fn correlate_records(records: Vec<LogRecord>, key_field: &str) -> Vec<CorrelationGroup> {
    let mut groups: HashMap<String, Vec<LogRecord>> = HashMap::new();

    for record in records {
        if let Some(key_val) = record.get_field(key_field).map(|s| s.to_string()) {
            groups.entry(key_val).or_default().push(record);
        }
    }

    let mut result: Vec<CorrelationGroup> = groups
        .into_iter()
        .map(|(key_value, mut records)| {
            records.sort_by(|a, b| match (a.timestamp, b.timestamp) {
                (Some(ta), Some(tb)) => ta.cmp(&tb),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            });
            CorrelationGroup { key_value, records }
        })
        .collect();

    result.sort_by(|a, b| {
        let a_ts = a.records.first().and_then(|r| r.timestamp);
        let b_ts = b.records.first().and_then(|r| r.timestamp);
        match (a_ts, b_ts) {
            (Some(ta), Some(tb)) => ta.cmp(&tb),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.key_value.cmp(&b.key_value),
        }
    });

    result
}

/// Export correlation groups in the requested format.
pub fn export_correlation_groups<W: Write>(
    writer: &mut W,
    groups: &[CorrelationGroup],
    key_field: &str,
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Table => export_groups_table(writer, groups, key_field),
        OutputFormat::Json => export_groups_json(writer, groups),
        OutputFormat::Csv => export_groups_csv(writer, groups, key_field),
    }
}

fn export_groups_table<W: Write>(
    writer: &mut W,
    groups: &[CorrelationGroup],
    key_field: &str,
) -> io::Result<()> {
    writeln!(
        writer,
        "=== Correlation by '{}' ({} groups) ===",
        key_field,
        groups.len()
    )?;

    for group in groups {
        writeln!(
            writer,
            "\n[{}={}] ({} records)",
            key_field,
            group.key_value,
            group.records.len()
        )?;
        writeln!(
            writer,
            "{:<24} {:<6} {:<20} {}",
            "TIMESTAMP", "LEVEL", "SOURCE", "MESSAGE"
        )?;
        writeln!(writer, "{}", "-".repeat(90))?;

        for record in &group.records {
            let ts_str = record
                .timestamp
                .map(|ts| ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
                .unwrap_or_else(|| "-".to_string());

            let level_str = record
                .level
                .map(|l| l.as_str().to_string())
                .unwrap_or_else(|| "-".to_string());

            let source = record
                .fields
                .get(SOURCE_FIELD)
                .map(|s| s.as_str())
                .unwrap_or("-");

            writeln!(
                writer,
                "{:<24} {:<6} {:<20} {}",
                ts_str, level_str, source, record.message
            )?;
        }
    }

    writeln!(writer, "\n({} total groups)", groups.len())?;
    Ok(())
}

fn export_groups_json<W: Write>(writer: &mut W, groups: &[CorrelationGroup]) -> io::Result<()> {
    let json = serde_json::to_string_pretty(groups)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    writeln!(writer, "{}", json)?;
    Ok(())
}

fn export_groups_csv<W: Write>(
    writer: &mut W,
    groups: &[CorrelationGroup],
    key_field: &str,
) -> io::Result<()> {
    let mut csv_writer = csv::Writer::from_writer(writer);
    csv_writer
        .write_record([key_field, "timestamp", "level", "source", "message"])
        .map_err(io::Error::other)?;

    for group in groups {
        for record in &group.records {
            let ts_str = record
                .timestamp
                .map(|ts| ts.to_rfc3339())
                .unwrap_or_default();

            let level_str = record
                .level
                .map(|l| l.as_str().to_string())
                .unwrap_or_default();

            let source = record
                .fields
                .get(SOURCE_FIELD)
                .map(|s| s.as_str())
                .unwrap_or("");

            csv_writer
                .write_record([
                    group.key_value.as_str(),
                    ts_str.as_str(),
                    level_str.as_str(),
                    source,
                    record.message.as_str(),
                ])
                .map_err(io::Error::other)?;
        }
    }

    csv_writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{LogLevel, LogRecord};
    use chrono::{TimeZone, Utc};

    fn make_record(
        key_field: &str,
        key_val: &str,
        msg: &str,
        ts_hms: Option<(u32, u32, u32)>,
        source: &str,
    ) -> LogRecord {
        let mut r = LogRecord::new(msg.to_string())
            .with_level(LogLevel::Info)
            .with_message(msg.to_string())
            .with_field(key_field.to_string(), key_val.to_string())
            .with_field(SOURCE_FIELD.to_string(), source.to_string());
        if let Some((h, m, s)) = ts_hms {
            r = r.with_timestamp(Utc.with_ymd_and_hms(2024, 1, 1, h, m, s).unwrap());
        }
        r
    }

    #[test]
    fn test_correlate_basic_grouping() {
        let records = vec![
            make_record("request_id", "abc", "start", Some((10, 0, 0)), "file1"),
            make_record("request_id", "xyz", "begin", Some((10, 0, 1)), "file2"),
            make_record("request_id", "abc", "end", Some((10, 0, 2)), "file1"),
        ];

        let groups = correlate_records(records, "request_id");
        assert_eq!(groups.len(), 2);

        let abc = groups.iter().find(|g| g.key_value == "abc").unwrap();
        assert_eq!(abc.records.len(), 2);
        assert_eq!(abc.records[0].message, "start");
        assert_eq!(abc.records[1].message, "end");
    }

    #[test]
    fn test_correlate_sorted_by_timestamp_within_group() {
        let records = vec![
            make_record("trace_id", "t1", "last", Some((10, 0, 5)), "f"),
            make_record("trace_id", "t1", "first", Some((10, 0, 0)), "f"),
            make_record("trace_id", "t1", "middle", Some((10, 0, 3)), "f"),
        ];

        let groups = correlate_records(records, "trace_id");
        assert_eq!(groups.len(), 1);
        let msgs: Vec<&str> = groups[0].records.iter().map(|r| r.message.as_str()).collect();
        assert_eq!(msgs, vec!["first", "middle", "last"]);
    }

    #[test]
    fn test_correlate_excludes_records_without_key() {
        let r_with = LogRecord::new("raw".to_string())
            .with_level(LogLevel::Info)
            .with_message("has key".to_string())
            .with_field("req_id".to_string(), "id1".to_string());

        let r_without = LogRecord::new("raw".to_string())
            .with_level(LogLevel::Info)
            .with_message("no key".to_string());

        let groups = correlate_records(vec![r_with, r_without], "req_id");
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].records.len(), 1);
        assert_eq!(groups[0].records[0].message, "has key");
    }

    #[test]
    fn test_correlate_groups_sorted_by_first_timestamp() {
        // Group "b" starts earlier than group "a"
        let records = vec![
            make_record("id", "a", "a-msg", Some((10, 0, 5)), "f"),
            make_record("id", "b", "b-msg", Some((10, 0, 0)), "f"),
        ];

        let groups = correlate_records(records, "id");
        assert_eq!(groups[0].key_value, "b");
        assert_eq!(groups[1].key_value, "a");
    }

    #[test]
    fn test_correlate_groups_sorted_alphabetically_when_no_timestamps() {
        let r_c = LogRecord::new("c".to_string())
            .with_message("c".to_string())
            .with_field("id".to_string(), "c".to_string());
        let r_a = LogRecord::new("a".to_string())
            .with_message("a".to_string())
            .with_field("id".to_string(), "a".to_string());
        let r_b = LogRecord::new("b".to_string())
            .with_message("b".to_string())
            .with_field("id".to_string(), "b".to_string());

        let groups = correlate_records(vec![r_c, r_a, r_b], "id");
        let keys: Vec<&str> = groups.iter().map(|g| g.key_value.as_str()).collect();
        assert_eq!(keys, vec!["a", "b", "c"]);
    }

    #[test]
    fn test_correlate_no_timestamp_records_go_last_in_group() {
        let with_ts = make_record("id", "x", "has-ts", Some((10, 0, 0)), "f");
        let mut without_ts = LogRecord::new("raw".to_string())
            .with_level(LogLevel::Info)
            .with_message("no-ts".to_string())
            .with_field("id".to_string(), "x".to_string());
        without_ts.timestamp = None;

        let groups = correlate_records(vec![without_ts, with_ts], "id");
        assert_eq!(groups[0].records[0].message, "has-ts");
        assert_eq!(groups[0].records[1].message, "no-ts");
    }

    #[test]
    fn test_correlate_multi_file_simulation() {
        // Simulate records tagged with different source files
        let records = vec![
            make_record("req", "R1", "auth ok", Some((10, 0, 0)), "auth.log"),
            make_record("req", "R1", "db query", Some((10, 0, 1)), "db.log"),
            make_record("req", "R2", "auth ok", Some((10, 0, 0)), "auth.log"),
            make_record("req", "R1", "response", Some((10, 0, 2)), "app.log"),
        ];

        let groups = correlate_records(records, "req");
        let r1 = groups.iter().find(|g| g.key_value == "R1").unwrap();
        assert_eq!(r1.records.len(), 3);
        assert_eq!(r1.records[0].message, "auth ok");
        assert_eq!(r1.records[1].message, "db query");
        assert_eq!(r1.records[2].message, "response");

        let r2 = groups.iter().find(|g| g.key_value == "R2").unwrap();
        assert_eq!(r2.records.len(), 1);
    }

    #[test]
    fn test_export_groups_table() {
        let records = vec![
            make_record("req_id", "abc123", "request received", Some((10, 0, 0)), "app.log"),
            make_record("req_id", "abc123", "request done", Some((10, 0, 1)), "app.log"),
        ];
        let groups = correlate_records(records, "req_id");

        let mut buf = Vec::new();
        export_groups_table(&mut buf, &groups, "req_id").unwrap();
        let output = String::from_utf8(buf).unwrap();

        assert!(output.contains("req_id"));
        assert!(output.contains("abc123"));
        assert!(output.contains("request received"));
        assert!(output.contains("request done"));
        assert!(output.contains("TIMESTAMP"));
        assert!(output.contains("SOURCE"));
        assert!(output.contains("1 groups"));
    }

    #[test]
    fn test_export_groups_json() {
        let records = vec![
            make_record("req_id", "abc", "msg1", Some((10, 0, 0)), "f1"),
            make_record("req_id", "def", "msg2", Some((10, 0, 0)), "f2"),
        ];
        let groups = correlate_records(records, "req_id");

        let mut buf = Vec::new();
        export_groups_json(&mut buf, &groups).unwrap();
        let output = String::from_utf8(buf).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 2);
        // Each group has key_value and records
        assert!(arr[0].get("key_value").is_some());
        assert!(arr[0].get("records").is_some());
    }

    #[test]
    fn test_export_groups_csv() {
        let records = vec![
            make_record("trace_id", "t1", "start", Some((10, 0, 0)), "svc.log"),
            make_record("trace_id", "t1", "end", Some((10, 0, 5)), "svc.log"),
        ];
        let groups = correlate_records(records, "trace_id");

        let mut buf = Vec::new();
        export_groups_csv(&mut buf, &groups, "trace_id").unwrap();
        let output = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = output.lines().collect();

        assert_eq!(lines[0], "trace_id,timestamp,level,source,message");
        assert_eq!(lines.len(), 3); // header + 2 records
        assert!(lines[1].starts_with("t1,"));
        assert!(lines[1].contains("start"));
        assert!(lines[2].contains("end"));
    }

    #[test]
    fn test_export_format_dispatch() {
        let records = vec![make_record("id", "x", "msg", Some((10, 0, 0)), "f")];
        let groups = correlate_records(records, "id");

        let mut buf = Vec::new();
        export_correlation_groups(&mut buf, &groups, "id", OutputFormat::Table).unwrap();
        assert!(!buf.is_empty());

        let mut buf2 = Vec::new();
        export_correlation_groups(&mut buf2, &groups, "id", OutputFormat::Json).unwrap();
        let json: serde_json::Value = serde_json::from_str(&String::from_utf8(buf2).unwrap()).unwrap();
        assert!(json.as_array().is_some());
    }

    #[test]
    fn test_correlate_empty_input() {
        let groups = correlate_records(vec![], "req_id");
        assert!(groups.is_empty());
    }

    #[test]
    fn test_export_groups_csv_escapes_all_fields() {
        let records = vec![make_record(
            "request_id",
            "a,b",
            "hello, \"csv\"",
            Some((10, 0, 0)),
            "file,1.log",
        )];
        let groups = correlate_records(records, "request_id");

        let mut buf = Vec::new();
        export_groups_csv(&mut buf, &groups, "request_id").unwrap();

        assert_eq!(
            String::from_utf8(buf).unwrap(),
            "request_id,timestamp,level,source,message\n\"a,b\",2024-01-01T10:00:00+00:00,info,\"file,1.log\",\"hello, \"\"csv\"\"\"\n"
        );
    }
}
