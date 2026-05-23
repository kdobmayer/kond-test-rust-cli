use crate::record::LogRecord;
use crate::stats::{LogStats, RateBucket, TopMessage};
use std::io::{self, Write};

/// Output format for export.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum OutputFormat {
    Table,
    Json,
    Csv,
}

impl OutputFormat {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "table" => Some(Self::Table),
            "json" => Some(Self::Json),
            "csv" => Some(Self::Csv),
            _ => None,
        }
    }
}

/// Export log records in the specified format.
pub fn export_records<W: Write>(
    writer: &mut W,
    records: &[LogRecord],
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Table => export_table(writer, records),
        OutputFormat::Json => export_json(writer, records),
        OutputFormat::Csv => export_csv(writer, records),
    }
}

/// Export records as an aligned table.
fn export_table<W: Write>(writer: &mut W, records: &[LogRecord]) -> io::Result<()> {
    // Header
    writeln!(
        writer,
        "{:<24} {:<6} {}",
        "TIMESTAMP", "LEVEL", "MESSAGE"
    )?;
    writeln!(writer, "{}", "-".repeat(80))?;

    for record in records {
        let ts_str = record
            .timestamp
            .map(|ts| ts.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string())
            .unwrap_or_else(|| "-".to_string());

        let level_str = record
            .level
            .map(|l| l.as_str().to_string())
            .unwrap_or_else(|| "-".to_string());

        writeln!(writer, "{:<24} {:<6} {}", ts_str, level_str, record.message)?;
    }

    writeln!(writer, "\n({} records)", records.len())?;
    Ok(())
}

/// Export records as JSON array.
fn export_json<W: Write>(writer: &mut W, records: &[LogRecord]) -> io::Result<()> {
    let json = serde_json::to_string_pretty(records)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    writeln!(writer, "{}", json)?;
    Ok(())
}

/// Export records as CSV.
fn export_csv<W: Write>(writer: &mut W, records: &[LogRecord]) -> io::Result<()> {
    // Header
    writeln!(writer, "timestamp,level,message")?;

    for record in records {
        let ts_str = record
            .timestamp
            .map(|ts| ts.to_rfc3339())
            .unwrap_or_default();

        let level_str = record
            .level
            .map(|l| l.as_str().to_string())
            .unwrap_or_default();

        // Escape CSV fields
        let msg_escaped = csv_escape(&record.message);
        writeln!(writer, "{},{},{}", ts_str, level_str, msg_escaped)?;
    }

    Ok(())
}

/// Escape a string for CSV output.
fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Export statistics in the specified format.
pub fn export_stats<W: Write>(
    writer: &mut W,
    stats: &LogStats,
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Table => export_stats_table(writer, stats),
        OutputFormat::Json => export_stats_json(writer, stats),
        OutputFormat::Csv => export_stats_csv(writer, stats),
    }
}

/// Export stats as a formatted table.
fn export_stats_table<W: Write>(writer: &mut W, stats: &LogStats) -> io::Result<()> {
    writeln!(writer, "=== Log Statistics ===")?;
    writeln!(writer, "Total records: {}", stats.total_count)?;
    writeln!(writer)?;

    if let Some((start, end)) = stats.time_range {
        writeln!(writer, "Time range:")?;
        writeln!(writer, "  Start: {}", start.format("%Y-%m-%dT%H:%M:%SZ"))?;
        writeln!(writer, "  End:   {}", end.format("%Y-%m-%dT%H:%M:%SZ"))?;
        writeln!(writer, "  Duration: {}s", (end - start).num_seconds())?;
        writeln!(writer)?;
    }

    writeln!(writer, "Level distribution:")?;
    let mut levels: Vec<_> = stats.level_counts.iter().collect();
    levels.sort_by_key(|(l, _)| *l);
    for (level, count) in &levels {
        let pct = if stats.total_count > 0 {
            (**count as f64 / stats.total_count as f64) * 100.0
        } else {
            0.0
        };
        writeln!(writer, "  {:<6} {:>6} ({:.1}%)", level.as_str(), count, pct)?;
    }
    writeln!(writer)?;

    writeln!(writer, "Message lengths: min={} max={} avg={:.1} p50={} p95={} p99={}",
        stats.message_lengths.min, stats.message_lengths.max,
        stats.message_lengths.avg, stats.message_lengths.p50,
        stats.message_lengths.p95, stats.message_lengths.p99)?;
    writeln!(writer)?;

    if !stats.rate_buckets.is_empty() {
        writeln!(writer, "Rate (events per bucket):")?;
        for bucket in stats.rate_buckets.iter().take(20) {
            writeln!(writer, "  {} - {}: {}",
                bucket.start.format("%H:%M:%S"),
                bucket.end.format("%H:%M:%S"),
                bucket.count)?;
        }
        if stats.rate_buckets.len() > 20 {
            writeln!(writer, "  ... ({} more buckets)", stats.rate_buckets.len() - 20)?;
        }
    }

    if !stats.field_cardinality.is_empty() {
        writeln!(writer, "\nField cardinality:")?;
        let mut fields: Vec<_> = stats.field_cardinality.iter().collect();
        fields.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
        for (field, cardinality) in fields.iter().take(10) {
            writeln!(writer, "  {:<20} {} unique", field, cardinality)?;
        }
    }

    Ok(())
}

/// Export stats as JSON.
fn export_stats_json<W: Write>(writer: &mut W, stats: &LogStats) -> io::Result<()> {
    use serde_json::{json, Map, Value};

    let mut level_counts = Map::new();
    for (level, count) in &stats.level_counts {
        level_counts.insert(level.as_str().to_string(), json!(count));
    }

    let time_range = stats.time_range.map(|(start, end)| {
        json!({
            "start": start.to_rfc3339(),
            "end": end.to_rfc3339(),
            "duration_seconds": (end - start).num_seconds()
        })
    });

    let buckets: Vec<Value> = stats
        .rate_buckets
        .iter()
        .map(|b| {
            json!({
                "start": b.start.to_rfc3339(),
                "end": b.end.to_rfc3339(),
                "count": b.count
            })
        })
        .collect();

    let output = json!({
        "total_count": stats.total_count,
        "level_counts": level_counts,
        "time_range": time_range,
        "rate_buckets": buckets,
        "message_lengths": {
            "min": stats.message_lengths.min,
            "max": stats.message_lengths.max,
            "avg": stats.message_lengths.avg,
            "p50": stats.message_lengths.p50,
            "p95": stats.message_lengths.p95,
            "p99": stats.message_lengths.p99
        },
        "field_cardinality": stats.field_cardinality
    });

    writeln!(writer, "{}", serde_json::to_string_pretty(&output).unwrap())?;
    Ok(())
}

/// Export stats as CSV.
fn export_stats_csv<W: Write>(writer: &mut W, stats: &LogStats) -> io::Result<()> {
    writeln!(writer, "metric,value")?;
    writeln!(writer, "total_count,{}", stats.total_count)?;

    for (level, count) in &stats.level_counts {
        writeln!(writer, "level_{},{}", level.as_str(), count)?;
    }

    if let Some((start, end)) = stats.time_range {
        writeln!(writer, "time_start,{}", start.to_rfc3339())?;
        writeln!(writer, "time_end,{}", end.to_rfc3339())?;
    }

    writeln!(writer, "msg_len_p50,{}", stats.message_lengths.p50)?;
    writeln!(writer, "msg_len_p95,{}", stats.message_lengths.p95)?;
    writeln!(writer, "msg_len_p99,{}", stats.message_lengths.p99)?;

    Ok(())
}

/// Export top message groups in the specified format.
pub fn export_top_messages<W: Write>(
    writer: &mut W,
    top: &[TopMessage],
    format: OutputFormat,
) -> io::Result<()> {
    match format {
        OutputFormat::Table => export_top_table(writer, top),
        OutputFormat::Json => export_top_json(writer, top),
        OutputFormat::Csv => export_top_csv(writer, top),
    }
}

fn export_top_table<W: Write>(writer: &mut W, top: &[TopMessage]) -> io::Result<()> {
    writeln!(writer, "{:>6}  {:>5}   {}", "COUNT", "PCT%", "MESSAGE")?;
    writeln!(writer, "{}", "-".repeat(80))?;
    for t in top {
        writeln!(writer, "{:>6}  {:>5.1}%  {}", t.count, t.percent, t.representative)?;
    }
    writeln!(writer, "({} message groups)", top.len())?;
    Ok(())
}

fn export_top_json<W: Write>(writer: &mut W, top: &[TopMessage]) -> io::Result<()> {
    use serde_json::json;
    let arr: Vec<_> = top
        .iter()
        .map(|t| {
            json!({
                "count": t.count,
                "percent": t.percent,
                "representative": t.representative,
                "normalized": t.normalized,
            })
        })
        .collect();
    writeln!(writer, "{}", serde_json::to_string_pretty(&arr).unwrap())?;
    Ok(())
}

fn export_top_csv<W: Write>(writer: &mut W, top: &[TopMessage]) -> io::Result<()> {
    writeln!(writer, "count,percent,representative,normalized")?;
    for t in top {
        writeln!(
            writer,
            "{},{:.4},{},{}",
            t.count,
            t.percent,
            csv_escape(&t.representative),
            csv_escape(&t.normalized)
        )?;
    }
    Ok(())
}

/// Format a single record as a one-line summary.
pub fn format_record_oneline(record: &LogRecord) -> String {
    let ts = record
        .timestamp
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "-".to_string());
    let level = record
        .level
        .map(|l| l.as_str().to_uppercase())
        .unwrap_or_else(|| "-".to_string());
    format!("{} [{}] {}", ts, level, record.message)
}

/// Print rate bucket histogram to writer.
pub fn print_histogram<W: Write>(
    writer: &mut W,
    buckets: &[RateBucket],
    width: usize,
) -> io::Result<()> {
    if buckets.is_empty() {
        return Ok(());
    }

    let max_count = buckets.iter().map(|b| b.count).max().unwrap_or(1);

    for bucket in buckets {
        let bar_len = if max_count > 0 {
            (bucket.count as f64 / max_count as f64 * width as f64) as usize
        } else {
            0
        };
        let bar: String = "█".repeat(bar_len);
        writeln!(
            writer,
            "{} |{:<width$}| {}",
            bucket.start.format("%H:%M:%S"),
            bar,
            bucket.count,
            width = width
        )?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{LogLevel, LogRecord};
    use chrono::{TimeZone, Utc};

    fn sample_records() -> Vec<LogRecord> {
        let t1 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 1, 0).unwrap();
        vec![
            LogRecord::new("raw1".to_string())
                .with_level(LogLevel::Info)
                .with_message("hello world".to_string())
                .with_timestamp(t1),
            LogRecord::new("raw2".to_string())
                .with_level(LogLevel::Error)
                .with_message("something failed".to_string())
                .with_timestamp(t2),
        ]
    }

    #[test]
    fn test_export_table() {
        let records = sample_records();
        let mut buf = Vec::new();
        export_table(&mut buf, &records).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("TIMESTAMP"));
        assert!(output.contains("hello world"));
        assert!(output.contains("2 records"));
    }

    #[test]
    fn test_export_json() {
        let records = sample_records();
        let mut buf = Vec::new();
        export_json(&mut buf, &records).unwrap();
        let output = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 2);
    }

    #[test]
    fn test_export_csv() {
        let records = sample_records();
        let mut buf = Vec::new();
        export_csv(&mut buf, &records).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.starts_with("timestamp,level,message\n"));
        assert_eq!(output.lines().count(), 3);
    }

    #[test]
    fn test_csv_escape() {
        assert_eq!(csv_escape("simple"), "simple");
        assert_eq!(csv_escape("has,comma"), "\"has,comma\"");
    }

    #[test]
    fn test_output_format_from_str() {
        assert_eq!(OutputFormat::from_str("table"), Some(OutputFormat::Table));
        assert_eq!(OutputFormat::from_str("json"), Some(OutputFormat::Json));
        assert_eq!(OutputFormat::from_str("csv"), Some(OutputFormat::Csv));
        assert_eq!(OutputFormat::from_str("unknown"), None);
    }

    #[test]
    fn test_format_record_oneline() {
        let ts = Utc.with_ymd_and_hms(2024, 6, 15, 10, 30, 0).unwrap();
        let record = LogRecord::new("raw".to_string())
            .with_level(LogLevel::Warn)
            .with_message("disk full".to_string())
            .with_timestamp(ts);
        let line = format_record_oneline(&record);
        assert!(line.contains("[WARN]"));
        assert!(line.contains("disk full"));
    }

    fn make_top_message(normalized: &str, count: usize, pct: f64, repr: &str) -> TopMessage {
        TopMessage {
            normalized: normalized.to_string(),
            count,
            percent: pct,
            representative: repr.to_string(),
        }
    }

    #[test]
    fn test_export_top_table() {
        let top = vec![make_top_message("user <N> logged in", 5, 50.0, "user 42 logged in")];
        let mut buf = Vec::new();
        export_top_table(&mut buf, &top).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("COUNT"));
        assert!(output.contains("PCT%"));
        assert!(output.contains("MESSAGE"));
        assert!(output.contains("groups"));
        assert!(output.contains("user 42 logged in"));
    }

    #[test]
    fn test_export_top_json() {
        let top = vec![make_top_message("user <N> logged in", 5, 50.0, "user 42 logged in")];
        let mut buf = Vec::new();
        export_top_json(&mut buf, &top).unwrap();
        let output = String::from_utf8(buf).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&output).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert!(arr[0].get("count").is_some());
        assert!(arr[0].get("percent").is_some());
        assert!(arr[0].get("representative").is_some());
        assert!(arr[0].get("normalized").is_some());
        assert!(arr[0]["percent"].is_f64());
    }

    #[test]
    fn test_export_top_csv() {
        let top = vec![
            make_top_message("user <N> logged in", 5, 50.0, "user 42 logged in"),
            make_top_message("disk full", 3, 30.0, "disk full"),
        ];
        let mut buf = Vec::new();
        export_top_csv(&mut buf, &top).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert_eq!(output.lines().count(), 3);
        assert!(output.starts_with("count,percent,representative,normalized\n"));
    }

    #[test]
    fn test_export_top_empty_table() {
        let mut buf = Vec::new();
        export_top_table(&mut buf, &[]).unwrap();
        let output = String::from_utf8(buf).unwrap();
        assert!(output.contains("(0 message groups)"));
    }
}
