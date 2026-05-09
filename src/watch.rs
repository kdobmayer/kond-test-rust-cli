use crate::filter::FilterCriteria;
use crate::format::{detect_format, parse_line, LogFormat};
use crate::record::LogRecord;
use std::io::{self, BufRead};

/// Watch mode: read lines from a reader (stdin or file tail) and apply filtering.
pub fn watch_stream<R: BufRead>(
    reader: R,
    criteria: &FilterCriteria,
    format: Option<&LogFormat>,
    mut callback: impl FnMut(&LogRecord),
) -> io::Result<usize> {
    let mut count = 0;

    for line_result in reader.lines() {
        let line = line_result?;
        if line.trim().is_empty() {
            continue;
        }

        let detected = format
            .cloned()
            .unwrap_or_else(|| detect_format(&line));
        let record = parse_line(&line, &detected);

        if criteria.matches(&record) {
            callback(&record);
            count += 1;
        }
    }

    Ok(count)
}

/// Watch a file by reading from the end (tail -f style).
/// NOTE: Intentional rough edge — custom regex format is NOT supported in streaming mode.
/// It loads the entire file instead of streaming line by line.
pub fn watch_file(
    path: &str,
    criteria: &FilterCriteria,
    format: Option<&LogFormat>,
    mut callback: impl FnMut(&LogRecord),
) -> io::Result<usize> {
    use std::fs::File;
    use std::io::BufReader;

    // For custom regex, load entire file (intentional limitation)
    if let Some(LogFormat::CustomRegex(_)) = format {
        let content = std::fs::read_to_string(path)?;
        let mut count = 0;
        for line in content.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let record = parse_line(line, format.unwrap());
            if criteria.matches(&record) {
                callback(&record);
                count += 1;
            }
        }
        return Ok(count);
    }

    let file = File::open(path)?;
    let reader = BufReader::new(file);
    watch_stream(reader, criteria, format, callback)
}

/// Format a record for display in watch mode.
pub fn format_watch_line(record: &LogRecord) -> String {
    let ts_str = record
        .timestamp
        .map(|ts| ts.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "---------.---".to_string());

    let level_str = record
        .level
        .map(|l| format!("{:5}", l.as_str().to_uppercase()))
        .unwrap_or_else(|| "     ".to_string());

    format!("{} {} {}", ts_str, level_str, record.message)
}

/// Colorize level for terminal output.
pub fn level_color_code(level: crate::record::LogLevel) -> &'static str {
    use crate::record::LogLevel;
    match level {
        LogLevel::Trace => "\x1b[90m",  // gray
        LogLevel::Debug => "\x1b[36m",  // cyan
        LogLevel::Info => "\x1b[32m",   // green
        LogLevel::Warn => "\x1b[33m",   // yellow
        LogLevel::Error => "\x1b[31m",  // red
        LogLevel::Fatal => "\x1b[35m",  // magenta
    }
}

/// Format a record with color for terminal display.
pub fn format_watch_line_colored(record: &LogRecord) -> String {
    let ts_str = record
        .timestamp
        .map(|ts| ts.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "---------.---".to_string());

    let (level_str, reset) = if let Some(level) = record.level {
        let color = level_color_code(level);
        (
            format!("{}{:5}\x1b[0m", color, level.as_str().to_uppercase()),
            "",
        )
    } else {
        ("     ".to_string(), "")
    };

    format!("{} {} {}{}", ts_str, level_str, record.message, reset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filter::FilterCriteria;
    use crate::format::LogFormat;
    use crate::record::LogLevel;
    use chrono::{TimeZone, Utc};
    use std::io::Cursor;

    #[test]
    fn test_watch_stream_basic() {
        let input = "{\"level\":\"info\",\"msg\":\"hello\"}\n{\"level\":\"error\",\"msg\":\"fail\"}\n";
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let mut count = 0;
        watch_stream(reader, &criteria, None, |_| { count += 1; }).unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn test_watch_stream_filtered() {
        let input = "{\"level\":\"info\",\"msg\":\"hello\"}\n{\"level\":\"error\",\"msg\":\"fail\"}\n";
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new().with_level(LogLevel::Error);
        let mut results = Vec::new();
        watch_stream(reader, &criteria, None, |r| { results.push(r.clone()); }).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].message, "fail");
    }

    #[test]
    fn test_format_watch_line() {
        let ts = Utc.with_ymd_and_hms(2024, 1, 1, 10, 30, 45).unwrap();
        let record = LogRecord::new("raw".to_string())
            .with_level(LogLevel::Error)
            .with_message("something broke".to_string())
            .with_timestamp(ts);
        let formatted = format_watch_line(&record);
        assert!(formatted.contains("10:30:45"));
        assert!(formatted.contains("ERROR"));
    }

    #[test]
    fn test_watch_stream_with_explicit_format() {
        let input = "level=info msg=hello\nlevel=error msg=fail\n";
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let format = LogFormat::Logfmt;
        let mut count = 0;
        watch_stream(reader, &criteria, Some(&format), |_| { count += 1; }).unwrap();
        assert_eq!(count, 2);
    }
}
