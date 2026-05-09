use crate::record::{LogLevel, LogRecord};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use regex::Regex;
use serde_json::Value;

/// Detected log format.
#[derive(Debug, Clone, PartialEq)]
pub enum LogFormat {
    Json,
    Logfmt,
    Syslog,
    CustomRegex(String),
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Json => write!(f, "json"),
            Self::Logfmt => write!(f, "logfmt"),
            Self::Syslog => write!(f, "syslog"),
            Self::CustomRegex(pat) => write!(f, "regex({})", pat),
        }
    }
}

/// Detect the format of a log line by examining its structure.
pub fn detect_format(line: &str) -> LogFormat {
    let trimmed = line.trim();

    // JSON: starts with {
    if trimmed.starts_with('{') {
        if serde_json::from_str::<Value>(trimmed).is_ok() {
            return LogFormat::Json;
        }
    }

    // Syslog RFC 3164: starts with month abbreviation
    if is_syslog_line(trimmed) {
        return LogFormat::Syslog;
    }

    // Logfmt: contains key=value pairs
    if is_logfmt_line(trimmed) {
        return LogFormat::Logfmt;
    }

    // Fallback: treat as plain text (no format detected, use logfmt parser which handles plain)
    LogFormat::Logfmt
}

/// Detect format from multiple lines (majority vote).
pub fn detect_format_multi(lines: &[&str]) -> LogFormat {
    if lines.is_empty() {
        return LogFormat::Logfmt;
    }

    let mut json_count = 0;
    let mut syslog_count = 0;
    let mut logfmt_count = 0;

    for line in lines.iter().take(20) {
        if line.trim().is_empty() { continue; }
        match detect_format(line.trim()) {
            LogFormat::Json => json_count += 1,
            LogFormat::Syslog => syslog_count += 1,
            LogFormat::Logfmt => logfmt_count += 1,
            LogFormat::CustomRegex(_) => {}
        }
    }

    if json_count >= syslog_count && json_count >= logfmt_count {
        LogFormat::Json
    } else if syslog_count >= logfmt_count {
        LogFormat::Syslog
    } else {
        LogFormat::Logfmt
    }
}

fn is_syslog_line(line: &str) -> bool {
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    for month in &months {
        if line.starts_with(month) {
            // Check for syslog pattern: "Mon DD HH:MM:SS"
            if line.len() > 15 {
                let after_month = &line[3..];
                if after_month.starts_with(' ') || after_month.starts_with("  ") {
                    return true;
                }
            }
        }
    }
    false
}

fn is_logfmt_line(line: &str) -> bool {
    // Must have at least one key=value pair
    let kv_pattern = Regex::new(r#"[a-zA-Z_][a-zA-Z0-9_]*="[^"]*"|[a-zA-Z_][a-zA-Z0-9_]*=[^\s]+"#)
        .unwrap();
    kv_pattern.find_iter(line).count() >= 2
}

/// Parse a single log line given a known format.
pub fn parse_line(line: &str, format: &LogFormat) -> LogRecord {
    match format {
        LogFormat::Json => parse_json_line(line),
        LogFormat::Logfmt => parse_logfmt_line(line),
        LogFormat::Syslog => parse_syslog_line(line),
        LogFormat::CustomRegex(pattern) => parse_regex_line(line, pattern),
    }
}

/// Parse a JSON log line.
fn parse_json_line(line: &str) -> LogRecord {
    let mut record = LogRecord::new(line.to_string());

    let parsed: Value = match serde_json::from_str(line.trim()) {
        Ok(v) => v,
        Err(_) => return record,
    };

    if let Value::Object(map) = parsed {
        for (key, value) in &map {
            let str_val = match value {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => serde_json::to_string(value).unwrap_or_default(),
            };

            match key.as_str() {
                "level" | "lvl" | "severity" => {
                    if let Some(level) = LogLevel::from_str_loose(&str_val) {
                        record.level = Some(level);
                    }
                    record.fields.insert(key.clone(), str_val);
                }
                "msg" | "message" | "text" => {
                    record.message = str_val.clone();
                    record.fields.insert(key.clone(), str_val);
                }
                "ts" | "time" | "timestamp" | "@timestamp" | "datetime" => {
                    if let Some(ts) = parse_timestamp(&str_val) {
                        record.timestamp = Some(ts);
                    }
                    record.fields.insert(key.clone(), str_val);
                }
                _ => {
                    record.fields.insert(key.clone(), str_val);
                }
            }
        }
    }

    record
}

/// Parse a logfmt line (key=value pairs).
fn parse_logfmt_line(line: &str) -> LogRecord {
    let mut record = LogRecord::new(line.to_string());
    let pairs = parse_logfmt_pairs(line);

    for (key, value) in &pairs {
        match key.as_str() {
            "level" | "lvl" | "severity" => {
                if let Some(level) = LogLevel::from_str_loose(value) {
                    record.level = Some(level);
                }
                record.fields.insert(key.clone(), value.clone());
            }
            "msg" | "message" | "text" => {
                record.message = value.clone();
                record.fields.insert(key.clone(), value.clone());
            }
            "ts" | "time" | "timestamp" | "@timestamp" => {
                if let Some(ts) = parse_timestamp(value) {
                    record.timestamp = Some(ts);
                }
                record.fields.insert(key.clone(), value.clone());
            }
            _ => {
                record.fields.insert(key.clone(), value.clone());
            }
        }
    }

    // If no message was found in key=value pairs, use the whole line
    if record.message.is_empty() && pairs.is_empty() {
        record.message = line.to_string();
    }

    record
}

/// Parse key=value pairs from a logfmt line.
fn parse_logfmt_pairs(line: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut remaining = line.trim();

    while !remaining.is_empty() {
        // Skip whitespace
        remaining = remaining.trim_start();
        if remaining.is_empty() {
            break;
        }

        // Find key (up to =)
        let eq_pos = match remaining.find('=') {
            Some(pos) => pos,
            None => break,
        };

        let key = remaining[..eq_pos].trim().to_string();
        remaining = &remaining[eq_pos + 1..];

        // Parse value (quoted or unquoted)
        let value;
        if remaining.starts_with('"') {
            // Quoted value
            remaining = &remaining[1..];
            let end_quote = remaining.find('"').unwrap_or(remaining.len());
            value = remaining[..end_quote].to_string();
            remaining = if end_quote < remaining.len() {
                &remaining[end_quote + 1..]
            } else {
                ""
            };
        } else {
            // Unquoted value (until next space)
            let end = remaining.find(' ').unwrap_or(remaining.len());
            value = remaining[..end].to_string();
            remaining = &remaining[end..];
        }

        if !key.is_empty() {
            pairs.push((key, value));
        }
    }

    pairs
}

/// Parse a syslog RFC 3164 line.
fn parse_syslog_line(line: &str) -> LogRecord {
    let mut record = LogRecord::new(line.to_string());

    // RFC 3164: "Mon DD HH:MM:SS hostname app[pid]: message"
    let syslog_re = Regex::new(
        r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\[:\s]+)(?:\[(\d+)\])?:\s*(.*)"
    ).unwrap();

    if let Some(caps) = syslog_re.captures(line) {
        let month_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let day_str = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let time_str = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let hostname = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        let app = caps.get(5).map(|m| m.as_str()).unwrap_or("");
        let pid = caps.get(6).map(|m| m.as_str()).unwrap_or("");
        let message = caps.get(7).map(|m| m.as_str()).unwrap_or("");

        // Parse timestamp (assume current year)
        let year = Utc::now().format("%Y");
        let ts_str = format!("{} {} {} {}", year, month_str, day_str, time_str);
        if let Ok(naive) = NaiveDateTime::parse_from_str(&ts_str, "%Y %b %e %H:%M:%S") {
            record.timestamp = Some(Utc.from_utc_datetime(&naive));
        }

        record.message = message.to_string();
        record.fields.insert("hostname".to_string(), hostname.to_string());
        record.fields.insert("app".to_string(), app.to_string());
        if !pid.is_empty() {
            record.fields.insert("pid".to_string(), pid.to_string());
        }

        // Try to detect level from message
        let level_re = Regex::new(r"(?i)\b(error|warn|info|debug|trace|fatal|critical)\b").unwrap();
        if let Some(m) = level_re.find(message) {
            if let Some(level) = LogLevel::from_str_loose(m.as_str()) {
                record.level = Some(level);
            }
        }
    } else {
        record.message = line.to_string();
    }

    record
}

/// Parse a line using a custom regex pattern with named captures.
fn parse_regex_line(line: &str, pattern: &str) -> LogRecord {
    let mut record = LogRecord::new(line.to_string());

    let re = match Regex::new(pattern) {
        Ok(r) => r,
        Err(_) => return record,
    };

    if let Some(caps) = re.captures(line) {
        for name in re.capture_names().flatten() {
            if let Some(m) = caps.name(name) {
                let value = m.as_str().to_string();
                match name {
                    "level" | "lvl" | "severity" => {
                        if let Some(level) = LogLevel::from_str_loose(&value) {
                            record.level = Some(level);
                        }
                        record.fields.insert(name.to_string(), value);
                    }
                    "msg" | "message" | "text" => {
                        record.message = value.clone();
                        record.fields.insert(name.to_string(), value);
                    }
                    "ts" | "time" | "timestamp" => {
                        if let Some(ts) = parse_timestamp(&value) {
                            record.timestamp = Some(ts);
                        }
                        record.fields.insert(name.to_string(), value);
                    }
                    _ => {
                        record.fields.insert(name.to_string(), value);
                    }
                }
            }
        }

        // If no message captured, use the full match
        if record.message.is_empty() {
            record.message = caps.get(0).map(|m| m.as_str().to_string()).unwrap_or_default();
        }
    }

    record
}

/// Try to parse a timestamp string in various common formats.
pub fn parse_timestamp(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }

    let formats = [
        "%Y-%m-%dT%H:%M:%S%.fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f", "%Y-%m-%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z",
    ];
    for fmt in &formats {
        if let Ok(dt) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(Utc.from_utc_datetime(&dt));
        }
    }

    // Unix timestamp (seconds)
    if let Ok(secs) = s.parse::<i64>() { return DateTime::from_timestamp(secs, 0); }
    // Unix timestamp (milliseconds)
    if s.len() == 13 {
        if let Ok(ms) = s.parse::<i64>() { return DateTime::from_timestamp_millis(ms); }
    }
    None
}

/// Parse all lines from content, detecting format automatically.
pub fn parse_content(content: &str) -> (LogFormat, Vec<LogRecord>) {
    let lines: Vec<&str> = content.lines().collect();
    let format = detect_format_multi(&lines);
    let records = lines.iter().filter(|l| !l.trim().is_empty())
        .map(|l| parse_line(l, &format)).collect();
    (format, records)
}

/// Parse content with a specific format (for custom regex).
pub fn parse_content_with_format(content: &str, format: &LogFormat) -> Vec<LogRecord> {
    content.lines().filter(|l| !l.trim().is_empty())
        .map(|l| parse_line(l, format)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_json() {
        let line = r#"{"level":"info","msg":"hello","ts":"2024-01-01T00:00:00Z"}"#;
        assert_eq!(detect_format(line), LogFormat::Json);
    }

    #[test]
    fn test_detect_syslog() {
        let line = "Jan  1 00:00:00 myhost myapp[123]: something happened";
        assert_eq!(detect_format(line), LogFormat::Syslog);
    }

    #[test]
    fn test_detect_logfmt() {
        let line = r#"level=info msg="hello world" ts=2024-01-01T00:00:00Z service=api"#;
        assert_eq!(detect_format(line), LogFormat::Logfmt);
    }

    #[test]
    fn test_parse_json_line() {
        let line = r#"{"level":"error","msg":"connection failed","ts":"2024-06-15T10:30:00Z","host":"srv1"}"#;
        let record = parse_json_line(line);
        assert_eq!(record.level, Some(LogLevel::Error));
        assert_eq!(record.message, "connection failed");
        assert!(record.timestamp.is_some());
        assert_eq!(record.fields.get("host"), Some(&"srv1".to_string()));
    }

    #[test]
    fn test_parse_logfmt_line() {
        let line = r#"level=warn msg="disk full" host=srv2 ts=2024-06-15T10:30:00Z"#;
        let record = parse_logfmt_line(line);
        assert_eq!(record.level, Some(LogLevel::Warn));
        assert_eq!(record.message, "disk full");
        assert_eq!(record.fields.get("host"), Some(&"srv2".to_string()));
    }

    #[test]
    fn test_parse_syslog_line() {
        let line = "Mar 15 14:30:22 webserver nginx[4521]: error: upstream timeout";
        let record = parse_syslog_line(line);
        assert!(record.timestamp.is_some());
        assert_eq!(record.fields.get("hostname"), Some(&"webserver".to_string()));
        assert_eq!(record.fields.get("app"), Some(&"nginx".to_string()));
        assert_eq!(record.level, Some(LogLevel::Error));
    }

    #[test]
    fn test_parse_regex_line() {
        let line = "2024-01-15 ERROR [main] Something broke";
        let pattern = r"(?P<ts>\d{4}-\d{2}-\d{2})\s+(?P<level>\w+)\s+\[(?P<thread>[^\]]+)\]\s+(?P<msg>.+)";
        let record = parse_regex_line(line, pattern);
        assert_eq!(record.level, Some(LogLevel::Error));
        assert_eq!(record.message, "Something broke");
    }

    #[test]
    fn test_parse_timestamp_rfc3339() {
        let ts = parse_timestamp("2024-06-15T10:30:00Z");
        assert!(ts.is_some());
        let t = ts.unwrap();
        assert_eq!(t.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "2024-06-15T10:30:00Z");
    }

    #[test]
    fn test_parse_timestamp_unix() {
        assert!(parse_timestamp("1718444600").is_some());
    }

    #[test]
    fn test_parse_timestamp_invalid() {
        assert!(parse_timestamp("not a timestamp").is_none());
    }

    #[test]
    fn test_detect_format_multi() {
        let lines = vec![
            r#"{"level":"info","msg":"a"}"#,
            r#"{"level":"warn","msg":"b"}"#,
        ];
        assert_eq!(detect_format_multi(&lines), LogFormat::Json);
    }

    #[test]
    fn test_logfmt_pairs_quoted() {
        let pairs = parse_logfmt_pairs(r#"key1="value one" key2=simple"#);
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0], ("key1".to_string(), "value one".to_string()));
    }

    #[test]
    fn test_parse_content() {
        let content = "{\"level\":\"info\",\"msg\":\"start\"}\n{\"level\":\"error\",\"msg\":\"fail\"}\n";
        let (format, records) = parse_content(content);
        assert_eq!(format, LogFormat::Json);
        assert_eq!(records.len(), 2);
    }
}
