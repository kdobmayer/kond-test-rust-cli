use crate::alert::{AlertEngine, AlertFired};
use crate::filter::FilterCriteria;
use crate::format::{detect_format, parse_line, LogFormat};
use crate::record::LogRecord;
use std::io::{self, BufRead};

/// Watch mode: read lines from a reader (stdin or file tail) and apply filtering.
/// All records are evaluated against `alert_engine` (if provided) before the
/// display filter is applied, so threshold/pattern rules see the full stream.
pub fn watch_stream<R: BufRead>(
    reader: R,
    criteria: &FilterCriteria,
    format: Option<&LogFormat>,
    mut alert_engine: Option<&mut AlertEngine>,
    mut alert_callback: impl FnMut(&AlertFired),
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

        if let Some(ref mut engine) = alert_engine {
            for alert in engine.evaluate(&record) {
                alert_callback(&alert);
            }
        }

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
    mut alert_engine: Option<&mut AlertEngine>,
    mut alert_callback: impl FnMut(&AlertFired),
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

            if let Some(ref mut engine) = alert_engine {
                for alert in engine.evaluate(&record) {
                    alert_callback(&alert);
                }
            }

            if criteria.matches(&record) {
                callback(&record);
                count += 1;
            }
        }
        return Ok(count);
    }

    let file = File::open(path)?;
    let reader = BufReader::new(file);
    watch_stream(reader, criteria, format, alert_engine, alert_callback, callback)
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
    use crate::alert::{AlertCondition, AlertEngine, AlertRule, PatternConfig, ThresholdConfig};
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
        watch_stream(reader, &criteria, None, None, |_| {}, |_| { count += 1; }).unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn test_watch_stream_filtered() {
        let input = "{\"level\":\"info\",\"msg\":\"hello\"}\n{\"level\":\"error\",\"msg\":\"fail\"}\n";
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new().with_level(LogLevel::Error);
        let mut results = Vec::new();
        watch_stream(reader, &criteria, None, None, |_| {}, |r| { results.push(r.clone()); }).unwrap();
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
        watch_stream(reader, &criteria, Some(&format), None, |_| {}, |_| { count += 1; }).unwrap();
        assert_eq!(count, 2);
    }

    // --- Alert integration tests ---

    fn make_engine_pattern(regex: &str) -> AlertEngine {
        AlertEngine::new(vec![AlertRule {
            name: "oom-detected".to_string(),
            condition: AlertCondition::Pattern(PatternConfig {
                regex: regex.to_string(),
            }),
        }])
        .unwrap()
    }

    fn make_engine_threshold(count: usize, window_secs: u64) -> AlertEngine {
        AlertEngine::new(vec![AlertRule {
            name: "too-many-errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig { count, window_secs }),
        }])
        .unwrap()
    }

    #[test]
    fn test_watch_stream_pattern_alert_fires() {
        // A line whose message matches the pattern should fire the alert
        let input = concat!(
            "{\"level\":\"error\",\"msg\":\"out of memory\"}\n",
            "{\"level\":\"info\",\"msg\":\"all good\"}\n",
        );
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let mut engine = make_engine_pattern("out of memory");
        let mut fired: Vec<String> = Vec::new();

        watch_stream(
            reader,
            &criteria,
            None,
            Some(&mut engine),
            |a| fired.push(a.rule_name.clone()),
            |_| {},
        )
        .unwrap();

        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0], "oom-detected");
    }

    #[test]
    fn test_watch_stream_pattern_alert_no_fire_on_mismatch() {
        let input = "{\"level\":\"info\",\"msg\":\"everything nominal\"}\n";
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let mut engine = make_engine_pattern("out of memory");
        let mut fired: Vec<String> = Vec::new();

        watch_stream(
            reader,
            &criteria,
            None,
            Some(&mut engine),
            |a| fired.push(a.rule_name.clone()),
            |_| {},
        )
        .unwrap();

        assert!(fired.is_empty());
    }

    #[test]
    fn test_watch_stream_threshold_fires_at_count() {
        // 3 records with timestamps all within a 60s window — threshold=3 fires on the 3rd
        let base = "2024-01-01T00:00:";
        let input = format!(
            concat!(
                "{{\"time\":\"{b}00Z\",\"msg\":\"e\"}}\n",
                "{{\"time\":\"{b}10Z\",\"msg\":\"e\"}}\n",
                "{{\"time\":\"{b}20Z\",\"msg\":\"e\"}}\n",
            ),
            b = base,
        );
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let mut engine = make_engine_threshold(3, 60);
        let mut fired_count = 0usize;

        watch_stream(
            reader,
            &criteria,
            None,
            Some(&mut engine),
            |_| fired_count += 1,
            |_| {},
        )
        .unwrap();

        assert_eq!(fired_count, 1, "should fire exactly once when count is reached");
    }

    #[test]
    fn test_watch_stream_threshold_no_fire_below_count() {
        let base = "2024-01-01T00:00:";
        let input = format!(
            concat!(
                "{{\"time\":\"{b}00Z\",\"msg\":\"e\"}}\n",
                "{{\"time\":\"{b}10Z\",\"msg\":\"e\"}}\n",
            ),
            b = base,
        );
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let mut engine = make_engine_threshold(3, 60);
        let mut fired_count = 0usize;

        watch_stream(
            reader,
            &criteria,
            None,
            Some(&mut engine),
            |_| fired_count += 1,
            |_| {},
        )
        .unwrap();

        assert_eq!(fired_count, 0, "should not fire when below threshold");
    }

    #[test]
    fn test_watch_stream_threshold_window_evicts_old_records() {
        // First two records at t=0s, third at t=65s — outside the 60s window.
        // Only the third record is inside its own 60s window, count=1 < threshold=3.
        let input = concat!(
            "{\"time\":\"2024-01-01T00:00:00Z\",\"msg\":\"e\"}\n",
            "{\"time\":\"2024-01-01T00:00:01Z\",\"msg\":\"e\"}\n",
            "{\"time\":\"2024-01-01T00:01:05Z\",\"msg\":\"e\"}\n",
        );
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new();
        let mut engine = make_engine_threshold(3, 60);
        let mut fired_count = 0usize;

        watch_stream(
            reader,
            &criteria,
            None,
            Some(&mut engine),
            |_| fired_count += 1,
            |_| {},
        )
        .unwrap();

        assert_eq!(fired_count, 0, "old records outside window should not contribute");
    }

    #[test]
    fn test_watch_stream_alert_fires_on_records_outside_display_filter() {
        // Filter only shows INFO records, but alert engine sees ALL records.
        // The error record should still trigger the pattern alert even though
        // it won't appear in the display output.
        let input = concat!(
            "{\"level\":\"error\",\"msg\":\"out of memory\"}\n",
            "{\"level\":\"info\",\"msg\":\"all fine\"}\n",
        );
        let reader = Cursor::new(input);
        let criteria = FilterCriteria::new().with_level(LogLevel::Info);
        let mut engine = make_engine_pattern("out of memory");
        let mut fired: Vec<String> = Vec::new();
        let mut displayed = 0usize;

        watch_stream(
            reader,
            &criteria,
            None,
            Some(&mut engine),
            |a| fired.push(a.rule_name.clone()),
            |_| displayed += 1,
        )
        .unwrap();

        assert_eq!(displayed, 1, "only the info record passes the display filter");
        assert_eq!(fired.len(), 1, "alert fires even for records excluded by display filter");
    }
}
