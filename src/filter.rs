use crate::record::{LogLevel, LogRecord};
use chrono::{DateTime, Utc};
use regex::Regex;

/// Filter criteria for log records.
#[derive(Debug, Clone)]
pub struct FilterCriteria {
    pub level: Option<LogLevel>,
    pub min_level: Option<LogLevel>,
    pub after: Option<DateTime<Utc>>,
    pub before: Option<DateTime<Utc>>,
    pub field_match: Vec<FieldMatcher>,
    pub message_pattern: Option<Regex>,
}

/// A field matcher for filtering.
#[derive(Debug, Clone)]
pub struct FieldMatcher {
    pub field: String,
    pub pattern: MatchPattern,
}

/// Pattern types for field matching.
#[derive(Debug, Clone)]
pub enum MatchPattern {
    Exact(String),
    Regex(Regex),
    Contains(String),
    Prefix(String),
}

impl FilterCriteria {
    pub fn new() -> Self {
        Self {
            level: None,
            min_level: None,
            after: None,
            before: None,
            field_match: Vec::new(),
            message_pattern: None,
        }
    }

    pub fn with_level(mut self, level: LogLevel) -> Self {
        self.level = Some(level);
        self
    }

    pub fn with_min_level(mut self, level: LogLevel) -> Self {
        self.min_level = Some(level);
        self
    }

    pub fn with_after(mut self, after: DateTime<Utc>) -> Self {
        self.after = Some(after);
        self
    }

    pub fn with_before(mut self, before: DateTime<Utc>) -> Self {
        self.before = Some(before);
        self
    }

    pub fn with_field_match(mut self, field: String, pattern: MatchPattern) -> Self {
        self.field_match.push(FieldMatcher { field, pattern });
        self
    }

    pub fn with_message_pattern(mut self, pattern: Regex) -> Self {
        self.message_pattern = Some(pattern);
        self
    }

    /// Check if a record matches all criteria.
    pub fn matches(&self, record: &LogRecord) -> bool {
        // Level exact match
        if let Some(level) = self.level {
            if record.level != Some(level) {
                return false;
            }
        }

        // Minimum level
        if let Some(min_level) = self.min_level {
            match record.level {
                Some(record_level) => {
                    if record_level < min_level {
                        return false;
                    }
                }
                None => return false,
            }
        }

        // Time range: after
        if let Some(after) = self.after {
            match record.timestamp {
                Some(ts) => {
                    if ts < after {
                        return false;
                    }
                }
                None => return false,
            }
        }

        // Time range: before
        if let Some(before) = self.before {
            match record.timestamp {
                Some(ts) => {
                    if ts > before {
                        return false;
                    }
                }
                None => return false,
            }
        }

        // Field matchers
        for matcher in &self.field_match {
            let field_value = record.get_field(&matcher.field);
            match &matcher.pattern {
                MatchPattern::Exact(expected) => {
                    if field_value != Some(expected.as_str()) {
                        return false;
                    }
                }
                MatchPattern::Regex(re) => match field_value {
                    Some(val) => {
                        if !re.is_match(val) {
                            return false;
                        }
                    }
                    None => return false,
                },
                MatchPattern::Contains(substr) => match field_value {
                    Some(val) => {
                        if !val.contains(substr.as_str()) {
                            return false;
                        }
                    }
                    None => return false,
                },
                MatchPattern::Prefix(prefix) => match field_value {
                    Some(val) => {
                        if !val.starts_with(prefix.as_str()) {
                            return false;
                        }
                    }
                    None => return false,
                },
            }
        }

        // Message pattern
        if let Some(ref pattern) = self.message_pattern {
            if !pattern.is_match(&record.message) {
                return false;
            }
        }

        true
    }
}

/// Lazily iterate over records that match all criteria.
pub fn iter_matching<'a>(
    records: &'a [LogRecord],
    criteria: &'a FilterCriteria,
) -> impl Iterator<Item = &'a LogRecord> + 'a {
    records.iter().filter(move |r| criteria.matches(r))
}

/// Apply filter criteria to a collection of records.
pub fn filter_records(records: &[LogRecord], criteria: &FilterCriteria) -> Vec<LogRecord> {
    iter_matching(records, criteria).cloned().collect()
}

/// Parse a field match expression like "field=value" or "field~regex".
pub fn parse_field_match(expr: &str) -> Option<FieldMatcher> {
    // Try regex match first (field~pattern)
    if let Some(pos) = expr.find('~') {
        let field = expr[..pos].to_string();
        let pattern_str = &expr[pos + 1..];
        if let Ok(re) = Regex::new(pattern_str) {
            return Some(FieldMatcher {
                field,
                pattern: MatchPattern::Regex(re),
            });
        }
    }

    // Try contains match (field*=value)
    if let Some(pos) = expr.find("*=") {
        let field = expr[..pos].to_string();
        let value = expr[pos + 2..].to_string();
        return Some(FieldMatcher {
            field,
            pattern: MatchPattern::Contains(value),
        });
    }

    // Try prefix match (field^=value)
    if let Some(pos) = expr.find("^=") {
        let field = expr[..pos].to_string();
        let value = expr[pos + 2..].to_string();
        return Some(FieldMatcher {
            field,
            pattern: MatchPattern::Prefix(value),
        });
    }

    // Exact match (field=value)
    if let Some(pos) = expr.find('=') {
        let field = expr[..pos].to_string();
        let value = expr[pos + 1..].to_string();
        return Some(FieldMatcher {
            field,
            pattern: MatchPattern::Exact(value),
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::LogRecord;
    use chrono::TimeZone;

    fn make_record(level: LogLevel, msg: &str, ts: Option<DateTime<Utc>>) -> LogRecord {
        let mut r = LogRecord::new(msg.to_string())
            .with_level(level)
            .with_message(msg.to_string());
        r.timestamp = ts;
        r
    }

    #[test]
    fn test_filter_by_level() {
        let criteria = FilterCriteria::new().with_level(LogLevel::Error);
        let records = vec![
            make_record(LogLevel::Info, "ok", None),
            make_record(LogLevel::Error, "fail", None),
        ];
        let filtered = filter_records(&records, &criteria);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].message, "fail");
    }

    #[test]
    fn test_filter_by_min_level() {
        let criteria = FilterCriteria::new().with_min_level(LogLevel::Warn);
        let records = vec![
            make_record(LogLevel::Info, "ok", None),
            make_record(LogLevel::Error, "fail", None),
            make_record(LogLevel::Warn, "hmm", None),
        ];
        let filtered = filter_records(&records, &criteria);
        assert_eq!(filtered.len(), 2);
    }

    #[test]
    fn test_filter_by_time_range() {
        let t1 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2024, 1, 1, 12, 0, 0).unwrap();
        let t3 = Utc.with_ymd_and_hms(2024, 1, 1, 14, 0, 0).unwrap();

        let criteria = FilterCriteria::new()
            .with_after(Utc.with_ymd_and_hms(2024, 1, 1, 11, 0, 0).unwrap())
            .with_before(Utc.with_ymd_and_hms(2024, 1, 1, 13, 0, 0).unwrap());

        let records = vec![
            make_record(LogLevel::Info, "early", Some(t1)),
            make_record(LogLevel::Info, "middle", Some(t2)),
            make_record(LogLevel::Info, "late", Some(t3)),
        ];
        let filtered = filter_records(&records, &criteria);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].message, "middle");
    }

    #[test]
    fn test_filter_by_message_pattern() {
        let criteria =
            FilterCriteria::new().with_message_pattern(Regex::new(r"timeout").unwrap());
        let records = vec![
            make_record(LogLevel::Error, "connection timeout", None),
            make_record(LogLevel::Error, "auth failed", None),
        ];
        let filtered = filter_records(&records, &criteria);
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn test_filter_by_field_exact() {
        let criteria = FilterCriteria::new().with_field_match(
            "host".to_string(),
            MatchPattern::Exact("srv1".to_string()),
        );
        let records = vec![
            LogRecord::new("a".to_string())
                .with_level(LogLevel::Info)
                .with_message("a".to_string())
                .with_field("host".to_string(), "srv1".to_string()),
            LogRecord::new("b".to_string())
                .with_level(LogLevel::Info)
                .with_message("b".to_string())
                .with_field("host".to_string(), "srv2".to_string()),
        ];
        let filtered = filter_records(&records, &criteria);
        assert_eq!(filtered.len(), 1);
    }

    #[test]
    fn test_parse_field_match_exact() {
        let m = parse_field_match("host=srv1").unwrap();
        assert_eq!(m.field, "host");
        assert!(matches!(m.pattern, MatchPattern::Exact(ref v) if v == "srv1"));
    }

    #[test]
    fn test_parse_field_match_regex() {
        let m = parse_field_match("host~srv[0-9]+").unwrap();
        assert_eq!(m.field, "host");
        assert!(matches!(m.pattern, MatchPattern::Regex(_)));
    }

    #[test]
    fn test_parse_field_match_contains() {
        let m = parse_field_match("msg*=timeout").unwrap();
        assert!(matches!(m.pattern, MatchPattern::Contains(ref v) if v == "timeout"));
    }

    #[test]
    fn test_parse_field_match_prefix() {
        let m = parse_field_match("path^=/api").unwrap();
        assert!(matches!(m.pattern, MatchPattern::Prefix(ref v) if v == "/api"));
    }

    #[test]
    fn test_filter_no_timestamp_excluded() {
        let criteria = FilterCriteria::new()
            .with_after(Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap());
        let records = vec![make_record(LogLevel::Info, "no ts", None)];
        assert_eq!(filter_records(&records, &criteria).len(), 0);
    }
}
