use crate::record::{LogLevel, LogRecord};
use chrono::{DateTime, Duration, Utc};
use std::collections::HashMap;

/// Statistics computed from a set of log records.
#[derive(Debug, Clone)]
pub struct LogStats {
    pub total_count: usize,
    pub level_counts: HashMap<LogLevel, usize>,
    pub time_range: Option<(DateTime<Utc>, DateTime<Utc>)>,
    pub rate_buckets: Vec<RateBucket>,
    pub field_cardinality: HashMap<String, usize>,
    pub message_lengths: MessageLengthStats,
}

/// A time bucket with its count.
#[derive(Debug, Clone)]
pub struct RateBucket {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub count: usize,
}

/// Statistics about message lengths.
#[derive(Debug, Clone)]
pub struct MessageLengthStats {
    pub min: usize,
    pub max: usize,
    pub avg: f64,
    pub p50: usize,
    pub p95: usize,
    pub p99: usize,
}

/// Duration for rate bucketing.
#[derive(Debug, Clone, Copy)]
pub enum BucketDuration {
    Seconds(i64),
    Minutes(i64),
    Hours(i64),
}

impl BucketDuration {
    pub fn to_chrono_duration(&self) -> Duration {
        match self {
            Self::Seconds(s) => Duration::seconds(*s),
            Self::Minutes(m) => Duration::minutes(*m),
            Self::Hours(h) => Duration::hours(*h),
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some(num) = s.strip_suffix('s') {
            num.parse::<i64>().ok().map(Self::Seconds)
        } else if let Some(num) = s.strip_suffix('m') {
            num.parse::<i64>().ok().map(Self::Minutes)
        } else if let Some(num) = s.strip_suffix('h') {
            num.parse::<i64>().ok().map(Self::Hours)
        } else {
            // Default to seconds
            s.parse::<i64>().ok().map(Self::Seconds)
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::Seconds(s) => format!("{}s", s),
            Self::Minutes(m) => format!("{}m", m),
            Self::Hours(h) => format!("{}h", h),
        }
    }
}

/// Compute statistics from a set of log records.
pub fn compute_stats(records: &[LogRecord], bucket_duration: BucketDuration) -> LogStats {
    let total_count = records.len();

    // Level counts
    let mut level_counts: HashMap<LogLevel, usize> = HashMap::new();
    for record in records {
        if let Some(level) = record.level {
            *level_counts.entry(level).or_insert(0) += 1;
        }
    }

    // Time range
    let timestamps: Vec<DateTime<Utc>> = records
        .iter()
        .filter_map(|r| r.timestamp)
        .collect();
    let time_range = if timestamps.is_empty() {
        None
    } else {
        let min = *timestamps.iter().min().unwrap();
        let max = *timestamps.iter().max().unwrap();
        Some((min, max))
    };

    // Rate buckets
    let rate_buckets = compute_rate_buckets(&timestamps, bucket_duration);

    // Field cardinality
    let mut field_values: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
    for record in records {
        for (key, value) in &record.fields {
            field_values
                .entry(key.clone())
                .or_default()
                .insert(value.clone());
        }
    }
    let field_cardinality: HashMap<String, usize> = field_values
        .into_iter()
        .map(|(k, v)| (k, v.len()))
        .collect();

    // Message length stats
    let lengths: Vec<usize> = records.iter().map(|r| r.message.len()).collect();
    let message_lengths = compute_message_length_stats(&lengths);

    LogStats {
        total_count,
        level_counts,
        time_range,
        rate_buckets,
        field_cardinality,
        message_lengths,
    }
}

/// Compute rate buckets from timestamps.
fn compute_rate_buckets(
    timestamps: &[DateTime<Utc>],
    bucket_duration: BucketDuration,
) -> Vec<RateBucket> {
    if timestamps.is_empty() {
        return Vec::new();
    }

    let mut sorted = timestamps.to_vec();
    sorted.sort();

    let start = sorted[0];
    let end = sorted[sorted.len() - 1];
    let duration = bucket_duration.to_chrono_duration();

    let mut buckets = Vec::new();
    let mut bucket_start = start;

    while bucket_start <= end {
        let bucket_end = bucket_start + duration;
        let count = sorted
            .iter()
            .filter(|ts| **ts >= bucket_start && **ts < bucket_end)
            .count();
        buckets.push(RateBucket {
            start: bucket_start,
            end: bucket_end,
            count,
        });
        bucket_start = bucket_end;
    }

    buckets
}

/// Compute message length statistics including percentiles.
/// NOTE: Intentional rough edge — this function has ZERO tests.
fn compute_message_length_stats(lengths: &[usize]) -> MessageLengthStats {
    if lengths.is_empty() {
        return MessageLengthStats {
            min: 0,
            max: 0,
            avg: 0.0,
            p50: 0,
            p95: 0,
            p99: 0,
        };
    }

    let mut sorted = lengths.to_vec();
    sorted.sort();

    let min = sorted[0];
    let max = sorted[sorted.len() - 1];
    let sum: usize = sorted.iter().sum();
    let avg = sum as f64 / sorted.len() as f64;

    let p50 = percentile(&sorted, 50.0);
    let p95 = percentile(&sorted, 95.0);
    let p99 = percentile(&sorted, 99.0);

    MessageLengthStats {
        min,
        max,
        avg,
        p50,
        p95,
        p99,
    }
}

/// Calculate a percentile value from a sorted slice.
/// NOTE: Intentional rough edge — no tests for this function.
pub fn percentile(sorted_values: &[usize], pct: f64) -> usize {
    if sorted_values.is_empty() {
        return 0;
    }
    if sorted_values.len() == 1 {
        return sorted_values[0];
    }

    let rank = (pct / 100.0) * (sorted_values.len() - 1) as f64;
    let lower = rank.floor() as usize;
    let upper = rank.ceil() as usize;

    if lower == upper {
        sorted_values[lower]
    } else {
        let fraction = rank - lower as f64;
        let lower_val = sorted_values[lower] as f64;
        let upper_val = sorted_values[upper] as f64;
        (lower_val + fraction * (upper_val - lower_val)).round() as usize
    }
}

/// Compute per-level rate (events per second) over the time range.
pub fn compute_level_rates(records: &[LogRecord]) -> HashMap<LogLevel, f64> {
    let mut rates = HashMap::new();

    let timestamps: Vec<DateTime<Utc>> = records.iter().filter_map(|r| r.timestamp).collect();
    if timestamps.len() < 2 {
        return rates;
    }

    let min = *timestamps.iter().min().unwrap();
    let max = *timestamps.iter().max().unwrap();
    let duration_secs = (max - min).num_seconds() as f64;

    if duration_secs <= 0.0 {
        return rates;
    }

    let mut level_counts: HashMap<LogLevel, usize> = HashMap::new();
    for record in records {
        if let Some(level) = record.level {
            if record.timestamp.is_some() {
                *level_counts.entry(level).or_insert(0) += 1;
            }
        }
    }

    for (level, count) in level_counts {
        rates.insert(level, count as f64 / duration_secs);
    }

    rates
}

/// Top N most frequent field values.
pub fn top_field_values(records: &[LogRecord], field: &str, n: usize) -> Vec<(String, usize)> {
    let mut counts: HashMap<String, usize> = HashMap::new();

    for record in records {
        if let Some(value) = record.get_field(field) {
            *counts.entry(value.to_string()).or_insert(0) += 1;
        }
    }

    let mut sorted: Vec<(String, usize)> = counts.into_iter().collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1));
    sorted.truncate(n);
    sorted
}

/// Compute error rate as a fraction of total records.
pub fn error_rate(records: &[LogRecord]) -> f64 {
    if records.is_empty() {
        return 0.0;
    }

    let error_count = records
        .iter()
        .filter(|r| matches!(r.level, Some(LogLevel::Error) | Some(LogLevel::Fatal)))
        .count();

    error_count as f64 / records.len() as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn make_record_with_ts(level: LogLevel, msg: &str, ts: DateTime<Utc>) -> LogRecord {
        LogRecord::new(msg.to_string())
            .with_level(level)
            .with_message(msg.to_string())
            .with_timestamp(ts)
    }

    #[test]
    fn test_compute_stats_basic() {
        let t1 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 1, 0).unwrap();
        let records = vec![
            make_record_with_ts(LogLevel::Info, "hello", t1),
            make_record_with_ts(LogLevel::Error, "fail", t2),
            make_record_with_ts(LogLevel::Info, "world", t1),
        ];
        let stats = compute_stats(&records, BucketDuration::Minutes(1));
        assert_eq!(stats.total_count, 3);
        assert_eq!(stats.level_counts.get(&LogLevel::Info), Some(&2));
        assert!(stats.time_range.is_some());
    }

    #[test]
    fn test_compute_stats_empty() {
        let stats = compute_stats(&[], BucketDuration::Minutes(1));
        assert_eq!(stats.total_count, 0);
        assert!(stats.rate_buckets.is_empty());
    }

    #[test]
    fn test_rate_buckets() {
        let t1 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 30).unwrap();
        let t3 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 1, 30).unwrap();
        let timestamps = vec![t1, t2, t3];
        let buckets = compute_rate_buckets(&timestamps, BucketDuration::Minutes(1));
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].count, 2);
        assert_eq!(buckets[1].count, 1);
    }

    #[test]
    fn test_bucket_duration_from_str() {
        assert!(matches!(BucketDuration::from_str("5s"), Some(BucketDuration::Seconds(5))));
        assert!(matches!(BucketDuration::from_str("1m"), Some(BucketDuration::Minutes(1))));
        assert!(matches!(BucketDuration::from_str("2h"), Some(BucketDuration::Hours(2))));
    }

    #[test]
    fn test_compute_level_rates() {
        let t1 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 0).unwrap();
        let t2 = Utc.with_ymd_and_hms(2024, 1, 1, 10, 0, 10).unwrap();
        let records = vec![
            make_record_with_ts(LogLevel::Info, "a", t1),
            make_record_with_ts(LogLevel::Info, "b", t2),
            make_record_with_ts(LogLevel::Error, "c", t2),
        ];
        let rates = compute_level_rates(&records);
        assert!((rates[&LogLevel::Info] - 0.2).abs() < 0.01);
    }

    #[test]
    fn test_top_field_values() {
        let records = vec![
            LogRecord::new("a".to_string()).with_field("host".to_string(), "srv1".to_string()),
            LogRecord::new("b".to_string()).with_field("host".to_string(), "srv1".to_string()),
            LogRecord::new("c".to_string()).with_field("host".to_string(), "srv2".to_string()),
        ];
        let top = top_field_values(&records, "host", 10);
        assert_eq!(top[0], ("srv1".to_string(), 2));
    }

    #[test]
    fn test_error_rate() {
        let records = vec![
            LogRecord::new("a".to_string()).with_level(LogLevel::Info),
            LogRecord::new("b".to_string()).with_level(LogLevel::Error),
            LogRecord::new("c".to_string()).with_level(LogLevel::Fatal),
        ];
        assert!((error_rate(&records) - 2.0 / 3.0).abs() < 0.01);
    }
}
