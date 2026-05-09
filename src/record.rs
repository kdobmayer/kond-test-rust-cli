use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Represents a parsed log record regardless of source format.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogRecord {
    pub timestamp: Option<DateTime<Utc>>,
    pub level: Option<LogLevel>,
    pub message: String,
    pub fields: HashMap<String, String>,
    pub raw: String,
}

/// Normalized log levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "trace" | "trc" => Some(Self::Trace),
            "debug" | "dbg" | "dbug" => Some(Self::Debug),
            "info" | "inf" | "information" => Some(Self::Info),
            "warn" | "wrn" | "warning" => Some(Self::Warn),
            "error" | "err" => Some(Self::Error),
            "fatal" | "ftl" | "critical" | "crit" | "panic" => Some(Self::Fatal),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Trace => "trace",
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Fatal => "fatal",
        }
    }
}

impl std::fmt::Display for LogLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl LogRecord {
    pub fn new(raw: String) -> Self {
        Self {
            timestamp: None,
            level: None,
            message: String::new(),
            fields: HashMap::new(),
            raw,
        }
    }

    pub fn with_timestamp(mut self, ts: DateTime<Utc>) -> Self {
        self.timestamp = Some(ts);
        self
    }

    pub fn with_level(mut self, level: LogLevel) -> Self {
        self.level = Some(level);
        self
    }

    pub fn with_message(mut self, msg: String) -> Self {
        self.message = msg;
        self
    }

    pub fn with_field(mut self, key: String, value: String) -> Self {
        self.fields.insert(key, value);
        self
    }

    /// Get a field value by key, checking both explicit fields and well-known attributes.
    pub fn get_field(&self, key: &str) -> Option<&str> {
        match key {
            "level" => self.level.map(|l| l.as_str()),
            "message" | "msg" => Some(self.message.as_str()),
            "timestamp" | "ts" | "time" => None, // timestamps handled separately
            _ => self.fields.get(key).map(|s| s.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_level_from_str() {
        assert_eq!(LogLevel::from_str_loose("info"), Some(LogLevel::Info));
        assert_eq!(LogLevel::from_str_loose("INFO"), Some(LogLevel::Info));
        assert_eq!(LogLevel::from_str_loose("warning"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::from_str_loose("err"), Some(LogLevel::Error));
        assert_eq!(LogLevel::from_str_loose("critical"), Some(LogLevel::Fatal));
        assert_eq!(LogLevel::from_str_loose("unknown"), None);
    }

    #[test]
    fn test_log_level_display() {
        assert_eq!(format!("{}", LogLevel::Info), "info");
        assert_eq!(format!("{}", LogLevel::Error), "error");
    }

    #[test]
    fn test_log_record_builder() {
        let record = LogRecord::new("raw line".to_string())
            .with_level(LogLevel::Info)
            .with_message("hello".to_string())
            .with_field("service".to_string(), "api".to_string());

        assert_eq!(record.level, Some(LogLevel::Info));
        assert_eq!(record.message, "hello");
        assert_eq!(record.fields.get("service"), Some(&"api".to_string()));
    }

    #[test]
    fn test_get_field() {
        let record = LogRecord::new("raw".to_string())
            .with_level(LogLevel::Warn)
            .with_message("test msg".to_string())
            .with_field("host".to_string(), "server1".to_string());

        assert_eq!(record.get_field("level"), Some("warn"));
        assert_eq!(record.get_field("message"), Some("test msg"));
        assert_eq!(record.get_field("host"), Some("server1"));
        assert_eq!(record.get_field("nonexistent"), None);
    }

    #[test]
    fn test_log_level_ordering() {
        assert!(LogLevel::Trace < LogLevel::Debug);
        assert!(LogLevel::Debug < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Warn);
        assert!(LogLevel::Warn < LogLevel::Error);
        assert!(LogLevel::Error < LogLevel::Fatal);
    }
}
