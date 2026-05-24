use crate::record::LogRecord;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRule {
    pub name: String,
    pub condition: AlertCondition,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertCondition {
    Threshold(ThresholdConfig),
    Pattern(PatternConfig),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThresholdConfig {
    pub count: usize,
    pub window_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternConfig {
    pub regex: String,
}

/// An alert that was fired by the engine for a given record.
#[derive(Debug, Clone)]
pub struct AlertFired {
    pub rule_name: String,
    pub record_timestamp: Option<DateTime<Utc>>,
    pub message: String,
}

struct CompiledThreshold {
    name: String,
    count: usize,
    window_secs: i64,
    timestamps: VecDeque<DateTime<Utc>>,
}

struct CompiledPattern {
    name: String,
    regex: Regex,
}

enum CompiledRule {
    Threshold(CompiledThreshold),
    Pattern(CompiledPattern),
}

/// Evaluates alert rules against a stream of log records.
pub struct AlertEngine {
    rules: Vec<CompiledRule>,
}

impl AlertEngine {
    pub fn new(rules: Vec<AlertRule>) -> Result<Self, String> {
        let compiled = rules
            .into_iter()
            .map(|rule| match rule.condition {
                AlertCondition::Threshold(cfg) => {
                    if cfg.count == 0 {
                        return Err(format!(
                            "invalid threshold in rule '{}': count must be greater than 0",
                            rule.name
                        ));
                    }

                    if cfg.window_secs == 0 {
                        return Err(format!(
                            "invalid threshold in rule '{}': window_secs must be greater than 0",
                            rule.name
                        ));
                    }

                    let window_secs = i64::try_from(cfg.window_secs).map_err(|_| {
                        format!(
                            "invalid threshold in rule '{}': window_secs exceeds supported range",
                            rule.name
                        )
                    })?;

                    Ok(CompiledRule::Threshold(CompiledThreshold {
                        name: rule.name,
                        count: cfg.count,
                        window_secs,
                        timestamps: VecDeque::new(),
                    }))
                }
                AlertCondition::Pattern(cfg) => {
                    let re = Regex::new(&cfg.regex).map_err(|e| {
                        format!("invalid regex in rule '{}': {}", rule.name, e)
                    })?;
                    Ok(CompiledRule::Pattern(CompiledPattern {
                        name: rule.name,
                        regex: re,
                    }))
                }
            })
            .collect::<Result<Vec<_>, String>>()?;

        Ok(Self { rules: compiled })
    }

    /// Evaluate all rules against the given record and return any fired alerts.
    pub fn evaluate(&mut self, record: &LogRecord) -> Vec<AlertFired> {
        let record_ts = record.timestamp.unwrap_or_else(Utc::now);
        let mut fired = Vec::new();

        for rule in &mut self.rules {
            match rule {
                CompiledRule::Threshold(state) => {
                    state.timestamps.push_back(record_ts);

                    let cutoff = record_ts - chrono::Duration::seconds(state.window_secs);
                    state.timestamps.retain(|t| *t > cutoff);

                    if state.timestamps.len() >= state.count {
                        fired.push(AlertFired {
                            rule_name: state.name.clone(),
                            record_timestamp: record.timestamp,
                            message: format!(
                                "threshold exceeded: {} events in {}s window",
                                state.timestamps.len(),
                                state.window_secs,
                            ),
                        });
                    }
                }
                CompiledRule::Pattern(pat) => {
                    if pat.regex.is_match(&record.message) {
                        fired.push(AlertFired {
                            rule_name: pat.name.clone(),
                            record_timestamp: record.timestamp,
                            message: format!("pattern matched: {}", record.message),
                        });
                    }
                }
            }
        }

        fired
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn make_record(msg: &str, ts: Option<DateTime<Utc>>) -> LogRecord {
        let mut r = LogRecord::new(msg.to_string()).with_message(msg.to_string());
        if let Some(t) = ts {
            r = r.with_timestamp(t);
        }
        r
    }

    fn t(secs: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2024, 1, 1, 0, 0, 0).unwrap() + chrono::Duration::seconds(secs)
    }

    #[test]
    fn test_pattern_fires_on_match() {
        let rules = vec![AlertRule {
            name: "oom-detected".to_string(),
            condition: AlertCondition::Pattern(PatternConfig {
                regex: "out of memory".to_string(),
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        let fired = engine.evaluate(&make_record("system out of memory error", Some(t(0))));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_name, "oom-detected");
    }

    #[test]
    fn test_pattern_no_fire_on_mismatch() {
        let rules = vec![AlertRule {
            name: "oom-detected".to_string(),
            condition: AlertCondition::Pattern(PatternConfig {
                regex: "out of memory".to_string(),
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        assert!(engine.evaluate(&make_record("all systems nominal", Some(t(0)))).is_empty());
    }

    #[test]
    fn test_pattern_fires_each_match() {
        let rules = vec![AlertRule {
            name: "oom-detected".to_string(),
            condition: AlertCondition::Pattern(PatternConfig {
                regex: "out of memory".to_string(),
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        engine.evaluate(&make_record("out of memory", Some(t(0))));
        let fired = engine.evaluate(&make_record("out of memory again", Some(t(1))));
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn test_threshold_does_not_fire_below_count() {
        let rules = vec![AlertRule {
            name: "too-many-errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 5,
                window_secs: 60,
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        for i in 0..4 {
            assert!(engine.evaluate(&make_record("error", Some(t(i)))).is_empty());
        }
    }

    #[test]
    fn test_threshold_fires_when_count_reached() {
        let rules = vec![AlertRule {
            name: "too-many-errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 3,
                window_secs: 60,
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        engine.evaluate(&make_record("error", Some(t(0))));
        engine.evaluate(&make_record("error", Some(t(1))));
        let fired = engine.evaluate(&make_record("error", Some(t(2))));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_name, "too-many-errors");
        assert!(fired[0].message.contains("3 events"));
    }

    #[test]
    fn test_threshold_continues_firing_above_count() {
        let rules = vec![AlertRule {
            name: "too-many-errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 2,
                window_secs: 60,
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        engine.evaluate(&make_record("error", Some(t(0))));
        engine.evaluate(&make_record("error", Some(t(1))));
        // Already above threshold — subsequent records in window keep firing
        let fired = engine.evaluate(&make_record("error", Some(t(2))));
        assert_eq!(fired.len(), 1);
    }

    #[test]
    fn test_threshold_window_evicts_old_records() {
        let rules = vec![AlertRule {
            name: "too-many-errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 3,
                window_secs: 60,
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        // Two records at t=0 and t=1
        engine.evaluate(&make_record("error", Some(t(0))));
        engine.evaluate(&make_record("error", Some(t(1))));
        // At t=65, the first two are outside the 60s window; only this record is in window
        let fired = engine.evaluate(&make_record("error", Some(t(65))));
        assert!(fired.is_empty(), "only 1 record in window, threshold is 3");
    }

    #[test]
    fn test_threshold_window_boundary() {
        let rules = vec![AlertRule {
            name: "errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 2,
                window_secs: 10,
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        // Record at t=0
        engine.evaluate(&make_record("error", Some(t(0))));
        // Record at t=10 is exactly at the boundary — cutoff is t=0, so t=0 is evicted (<=)
        let fired = engine.evaluate(&make_record("error", Some(t(10))));
        assert!(fired.is_empty(), "t=0 is on the cutoff boundary and should be evicted");
    }

    #[test]
    fn test_invalid_regex_returns_error() {
        let rules = vec![AlertRule {
            name: "bad-rule".to_string(),
            condition: AlertCondition::Pattern(PatternConfig {
                regex: "[invalid regex".to_string(),
            }),
        }];
        assert!(AlertEngine::new(rules).is_err());
    }

    #[test]
    fn test_multiple_rules_independent() {
        let rules = vec![
            AlertRule {
                name: "oom-detected".to_string(),
                condition: AlertCondition::Pattern(PatternConfig {
                    regex: "out of memory".to_string(),
                }),
            },
            AlertRule {
                name: "too-many-errors".to_string(),
                condition: AlertCondition::Threshold(ThresholdConfig {
                    count: 2,
                    window_secs: 60,
                }),
            },
        ];
        let mut engine = AlertEngine::new(rules).unwrap();

        // First record: OOM pattern matches, threshold not yet reached
        let fired = engine.evaluate(&make_record("out of memory", Some(t(0))));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_name, "oom-detected");

        // Second record: threshold now reached, no OOM pattern
        let fired = engine.evaluate(&make_record("generic error", Some(t(1))));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_name, "too-many-errors");
    }

    #[test]
    fn test_both_rules_fire_simultaneously() {
        let rules = vec![
            AlertRule {
                name: "oom-detected".to_string(),
                condition: AlertCondition::Pattern(PatternConfig {
                    regex: "out of memory".to_string(),
                }),
            },
            AlertRule {
                name: "too-many-errors".to_string(),
                condition: AlertCondition::Threshold(ThresholdConfig {
                    count: 2,
                    window_secs: 60,
                }),
            },
        ];
        let mut engine = AlertEngine::new(rules).unwrap();
        engine.evaluate(&make_record("first error", Some(t(0))));
        // Second record matches OOM AND pushes threshold over the top
        let fired = engine.evaluate(&make_record("out of memory", Some(t(1))));
        assert_eq!(fired.len(), 2);
        let names: Vec<_> = fired.iter().map(|f| f.rule_name.as_str()).collect();
        assert!(names.contains(&"oom-detected"));
        assert!(names.contains(&"too-many-errors"));
    }

    #[test]
    fn test_record_without_timestamp_uses_current_time() {
        let rules = vec![AlertRule {
            name: "oom-detected".to_string(),
            condition: AlertCondition::Pattern(PatternConfig {
                regex: "crash".to_string(),
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();
        // No timestamp on record — should still evaluate without panicking
        let fired = engine.evaluate(&make_record("crash detected", None));
        assert_eq!(fired.len(), 1);
        assert!(fired[0].record_timestamp.is_none());
    }

    #[test]
    fn test_invalid_threshold_count_returns_error() {
        let rules = vec![AlertRule {
            name: "bad-threshold".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 0,
                window_secs: 60,
            }),
        }];
        assert!(AlertEngine::new(rules).is_err());
    }

    #[test]
    fn test_invalid_threshold_window_returns_error() {
        let rules = vec![AlertRule {
            name: "bad-threshold".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 1,
                window_secs: 0,
            }),
        }];
        assert!(AlertEngine::new(rules).is_err());
    }

    #[test]
    fn test_threshold_handles_out_of_order_timestamps() {
        let rules = vec![AlertRule {
            name: "too-many-errors".to_string(),
            condition: AlertCondition::Threshold(ThresholdConfig {
                count: 2,
                window_secs: 10,
            }),
        }];
        let mut engine = AlertEngine::new(rules).unwrap();

        engine.evaluate(&make_record("error", Some(t(100))));
        let fired = engine.evaluate(&make_record("error", Some(t(95))));

        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_name, "too-many-errors");
    }
}
