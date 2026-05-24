mod correlate;
mod export;
mod filter;
mod format;
mod record;
mod stats;
mod watch;

use clap::{Parser, Subcommand};
use std::io::{self, BufRead, Write};
use std::process;

use crate::export::OutputFormat;
use crate::filter::{parse_field_match, FilterCriteria};
use crate::format::{detect_format_multi, parse_content_with_format, LogFormat};
use crate::record::LogLevel;
use crate::stats::{BucketDuration, compute_level_rates, compute_stats, error_rate, top_field_values};
use crate::watch::{format_watch_line, watch_stream};

#[derive(Parser)]
#[command(name = "logalyzer")]
#[command(about = "A CLI log analyzer supporting multiple formats")]
#[command(version = "0.1.0")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Parse log file and detect format
    Parse {
        /// Input file (use - for stdin)
        file: String,
        /// Force format (json, logfmt, syslog)
        #[arg(short, long)]
        format: Option<String>,
        /// Custom regex pattern with named captures
        #[arg(long)]
        regex: Option<String>,
        /// Show only first N records
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        /// Output format (table, json, csv)
        #[arg(short, long, default_value = "table")]
        output: String,
    },

    /// Filter log records by criteria
    Filter {
        /// Input file (use - for stdin)
        file: String,
        /// Filter by exact level
        #[arg(short, long)]
        level: Option<String>,
        /// Filter by minimum level
        #[arg(long)]
        min_level: Option<String>,
        /// Filter records after this time (RFC 3339)
        #[arg(long)]
        after: Option<String>,
        /// Filter records before this time (RFC 3339)
        #[arg(long)]
        before: Option<String>,
        /// Field match expressions (field=value, field~regex, field*=substr)
        #[arg(short = 'm', long = "match")]
        field_match: Vec<String>,
        /// Message regex pattern
        #[arg(short, long)]
        pattern: Option<String>,
        /// Force format
        #[arg(long)]
        format: Option<String>,
        /// Custom regex pattern
        #[arg(long)]
        regex: Option<String>,
        /// Output format (table, json, csv)
        #[arg(short, long, default_value = "table")]
        output: String,
        /// Show only first N matching records
        #[arg(short = 'n', long)]
        limit: Option<usize>,
    },

    /// Show statistics and aggregations
    Stats {
        /// Input file (use - for stdin)
        file: String,
        /// Time bucket duration (e.g., 1m, 5s, 1h)
        #[arg(short, long, default_value = "1m")]
        bucket: String,
        /// Force format
        #[arg(long)]
        format: Option<String>,
        /// Show top N values for a field
        #[arg(long)]
        top_field: Option<String>,
        /// Number of top values to show
        #[arg(long, default_value = "10")]
        top_n: usize,
        /// Output format (table, json, csv)
        #[arg(short, long, default_value = "table")]
        output: String,
    },

    /// Watch log file or stdin (streaming mode)
    Watch {
        /// Input file (use - for stdin)
        file: String,
        /// Filter by exact level
        #[arg(short, long)]
        level: Option<String>,
        /// Filter by minimum level
        #[arg(long)]
        min_level: Option<String>,
        /// Message regex pattern
        #[arg(short, long)]
        pattern: Option<String>,
        /// Field match expressions
        #[arg(short = 'm', long = "match")]
        field_match: Vec<String>,
        /// Force format
        #[arg(long)]
        format: Option<String>,
        /// Disable color output
        #[arg(long)]
        no_color: bool,
    },

    /// Export log records in various formats
    Export {
        /// Input file (use - for stdin)
        file: String,
        /// Output format (table, json, csv)
        #[arg(short, long, default_value = "json")]
        format: String,
        /// Force input format
        #[arg(long)]
        input_format: Option<String>,
        /// Custom regex pattern
        #[arg(long)]
        regex: Option<String>,
        /// Filter by level before export
        #[arg(short, long)]
        level: Option<String>,
        /// Show only first N records
        #[arg(short = 'n', long)]
        limit: Option<usize>,
    },

    /// Correlate log entries across multiple files by a shared key field
    Correlate {
        /// Input files (at least one required)
        #[arg(required = true)]
        files: Vec<String>,
        /// Field name to correlate on (e.g., request_id, trace_id)
        #[arg(short, long)]
        key: String,
        /// Output format (table, json, csv)
        #[arg(short, long, default_value = "table")]
        format: String,
        /// Force input format for all files (json, logfmt, syslog)
        #[arg(long)]
        input_format: Option<String>,
    },
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Parse {
            file,
            format,
            regex,
            limit,
            output,
        } => cmd_parse(&file, format.as_deref(), regex.as_deref(), limit, &output),
        Commands::Filter {
            file,
            level,
            min_level,
            after,
            before,
            field_match,
            pattern,
            format,
            regex,
            output,
            limit,
        } => cmd_filter(
            &file,
            level.as_deref(),
            min_level.as_deref(),
            after.as_deref(),
            before.as_deref(),
            &field_match,
            pattern.as_deref(),
            format.as_deref(),
            regex.as_deref(),
            &output,
            limit,
        ),
        Commands::Stats {
            file,
            bucket,
            format,
            top_field,
            top_n,
            output,
        } => cmd_stats(
            &file,
            &bucket,
            format.as_deref(),
            top_field.as_deref(),
            top_n,
            &output,
        ),
        Commands::Watch {
            file,
            level,
            min_level,
            pattern,
            field_match,
            format,
            no_color,
        } => cmd_watch(
            &file,
            level.as_deref(),
            min_level.as_deref(),
            pattern.as_deref(),
            &field_match,
            format.as_deref(),
            no_color,
        ),
        Commands::Export {
            file,
            format,
            input_format,
            regex,
            level,
            limit,
        } => cmd_export(
            &file,
            &format,
            input_format.as_deref(),
            regex.as_deref(),
            level.as_deref(),
            limit,
        ),
        Commands::Correlate {
            files,
            key,
            format,
            input_format,
        } => cmd_correlate(&files, &key, &format, input_format.as_deref()),
    };

    if let Err(e) = result {
        eprintln!("error: {}", e);
        process::exit(1);
    }
}

fn read_input(file: &str) -> io::Result<String> {
    if file == "-" {
        let mut content = String::new();
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            content.push_str(&line?);
            content.push('\n');
        }
        Ok(content)
    } else {
        std::fs::read_to_string(file)
    }
}

fn resolve_format(
    format_str: Option<&str>,
    regex_str: Option<&str>,
    sample_lines: &[&str],
) -> LogFormat {
    if let Some(regex) = regex_str {
        return LogFormat::CustomRegex(regex.to_string());
    }

    if let Some(fmt) = format_str {
        return match fmt.to_lowercase().as_str() {
            "json" => LogFormat::Json,
            "logfmt" => LogFormat::Logfmt,
            "syslog" => LogFormat::Syslog,
            _ => {
                eprintln!("warning: unknown format '{}', auto-detecting", fmt);
                detect_format_multi(sample_lines)
            }
        };
    }

    // NOTE: Intentional rough edge — format detection is duplicated here and in parse_content.
    // The detect_format_multi call here duplicates the logic in parse_content.
    detect_format_multi(sample_lines)
}

fn build_filter_criteria(
    level: Option<&str>,
    min_level: Option<&str>,
    after: Option<&str>,
    before: Option<&str>,
    field_matches: &[String],
    pattern: Option<&str>,
) -> Result<FilterCriteria, String> {
    let mut criteria = FilterCriteria::new();

    if let Some(level_str) = level {
        let lvl = LogLevel::from_str_loose(level_str)
            .ok_or_else(|| format!("unknown level: {}", level_str))?;
        criteria = criteria.with_level(lvl);
    }

    if let Some(min_str) = min_level {
        let lvl = LogLevel::from_str_loose(min_str)
            .ok_or_else(|| format!("unknown level: {}", min_str))?;
        criteria = criteria.with_min_level(lvl);
    }

    if let Some(after_str) = after {
        let ts = chrono::DateTime::parse_from_rfc3339(after_str)
            .map_err(|e| format!("invalid --after timestamp: {}", e))?
            .with_timezone(&chrono::Utc);
        criteria = criteria.with_after(ts);
    }

    if let Some(before_str) = before {
        let ts = chrono::DateTime::parse_from_rfc3339(before_str)
            .map_err(|e| format!("invalid --before timestamp: {}", e))?
            .with_timezone(&chrono::Utc);
        criteria = criteria.with_before(ts);
    }

    for expr in field_matches {
        let matcher = parse_field_match(expr)
            .ok_or_else(|| format!("invalid field match expression: {}", expr))?;
        criteria = criteria.with_field_match(matcher.field, matcher.pattern);
    }

    if let Some(pat) = pattern {
        let re = regex::Regex::new(pat).map_err(|e| format!("invalid pattern: {}", e))?;
        criteria = criteria.with_message_pattern(re);
    }

    Ok(criteria)
}

fn cmd_parse(
    file: &str,
    format_str: Option<&str>,
    regex_str: Option<&str>,
    limit: usize,
    output: &str,
) -> Result<(), String> {
    let content = read_input(file).map_err(|e| format!("failed to read input: {}", e))?;
    let lines: Vec<&str> = content.lines().collect();
    let format = resolve_format(format_str, regex_str, &lines);

    eprintln!("Detected format: {}", format);
    eprintln!("Total lines: {}", lines.len());

    let records = parse_content_with_format(&content, &format);
    let display_records: Vec<_> = records.into_iter().take(limit).collect();

    let out_format = OutputFormat::from_str(output)
        .ok_or_else(|| format!("unknown output format: {}", output))?;

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    export::export_records(&mut handle, &display_records, out_format)
        .map_err(|e| format!("export error: {}", e))?;

    Ok(())
}

fn cmd_filter(
    file: &str,
    level: Option<&str>,
    min_level: Option<&str>,
    after: Option<&str>,
    before: Option<&str>,
    field_matches: &[String],
    pattern: Option<&str>,
    format_str: Option<&str>,
    regex_str: Option<&str>,
    output: &str,
    limit: Option<usize>,
) -> Result<(), String> {
    let content = read_input(file).map_err(|e| format!("failed to read input: {}", e))?;
    let lines: Vec<&str> = content.lines().collect();

    // NOTE: Intentional rough edge — format detection duplicated from cmd_parse
    let format = resolve_format(format_str, regex_str, &lines);
    let records = parse_content_with_format(&content, &format);

    let criteria = build_filter_criteria(level, min_level, after, before, field_matches, pattern)?;
    let filtered = filter::filter_records(&records, &criteria);

    let display_records: Vec<_> = match limit {
        Some(n) => filtered.into_iter().take(n).collect(),
        None => filtered,
    };

    eprintln!(
        "Matched {} records (format: {})",
        display_records.len(),
        format
    );

    let out_format = OutputFormat::from_str(output)
        .ok_or_else(|| format!("unknown output format: {}", output))?;

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    export::export_records(&mut handle, &display_records, out_format)
        .map_err(|e| format!("export error: {}", e))?;

    Ok(())
}

fn cmd_stats(
    file: &str,
    bucket: &str,
    format_str: Option<&str>,
    top_field: Option<&str>,
    top_n: usize,
    output: &str,
) -> Result<(), String> {
    let content = read_input(file).map_err(|e| format!("failed to read input: {}", e))?;
    let lines: Vec<&str> = content.lines().collect();
    let format = resolve_format(format_str, None, &lines);
    let records = parse_content_with_format(&content, &format);

    let bucket_duration = BucketDuration::from_str(bucket)
        .ok_or_else(|| format!("invalid bucket duration: {}", bucket))?;

    let log_stats = compute_stats(&records, bucket_duration);

    let out_format = OutputFormat::from_str(output)
        .ok_or_else(|| format!("unknown output format: {}", output))?;

    let stdout = io::stdout();
    let mut handle = stdout.lock();

    export::export_stats(&mut handle, &log_stats, out_format)
        .map_err(|e| format!("stats export error: {}", e))?;

    // Additional stats
    if out_format == OutputFormat::Table {
        writeln!(handle).ok();
        let err_rate = error_rate(&records);
        writeln!(handle, "Error rate: {:.2}%", err_rate * 100.0).ok();

        let level_rates = compute_level_rates(&records);
        if !level_rates.is_empty() {
            writeln!(handle, "\nLevel rates (events/sec):").ok();
            let mut rates: Vec<_> = level_rates.iter().collect();
            rates.sort_by_key(|(l, _)| *l);
            for (level, rate) in rates {
                writeln!(handle, "  {:<6} {:.3}/s", level.as_str(), rate).ok();
            }
        }

        if let Some(field) = top_field {
            let top = top_field_values(&records, field, top_n);
            if !top.is_empty() {
                writeln!(handle, "\nTop {} values for '{}':", top_n, field).ok();
                for (value, count) in &top {
                    writeln!(handle, "  {:<30} {}", value, count).ok();
                }
            }
        }
    }

    Ok(())
}

fn cmd_watch(
    file: &str,
    level: Option<&str>,
    min_level: Option<&str>,
    pattern: Option<&str>,
    field_matches: &[String],
    format_str: Option<&str>,
    no_color: bool,
) -> Result<(), String> {
    let criteria = build_filter_criteria(level, min_level, None, None, field_matches, pattern)?;

    let log_format = format_str.and_then(|f| match f.to_lowercase().as_str() {
        "json" => Some(LogFormat::Json),
        "logfmt" => Some(LogFormat::Logfmt),
        "syslog" => Some(LogFormat::Syslog),
        _ => None,
    });

    if file == "-" {
        // Read from stdin
        let stdin = io::stdin();
        let reader = stdin.lock();
        let _count = watch_stream(reader, &criteria, log_format.as_ref(), |record| {
            if no_color {
                println!("{}", format_watch_line(record));
            } else {
                println!("{}", watch::format_watch_line_colored(record));
            }
        })
        .map_err(|e| format!("watch error: {}", e))?;
    } else {
        // Read from file
        let _count = watch::watch_file(file, &criteria, log_format.as_ref(), |record| {
            if no_color {
                println!("{}", format_watch_line(record));
            } else {
                println!("{}", watch::format_watch_line_colored(record));
            }
        })
        .map_err(|e| format!("watch error: {}", e))?;
    }

    Ok(())
}

fn cmd_export(
    file: &str,
    format: &str,
    input_format: Option<&str>,
    regex_str: Option<&str>,
    level: Option<&str>,
    limit: Option<usize>,
) -> Result<(), String> {
    let content = read_input(file).map_err(|e| format!("failed to read input: {}", e))?;
    let lines: Vec<&str> = content.lines().collect();
    let log_format = resolve_format(input_format, regex_str, &lines);
    let mut records = parse_content_with_format(&content, &log_format);

    // Apply level filter if specified
    if let Some(level_str) = level {
        let lvl = LogLevel::from_str_loose(level_str)
            .ok_or_else(|| format!("unknown level: {}", level_str))?;
        records.retain(|r| r.level == Some(lvl));
    }

    // Apply limit
    if let Some(n) = limit {
        records.truncate(n);
    }

    let out_format = OutputFormat::from_str(format)
        .ok_or_else(|| format!("unknown output format: {}", format))?;

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    export::export_records(&mut handle, &records, out_format)
        .map_err(|e| format!("export error: {}", e))?;

    Ok(())
}

fn cmd_correlate(
    files: &[String],
    key_field: &str,
    output: &str,
    input_format: Option<&str>,
) -> Result<(), String> {
    if files.is_empty() {
        return Err("at least one input file required".to_string());
    }
    if files.iter().filter(|file| file.as_str() == "-").count() > 1 {
        return Err("stdin ('-') can only be specified once".to_string());
    }

    let mut all_records: Vec<record::LogRecord> = Vec::new();

    for file in files {
        let content = read_input(file).map_err(|e| format!("failed to read '{}': {}", file, e))?;
        let lines: Vec<&str> = content.lines().collect();
        let fmt = resolve_format(input_format, None, &lines);
        let mut records = format::parse_content_with_format(&content, &fmt);

        for r in &mut records {
            r.fields
                .insert(correlate::SOURCE_FIELD.to_string(), file.to_string());
        }

        all_records.extend(records);
    }

    let out_format = OutputFormat::from_str(output)
        .ok_or_else(|| format!("unknown output format: {}", output))?;

    let groups = correlate::correlate_records(all_records, key_field);

    eprintln!(
        "Found {} correlation groups for key '{}'",
        groups.len(),
        key_field
    );

    let stdout = io::stdout();
    let mut handle = stdout.lock();
    correlate::export_correlation_groups(&mut handle, &groups, key_field, out_format)
        .map_err(|e| format!("export error: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_format_json() {
        let lines = vec![r#"{"level":"info"}"#];
        assert!(matches!(resolve_format(Some("json"), None, &lines), LogFormat::Json));
    }

    #[test]
    fn test_resolve_format_custom_regex() {
        let lines = vec!["anything"];
        assert!(matches!(resolve_format(None, Some(r"(?P<level>\w+)"), &lines), LogFormat::CustomRegex(_)));
    }

    #[test]
    fn test_resolve_format_auto_detect() {
        let lines = vec![r#"{"level":"info","msg":"a"}"#, r#"{"level":"warn","msg":"b"}"#];
        assert!(matches!(resolve_format(None, None, &lines), LogFormat::Json));
    }

    #[test]
    fn test_build_filter_criteria_level() {
        let c = build_filter_criteria(Some("error"), None, None, None, &[], None).unwrap();
        assert_eq!(c.level, Some(LogLevel::Error));
    }

    #[test]
    fn test_build_filter_criteria_invalid_level() {
        assert!(build_filter_criteria(Some("bogus"), None, None, None, &[], None).is_err());
    }

    #[test]
    fn test_build_filter_criteria_time_range() {
        let c = build_filter_criteria(
            None, None, Some("2024-01-01T00:00:00Z"), Some("2024-12-31T23:59:59Z"), &[], None,
        ).unwrap();
        assert!(c.after.is_some());
        assert!(c.before.is_some());
    }

    #[test]
    fn test_build_filter_criteria_invalid_time() {
        assert!(build_filter_criteria(None, None, Some("not-a-time"), None, &[], None).is_err());
    }

    #[test]
    fn test_build_filter_criteria_field_match() {
        let matches = vec!["host=srv1".to_string(), "path~^/api".to_string()];
        let c = build_filter_criteria(None, None, None, None, &matches, None).unwrap();
        assert_eq!(c.field_match.len(), 2);
    }

    #[test]
    fn test_build_filter_criteria_pattern() {
        let c = build_filter_criteria(None, None, None, None, &[], Some("timeout")).unwrap();
        assert!(c.message_pattern.is_some());
    }

    #[test]
    fn test_build_filter_criteria_invalid_pattern() {
        assert!(build_filter_criteria(None, None, None, None, &[], Some("[invalid")).is_err());
    }
}
