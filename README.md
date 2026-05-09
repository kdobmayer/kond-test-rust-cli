# logalyzer

A CLI log analyzer that supports multiple log formats with filtering, aggregation, and export capabilities.

## Features

- **Format detection**: JSON, logfmt, syslog (RFC 3164), custom regex
- **Filtering**: by level, time range, field equality/regex
- **Statistics**: count per level, rate per time bucket, percentiles (p50/p95/p99)
- **Watch mode**: tail-like streaming with live filtering
- **Export**: JSON, CSV, table output

## Usage

```bash
# Parse and detect format
logalyzer parse app.log

# Filter by level and time
logalyzer filter --level error --after "2024-01-01T00:00:00" app.log

# Show statistics
logalyzer stats --bucket 1m app.log

# Watch (streaming)
logalyzer watch --level warn app.log

# Export as CSV
logalyzer export --format csv app.log
```

## Log Formats

- **JSON**: `{"level":"info","msg":"hello","ts":"2024-01-01T00:00:00Z"}`
- **logfmt**: `level=info msg=hello ts=2024-01-01T00:00:00Z`
- **syslog**: `Jan  1 00:00:00 host app[123]: message`
- **custom regex**: user-provided pattern with named captures

## Building

```bash
cargo build --release
```

## Testing

```bash
cargo test
```
