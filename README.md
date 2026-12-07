README.md
# Log Intrusion Engine (C + MySQL)

A modular C command-line intrusion detection engine for Windows that parses web access logs, tracks per-IP activity in MySQL 8.0, evaluates intrusion rules, and exports CSV reports.

## Project Structure

- `include/engine.h` - Shared structs, limits, function prototypes, and config definitions
- `src/main.c` - CLI argument handling (`--reset`, log path), environment configuration, main processing loop, and CSV export calls
- `src/parser.c` - Log line parsing and HTTP error classification
- `src/db.c` - MySQL connection/cleanup, `ip_stats` upsert logic, and alert rule evaluation
- `src/exporter.c` - Exports `security_alerts` and `ip_stats` tables to `output/` CSV files
- `Makefile` - MinGW `mingw32-make` build, DLL copy, run, and clean targets
- `data/sample/sample_access.log` - Sample log file for testing
- `output/` - Generated reports (`alerts_report.csv` and `ip_stats.csv`)

## Prerequisites

- **OS:** Windows
- **Compiler:** MinGW `gcc` and `mingw32-make`
- **Database:** MySQL 8.0 running locally (`intrusion_engine` database with `ip_stats` and `security_alerts` tables)

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DB_HOST` | `127.0.0.1` | MySQL server host |
| `DB_PORT` | `3306` | MySQL server port |
| `DB_USER` | `root` | MySQL username |
| `DB_PASS` | *(empty)* | MySQL password |
| `DB_NAME` | `intrusion_engine` | Target database name |
| `FAIL_THRESHOLD` | `3` | Error count threshold for `ERROR_BURST` and `AUTH_FAILURE` |
| `HIGH_TRAFFIC_THRESHOLD` | `10` | Total request count threshold for `HIGH_TRAFFIC` |

## Detection Rules

- **`ERROR_BURST`**: Triggered on HTTP error responses (`status_code >= 400`) once an IP's `error_requests` reaches `FAIL_THRESHOLD`.
- **`AUTH_FAILURE`**: Triggered on HTTP `401` or `403` responses targeting `/login` or `/admin` once `error_requests` reaches `FAIL_THRESHOLD`.
- **`HIGH_TRAFFIC`**: Triggered once an IP's `total_requests` reaches `HIGH_TRAFFIC_THRESHOLD`.

## Build and Run

Open Command Prompt in the project root (`C:\Users\SUBHADEEP\log-intrusion-engine`) and set your environment variables:

```cmd
set DB_PASS=your_mysql_password
set FAIL_THRESHOLD=3
set HIGH_TRAFFIC_THRESHOLD=2

