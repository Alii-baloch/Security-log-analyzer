# Architecture Overview

## High-Level Flow

```
Log File (SSH / Apache / Syslog)
        │
        ▼
   ┌─────────┐
   │  Parser  │  ──── Converts raw text → structured dicts
   └─────────┘
        │  List[Dict] entries
        ▼
   ┌────────────────────────────────────┐
   │           Detector Pipeline         │
   │  ┌──────────────────────────────┐  │
   │  │  BruteForceDetector          │  │
   │  │  AnomalyDetector             │  │
   │  │  RuleEngine (optional YAML)  │  │
   │  └──────────────────────────────┘  │
   └────────────────────────────────────┘
        │  List[Dict] threats
        ▼
   ┌──────────────┐
   │  IP Analyzer  │  ──── Aggregates per-IP statistics
   └──────────────┘
        │
        ▼
   ┌──────────────────────────────┐
   │        Reporter(s)            │
   │  HTML / JSON / CSV           │
   └──────────────────────────────┘
        │
        ▼
   Output file(s) + terminal output
```

---

## Component Responsibilities

### Parsers (`src/parsers/`)
- Each parser handles one log format
- Output is a standardized `List[Dict]` with common keys: `timestamp`, `ip`, `username`, `event_type`, `raw`
- All parsers extend `BaseParser` and implement `parse(filepath) -> List[Dict]`

### Detectors (`src/detectors/`)
- Each detector receives the full list of parsed entries
- Returns a list of threat dicts: `{type, severity, ip, message, ...}`
- Detectors are stateless — they re-analyze the full entry list each run
- `BruteForceDetector`: sliding window algorithm per IP
- `AnomalyDetector`: heuristic rules (after-hours, scanner paths, 404 floods)
- `RuleEngine`: YAML-driven, user-extensible

### Analyzers (`src/analyzers/`)
- `IPAnalyzer`: aggregates per-IP stats (totals, event type breakdowns) for reporting

### Reporters (`src/reporters/`)
- `HTMLReporter`: self-contained dark-themed HTML dashboard
- `JSONReporter`: machine-readable JSON export
- `CSVReporter`: flat CSV for spreadsheet/SIEM import

### CLI (`main.py`)
- Built with [Click](https://click.palletsprojects.com/)
- Commands: `analyze`, `watch`, `generate`
- Orchestrates parser → detector → analyzer → reporter pipeline

---

## Adding a New Parser

1. Create `src/parsers/myformat_parser.py`
2. Extend `BaseParser`, implement `parse()` returning `List[Dict]`
3. Register in `main.py` PARSERS dict

## Adding a New Detector

1. Create `src/detectors/my_detector.py`
2. Implement `detect(entries: List[Dict]) -> List[Dict]`
3. Add to `detectors` list in `main.py` analyze command

## Adding a New Reporter

1. Create `src/reporters/my_reporter.py`
2. Implement `generate(entries, threats, ip_summary) -> Path`
3. Register in `main.py` REPORTERS dict
