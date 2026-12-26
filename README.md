# Security Log Analyzer

Detect repeated failed logins in JSON-lines authentication logs using a sliding time window. Runs on synthetic or authorized logs.

## Run

```sh
python app.py sample.jsonl --threshold 3
```

## Test

```sh
python test_app.py
```

This educational prototype uses Python 3.10+ and the standard library.

## Design and implementation

**Domain:** Defensive event processing

Parse timestamped authentication events, group failed attempts by source and use a deque to retain a rolling time window.

## Data contract and behavior

JSON-lines events have timestamp, event and source fields. Alerts report repeated failures crossing the configured threshold.

## Repository structure

| File | Responsibility |
|---|---|
| app.py | Core implementation and application entry point |
| README.md | Usage and project documentation |
| test_app.py | Automated functional checks |
| .github/workflows/tests.yml | GitHub Actions workflow |

## Test coverage

Threshold trigger, below-threshold behavior and zero-width window.

The test suite runs locally without third-party dependencies or production credentials. Continuous integration executes the same project-level test command.

## Engineering trade-offs and next steps

This repository is a self-contained implementation prototype. For a larger or production deployment: Add multi-user correlation, persistent storage, timestamp validation and alert triage.
