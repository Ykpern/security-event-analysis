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
