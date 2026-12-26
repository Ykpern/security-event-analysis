# Security Log Analyzer

Authentication logs are easier to investigate when a stream of failures is grouped by source and time. This repository turns synthetic log entries into a small defensive detection report.

[![Tests](https://github.com/Ykpern/security-event-analysis/actions/workflows/tests.yml/badge.svg)](https://github.com/Ykpern/security-event-analysis/actions/workflows/tests.yml)

## One alert followed by recovery

The synthetic authentication log has three failures from one source, followed by a successful login. A second source has one failure. The detector reports one alerting source; the session analysis records recovery rather than treating every later record as a new incident.

| Evidence in report | Observed value |
| --- | --- |
| Sources identified by the core detector (`alert_sources`) | `1` |
| Aggregated failures (`failure_counts`) | `{"192.0.2.1": 3, "192.0.2.2": 1}` |
| Alerts from the timeline model (`engineering_analysis.alert_count`) | `1` |

`events` contains event kind, source and ISO timestamp; `threshold` sets the demonstration failure count.

Input from [`examples/scenario.json`](examples/scenario.json):

```json
{
  "threshold": 3,
  "events": [
    {
      "event": "login_failed",
      "source": "192.0.2.1",
      "timestamp": "2026-01-01T00:00:00Z"
    },
    {
      "event": "login_failed",
      "source": "192.0.2.1",
      "timestamp": "2026-01-01T00:00:01Z"
    },
    {
      "event": "login_failed",
      "source": "192.0.2.1",
      "timestamp": "2026-01-01T00:00:02Z"
    },
    {
      "event": "login_success",
      "source": "192.0.2.1",
      "timestamp": "2026-01-01T00:00:04Z"
    },
    {
      "event": "login_failed",
      "source": "192.0.2.2",
      "timestamp": "2026-01-01T00:00:01Z"
    }
  ]
}
```

## Per-source state and time windows

The detector uses a rolling time window of failures per source and emits alerts when the configured threshold is met. The session timeline independently retains recent failures, marks a recovery when a later success is observed and counts the resulting alert records.

A count across the entire log would conflate unrelated sources. The rolling-window approach retains only relevant failures and treats recovery as later evidence, not proof that a system was compromised.

### Authentication timeline and recovery

The timeline model groups events by source, keeps a 300-second failure window and annotates a recorded alert when a success follows.

```mermaid
flowchart TD
    A["Sample authentication events"] --> B["Group by source and sort timestamps"]
    B --> C{"Next event for source?"}
    C -->|No| L["Aggregate source timelines"]
    C -->|Yes| D["Remove failures outside time window"]
    D --> E{"Event type"}
    E -->|Failed login| F["Append failure timestamp"]
    F --> G{"Failure count reaches threshold?"}
    G -->|Yes| H["Create alert record"]
    G -->|No| C
    H --> C
    E -->|Successful login| I["Mark latest alert recovered if present"]
    I --> J["Clear failures"]
    J --> C
    E -->|Other| C
    L --> M["Report alert records and counts"]
```

### Source paths

| Module | Responsibility | Code entry points |
| --- | --- | --- |
| [`event_detector.py`](event_detector.py) | Group failures in rolling windows | `detect` |
| [`authentication_audit.py`](authentication_audit.py) | Defensive alert report (scenario orchestration) | `base_run`, `run` |
| [`session_timeline.py`](session_timeline.py) | Mark session recovery | `analyze` |

## Boundaries of the checks

Rules are illustrative, not a complete intrusion detection system. Alert labels are evidence for review, not a conclusion that a real attack occurred.

Further work: Add multi-user correlation, persistent storage, timestamp validation and alert triage.

## Reproduce this review

**Runtime:** Python 3.12; no external Python packages required.

```sh
git clone https://github.com/Ykpern/security-event-analysis.git
cd security-event-analysis
python report_cli.py --input examples/scenario.json --output report.json
```

The report prints UTF-8 JSON; `--output` also saves it.

## Verification and regression cases

[`test_session_timeline.py`](test_session_timeline.py) checks the sample invariants, including:

```python
self.assertEqual(report['alert_count'], 1)
self.assertTrue(report['sources'][0]['alerts'][0]['recovered'])
```

Core checks: Threshold trigger, below-threshold behavior and zero-width window.

Commands in [GitHub Actions](.github/workflows/tests.yml):

```sh
python test_event_detector.py
python test_authentication_audit.py
python test_server.py
python test_session_timeline.py
python test_client.py
python test_batch_runner.py
```

## Change a validation case

Add a successful login after several sample failures and observe how the separate timeline represents recovery.

<details>
<summary>Inspect a scenario locally — optional local interfaces</summary>

[`server.py`](server.py) and [`dashboard/`](dashboard/) provide the local editor:

```sh
python server.py --port 8000
```

Open <http://127.0.0.1:8000>; edit, run and export JSON.

In another terminal, run the [client](client.py) or [batch runner](batch_runner.py):

```sh
python client.py --port 8000 --input examples/scenario.json --output report.json
python batch_runner.py examples/batch.json --workers 2
```

- Read: `GET /api/info`, `GET /api/scenario`
- Execute: `POST /api/run`, `POST /api/batch` (body: `{"items": [...], "workers": 2}`). POST request bodies are limited to 256 KiB, with a five-second socket read timeout.
- Batch: ID + scenario per entry; 16 items, 4 workers maximum. Ordered results, isolated failures, successful-input SHA-256 fingerprints.

Raw HTTP request in PowerShell:

```powershell
curl.exe -s -H "Content-Type: application/json" --data-binary "@examples/scenario.json" http://127.0.0.1:8000/api/run
```

These interfaces bind to loopback for local experimentation.

</details>
