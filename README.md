# Security Log Analyzer

[![Tests](https://github.com/Ykpern/security-event-analysis/actions/workflows/tests.yml/badge.svg)](https://github.com/Ykpern/security-event-analysis/actions/workflows/tests.yml)

Authentication logs are easier to investigate when a stream of failures is grouped by source and time. This repository turns synthetic log entries into a small defensive detection report.

## How it works

The detector uses a rolling time window of failures per source and emits alerts when the configured threshold is met. The session timeline independently retains recent failures, marks a recovery when a later success is observed and counts the resulting alert records.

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

## Getting started

**Requirements:** Python 3.12 (CI version). The repository has no third-party package installation step.

```sh
git clone https://github.com/Ykpern/security-event-analysis.git
cd security-event-analysis
```

Run the complete example without starting a server:

```sh
python report_cli.py --input examples/scenario.json --output report.json
```

For the interactive workbench, start the local service:

```sh
python server.py --port 8000
```

Visit <http://127.0.0.1:8000>. The page loads a sample scenario, lets you edit its JSON, sends it to the local workflow and displays the returned report. Use the export feature to save a JSON result.

## Input and sample results

`events` contains event kind, source and ISO timestamp; `threshold` sets the demonstration failure count.

| Field | Shape in the fixture |
| --- | --- |
| `threshold` | integer |
| `events` | array (5 items; object) |

The shipped input in `examples/scenario.json` is reproduced below.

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

### What to look for in the report

The values below come from an actual local run of the shipped fixture. Arrays and long objects are summarized where necessary; the full command output contains every field. Timings, random IDs or platform-dependent measurements can vary.

| Result field | Meaning | Sample result |
| --- | --- | --- |
| `alert_sources` | Sources identified by the core detector | `1` |
| `failure_counts` | Aggregated failures | `{"192.0.2.1": 3, "192.0.2.2": 1}` |
| `engineering_analysis.alert_count` | Alerts from the timeline model | `1` |

The `engineering_analysis` section comes from `session_timeline.py`. It uses the assumptions described in the implementation notes above.

### Experiment

Add a successful login after several sample failures and observe how the separate timeline represents recovery.

## Repository map

| File or directory | Responsibility |
| --- | --- |
| [`event_detector.py`](event_detector.py) | Group failures in rolling windows. |
| [`authentication_audit.py`](authentication_audit.py) | Parse the current scenario and assemble the primary and independent reports. |
| [`session_timeline.py`](session_timeline.py) | Mark session recovery. |
| [`examples/scenario.json`](examples/scenario.json) | Reproducible input used by the report and tests. |
| `report_cli.py` | Offline JSON entry point, validation and optional atomic report output. |
| `server.py` | Loopback HTTP API and static workbench assets. |
| `client.py` | Local HTTP client with JSON responses and structured errors. |
| `batch_runner.py` / `examples/batch.json` | Bounded concurrent execution and its runnable input. |
| `dashboard/` | HTML, CSS and JavaScript for the scenario editor and report view. |
| `test_*` | Standalone core tests plus scenario, analysis and integration verification. |
| `.github/workflows/tests.yml` | CI commands for the repository. |

## Local API and batch execution

The service listens on loopback; it is for development rather than public deployment. While the server is running, the Python client can execute the same scenario through HTTP:

```sh
python client.py --port 8000 --input examples/scenario.json --output report.json
```

| Method | Endpoint | Behavior |
| --- | --- | --- |
| `GET` | `/api/info` | Project title and request-size metadata. |
| `GET` | `/api/scenario` | Complete sample scenario. |
| `POST` | `/api/run` | Accept one JSON scenario and return its report. |
| `POST` | `/api/batch` | Accept `{ "items": [...], "workers": 2 }` and return ordered per-scenario results. |

Example of an equivalent request in PowerShell (with the server running):

```powershell
curl.exe -s -H "Content-Type: application/json" --data-binary "@examples/scenario.json" http://127.0.0.1:8000/api/run
```

Run several scenarios locally without HTTP:

```sh
python batch_runner.py examples/batch.json --workers 2
```

Each batch entry includes a unique ID and a scenario object. The batch runner accepts up to sixteen scenarios and four workers, preserves input order, isolates invalid entries and includes a SHA-256 fingerprint of each successful input. No report is written unless an output path is explicitly requested.

## Tests

Core checks: Threshold trigger, below-threshold behavior and zero-width window.

The scenario and `session_timeline.py` tests check sample-specific behavior, the merged report and preservation of the input. Server and client tests make real loopback HTTP requests; the batch tests cover bounded execution, order and failure isolation.

A regression check from [`test_session_timeline.py`](test_session_timeline.py) pins the following sample expectations (excerpt):

```python
self.assertEqual(report['alert_count'], 1)
self.assertTrue(report['sources'][0]['alerts'][0]['recovered'])
```

Run the same standalone test scripts configured in GitHub Actions:

```sh
python test_event_detector.py
python test_authentication_audit.py
python test_server.py
python test_session_timeline.py
python test_client.py
python test_batch_runner.py
```

## Scope and trade-offs

Rules are illustrative, not a complete intrusion detection system. Alert labels are evidence for review, not a conclusion that a real attack occurred.

A natural next step would be to add multi-user correlation, persistent storage, timestamp validation and alert triage.
