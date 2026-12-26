"""Correlate authentication logs, enrich repeated-login alerts with per-source statistics, prioritize the alert list, and generate a defensive triage summary."""
from collections import Counter
from event_detector import detect

def base_run(data):
    events = data['events']
    alerts = detect(events, data.get('threshold', 3), data.get('window', 300))
    failures = Counter((e['source'] for e in events if e['event'] == 'login_failed'))
    sources = Counter((e['source'] for e in events))
    enriched = [{**a, 'total_failures': failures[a['source']], 'failure_ratio': round(failures[a['source']] / sources[a['source']], 3)} for a in alerts]
    return {'events': len(events), 'alerts': sorted(enriched, key=lambda a: (-a['total_failures'], a['source'])), 'failure_counts': dict(failures), 'alert_sources': len({a['source'] for a in alerts})}


from session_timeline import analyze as engineering_analysis

def run(data):
    """Execute core and independent engineering analyses on a shared scenario."""
    report = base_run(data)
    return {**report, "engineering_analysis": engineering_analysis(data)}
