import argparse
import json
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

def detect(events, threshold=5, window=300):
    groups = defaultdict(deque)
    alerts = []
    events = sorted(events, key=lambda item: item['timestamp'])
    for e in events:
        if e['event'] != 'login_failed':
            continue
        t = datetime.fromisoformat(e['timestamp'].replace('Z', '+00:00')).timestamp()
        q = groups[e['source']]
        while q and q[0] < t - window:
            q.popleft()
        q.append(t)
        if len(q) == threshold:
            alerts.append({'source': e['source'], 'count': len(q), 'timestamp': e['timestamp'], 'type': 'repeated_failed_login'})
    return alerts
if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('log', type=Path)
    p.add_argument('--threshold', type=int, default=5)
    p.add_argument('--window', type=int, default=300)
    a = p.parse_args()
    print(json.dumps(detect([json.loads(line) for line in a.log.read_text().splitlines() if line.strip()], a.threshold, a.window), indent=2))
