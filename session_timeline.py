"""Per-source authentication timeline and recovery detection."""

from collections import defaultdict
from datetime import datetime

def analyze(data):
    threshold = data["threshold"]
    sessions = defaultdict(list)
    for event in data["events"]:
        stamp = datetime.fromisoformat(event["timestamp"].replace("Z","+00:00")).timestamp()
        sessions[event["source"]].append((stamp,event["event"]))
    output=[]
    for source,events in sorted(sessions.items()):
        failures=[]
        alerts=[]
        for ts,kind in sorted(events):
            failures=[t for t in failures if ts-t<=300]
            if kind=="login_failed":
                failures.append(ts)
                if len(failures)==threshold:
                    alerts.append({"at":ts,"recovered":False})
            elif kind=="login_success":
                if alerts: alerts[-1]["recovered"]=True
                failures.clear()
        output.append({"source":source,"events":len(events),"pending_failures":len(failures),"alerts":alerts})
    return {"sources":output,"alert_count":sum(len(r["alerts"]) for r in output)}
