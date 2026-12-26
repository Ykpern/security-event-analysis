from event_detector import detect
events = [{'event': 'login_failed', 'source': '192.0.2.1', 'timestamp': f'2026-01-01T12:00:0{i}Z'} for i in range(4)]
assert len(detect(events, 3)) == 1
assert detect(events, 5) == []
assert detect(events, 3, 0) == []
print('3 checks passed')
