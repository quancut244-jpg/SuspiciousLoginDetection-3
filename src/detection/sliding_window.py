"""Temporal detection using a deque for each IP address."""
from collections import defaultdict, deque
from datetime import timedelta


def detect_temporal_suspicious(records, threshold=5, window_minutes=10):
    """Detect IPs reaching threshold failures inside a rolling time window.

    Input records must be chronological. A failure exactly at the 10-minute
    boundary is included. Returns IP -> evidence dictionary.
    """
    failure_windows = defaultdict(deque)
    findings = {}

    window = timedelta(minutes=window_minutes)

    for record in records:
        if record.status != "FAILURE":
            continue

        queue = failure_windows[record.ip_address]
        cutoff = record.timestamp - window

        # Keep timestamps at the exact cutoff: the window is inclusive.
        while queue and queue[0] < cutoff:
            queue.popleft()

        queue.append(record.timestamp)

        if len(queue) >= threshold:
            findings[record.ip_address] = {
                "count_in_window": len(queue),
                "window_start": queue[0],
                "window_end": record.timestamp,
            }

    return findings
