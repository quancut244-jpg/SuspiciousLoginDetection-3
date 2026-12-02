"""Failure-counting algorithms."""
from collections import defaultdict


def count_failures_hash(records):
    """Count failed attempts by IP using a dictionary.

    Expected time: O(N); auxiliary space: O(U), where U is unique IPs.
    """
    counts = defaultdict(int)
    for record in records:
        if record.status == "FAILURE":
            counts[record.ip_address] += 1
    return dict(counts)


def count_failures_baseline(records):
    """Repeated-scan baseline.

    For each unique IP, scan all records to count its failures.
    Worst-case time: O(N*U), becoming O(N^2) when U is proportional to N.
    Auxiliary space: O(U) for the result and unique-IP collection.
    """
    unique_ips = list(dict.fromkeys(record.ip_address for record in records))
    counts = {}

    for ip_address in unique_ips:
        count = 0
        for record in records:
            if record.ip_address == ip_address and record.status == "FAILURE":
                count += 1
        if count > 0:
            counts[ip_address] = count

    return counts
