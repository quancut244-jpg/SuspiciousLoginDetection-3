"""Merge sort implementation for ranking suspicious IP addresses."""


def merge_sort(items, key):
    """Return a new list sorted by key, without modifying the input.

    Time: O(M log M); auxiliary space: O(M).
    """
    if len(items) <= 1:
        return list(items)

    middle = len(items) // 2
    left = merge_sort(items[:middle], key)
    right = merge_sort(items[middle:], key)
    return _merge(left, right, key)


def _merge(left, right, key):
    merged = []
    i = j = 0

    while i < len(left) and j < len(right):
        # Stable ordering: equal keys retain their original relative order.
        if key(left[i]) <= key(right[j]):
            merged.append(left[i])
            i += 1
        else:
            merged.append(right[j])
            j += 1

    merged.extend(left[i:])
    merged.extend(right[j:])
    return merged


def rank_suspicious(counts, threshold=5):
    """Return all IP/count pairs meeting the global threshold, highest first."""
    candidates = [
        (ip_address, count)
        for ip_address, count in counts.items()
        if count >= threshold
    ]
    # Descending count; ascending IP address for deterministic ties.
    return merge_sort(candidates, key=lambda item: (-item[1], item[0]))
