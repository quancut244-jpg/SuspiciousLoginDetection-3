"""Top-K extraction using a bounded min-heap."""
import heapq


def top_k_suspicious(counts, threshold=5, k=10):
    """Return at most k highest-count IPs.

    Time: O(M log K); auxiliary space: O(K).
    Ties are deterministic: lower IP text sorts first.
    """
    if k <= 0:
        return []

    heap = []
    for ip_address, count in counts.items():
        if count < threshold:
            continue

        item = (count, _reverse_text_key(ip_address), ip_address)
        if len(heap) < k:
            heapq.heappush(heap, item)
        elif item > heap[0]:
            heapq.heapreplace(heap, item)

    result = [(ip, count) for count, _, ip in heap]
    return sorted(result, key=lambda item: (-item[1], item[0]))


def _reverse_text_key(value):
    """Comparable reversed character tuple for deterministic heap tie handling."""
    return tuple(-ord(char) for char in value)
