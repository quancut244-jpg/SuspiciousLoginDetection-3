"""Record-search algorithms."""


def linear_search(records, field, value):
    """Return records whose selected field matches value (case-insensitive)."""
    target = value.strip().lower()
    matches = []
    for record in records:
        candidate = getattr(record, field).lower()
        if candidate == target:
            matches.append(record)
    return matches


def build_search_index(records, field):
    """Build a hash-map index from a field value to matching records."""
    index = {}
    for record in records:
        key = getattr(record, field).lower()
        index.setdefault(key, []).append(record)
    return index
