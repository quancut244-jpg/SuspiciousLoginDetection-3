"""Coordinates analysis operations independently of the graphical interface."""
from src.algorithms.counting import count_failures_hash
from src.algorithms.sorting import rank_suspicious
from src.algorithms.top_k import top_k_suspicious
from src.detection.sliding_window import detect_temporal_suspicious


def analyse_records(records, threshold=5, window_minutes=10, top_k=10):
    """Run global and temporal analysis. Records are sorted chronologically."""
    chronological = sorted(records, key=lambda record: record.timestamp)
    counts = count_failures_hash(chronological)
    ranked = rank_suspicious(counts, threshold)
    top = top_k_suspicious(counts, threshold, top_k)
    temporal = detect_temporal_suspicious(
        chronological, threshold, window_minutes
    )

    return {
        "counts": counts,
        "ranked": ranked,
        "top": top,
        "temporal": temporal,
        "chronological": chronological,
    }
