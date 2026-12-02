import unittest
from datetime import datetime, timedelta

from src.models import LoginRecord
from src.algorithms.counting import count_failures_hash, count_failures_baseline
from src.algorithms.sorting import merge_sort, rank_suspicious
from src.algorithms.top_k import top_k_suspicious
from src.detection.sliding_window import detect_temporal_suspicious


class AlgorithmTests(unittest.TestCase):
    def setUp(self):
        start = datetime(2026, 10, 1, 9, 0, 0)
        self.records = [
            LoginRecord(start + timedelta(minutes=i), f"user{i}",
                        "192.0.2.10", "FAILURE")
            for i in range(5)
        ]
        self.records += [
            LoginRecord(start + timedelta(minutes=1), "normal",
                        "192.0.2.20", "SUCCESS")
        ]

    def test_hash_count_matches_baseline(self):
        self.assertEqual(
            count_failures_hash(self.records),
            count_failures_baseline(self.records)
        )

    def test_threshold_and_ranking(self):
        counts = count_failures_hash(self.records)
        self.assertEqual(rank_suspicious(counts, 5), [("192.0.2.10", 5)])

    def test_top_k(self):
        counts = {"192.0.2.10": 8, "192.0.2.11": 6, "192.0.2.12": 2}
        self.assertEqual(
            top_k_suspicious(counts, threshold=5, k=1),
            [("192.0.2.10", 8)]
        )

    def test_sliding_window(self):
        result = detect_temporal_suspicious(self.records, 5, 10)
        self.assertIn("192.0.2.10", result)

    def test_four_failures_not_flagged(self):
        result = detect_temporal_suspicious(self.records[:4], 5, 10)
        self.assertNotIn("192.0.2.10", result)


if __name__ == "__main__":
    unittest.main()
