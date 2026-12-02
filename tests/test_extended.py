import unittest
from datetime import datetime, timedelta
from src.models import LoginRecord
from src.detection.sliding_window import detect_temporal_suspicious
from src.benchmarking.benchmark import make_dataset


class ExtendedTests(unittest.TestCase):
    def test_exact_ten_minute_boundary_is_included(self):
        start = datetime(2026, 1, 1, 10, 0, 0)
        records = [LoginRecord(start + timedelta(minutes=i * 2.5), f"u{i}",
                               "192.0.2.50", "FAILURE") for i in range(5)]
        self.assertIn("192.0.2.50", detect_temporal_suspicious(records, 5, 10))

    def test_five_failures_over_more_than_ten_minutes_not_temporal(self):
        start = datetime(2026, 1, 1, 10, 0, 0)
        records = [LoginRecord(start + timedelta(minutes=i * 3), f"u{i}",
                               "192.0.2.51", "FAILURE") for i in range(5)]
        self.assertNotIn("192.0.2.51", detect_temporal_suspicious(records, 5, 10))

    def test_benchmark_data_generator_size(self):
        self.assertEqual(len(make_dataset(1000)), 1000)


if __name__ == "__main__":
    unittest.main()
