import unittest
from src.data_processing.loader import load_logs
from src.analysis_service import analyse_records


class IntegrationTests(unittest.TestCase):
    def test_included_1000_row_dataset(self):
        loaded = load_logs("data/sample_logs_1000.csv")
        self.assertEqual(len(loaded.records), 1000)
        self.assertEqual(loaded.rejected_rows, [])
        result = analyse_records(loaded.records)
        self.assertIn(("203.0.113.10", 8), result["ranked"])
        self.assertIn(("203.0.113.20", 5), result["ranked"])
        self.assertIn("198.51.100.30", result["temporal"])


if __name__ == "__main__":
    unittest.main()
