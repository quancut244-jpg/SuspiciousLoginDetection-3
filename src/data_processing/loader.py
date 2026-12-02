"""CSV loading and validation."""
import csv
from src.models import LoadResult
from src.data_processing.validator import REQUIRED_COLUMNS, validate_record


def load_logs(file_path: str) -> LoadResult:
    """Load valid login rows from a CSV file and report rejected rows."""
    records = []
    rejected = []

    with open(file_path, "r", newline="", encoding="utf-8-sig") as csv_file:
        reader = csv.DictReader(csv_file)

        if not reader.fieldnames:
            return LoadResult([], ["CSV file is empty or has no header"])

        normalized_headers = {name.strip().lower() for name in reader.fieldnames if name}
        missing_headers = REQUIRED_COLUMNS - normalized_headers
        if missing_headers:
            return LoadResult(
                [],
                [f"Missing required column(s): {', '.join(sorted(missing_headers))}"]
            )

        # Normalize header names while preserving the original row values.
        for row_number, original_row in enumerate(reader, start=2):
            row = {
                (key.strip().lower() if key else ""): (value.strip() if value else "")
                for key, value in original_row.items()
            }
            record, error = validate_record(row, row_number)
            if error:
                rejected.append(error)
            else:
                records.append(record)

    return LoadResult(records, rejected)
