"""Compare dictionary-based counting with a repeated-scan baseline."""
import argparse
import csv
import random
import time
from datetime import datetime, timedelta

from src.algorithms.counting import count_failures_hash, count_failures_baseline
from src.models import LoginRecord


def make_dataset(size, unique_ip_count=100):
    """Create deterministic synthetic records for repeatable benchmarks."""
    rng = random.Random(42 + size)
    start = datetime(2026, 1, 1)
    records = []
    for i in range(size):
        ip_number = rng.randrange(max(1, min(unique_ip_count, size)))
        records.append(LoginRecord(
            start + timedelta(seconds=i), f"user{i % 500}",
            f"192.0.2.{ip_number % 254 + 1}",
            "FAILURE" if rng.random() < 0.2 else "SUCCESS"
        ))
    return records


def time_function(function, records, repeats):
    samples = []
    for _ in range(repeats):
        start = time.perf_counter()
        function(records)
        samples.append(time.perf_counter() - start)
    return sum(samples) / len(samples)


def run_benchmark(sizes=(1000, 5000, 10000), repeats=3):
    results = []
    for size in sizes:
        records = make_dataset(size)
        fast = count_failures_hash(records)
        baseline = count_failures_baseline(records)
        if fast != baseline:
            raise AssertionError(f"Counting mismatch for {size} records")
        fast_time = time_function(count_failures_hash, records, repeats)
        baseline_time = time_function(count_failures_baseline, records, repeats)
        results.append({
            "records": size,
            "unique_ips": len({r.ip_address for r in records}),
            "hash_map_seconds": fast_time,
            "repeated_scan_seconds": baseline_time,
            "speedup": baseline_time / fast_time if fast_time else 0.0
        })
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--sizes", nargs="+", type=int, default=[1000, 5000, 10000])
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--output", default="benchmark_results.csv")
    args = parser.parse_args()
    results = run_benchmark(args.sizes, args.repeats)
    with open(args.output, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)
    print("Records | Unique IPs | Hash Map (s) | Repeated Scan (s) | Speed-up")
    for row in results:
        print(f"{row['records']:7} | {row['unique_ips']:10} | "
              f"{row['hash_map_seconds']:.6f} | {row['repeated_scan_seconds']:.6f} | "
              f"{row['speedup']:.2f}x")
    print(f"Saved results to {args.output}")


if __name__ == "__main__":
    main()
