"""Export analysis results to CSV."""
import csv


def export_report(file_path, ranked_global, temporal_findings):
    """Export global and temporal findings into a single CSV report."""
    with open(file_path, "w", newline="", encoding="utf-8") as output:
        writer = csv.writer(output)
        writer.writerow([
            "detection_type", "ip_address", "failed_attempts",
            "window_start", "window_end"
        ])

        for ip_address, count in ranked_global:
            writer.writerow(["GLOBAL", ip_address, count, "", ""])

        for ip_address, finding in temporal_findings.items():
            writer.writerow([
                "10_MINUTE_WINDOW",
                ip_address,
                finding["count_in_window"],
                finding["window_start"].isoformat(sep=" "),
                finding["window_end"].isoformat(sep=" "),
            ])
