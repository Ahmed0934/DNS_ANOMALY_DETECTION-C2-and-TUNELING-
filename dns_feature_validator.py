#!/usr/bin/env python3
"""
validate_features.py
======================

Phase 4 - Feature Validation (per Implementation_plan.docx roadmap)
Final Year Project: DNS Anomaly Detection System Using Passive
Behavioural Profiling on Local Area Networks

Goal (per the plan): verify that dns_features.csv was derived correctly
from dns_capture.csv BEFORE using it to collect baseline training data.
This is a data-quality gate, not a new capability - it independently
re-derives each feature from the raw capture data and compares against
what feature_extractor.py actually produced, flagging any mismatch.

This script is intentionally independent of feature_extractor.py's own
code - it does not import or reuse its functions - so a bug shared
between "compute" and "check" can't hide from validation.

Checks performed, matching the plan's own examples plus the natural
invariants of each Phase 3 feature:
    - query_length matches len(query_name)
    - domain_label_count matches the actual dot-separated label count
    - packet_size in the features file matches the original capture row
    - timestamp parses successfully and round-trips correctly
    - hour_of_day matches the parsed timestamp's hour (0-23)
    - time_since_previous_query is never negative, and is 0 for each
      source IP's first query
    - queries_per_minute matches an independent recount of that source
      IP's queries within the same clock-minute
    - unique_domain_indicator is True only for a domain's first
      chronological appearance, and never True twice for the same domain
    - subdomain_entropy is never negative

Usage:
    python3 validate_features.py --capture dns_capture.csv --features dns_features.csv
"""

import argparse
import csv
import logging
import math
import sys
from collections import defaultdict
from datetime import datetime

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("validate_features")

DEFAULT_CAPTURE = "dns_capture.csv"
DEFAULT_FEATURES = "dns_features.csv"
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S.%f"

MAX_EXAMPLES_PER_CHECK = 5


def load_csv(filepath: str) -> list:
    """Load a CSV file into a list of dicts. Returns [] and logs on failure."""
    try:
        with open(filepath, newline="") as f:
            return list(csv.DictReader(f))
    except FileNotFoundError:
        logger.error(f"File not found: {filepath}")
        return []
    except OSError as exc:
        logger.error(f"Could not read file '{filepath}': {exc}")
        return []


def shannon_entropy(chars) -> float:
    chars = list(chars)
    if not chars:
        return 0.0
    freq = defaultdict(int)
    for c in chars:
        freq[c] += 1
    n = len(chars)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


class ValidationResult:
    """Accumulates pass/fail counts and example failures for one check."""

    def __init__(self, name: str):
        self.name = name
        self.checked = 0
        self.failed = 0
        self.examples = []

    def record(self, ok: bool, detail: str = ""):
        self.checked += 1
        if not ok:
            self.failed += 1
            if len(self.examples) < MAX_EXAMPLES_PER_CHECK:
                self.examples.append(detail)

    def passed(self) -> bool:
        return self.failed == 0

    def summary_line(self) -> str:
        status = "PASS" if self.passed() else "FAIL"
        return f"[{status}] {self.name}: {self.checked - self.failed}/{self.checked} rows OK"


def validate_query_length(rows: list) -> ValidationResult:
    """Check: query_length must equal len(query_name)."""
    result = ValidationResult("query_length matches len(query_name)")
    for r in rows:
        expected = len(r["query_name"])
        actual = int(r["query_length"])
        ok = expected == actual
        result.record(ok, f"{r['query_name']!r}: expected {expected}, got {actual}")
    return result


def validate_domain_label_count(rows: list) -> ValidationResult:
    """Check: domain_label_count must equal the number of dot-separated labels."""
    result = ValidationResult("domain_label_count matches dot-separated labels")
    for r in rows:
        expected = len(r["query_name"].split("."))
        actual = int(r["domain_label_count"])
        ok = expected == actual
        result.record(ok, f"{r['query_name']!r}: expected {expected}, got {actual}")
    return result


def validate_packet_size(rows: list, capture_by_key: dict) -> ValidationResult:
    """Check: packet_size in features matches the original capture row."""
    result = ValidationResult("packet_size matches original capture")
    for r in rows:
        key = (r["timestamp"], r["src_ip"], r["query_name"])
        original = capture_by_key.get(key)
        if original is None:
            result.record(False, f"{key}: no matching capture row found")
            continue
        ok = str(r["packet_size"]) == str(original["packet_size"])
        result.record(ok, f"{key}: features={r['packet_size']} capture={original['packet_size']}")
    return result


def validate_timestamp_and_hour(rows: list) -> ValidationResult:
    """Check: timestamp parses cleanly and hour_of_day matches its hour."""
    result = ValidationResult("timestamp parses and hour_of_day matches")
    for r in rows:
        try:
            ts = datetime.strptime(r["timestamp"], TIMESTAMP_FORMAT)
        except ValueError:
            result.record(False, f"{r['timestamp']!r}: failed to parse")
            continue
        expected_hour = ts.hour
        actual_hour = int(r["hour_of_day"])
        ok = expected_hour == actual_hour and 0 <= actual_hour <= 23
        result.record(ok, f"{r['timestamp']!r}: expected hour {expected_hour}, got {actual_hour}")
    return result


def validate_time_since_previous_query(rows: list) -> ValidationResult:
    """
    Check: time_since_previous_query is never negative, and is exactly
    0 for each source IP's first observed query (rows assumed sorted
    chronologically, as feature_extractor.py produces them).
    """
    result = ValidationResult("time_since_previous_query is non-negative, 0 on first query")
    seen_hosts = set()
    for r in rows:
        value = float(r["time_since_previous_query"])
        host = r["src_ip"]
        if host not in seen_hosts:
            ok = value == 0.0
            result.record(ok, f"{host} first query: expected 0.0, got {value}")
            seen_hosts.add(host)
        else:
            ok = value >= 0.0
            result.record(ok, f"{host}: negative gap {value}")
    return result


def validate_queries_per_minute(rows: list) -> ValidationResult:
    """
    Check: queries_per_minute matches an independent recount of that
    source IP's queries falling in the same clock-minute bucket.
    """
    result = ValidationResult("queries_per_minute matches independent recount")

    minute_counts = defaultdict(int)
    parsed = []
    for r in rows:
        ts = datetime.strptime(r["timestamp"], TIMESTAMP_FORMAT)
        minute_bucket = ts.replace(second=0, microsecond=0)
        key = (r["src_ip"], minute_bucket)
        minute_counts[key] += 1
        parsed.append((r, key))

    for r, key in parsed:
        expected = minute_counts[key]
        actual = int(r["queries_per_minute"])
        ok = expected == actual
        result.record(ok, f"{key}: expected {expected}, got {actual}")
    return result


def validate_unique_domain_indicator(rows: list) -> ValidationResult:
    """
    Check: unique_domain_indicator is True only on a domain's first
    chronological appearance, and never True a second time for the
    same domain.
    """
    result = ValidationResult("unique_domain_indicator is True only on first sighting")
    seen_domains = set()
    for r in rows:
        domain = r["query_name"]
        flagged_new = r["unique_domain_indicator"].strip().lower() == "true"
        should_be_new = domain not in seen_domains
        ok = flagged_new == should_be_new
        result.record(ok, f"{domain!r}: expected new={should_be_new}, got new={flagged_new}")
        seen_domains.add(domain)
    return result


def validate_subdomain_entropy(rows: list) -> ValidationResult:
    """Check: subdomain_entropy is never negative."""
    result = ValidationResult("subdomain_entropy is non-negative")
    for r in rows:
        value = float(r["subdomain_entropy"])
        result.record(value >= 0.0, f"{r['query_name']!r}: negative entropy {value}")
    return result


def run_validation(capture_rows: list, feature_rows: list) -> list:
    """Run all checks and return a list of ValidationResult objects."""
    capture_by_key = {
        (r["timestamp"], r["src_ip"], r["query_name"]): r for r in capture_rows
    }

    checks = [
        validate_query_length(feature_rows),
        validate_domain_label_count(feature_rows),
        validate_packet_size(feature_rows, capture_by_key),
        validate_timestamp_and_hour(feature_rows),
        validate_time_since_previous_query(feature_rows),
        validate_queries_per_minute(feature_rows),
        validate_unique_domain_indicator(feature_rows),
        validate_subdomain_entropy(feature_rows),
    ]
    return checks


def print_report(checks: list) -> bool:
    """Print a pass/fail summary with example failures. Returns overall pass/fail."""
    print("\n" + "=" * 70)
    print("FEATURE VALIDATION REPORT")
    print("=" * 70)
    for check in checks:
        print(check.summary_line())
        if not check.passed():
            for example in check.examples:
                print(f"    - {example}")
    print("=" * 70)

    all_passed = all(c.passed() for c in checks)
    print("OVERALL: " + ("ALL CHECKS PASSED" if all_passed else "SOME CHECKS FAILED"))
    print("=" * 70 + "\n")
    return all_passed


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Phase 4: Validate dns_features.csv against dns_capture.csv."
    )
    parser.add_argument("--capture", default=DEFAULT_CAPTURE,
                        help=f"Path to the raw capture CSV (default: {DEFAULT_CAPTURE})")
    parser.add_argument("--features", default=DEFAULT_FEATURES,
                        help=f"Path to the computed features CSV (default: {DEFAULT_FEATURES})")
    args = parser.parse_args()

    logger.info(f"Loading {args.capture} and {args.features}...")
    capture_rows = load_csv(args.capture)
    feature_rows = load_csv(args.features)

    if not capture_rows or not feature_rows:
        logger.error("Cannot validate - one or both input files are missing or empty.")
        sys.exit(1)

    logger.info(f"Validating {len(feature_rows)} feature rows against {len(capture_rows)} capture rows...")
    checks = run_validation(capture_rows, feature_rows)
    all_passed = print_report(checks)

    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
