#!/usr/bin/env python3
"""
feature_extractor.py
=====================

Phase 3 - Behavioural Feature Extraction (per Implementation_plan.docx)
Final Year Project: DNS Anomaly Detection System Using Passive
Behavioural Profiling on Local Area Networks

Scope of this phase ONLY:
    - Read dns_capture.csv (produced by dns_sensor.py).
    - Compute behavioural features per DNS query using pandas.
    - Write dns_features.csv containing all original fields plus the
      newly calculated features.

Do NOT implement (explicitly out of scope for this phase):
    - Isolation Forest / machine learning of any kind
    - Alert generation
    - DNS tunneling or beacon detection/classification
    - Real-time monitoring
    - Scapy packet capture

Required libraries only: pandas, numpy, pathlib, logging, datetime.
No scikit-learn in this phase.

-------------------------------------------------------------------------
Nine behavioural features computed per query (the Implementation Plan's
eight, plus subdomain_entropy reconciled in from Chapter 2's conceptual
framework - agreed with the project owner to keep both feature sets
rather than drop either):

  1. query_length            - character length of the queried domain
  2. packet_size              - retained from the capture (not recalculated)
  3. query_type                - retained from the capture
  4. (timestamp)               - converted to a pandas datetime object
  5. queries_per_minute        - per source IP, count of queries in that
                                  IP's one-minute bucket
  6. time_since_previous_query - seconds since this source IP's previous
                                  query; 0 if there is no previous query
  7. domain_label_count        - number of dot-separated labels
  8. unique_domain_indicator    - True if this is the first time this
                                  exact domain is observed during this
                                  run (chronological order)
  9. hour_of_day               - hour extracted from the timestamp
  + subdomain_entropy          - Shannon entropy of the subdomain portion
                                  of the queried name (added per Chapter 2;
                                  high entropy is a DNS tunneling / DGA
                                  indicator per Farnham & Atlasis, 2013)

-------------------------------------------------------------------------
Attribution note: dns_capture.csv contains both query and response rows
(is_response column). "For every DNS query" (per this phase's spec)
means query rows only - response rows are filtered out before feature
calculation, since packet-level features like query_length or
domain_label_count describe the query itself, not the server's reply.
If dns_capture.csv has no is_response column (an older capture), every
row is treated as a query for backward compatibility.
-------------------------------------------------------------------------

Usage:
    python3 feature_extractor.py
    python3 feature_extractor.py --input dns_capture.csv --output dns_features.csv
"""

import argparse
import logging
import math
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("feature_extractor")

DEFAULT_INPUT = "dns_capture.csv"
DEFAULT_OUTPUT = "dns_features.csv"
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S.%f"

REQUIRED_COLUMNS = ["timestamp", "src_ip", "dst_ip", "query_name", "query_type", "packet_size"]


def load_capture(filepath: str) -> pd.DataFrame:
    """
    Load dns_capture.csv into a DataFrame, parse timestamps into pandas
    datetime objects, and filter to query rows only (if an is_response
    column is present).

    Handles missing files, missing required columns, invalid timestamps,
    and empty datasets gracefully - logs the problem and returns an
    empty DataFrame rather than crashing, so callers can decide what
    to do next.
    """
    path = Path(filepath)
    if not path.exists():
        logger.error(f"Input file not found: {filepath}")
        return pd.DataFrame()

    try:
        df = pd.read_csv(path)
    except pd.errors.EmptyDataError:
        logger.error(f"Input file '{filepath}' is empty.")
        return pd.DataFrame()
    except OSError as exc:
        logger.error(f"Could not read input file '{filepath}': {exc}")
        return pd.DataFrame()

    missing = [c for c in REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        logger.error(f"Input file is missing required columns: {missing}")
        return pd.DataFrame()

    if df.empty:
        logger.warning(f"Input file '{filepath}' has a header but no data rows.")
        return df

    # Convert timestamps into pandas datetime objects (feature #4).
    # Invalid/unparseable timestamps become NaT rather than raising,
    # and are dropped with a logged count so a few bad rows don't
    # abort the whole run.
    df["timestamp"] = pd.to_datetime(df["timestamp"], format=TIMESTAMP_FORMAT, errors="coerce")
    bad_timestamps = df["timestamp"].isna().sum()
    if bad_timestamps:
        logger.warning(f"Dropping {bad_timestamps} row(s) with unparseable timestamps.")
        df = df.dropna(subset=["timestamp"])

    if df.empty:
        logger.warning("No rows remain after dropping invalid timestamps.")
        return df

    # Keep query rows only, if the capture distinguishes them.
    if "is_response" in df.columns:
        is_response = df["is_response"].astype(str).str.strip().str.lower() == "true"
        query_count = (~is_response).sum()
        logger.info(f"Filtering to query rows only: {query_count} of {len(df)} rows.")
        df = df[~is_response].copy()
    else:
        logger.info("No is_response column found; treating all rows as queries.")

    return df.sort_values("timestamp").reset_index(drop=True)


def _shannon_entropy(chars) -> float:
    """Shannon entropy (bits) of a sequence of characters."""
    chars = list(chars)
    if not chars:
        return 0.0
    freq = defaultdict(int)
    for c in chars:
        freq[c] += 1
    n = len(chars)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _registered_domain(qname: str) -> str:
    """Crude eTLD+1 approximation: last two labels of the domain name."""
    parts = str(qname).strip(".").split(".")
    if len(parts) <= 2:
        return qname
    return ".".join(parts[-2:])


def _subdomain_entropy(qname: str) -> float:
    """Shannon entropy of the subdomain portion of a queried name."""
    base = _registered_domain(qname)
    if qname == base:
        return 0.0
    suffix = "." + base
    subdomain = qname[: -len(suffix)] if qname.endswith(suffix) else qname
    return round(_shannon_entropy(subdomain), 6) if subdomain else 0.0


def calculate_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Compute the behavioural features for every query row in df and
    return a new DataFrame with the original fields plus the new
    feature columns appended. Assumes df is already sorted by
    timestamp (as returned by load_capture).
    """
    if df.empty:
        logger.warning("calculate_features received an empty DataFrame; nothing to compute.")
        return df

    df = df.copy()

    # 1. Query length
    df["query_length"] = df["query_name"].astype(str).str.len()

    # 2 & 3. packet_size and query_type are retained as-is (already present).

    # 5. Queries per minute, per source IP
    df["_minute_bucket"] = df["timestamp"].dt.floor("min")
    df["queries_per_minute"] = df.groupby(["src_ip", "_minute_bucket"])["query_name"].transform("count")
    df = df.drop(columns=["_minute_bucket"])

    # 6. Time since previous query, per source IP; 0 if no previous query
    df["time_since_previous_query"] = (
        df.groupby("src_ip")["timestamp"].diff().dt.total_seconds().fillna(0.0)
    )

    # 7. Domain label count (number of dot-separated labels)
    df["domain_label_count"] = df["query_name"].astype(str).str.split(".").apply(len)

    # 8. Unique domain indicator - True on this domain's first occurrence
    # during this run (df is chronologically sorted, so duplicated()
    # with keep="first" correctly marks only the first sighting as new).
    df["unique_domain_indicator"] = ~df["query_name"].duplicated(keep="first")

    # 9. Hour of day
    df["hour_of_day"] = df["timestamp"].dt.hour

    # + subdomain_entropy (added per Chapter 2, agreed with project owner)
    df["subdomain_entropy"] = df["query_name"].astype(str).apply(_subdomain_entropy)

    return df


def save_features(df: pd.DataFrame, filepath: str) -> None:
    """Write the computed feature DataFrame to a CSV file."""
    if df.empty:
        logger.warning("No feature rows to save - skipping file write.")
        return
    try:
        df.to_csv(filepath, index=False)
        logger.info(f"Wrote {len(df)} feature rows to {filepath}")
    except OSError as exc:
        logger.error(f"Failed to write output file '{filepath}': {exc}")


def main() -> None:
    """Parse command-line arguments and run the Phase 3 feature extraction pipeline."""
    parser = argparse.ArgumentParser(
        description="Phase 3: Behavioural feature extraction from dns_capture.csv (pandas-based)."
    )
    parser.add_argument("--input", "-i", default=DEFAULT_INPUT,
                        help=f"Path to the capture CSV (default: {DEFAULT_INPUT})")
    parser.add_argument("--output", "-o", default=DEFAULT_OUTPUT,
                        help=f"Path to write the features CSV (default: {DEFAULT_OUTPUT})")
    args = parser.parse_args()

    logger.info(f"Loading capture data from {args.input}...")
    df = load_capture(args.input)
    if df.empty:
        logger.error("No usable data to process. Exiting.")
        return

    logger.info(f"Calculating features for {len(df)} queries...")
    features_df = calculate_features(df)

    preview_cols = [
        "timestamp", "src_ip", "query_name", "query_length", "query_type",
        "queries_per_minute", "time_since_previous_query", "domain_label_count",
        "unique_domain_indicator", "hour_of_day", "subdomain_entropy",
    ]
    for _, row in features_df[preview_cols].iterrows():
        print(
            f"[{row['timestamp']}] {row['src_ip']:15s} {row['query_name']:35s} "
            f"len={row['query_length']:<3d} type={row['query_type']:5s} "
            f"qpm={row['queries_per_minute']:<3d} gap={row['time_since_previous_query']:.3f} "
            f"labels={row['domain_label_count']:<2d} new={str(row['unique_domain_indicator']):5s} "
            f"hr={row['hour_of_day']:<2d} subent={row['subdomain_entropy']:.3f}"
        )

    save_features(features_df, args.output)


if __name__ == "__main__":
    main()
