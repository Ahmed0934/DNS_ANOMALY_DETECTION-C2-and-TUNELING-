#!/usr/bin/env python3
"""
dns_sensor.py
=============

Module 1 - Passive DNS Capture Module
Final Year Project: DNS Anomaly Detection System Using Passive
Behavioural Profiling on Local Area Networks

Scope of this module ONLY:
    - Passively sniff DNS traffic on the Sensor host using Scapy.
    - Extract raw per-query fields (timestamp, src/dst IP, qname,
      qtype, packet size).
    - Append each observation as a row to a CSV file for later,
      separate processing.

Explicitly OUT of scope for this module (handled in later phases):
    - Feature extraction (rates, entropy, timing windows, etc.)
    - Behavioural baseline profiling
    - Machine learning / Isolation Forest scoring
    - Alerting or classification
    - Any traffic modification, blocking, or injection

This script is alert-only by construction: it only reads packets via
sniff(store=False) and writes to a local CSV. It never sends, modifies,
or drops any network traffic.

Testbed (VirtualBox Internal Network, subnet 192.168.50.0/24):
    DNS-Server : 192.168.50.2  (dnsmasq)
    Client     : 192.168.50.10
    Sensor     : 192.168.50.30 (this script runs here, promiscuous mode)

Usage:
    sudo python3 dns_sensor.py --interface eth0
"""

import argparse
import csv
import logging
import os
import sys
from datetime import datetime

try:
    from scapy.all import sniff, DNS, DNSQR, IP
except ImportError:
    print("scapy is required: pip install scapy --break-system-packages")
    sys.exit(1)


# ----------------------------------------------------------------------
# Configurable constants
# ----------------------------------------------------------------------
# The Sensor's own IP on the testbed LAN. Traffic to/from this address is
# filtered out so the sensor's own queries (if any) never pollute the
# captured dataset. Defined once here rather than hardcoded inline.
SENSOR_IP = "192.168.50.30"

# CSV output path. Appended to on every run, never overwritten.
CSV_PATH = "dns_capture.csv"

# Default sniffing interface if none is supplied on the command line.
DEFAULT_INTERFACE = "eth0"

CSV_FIELDNAMES = [
    "timestamp",
    "src_ip",
    "dst_ip",
    "query_name",
    "query_type",
    "packet_size",
    "is_response",
    "rcode",
]

# Numeric DNS response code -> human-readable name. Only meaningful when
# is_response is True; rcode is 0 (NOERROR) by default on queries since
# the field isn't set yet at request time.
RCODE_MAP = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

# Numeric DNS query type -> human-readable name. Extend as needed.
QTYPE_MAP = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    255: "ANY",
}

# Running counter for the Ctrl+C summary. This is simple process-lifetime
# bookkeeping, not application state, so it is kept as a module-level
# constant-like counter per the "no global mutable state beyond simple
# constants" guideline.
packet_count = 0


# ----------------------------------------------------------------------
# Logging setup - status/error messages go through logging, not print().
# ----------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("dns_sensor")


def is_dns_query(packet) -> bool:
    """
    Return True only if the packet has both a DNS layer and a DNSQR
    (question/query) layer, and an IP layer to read addresses from.

    Anything else (non-DNS UDP noise, malformed packets, DNS packets
    with no question section) is silently ignored, per spec.
    """
    return packet.haslayer(DNS) and packet.haslayer(DNSQR) and packet.haslayer(IP)


def extract_fields(packet) -> dict:
    """
    Pull the fields we care about out of a DNS packet and return them
    as a plain dict ready to be written to CSV.

    Returns None if the packet's question section can't be read cleanly
    (e.g. unexpected/malformed qname), so callers can skip it instead
    of crashing.
    """
    try:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Scapy stores DNSQR.qname as bytes (e.g. b'example.com.') rather
        # than a str, and it includes the trailing root-zone dot. We
        # decode it to a plain string and strip that trailing dot so
        # downstream processing gets a normal-looking domain name.
        qname_raw = packet[DNSQR].qname
        if isinstance(qname_raw, bytes):
            query_name = qname_raw.decode(errors="ignore").rstrip(".")
        else:
            query_name = str(qname_raw).rstrip(".")

        qtype_num = int(packet[DNSQR].qtype)
        query_type = QTYPE_MAP.get(qtype_num, str(qtype_num))

        # DNS.qr is 0 for a query, 1 for a response. DNS.rcode is only
        # meaningful on responses (e.g. 3 = NXDOMAIN); it's still present
        # but not meaningful on queries, so we tag is_response alongside
        # it to make that explicit for downstream processing.
        dns_layer = packet[DNS]
        is_response = bool(dns_layer.qr)
        rcode_num = int(dns_layer.rcode) if is_response else 0
        rcode = RCODE_MAP.get(rcode_num, str(rcode_num)) if is_response else ""

        record = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "query_name": query_name,
            "query_type": query_type,
            "packet_size": len(packet),
            "is_response": is_response,
            "rcode": rcode,
        }
        return record
    except Exception as exc:
        logger.debug(f"Skipping malformed DNS packet: {exc}")
        return None


def log_to_csv(record: dict, filepath: str) -> None:
    """
    Append a single record to the CSV file at filepath, writing a
    header row first if the file doesn't already exist yet. Never
    overwrites/truncates existing data - always appends.
    """
    file_exists = os.path.isfile(filepath) and os.path.getsize(filepath) > 0
    try:
        with open(filepath, mode="a", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
            if not file_exists:
                writer.writeheader()
            writer.writerow(record)
    except OSError as exc:
        logger.error(f"Failed to write to CSV file '{filepath}': {exc}")


def process_packet(packet) -> None:
    """
    Callback passed to sniff(). Filters, extracts, displays, and logs
    a single captured packet. Never raises - any error here is caught
    and logged so a single bad packet can't kill the capture loop.
    """
    global packet_count
    try:
        if not is_dns_query(packet):
            return

        if not packet.haslayer(IP):
            return
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Drop the Sensor's own traffic so it never pollutes the dataset.
        if src_ip == SENSOR_IP or dst_ip == SENSOR_IP:
            return

        record = extract_fields(packet)
        if record is None:
            return

        packet_count += 1

        # Real-time console display of each captured record.
        direction = "R" if record["is_response"] else "Q"
        rcode_display = f" [{record['rcode']}]" if record["is_response"] else ""
        print(
            f"[{record['timestamp']}] {direction} {record['src_ip']} -> {record['dst_ip']} "
            f"| {record['query_type']:5s} {record['query_name']}{rcode_display} "
            f"({record['packet_size']} bytes)"
        )

        log_to_csv(record, CSV_PATH)

    except Exception as exc:
        # Malformed packets should not crash the sensor.
        logger.debug(f"Error processing packet: {exc}")


def main() -> None:
    """
    Parse command-line arguments and start the passive sniffing loop.
    Handles missing permissions and invalid interfaces gracefully, and
    prints a clean summary on Ctrl+C instead of a raw traceback.
    """
    parser = argparse.ArgumentParser(
        description="Module 1: Passive DNS capture sensor (alert-only, no blocking)."
    )
    parser.add_argument(
        "--interface", "-i",
        default=DEFAULT_INTERFACE,
        help=f"Network interface to sniff on (default: {DEFAULT_INTERFACE})",
    )
    args = parser.parse_args()

    logger.info(f"Starting capture on interface {args.interface}...")
    logger.info(f"Ignoring sensor's own traffic ({SENSOR_IP})")
    logger.info(f"Appending captured records to {CSV_PATH}")

    try:
        sniff(
            iface=args.interface,
            filter="udp port 53",
            prn=process_packet,
            store=False,
        )
    except PermissionError:
        logger.error(
            "Permission denied opening the interface. "
            "Raw packet capture requires root - try: sudo python3 dns_sensor.py"
        )
        sys.exit(1)
    except OSError as exc:
        # Scapy/libpcap raise OSError for unknown/invalid interfaces.
        logger.error(f"Could not open interface '{args.interface}': {exc}")
        sys.exit(1)
    except KeyboardInterrupt:
        pass  # handled below for a clean summary
    finally:
        print()
        logger.info(f"Capture stopped. Total DNS queries captured: {packet_count}")


if __name__ == "__main__":
    main()
