#!/usr/bin/env python3
"""
app.py
======
Local web GUI for the DNS Anomaly Detection pipeline (Phases 1-4 only:
capture, feature extraction, validation, and live monitoring).

This app does NOT reimplement any DNS/feature/validation logic. It only
shells out to the three existing scripts on this Sensor VM and reads
the CSV files they produce:

    dns_sensor.py            (long-running, requires root, raw sockets)
    dns_feature_extractor.py (one-shot)
    dns_feature_validator.py (one-shot)

Run this on the Sensor VM, in the same directory as those three scripts
and where dns_capture.csv / dns_features.csv / per_device_features/ live.

Because dns_sensor.py needs raw-socket access, run this Flask app itself
as root:

    sudo python3 app.py

Then open http://localhost:5000 in a browser on the Sensor VM (or
tunnel/forward the port if browsing from elsewhere).
"""

import csv
import os
import re
import signal
import subprocess
import threading
from collections import deque
from pathlib import Path

from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

# ----------------------------------------------------------------------
# Configuration - filenames match what's actually on the Sensor VM today.
# ----------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent

SENSOR_SCRIPT = BASE_DIR / "dns_sensor.py"
FEATURE_EXTRACTOR_SCRIPT = BASE_DIR / "dns_feature_extractor.py"
FEATURE_VALIDATOR_SCRIPT = BASE_DIR / "dns_feature_validator.py"

CAPTURE_CSV = BASE_DIR / "dns_capture.csv"
FEATURES_CSV = BASE_DIR / "dns_features.csv"
# NOTE: the real dns_feature_extractor.py on the Sensor only supports
# --input/--output - it does not split output per device. Per-device
# stats are instead derived here by grouping the combined
# dns_features.csv by src_ip (see /api/overview below).

DEFAULT_INTERFACE = "eth0"
RECENT_QUERIES_LIMIT = 15          # how many rows to show in the live table
OUTPUT_TAIL_LIMIT = 300            # how many stdout lines to keep in memory

# ----------------------------------------------------------------------
# Capture process state. This is a single-user prototype, so a plain
# module-level dict guarded by a lock is sufficient - no DB/task queue
# needed. It has to survive across Flask requests, which module-level
# state does as long as we run with a single worker process (the
# default for `python3 app.py` / `flask run`).
# ----------------------------------------------------------------------
capture_lock = threading.Lock()
capture_state = {
    "process": None,          # subprocess.Popen handle, or None
    "status": "Idle",         # "Idle" | "Capturing..." | "Stopped"
    "interface": None,
    "output_lines": deque(maxlen=OUTPUT_TAIL_LIMIT),
    "reader_thread": None,
}


def _reader_thread_target(proc):
    """
    Runs in a background thread for the lifetime of the capture
    subprocess. Reads its combined stdout/stderr line by line and
    appends to the shared deque so the UI can poll for live output.
    When the process exits on its own (e.g. crashes), flips the
    status back to "Stopped" instead of leaving it stuck on
    "Capturing...".
    """
    try:
        for line in iter(proc.stdout.readline, ""):
            if not line:
                break
            with capture_lock:
                capture_state["output_lines"].append(line.rstrip("\n"))
    finally:
        proc.stdout.close()
        with capture_lock:
            # Only flip to Stopped if this thread's process is still the
            # active one (avoids a race if Start was clicked again fast).
            if capture_state["process"] is proc:
                capture_state["status"] = "Stopped"


@app.route("/")
def index():
    """Render the single-page dashboard."""
    return render_template("index.html")


# ----------------------------------------------------------------------
# 1. Capture Control Panel
# ----------------------------------------------------------------------
@app.route("/api/capture/start", methods=["POST"])
def start_capture():
    """Launch dns_sensor.py as a background subprocess, if not already running."""
    if not SENSOR_SCRIPT.exists():
        return jsonify(error=f"Cannot find {SENSOR_SCRIPT.name} in {BASE_DIR}"), 404

    interface = (request.form.get("interface") or DEFAULT_INTERFACE).strip()

    with capture_lock:
        proc = capture_state["process"]
        if proc is not None and proc.poll() is None:
            return jsonify(error="A capture is already running."), 409

        try:
            new_proc = subprocess.Popen(
                ["python3", str(SENSOR_SCRIPT), "--interface", interface],
                cwd=BASE_DIR,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
                # New process group so we can signal the whole group
                # (Scapy/sniff can spawn helper activity) on stop.
                preexec_fn=os.setsid,
            )
        except OSError as exc:
            return jsonify(error=f"Failed to start capture: {exc}"), 500

        capture_state["process"] = new_proc
        capture_state["status"] = "Capturing..."
        capture_state["interface"] = interface
        capture_state["output_lines"].clear()

        thread = threading.Thread(
            target=_reader_thread_target, args=(new_proc,), daemon=True
        )
        capture_state["reader_thread"] = thread
        thread.start()

    return jsonify(status="Capturing...", interface=interface)


@app.route("/api/capture/stop", methods=["POST"])
def stop_capture():
    """
    Cleanly stop the running capture subprocess. dns_sensor.py catches
    KeyboardInterrupt (SIGINT) to print a clean summary, so we try that
    first, escalating only if it doesn't exit in time.
    """
    with capture_lock:
        proc = capture_state["process"]
        if proc is None or proc.poll() is not None:
            return jsonify(error="No capture is currently running."), 409

        pid = proc.pid
        try:
            pgid = os.getpgid(pid)
        except ProcessLookupError:
            capture_state["status"] = "Stopped"
            return jsonify(status="Stopped")

    # Signalling and waiting happens outside the lock so the reader
    # thread can keep draining stdout while we wait for exit.
    try:
        os.killpg(pgid, signal.SIGINT)
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(pgid, signal.SIGTERM)
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(pgid, signal.SIGKILL)
            proc.wait(timeout=3)
    except ProcessLookupError:
        pass  # already exited

    with capture_lock:
        capture_state["status"] = "Stopped"

    return jsonify(status="Stopped")


@app.route("/api/capture/status")
def capture_status():
    """Return current capture status plus the most recent output lines."""
    with capture_lock:
        proc = capture_state["process"]
        running = proc is not None and proc.poll() is None
        return jsonify(
            status=capture_state["status"],
            running=running,
            interface=capture_state["interface"],
            output=list(capture_state["output_lines"])[-100:],
        )


# ----------------------------------------------------------------------
# 2. Feature Extraction Panel
# ----------------------------------------------------------------------
@app.route("/api/extract", methods=["POST"])
def run_extract():
    """Run dns_feature_extractor.py once against the current capture CSV."""
    if not FEATURE_EXTRACTOR_SCRIPT.exists():
        return jsonify(error=f"Cannot find {FEATURE_EXTRACTOR_SCRIPT.name} in {BASE_DIR}"), 404
    if not CAPTURE_CSV.exists():
        return jsonify(error=f"{CAPTURE_CSV.name} does not exist yet - run a capture first."), 400

    try:
        result = subprocess.run(
            [
                "python3", str(FEATURE_EXTRACTOR_SCRIPT),
                "--input", str(CAPTURE_CSV),
                "--output", str(FEATURES_CSV),
            ],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        return jsonify(error="Feature extraction timed out."), 504
    except OSError as exc:
        return jsonify(error=f"Failed to run feature extractor: {exc}"), 500

    return jsonify(
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
        success=(result.returncode == 0),
        combined_output_exists=FEATURES_CSV.exists(),
    )


# ----------------------------------------------------------------------
# 3. Feature Validation Panel
# ----------------------------------------------------------------------
CHECK_LINE_RE = re.compile(r"^\[(PASS|FAIL)\]\s+(.*?):\s+(\d+)/(\d+)\s+rows OK\s*$")


@app.route("/api/validate", methods=["POST"])
def run_validate():
    """Run dns_feature_validator.py and parse its report into structured JSON."""
    if not FEATURE_VALIDATOR_SCRIPT.exists():
        return jsonify(error=f"Cannot find {FEATURE_VALIDATOR_SCRIPT.name} in {BASE_DIR}"), 404
    missing = [p.name for p in (CAPTURE_CSV, FEATURES_CSV) if not p.exists()]
    if missing:
        return jsonify(error=f"Missing required file(s): {', '.join(missing)}. "
                              "Run a capture and feature extraction first."), 400

    try:
        result = subprocess.run(
            [
                "python3", str(FEATURE_VALIDATOR_SCRIPT),
                "--capture", str(CAPTURE_CSV),
                "--features", str(FEATURES_CSV),
            ],
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        return jsonify(error="Validation timed out."), 504
    except OSError as exc:
        return jsonify(error=f"Failed to run validator: {exc}"), 500

    checks = []
    overall_pass = None
    for line in result.stdout.splitlines():
        match = CHECK_LINE_RE.match(line.strip())
        if match:
            status, name, ok_count, total_count = match.groups()
            checks.append({
                "name": name,
                "status": status,
                "ok_count": int(ok_count),
                "total_count": int(total_count),
            })
            continue
        if line.strip().startswith("OVERALL:"):
            overall_pass = "ALL CHECKS PASSED" in line

    return jsonify(
        returncode=result.returncode,
        raw_output=result.stdout,
        stderr=result.stderr,
        checks=checks,
        overall_pass=overall_pass,
    )


# ----------------------------------------------------------------------
# 4. Live Monitoring / Overview Panel
# ----------------------------------------------------------------------
def _read_capture_rows():
    """
    Read dns_capture.csv into a list of dicts. Returns [] if the file
    doesn't exist or is empty - callers treat that as "nothing captured
    yet" rather than an error.
    """
    if not CAPTURE_CSV.exists():
        return []
    try:
        with open(CAPTURE_CSV, newline="") as f:
            return list(csv.DictReader(f))
    except OSError:
        return []


def _is_query_row(row: dict) -> bool:
    """Match feature_extractor.py's own rule: if is_response is present, use
    it to filter to queries only; otherwise treat every row as a query."""
    if "is_response" not in row:
        return True
    return str(row.get("is_response", "")).strip().lower() != "true"


@app.route("/api/overview")
def overview():
    """Total query count, most recent N queries, and a per-device summary."""
    rows = _read_capture_rows()
    query_rows = [r for r in rows if _is_query_row(r)]

    recent = query_rows[-RECENT_QUERIES_LIMIT:]
    recent_display = [
        {
            "timestamp": r.get("timestamp", ""),
            "src_ip": r.get("src_ip", ""),
            "query_name": r.get("query_name", ""),
            "query_type": r.get("query_type", ""),
        }
        for r in reversed(recent)  # newest first
    ]

    # Per-device stats are derived by grouping the combined
    # dns_features.csv by src_ip, since the real extractor script only
    # produces one combined file (no per-device split).
    per_device = []
    if FEATURES_CSV.exists():
        groups = {}  # src_ip -> {"count": int, "length_total": float, "length_n": int, ...}
        try:
            with open(FEATURES_CSV, newline="") as fh:
                for r in csv.DictReader(fh):
                    ip = r.get("src_ip", "")
                    if not ip:
                        continue
                    g = groups.setdefault(ip, {
                        "count": 0, "length_total": 0.0, "length_n": 0,
                        "entropy_total": 0.0, "entropy_n": 0,
                    })
                    g["count"] += 1
                    if r.get("query_length"):
                        try:
                            g["length_total"] += float(r["query_length"])
                            g["length_n"] += 1
                        except ValueError:
                            pass
                    if r.get("subdomain_entropy"):
                        try:
                            g["entropy_total"] += float(r["subdomain_entropy"])
                            g["entropy_n"] += 1
                        except ValueError:
                            pass
        except OSError:
            groups = {}

        for ip, g in sorted(groups.items()):
            per_device.append({
                "ip": ip,
                "query_count": g["count"],
                "avg_query_length": round(g["length_total"] / g["length_n"], 2) if g["length_n"] else None,
                "avg_subdomain_entropy": round(g["entropy_total"] / g["entropy_n"], 3) if g["entropy_n"] else None,
            })

    return jsonify(
        total_queries=len(query_rows),
        total_rows=len(rows),
        recent_queries=recent_display,
        per_device=per_device,
        capture_csv_exists=CAPTURE_CSV.exists(),
        features_csv_exists=FEATURES_CSV.exists(),
    )


if __name__ == "__main__":
    # 0.0.0.0 so it's reachable if you're browsing from outside the VM
    # (e.g. via a port-forward); drop to 127.0.0.1 if you only need
    # local access from inside the VM itself.
    app.run(host="0.0.0.0", port=5000, debug=False)
