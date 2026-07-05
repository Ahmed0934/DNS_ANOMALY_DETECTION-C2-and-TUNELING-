# DNS Anomaly Detection — Pipeline Dashboard

A local Flask GUI that wraps and orchestrates your three existing Sensor
scripts. It does not reimplement any capture/feature/validation logic —
it only runs them as subprocesses and displays their output.

## Files

```
app.py                  Flask routes + subprocess orchestration
templates/index.html    Single dashboard page
static/style.css        Styling
static/app.js           Polling + button wiring (plain JS, no build step)
```

## Setup on the Sensor VM

1. Copy this whole `dns_gui/` folder onto the Sensor VM, **into the same
   directory** where `dns_sensor.py`, `dns_feature_extractor.py`,
   `dns_feature_validator.py`, and (once created) `dns_capture.csv` live.
   `app.py` looks for those scripts and CSVs next to itself.

2. Install Flask into your existing `dnsids-env` virtual environment
   (Scapy/pandas/scikit-learn are already there):

   ```bash
   source ~/dnsids-env/bin/activate
   pip install flask
   ```

3. Run the app **with root**, since `dns_sensor.py` needs raw-socket
   access and this app launches it directly (no extra `sudo` is
   prepended in the subprocess call — the whole Flask process needs the
   privilege):

   ```bash
   sudo -E env PATH=$PATH python3 app.py
   ```

   (`-E env PATH=$PATH` preserves your virtualenv's `PATH` under sudo so
   it still finds the venv's `python3`/Flask/Scapy. Alternatively,
   activate the venv as root directly.)

4. Open `http://localhost:5000` in a browser on the Sensor VM itself
   (or forward port 5000 if you want to view it from elsewhere).

## What each panel does

- **Capture Control** — Start/stop `dns_sensor.py` in the background,
  with a live tail of its console output. Stop sends `SIGINT` first (so
  the script's own summary line prints cleanly), escalating to
  `SIGTERM`/`SIGKILL` only if it doesn't exit in time.
- **Feature Extraction** — Runs `dns_feature_extractor.py` once against
  the current `dns_capture.csv`, then lists `dns_features.csv` and every
  per-device file produced under `per_device_features/`.
- **Feature Validation** — Runs `dns_feature_validator.py` and parses its
  `[PASS]`/`[FAIL]` report lines into a checklist with a pass/fail
  banner.
- **Live Monitoring / Overview** — Total query count, the last 15
  captured queries (tail of `dns_capture.csv`), and a per-device summary
  table (query count, avg `query_length`, avg `subdomain_entropy`) once
  `per_device_features/` exists. Polls every 2 seconds.

## Notes

- This is a single-user prototype: capture process state lives in a
  module-level variable, so run it with a single worker
  (`python3 app.py`, not a multi-process WSGI server).
- If `Extract`/`Validate` are clicked before the relevant CSVs exist,
  or `Start Capture` is clicked while one is already running, the UI
  shows a clear inline error instead of crashing.
