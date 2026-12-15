# SysTrap Studio

Studio is a local interface for the native Linux x86-64 analysis engine. Python owns execution and saved runs; the native engine owns detection and telemetry; the browser presents that evidence.

## Start

Use Python 3.11 or newer. Build the engine from the project root with `make -j4` (the default build includes GTK). Install Bubblewrap and enable the user namespaces it requires.

```sh
python3 -m venv .venv
.venv/bin/pip install -r studio/requirements.txt
.venv/bin/python studio/server.py
```

Open http://127.0.0.1:8765. HTTP and WebSocket listeners bind to loopback only. Studio uses a session cookie and same-origin checks. It is a local workstation service, not a multi-user or remotely exposed server.

## Execution and evidence

Only one analysis runs at a time. Start validates the executable and settings; Stop terminates execution and preserves partial evidence. Runs default to a 120-second limit. A completion record must confirm that the target actually started. Failed launches, timeouts, and stopped runs are not clean verdicts.

Each run is stored under `reports/runs/<run-id>/`:

- `manifest.json`: configuration, lifecycle state, cumulative metrics and terminal summary.
- `events.jsonl`: versioned telemetry with monotonically increasing sequence numbers.
- `stderr.log`: up to 1 MiB of engine diagnostics and target output.
- `telemetry.json`, `report.html`, `dumps/`: native reports and extracted artifacts.

The live reconnect snapshot contains the latest 256 events and cumulative counters. Earlier events remain in the journal; the browser does not reconstruct the entire historical graph from that snapshot. Slow clients reconnect instead of blocking capture. The event journal is capped at 128 MiB per run; reaching the limit stops analysis and marks it partial. Reports persist until manually removed; automatic retention is not implemented.

Sandbox initialization is excluded from target scoring. A result means behavior observed during the captured execution; it does not prove a file is safe. Ring-buffer loss is included as `dropped_events` in the final native summary. Native detection coverage and throughput still need a broader benchmark corpus.

## Verification

From the project root, with the dependency installed:

```sh
python3 -m unittest discover -s tests -p test_studio.py
SYSTRAP_TEST_ENGINE="$PWD/bin/systrap" python3 -m unittest discover -s tests -p test_native_workflow.py
node --check studio/static/studio.js
```

These tests require local sockets and, for native checks, ptrace and Bubblewrap. They use benign fixtures. They do not establish containment against hostile samples or validate every detection rule.

## Design preview

`/design-preview.html` is an interactive visual proposal with Ready, Running, and Results states. It does not execute programs, and all displayed run data is illustrative. The working interface remains at `/`. The preview is the review checkpoint before the broader interface replacement.
