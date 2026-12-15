# SysTrap

**Linux x86-64 syscall tracer, memory-dump analyzer, and behavioral malware sandbox.**

SysTrap runs untrusted Linux binaries under `ptrace` and `seccomp_notify` (optionally inside a Bubblewrap sandbox), intercepts sensitive system calls, dumps unpacked executable memory pages, and maps observed activity to MITRE ATT&CK techniques. The engine is written in C, NASM x86-64 Assembly, Rust, and C++20, paired with a browser-based Studio interface.

![SysTrap Studio](docs/assets/swiss_traced.png)

> **Scope:** SysTrap is defensive analysis tooling for research, triage, and systems study. A clean run only reflects the behavior observed during that execution and does not prove a binary is benign. Run untrusted samples inside a VM or with `--isolate`.

---

## Components

| Layer | Directory | Role |
| :--- | :--- | :--- |
| **Core Engine (C11)** | [`src/`](src/) | `ptrace` + `seccomp` event loop (`tracer.c`), anti-debug spoofing (`spoof.c`), W^X memory dumping (`dumper.c`), network policy (`netpol.c`, `netparse.c`), rule scoring (`detector.c`), and offline HTML reporting (`report.c`). |
| **SIMD & Hardware (NASM x86-64)** | [`asm/`](asm/) | 256-bit AVX2 memory scanners (`simd-scan.asm`), Intel SHA-NI block transform (`sha256-ni.asm`), fast register/digest hex formatting (`hex-fmt.asm`), and `RFLAGS` / `CPUID` probes (`cpu-trap.asm`). |
| **Safe ELF Auditor (Rust `no_std`)** | [`rust-core/`](rust-core/src/lib.rs) | Bounds-checked ELF64 header, `PT_LOAD` W+X segment, `SHT_SYMTAB`, and `UPX!` marker inspection (`systrap_rust_audit_elf`). |
| **Behavioral Graph (C++20)** | [`src/graph.cpp`](src/graph.cpp) | Builds a process-to-threat Directed Acyclic Graph (DAG) and exports `.dot` and `.graph.json`. |
| **Studio UI (Python + WebSocket)** | [`studio/`](studio/) | Local web workstation for inspecting binaries, launching isolated runs, and streaming syscalls, registers, hex dumps, network events, and the process DAG live. See [Studio setup](studio/README.md). |

---

## Key Capabilities

- **Static pre-flight audit (`--inspect-json`):** Checks ELF64 structure in Rust, computes Shannon entropy via an AVX2 byte histogram, hashes the file with SHA-NI (falling back to C if unsupported), and scans for raw `syscall`/`int 0x80` opcodes and `NOP` sleds.
- **Syscall-boundary tracing:** Combines `ptrace(PTRACE_O_TRACESYSGOOD)` with `seccomp_notify` filtering to trace child processes and threads across C, C++, Rust, Go, Python, Node.js, Ruby, and Perl targets.
- **Anti-analysis spoofing:** Cloaks `ptrace(PTRACE_TRACEME)` failures, redirects `/proc/self/status` reads to report `TracerPid: 0`, normalizes `RDTSC` timing deltas, and compresses sleep stalls.
- **Runtime W^X memory dumping:** Intercepts `mprotect(PROT_EXEC)` and `memfd_create` staging, copies the memory region to `dumps/`, hashes it, and runs the AVX2 and Rust scanners on the extracted bytes.
- **Connection legitimacy scoring (`src/netpol.c`):** Distinguishes benign traffic (loopback, resolved DNS on standard ports) from raw-IP connections on suspicious ports, periodic beaconing, high-entropy DGA domains, and asymmetric exfiltration.
- **Offline HTML & JSON reports:** Every run writes structured JSON telemetry plus a self-contained HTML report with inline SVG charts and zero external CDN dependencies.

---

## Architecture

```
[Target Binary]
      │  (syscall / seccomp_notify)
      ▼
[Linux Kernel Boundary] ──> [ptrace] ──> [tracer.c event loop]
                                              │
   ┌──────────┬──────────┬──────────┬─────────┴────────┬──────────────┐
   ▼          ▼          ▼          ▼                  ▼              ▼
[regs.c]  [spoof.c]  [dumper.c]  [procmon.c]     [netpol.c]     [perf.c]
 hex-fmt   anti-dbg   W^X dump    process tree    FAIR vs C2     PMU/HPC
  (NASM)    cloak     + AVX2/SHA                   scoring       counters
   └──────────┴──────────┴──────────┴──────────────────┴──────────────┘
                                     │
                                     ▼
                         [detector.c + graph.cpp]
                 MITRE ATT&CK rules + 0-100 score + Process DAG
                                     │
                                     ▼
                       [ringbuf.c circular buffer]
                                     │
         ┌──────────────┬────────────┴────────────┬────────────────┐
         ▼              ▼                         ▼                ▼
   [Studio Web UI]  [TUI / GTK]        [telemetry.json]     [report.html]
```

See [docs/architecture.md](docs/architecture.md) for the full design document.

---

## Build

Requirements on Linux x86-64: `gcc`, `g++`, `nasm`, `rustc`, and (for Studio) `python3` + `bwrap` (Bubblewrap). GTK3 (`libgtk-3-dev` / `gtk3`) is optional and detected automatically.

```sh
make              # Build bin/systrap (NASM + C11 + C++20 + Rust)
make GUI=0        # Build without GTK3
make tests        # Build all test targets in tests/bin/
make clean        # Remove build artifacts and generated reports
```

---

## Quick Start

### 1. CLI Analysis

```sh
# Pre-flight static inspection (no execution)
./bin/systrap --inspect-json tests/bin/net-c

# Isolated dynamic trace with JSON + HTML output
./bin/systrap --isolate --no-tui --net=full --report report.json -- ./tests/bin/sim-c-asm

# Quiet CI mode (exit code: 0 = clean, 1 = suspicious, 2 = malicious)
./bin/systrap -q --threat-exit --no-tui -- ./tests/bin/sim-c-asm
echo "exit=$?"
```

Optional offline IP reputation feed (`IP` or `CIDR` per line):

```sh
SYSTRAP_REPUTATION=/path/to/reputation.txt ./bin/systrap --net=full -- ./suspect_sample
```

### 2. Web Studio

```sh
pip install -r studio/requirements.txt
python3 studio/server.py
```

Open `http://127.0.0.1:8765` in your browser to inspect binaries, toggle `--isolate` or `--no-spoof`, and watch live telemetry.

---

## Verification Tests

```sh
make tests
./tests/bin/hw-asm
SYSTRAP_TEST_ENGINE="$(pwd)/bin/systrap" python3 -m pytest tests/studio-test.py tests/engine-test.py -v
```

---

## License

MIT — Saad Mehmood
