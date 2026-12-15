# SysTrap: System Architecture & Technical Specification

## 1. Executive Summary

**SysTrap** is an ultra-low-latency, hardware-boundary dynamic malware analysis and intent extraction engine written in native C (GCC 16.2.1) and x86-64 NASM assembly (NASM 3.02).

SysTrap intercepts binary execution directly at the CPU `syscall` boundary using Linux `ptrace`, decodes register state via the System V AMD64 ABI (`RAX`, `RDI`, `RSI`, `RDX`, `R10`, `R8`, `R9`, `RFLAGS`), extracts process memory via zero-copy primitives (`process_vm_readv`), neutralizes evasive anti-analysis techniques via kernel syscall skipping and stack path injection, captures unpacked memory payloads on W^X memory transitions (`mprotect(PROT_EXEC)`), classifies network activity as fair or malicious through a dedicated connection-legitimacy engine, correlates per-process behaviour into reverse-shell / stager verdicts, and translates raw processor telemetry into MITRE ATT&CK intelligence — exported to both a structured JSON report and a self-contained offline HTML dashboard — in sub-millisecond latency.

### Dependency & Build Posture

SysTrap is **TUI-first and dependency-free by default**:

- **SHA-256 is vendored** in `src/sha256.c` / `include/sha256.h`. The engine no longer links against OpenSSL / `libcrypto`.
- **The GTK3 GUI is optional.** The default `make` target builds a TUI-only binary with **zero external library dependencies** (only `-pthread` and `-lm`, both part of the base toolchain). `make GUI=1` opts into the GTK dashboard and requires `libgtk-3-dev`.
- When GTK is unavailable (or GUI is disabled), `src/gui_stub.c` stands in for `src/gui.c`, so the binary always builds and links regardless of whether GTK is installed.
- **BlackArch / Arch build deps are just `gcc` and `nasm`** — zero libraries by default (vendored SHA-256, GUI stub); `gtk3` / `libgtk-3-dev` is needed only for `make GUI=1`.
- **The HTML forensic dashboard is fully offline.** `src/html_report.c` writes a single self-contained `.html` with no CDN or external assets, so it renders on an air-gapped host. It links no extra libraries.

---

## 2. Architecture & Subsystems

```
+===================================================================================+
|                                    SYSTRAP ENGINE                                 |
+===================================================================================+
|                                                                                   |
|  [Target Binary]                                                                  |
|        │                                                                          |
|        ▼ (syscall instruction)                                                    |
|  [CPU Hardware Boundary] ──> [ptrace(PTRACE_O_TRACESYSGOOD)]                      |
|                                     │                                             |
|                                     ▼                                             |
|                             [tracer.c Event Loop]                                 |
|                                     │                                             |
|      ┌──────────────┬───────────────┼──────────────┬──────────────────┐           |
|      ▼              ▼               ▼              ▼                  ▼           |
|  [regs.c]      [spoof.c]       [dumper.c]    [limon_monitor.c]  [net_policy.c]    |
|  - SysV ABI   - orig_rax=-1  - mprotect     - process tree     - IP classify     |
|  - RDI..R9    - TracerPid:0    (PROT_EXEC)  - sys_connect      - port reputation  |
|  - NASM hex   - sleep accel  - AVX2 ELF     - IPv4/IPv6 decode - beacon CV        |
|               - RDTSC cloak  - SHA-256      -                  - exfil asymmetry  |
|      │              │               │              │           - DGA entropy      |
|      │              │               │              │           - FAIR vs C2       |
|      └──────────────┴───────────────┼──────────────┴──────────────────┘           |
|                                     │                                             |
|                                     ▼                                             |
|                          [threat_engine.c]                                        |
|                          - MITRE ATT&CK Mapping (T1059, T1003, T1027, T1497,      |
|                            T1071, T1041, T1568.002, ...)                           |
|                          - Semantic Threat Narratives + 0-100 threat score        |
|                                     │                                             |
|                                     ▼                                             |
|                      [ring_buffer.c: Circular Buffer]                             |
|                                     │                                             |
|      ┌──────────────────────┬───────┴──────────────┬──────────────────────┐       |
|      ▼                      ▼                      ▼                      ▼       |
|  [TUI Dashboard]    [GTK Dashboard]   [systrap_report.json]     [net summary]     |
|  - ANSI/VT100        (optional,       [systrap_report.html]     - FAIR/MAL        |
|  - truecolor          GUI=1)          - Structured forensic       verdicts        |
|  - 25 FPS render                        data + offline dashboard                  |
+===================================================================================+
```

### 2.1 NASM Assembly Modules
- `asm/fast_scan.asm`: 256-bit AVX2 SIMD memory scanning using `vpbroadcastb`, `vpcmpeqb`, and `vpmovmskb` to detect `\x7fELF` magic headers and shellcode opcodes (`0x0f 0x05`, `0xcd 0x80`).
- `asm/regs_dump.asm`: High-performance register-to-ASCII hex converter in pure x86-64 assembly, bypassing libc `sprintf`.
- `asm/trap_control.asm`: CPU RFLAGS bit 8 Trap Flag (`TF`) manipulation and `#DB` single-step hardware interrupt verification.

### 2.2 Core C Modules
- `src/loader.c`: Process launch with `PTRACE_TRACEME`, `SIGSTOP` synchronization, and `PTRACE_O_*` option configuration.
- `src/tracer.c`: Multi-process `waitpid` event loop with per-TID state tables, eliminating the 2-stop desynchronization hazard.
- `src/regs.c`: 6-argument System V ABI register interrogator.
- `src/mem.c`: Zero-copy memory reader/writer using `process_vm_readv` and `process_vm_writev`.
- `src/spoof.c`: Qiling-style anti-debugging neutralization (skipping `ptrace(TRACEME)`, cloaking `TracerPid: 0`, and accelerating sleep stalling).
- `src/dumper.c`: Drakvuf-style dynamic unpacker intercepting `sys_mprotect` on `PROT_EXEC` and extracting memory payloads with SHA-256 verification.
- `src/sha256.c`: Vendored, self-contained SHA-256 implementation (`include/sha256.h`). Removes the former OpenSSL/`libcrypto` dependency; provides the hashing used by `dumper_sha256`.
- `src/limon_monitor.c`: Process tree tracking and IPv4/IPv6 socket destination decoding (`sys_connect`).
- `src/net_policy.c`: The **connection legitimacy engine** — decides whether observed network activity is FAIR or MALICIOUS (see §3).
- `src/net_parse.c` (`include/net_parse.h`): Protocol parsers over the cleartext socket send buffer, used in `--net=full`. `net_parse_dns()` extracts a QNAME from a DNS message (robust to truncation and `0xC0` compression pointers — never reads out of bounds); `net_parse_ja4()` computes a **JA4-style** TLS ClientHello fingerprint (FoxIO's successor to JA3, GREASE values per RFC 8701 stripped before counting/hashing). See §5.
- `src/payload_scan.c` (`include/payload_scan.h`): YARA-style indicator string scanner over socket payloads **and** dumped memory. Categories: shell commands and IRC verbs (critical), HTTP verbs, URLs and sensitive paths (`/etc/passwd`, `/etc/shadow`, `id_rsa`, `.ssh/`, `/proc/self`) (suspicious), recon strings and long base64 runs (info). Returns the fired category bitmask and a max severity (0=none … 3=critical). See §5.
- `src/threat_engine.c`: Tracee/Falco semantic translation into MITRE ATT&CK techniques with asynchronous JSON telemetry export. Also hosts the **behavioural correlation** layer (`update_correlation()`, reverse-shell/stager detection — see §4), the 0–100 **threat scoring** model (`update_risk_score()` — see §4.2), and the **syscall-frequency histogram** exposed via `threat_engine_syscall_hist()`.
- `src/html_report.c` (`include/html_report.h`): Renders the self-contained, offline HTML forensic dashboard from the JSON telemetry plus run context (`g_cfg` + limon + net_policy). `html_report_write(json_path, html_path)` emits one `.html` with inlined data, styles, and inline-SVG charts. See §6.
- `src/ring_buffer.c`: Lock-managed circular telemetry buffer feeding the render threads.
- `src/gui.c` / `src/gui_stub.c`: Optional GTK3 dashboard and its no-GTK stub replacement (selected by the `GUI` build toggle).
- `src/main.c`: CLI options (including `--html`/`--no-html`, `--quiet`/`-q`, `--threat-exit`), ANSI/VT100 TUI dashboard with a restrained truecolor palette, signal handling, benchmark analytics, and the parseable `SYSTRAP verdict=… score=…` quiet-mode summary line.

---

## 3. The net_policy Connection-Legitimacy Engine

`src/net_policy.c` (`include/net_policy.h`) exists to answer one question about every outbound connection a tracee makes: **is this FAIR (a normal app talking to a CDN, a DNS resolver, an update server) or MALICIOUS (C2 beaconing, data exfiltration, a hardcoded raw-IP backdoor)?**

A naive sandbox flags every `connect()` as "C2" and drowns the analyst in false positives. net_policy adds context so that benign traffic scores low and only genuinely suspicious behaviour escalates the overall threat score. Every input it uses is reconstructable purely from ptrace-level syscall interception: `connect()` sockaddr (destination IP / port / family), socket `send`/`recv` byte volumes, connection timestamps, and DNS resolution context.

### 3.1 Assessment Pipeline

`net_policy_assess_connect()` reads the destination `sockaddr` out of the tracee with `mem_read()` and runs it through the following stages:

1. **Destination IP classification** — `classify_v4()` buckets the address into `LOOPBACK` (127/8, ::1), `PRIVATE` (RFC1918, fc00::/7), `LINKLOCAL` (169.254/16, fe80::/10), `CGNAT` (100.64/10), `MULTICAST` (224/4, ff00::/8), or `PUBLIC`. Martians/bogons (0/8, TEST-NET 192.0.2/24, benchmark 198.18/15, reserved 240/4) are flagged as bogon public destinations.
2. **Port reputation** — well-known good ports (80, 443, 53, 22, 123, 853, 993, 995, 587, 465) raise legitimacy; known-bad C2 ports (4444, 1337, 31337, 6667, 6697, 12345, 54321, 9001, 8888) raise suspicion.
3. **Raw-IP-without-DNS detection** — a public destination reached without any prior DNS resolution is a classic hardcoded-C2 tell and adds suspicion (`raw_ip_literal`). A destination reached after the process resolved a name reads as DNS-resolved and raises legitimacy.
4. **Offline reputation blocklist** — `net_policy_load_reputation()` loads a newline-separated CIDR/exact-IP blocklist (Feodo/FireHOL style: `1.2.3.0/24 tag words`). A match adds heavy suspicion and maps to a known-bad-infrastructure technique. The feed is loaded at startup from the `SYSTRAP_REPUTATION` environment variable, falling back to `reputation.txt`.
5. **Beaconing detection** — `compute_beaconing()` computes the **coefficient of variation (CV = stddev / mean)** of inter-arrival times across repeated connects to the same endpoint. A low CV (< 0.35 likely, < 0.15 metronomic) over at least 4 samples indicates periodic C2 beaconing.
6. **Exfiltration detection** — directional byte asymmetry from `net_policy_on_send()` / `net_policy_on_recv()`: once a flow exceeds 64 KiB, an `out/in` ratio ≥ 8 is flagged as exfiltration.
7. **DGA detection** — `net_policy_domain_entropy()` computes the Shannon entropy over a domain's label characters; domains ≥ 8 chars with entropy ≥ 3.4 bits/char are counted as DGA-like (available in FULL mode via `net_policy_note_domain()`).

### 3.2 Scoring and Verdicts

Each assessment emits two scores and a verdict:

- **`legitimacy` (0–100)** — higher = more clearly fair.
- **`suspicion` (0–100)** — higher = more clearly bad.

The verdict is derived from `suspicion`/`legitimacy`:

| Verdict | Condition | Severity |
|---------|-----------|----------|
| `MALICIOUS` | suspicion ≥ 60 | `CRITICAL` |
| `SUSPICIOUS` | suspicion ≥ 30 | `SUSPICIOUS` |
| `BENIGN` | legitimacy ≥ 70 and suspicion < 15 | `INFO` |
| `INFO` | otherwise | `NOTICE` |

Verdicts map to MITRE ATT&CK techniques where warranted — `T1071` / `T1071.001` (Application Layer Protocol / C2 Web Protocols), `T1041` (Exfiltration Over C2 Channel), and `T1568.002` (Dynamic Resolution: DGA).

### 3.3 Fair Traffic Contributes Zero Threat

The central design point: **FAIR traffic adds 0 to the overall threat score.** A loopback connection scores `legitimacy = 100` outright; a DNS-resolved connection to a well-known public port lands in the `BENIGN`/`INFO` band. Only genuine C2, beaconing, exfiltration, reputation hits, or raw-IP backdoors push a connection into `SUSPICIOUS`/`MALICIOUS`, at which point it escalates the threat engine. This is what lets SysTrap monitor real, network-chatty software without burying an analyst in false positives.

### 3.4 Mode Control

The engine runs in one of three modes, selected by the `--net=<mode>` CLI flag (default `monitor`):

- `none` — ignore network activity entirely.
- `monitor` — observe + classify (default).
- `full` — observe + classify + deep payload heuristics: cleartext `sendto` buffers are parsed for DNS queries (feeding DGA/domain scoring via `net_policy_note_domain()`), a TLS **JA4**-style client fingerprint, and YARA-style C2 indicator strings. See §5. *(Note: the `net_policy.h` header comment still describes this mode's fingerprint as "TLS SNI/JA3"; the implemented fingerprint is JA4-style — see `src/net_parse.c`.)*

Aggregate counts (`net_summary_t`: total connections, benign/info/suspicious/malicious tallies, bytes in/out, beaconing endpoints, distinct public destinations) are exposed to the TUI and final report via `net_policy_get_summary()` and `net_policy_get_recent()`.

---

## 4. Behavioural Correlation & Threat Scoring

### 4.1 Reverse-Shell & Stager Correlation

Beyond per-syscall classification, `src/threat_engine.c` maintains a per-process correlation record (`update_correlation()`) that tracks three behavioural flags: whether the process has done **network** activity (`connect`/`socket`), whether it **wrote a file** (`open`/`openat` with `O_WRONLY`/`O_RDWR`/`O_CREAT`), and whether it **redirected stdio** (`dup2`/`dup3` of an fd onto 0/1/2). It runs before the main categorization switch; when it sets a verdict, the switch (gated on an empty `mitre_id`) defers to it. Two kill-chain patterns are detected:

- **Reverse shell** — a socket fd is `dup2`/`dup3`'d onto STDIN/STDOUT/STDERR **after** network activity. Emitted as `CRITICAL`, **T1059**, *"Reverse Shell: Socket-to-StdIO Redirection"*.
- **Stager (download → drop → execute)** — a process that has **networked**, **written a file**, and then calls `execve`/`execveat`. Emitted as `CRITICAL`, **T1059**, *"Stager Kill-Chain: Download-Drop-Execute"*.

### 4.2 The 0–100 Threat Score

`update_risk_score()` accumulates per-category sightings and derives a capped 0–100 score and a level band (CLEAN / LOW < 25 / SUSPICIOUS < 50 / MALICIOUS < 75 / CRITICAL). Representative per-category weights:

| Category | Weight |
|----------|--------|
| Recon (T1082/T1057/T1106) | +5 |
| Anti-debug (T1497.001) | +25 |
| Anti-VM (T1497.002 / T1610) | +25 |
| Timing / RDTSC (T1497.003) | +10 |
| Credential access (T1003.008) | +30 |
| W^X unpack dump (T1027.002) | +30 |
| Fileless exec (T1620) | +35 |
| Process injection (T1055 / T1055.008) | +35 |
| C2 (T1071.001) | +20 |
| Exfiltration (T1041 / T1048) | +30 |
| DGA (T1568.002) | +20 |
| Reverse shell / stager (T1059) | +35 |
| Anti-forensics (T1070.004 / T1070.006) | +20 |

Two combo bonuses add **+15** each: evasion **and** exec, and exec **and** impact.

**False-positive tuning.** A lone `RDTSC` is deliberately *not* treated as evasion — glibc and JIT runtimes read the TSC constantly — so it carries only a light standalone weight (+10) and is **excluded from the evasion-combo trigger** (which requires anti-debug or anti-VM behaviour). This keeps benign binaries (e.g. `/bin/true`) CLEAN/LOW. Known tradeoff: JIT runtimes (Node/V8, Go) legitimately perform W^X transitions and therefore read as **SUSPICIOUS** (dynamic code generation) — inherent to all unpacker-based sandboxes.

### 4.3 Supported Targets

Instrumentation is at the kernel `syscall` boundary via `ptrace`, so SysTrap traces **any ELF executable or interpreter** irrespective of source language. Verified across C, C++, Go, Rust, Python, Bash, Perl, Ruby, Node, PHP, and awk targets.

---

## 5. Deep Payload Analysis (`--net=full`)

In FULL mode, `threat_engine_process()` reads the cleartext `sendto(fd, buf=rsi, len=rdx, ...)` buffer out of the tracee (readable before the kernel/TLS encrypts it; capped at 1 KiB) and runs three analyzers from `src/net_parse.c` and `src/payload_scan.c`:

- **DNS (`net_parse_dns`)** — extracts the QNAME from outbound DNS queries and feeds it to `net_policy_note_domain()`, giving later connects DNS context and driving DGA scoring. Robust to truncated buffers and `0xC0` compression pointers.
- **JA4 fingerprint (`net_parse_ja4`)** — a JA4-style TLS ClientHello fingerprint (`<proto><ver><sni><nciph><next><alpn>_<sha256(ciphers)[:12]>_<sha256(exts+sigalgs)[:12]>`), counting/hashing only **non-GREASE** values (RFC 8701). Recorded at `NOTICE` under T1071 when no stronger verdict applies.
- **Indicator strings (`payload_scan`)** — YARA-style substring scan for shell commands / IRC verbs (critical), HTTP verbs / URLs / sensitive paths (suspicious), recon strings / long base64 runs (info). A `max_severity ≥ 2` hit raises **T1071.001** *"C2 Cleartext Indicators in Payload"*.

The same `payload_scan` is also applied to **dumped memory payloads** by `src/dumper.c`; its hits are written as `indicator_strings` in each dump's `.meta.json`.

---

## 6. Offline HTML Forensic Dashboard

`src/html_report.c` (`html_report_write()`) renders a single **self-contained, offline** HTML dashboard from the JSON telemetry array plus run context (`g_cfg`, limon process tree, net_policy summary). It is auto-generated alongside the JSON on every run unless `--no-html` is passed; the output path is `--html <path>`, defaulting to the report path with a `.html` extension.

- **Offline / air-gapped** — no CDNs, web fonts, or external assets; data, CSS, and JS are inlined, so it opens on an isolated host (e.g. BlackArch).
- **Validated data-viz palette** — dark surface `#1a1a19` with a `data-theme` dark/light toggle; one blue accent (`#2a78d6`) for structure, status colors reserved for severity (not rainbow).
- **Inline-SVG charts** (no chart library): threat-score gauge (single-hue), severity breakdown bars, MITRE technique bars, network-legitimacy table, threat-score timeline with crosshair tooltip, process tree, and a severity-filterable event log. Includes an **Export PDF** (`window.print()`) button.

---

## 7. Automation & CI Integration

Two flags make SysTrap scriptable:

- `--quiet` / `-q` suppresses the banner and boilerplate and prints a single parseable line: `SYSTRAP verdict=<level> score=<n>/100 syscalls=<n> threats=<n> dumps=<n> target=<name>`.
- `--threat-exit` maps the final score to the process exit code: **0** (clean), **1** (suspicious, score ≥ 25), **2** (malicious, score ≥ 50).

---

## 8. Build Matrix

| Command | Result |
|---------|--------|
| `make` | TUI-only binary, zero external library deps (vendored SHA-256, GUI stub). |
| `make GUI=1` | Adds the GTK3 dashboard (requires `libgtk-3-dev`; falls back to the stub if GTK is absent). |
| `make tests` | Builds the verification test binaries into `tests/bin/`. |
| `make test-all` | Builds everything and runs the full end-to-end test suite. |
| `make bench` | Runs the syscall-overhead microbenchmark (baseline vs. monitored). |
| `make clean` | Removes build artifacts, reports, and temp state. |
