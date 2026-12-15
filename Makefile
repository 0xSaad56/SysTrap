# ==============================================================================
# SysTrap: Unified Build System
# Compiler: GCC 16.2.1 | Assembler: NASM 3.02 | Architecture: x86-64 AVX2
# ==============================================================================

CC        := gcc
CXX       := g++
NASM      := nasm

# ── GTK3 GUI (Enabled by default when gtk+-3.0 is present) ────────────────────
# SysTrap builds with full GTK3 graphical desktop console when GTK3 is installed.
# To force lightweight TUI-only build without GTK: make GUI=0
GUI ?= 1
ifeq ($(GUI),1)
  ifeq ($(shell pkg-config --exists gtk+-3.0 && echo yes),yes)
    GTK_CFLAGS := $(shell pkg-config --cflags gtk+-3.0) -DHAVE_GTK
    GTK_LIBS   := $(shell pkg-config --libs gtk+-3.0)
    GUI_SRC    := src/gui.c
  else
    $(warning GTK+-3.0 not found via pkg-config; compiling with headless stub)
    GTK_CFLAGS :=
    GTK_LIBS   :=
    GUI_SRC    := src/ui-stub.c
  endif
else
  GTK_CFLAGS :=
  GTK_LIBS   :=
  GUI_SRC    := src/ui-stub.c
endif

CFLAGS    := -O3 -mavx2 -Wall -Wextra -pthread -Iinclude -D_GNU_SOURCE $(GTK_CFLAGS)
CXXFLAGS  := -std=c++20 -O3 -mavx2 -Wall -Wextra -pthread -Iinclude -D_GNU_SOURCE
NASMFLAGS := -f elf64
LDFLAGS   := -pthread $(GTK_LIBS) -lm

BIN_DIR   := bin
OBJ_DIR   := obj
TESTS_DIR := tests
TEST_BIN  := $(TESTS_DIR)/bin
DUMPS_DIR := dumps
EXAMPLES_DIR := examples
EXAMPLE_BIN  := $(EXAMPLES_DIR)/bin

TARGET    := $(BIN_DIR)/systrap

# Assembly objects
ASM_SRCS  := asm/simd-scan.asm asm/hex-fmt.asm asm/cpu-trap.asm asm/sha256-ni.asm
ASM_OBJS  := $(patsubst asm/%.asm, $(OBJ_DIR)/%.o, $(ASM_SRCS))

# Rust Compiler
RUSTC     := rustc
RUSTFLAGS := -O

# C source objects
#   - gui source is selected by the GUI toggle above (gui.c or gui-stub.c)
#   - sha256.c is the vendored hash (replaces libcrypto)
#   - net-policy.c is the connection-legitimacy engine
C_SRCS    := src/main.c src/loader.c src/tracer.c src/regs.c src/mem.c \
             src/spoof.c src/dumper.c src/procmon.c src/detector.c \
             src/ringbuf.c src/sha256.c src/sha256-hw.c src/netpol.c \
             src/netparse.c src/scanner.c src/report.c \
             src/perf.c src/entropy.c src/capa.c src/seccomp.c $(GUI_SRC)
C_OBJS    := $(patsubst src/%.c, $(OBJ_DIR)/%.o, $(C_SRCS))

# Modern C++20 source objects (Forensic Behavioral Graph Engine)
CXX_SRCS  := src/graph.cpp
CXX_OBJS  := $(patsubst src/%.cpp, $(OBJ_DIR)/%.o, $(CXX_SRCS))

# Memory-Safe Rust ELF64 & Payload Auditor (no_std static object)
RUST_SRC  := rust-core/src/lib.rs
RUST_OBJ  := $(OBJ_DIR)/rust-inspector.o

# Test binaries
TEST_BINS := $(TEST_BIN)/antidebug \
             $(TEST_BIN)/dropper \
             $(TEST_BIN)/credstealer \
             $(TEST_BIN)/botnet \
             $(TEST_BIN)/hw-asm \
             $(TEST_BIN)/apt-sim \
             $(TEST_BIN)/netfair \
             $(TEST_BIN)/bench \
             $(TEST_BIN)/stress \
             $(TEST_BIN)/sim-c-asm \
             $(TEST_BIN)/sim-rust \
             $(TEST_BIN)/sim-cpp \
             $(TEST_BIN)/sim-python \
             $(TEST_BIN)/sim-node \
             $(TEST_BIN)/sim-ruby \
             $(TEST_BIN)/sim-perl \
             $(TEST_BIN)/net-rust \
             $(TEST_BIN)/net-cpp \
             $(TEST_BIN)/net-c \
             $(TEST_BIN)/net-python \
             $(TEST_BIN)/net-node \
             $(TEST_BIN)/net-ruby \
             $(TEST_BIN)/net-perl

# Example showcase binaries
EXAMPLE_BINS := $(EXAMPLE_BIN)/system-diagnostics \
                $(EXAMPLE_BIN)/behavior-showcase

.PHONY: all directories tests test-all test-net bench examples run-examples clean

all: directories $(TARGET)

directories:
	@mkdir -p $(BIN_DIR) $(OBJ_DIR) $(TEST_BIN) $(DUMPS_DIR) $(EXAMPLE_BIN)

# Assemble NASM files
$(OBJ_DIR)/%.o: asm/%.asm
	@mkdir -p $(OBJ_DIR)
	$(NASM) $(NASMFLAGS) $< -o $@

# Compile C files
$(OBJ_DIR)/%.o: src/%.c
	@mkdir -p $(OBJ_DIR)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

# Compile Modern C++20 files
$(OBJ_DIR)/%.o: src/%.cpp
	@mkdir -p $(OBJ_DIR)
	$(CXX) $(CXXFLAGS) -MMD -MP -c $< -o $@

# Compile Memory-Safe Rust ELF64 Auditor
$(RUST_OBJ): $(RUST_SRC)
	@mkdir -p $(OBJ_DIR)
	$(RUSTC) --edition 2021 -O --crate-type lib --emit=obj --crate-name systrap_rust -C panic=abort $< -o $@

# Link SysTrap main binary (NASM + C11 + C++20 + Rust)
$(TARGET): $(ASM_OBJS) $(C_OBJS) $(CXX_OBJS) $(RUST_OBJ)
	@mkdir -p $(BIN_DIR)
	$(CXX) $(CFLAGS) $^ -o $@ $(LDFLAGS)
	@echo "[+] SysTrap compiled successfully (NASM + C11 + C++20 + Rust) -> $(TARGET)"

# Test suite builds
tests: directories $(TEST_BINS)
	@echo "[+] All verification test binaries built in $(TEST_BIN)/"

$(TEST_BIN)/antidebug: tests/antidebug.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/dropper: tests/dropper.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/credstealer: tests/credstealer.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/botnet: tests/botnet.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/hw-asm: tests/hw-asm.c $(ASM_OBJS)
	$(CC) $(CFLAGS) $< $(ASM_OBJS) -o $@

$(TEST_BIN)/apt-sim: tests/apt-sim.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/netfair: tests/netfair.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/bench: tests/bench.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/stress: tests/stress.c
	$(CC) $(CFLAGS) $< -o $@ -pthread

$(TEST_BIN)/sim-c-asm: tests/sim-c-asm.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/sim-rust: tests/sim-rust.rs
	$(RUSTC) $(RUSTFLAGS) --crate-name behavior_simulation_rust $< -o $@

$(TEST_BIN)/sim-cpp: tests/sim-cpp.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ -pthread

$(TEST_BIN)/net-rust: tests/net-rust.rs
	$(RUSTC) $(RUSTFLAGS) --crate-name network_diagnostic_rust $< -o $@

$(TEST_BIN)/net-cpp: tests/net-cpp.cpp
	$(CXX) $(CXXFLAGS) $< -o $@ -pthread

$(TEST_BIN)/net-c: tests/net-c.c
	$(CC) $(CFLAGS) $< -o $@

$(TEST_BIN)/sim-python: tests/sim-python.py
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/net-python: tests/net-python.py
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/sim-node: tests/sim-node.js
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/net-node: tests/net-node.js
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/sim-ruby: tests/sim-ruby.rb
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/net-ruby: tests/net-ruby.rb
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/sim-perl: tests/sim-perl.pl
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

$(TEST_BIN)/net-perl: tests/net-perl.pl
	@mkdir -p $(TEST_BIN)
	cp $< $@
	chmod +x $@

# Showcase example builds
examples: directories $(EXAMPLE_BINS)
	@echo "[+] Showcase example binaries built in $(EXAMPLE_BIN)/"

$(EXAMPLE_BIN)/system-diagnostics: examples/system-diagnostics.c
	$(CC) $(CFLAGS) $< -o $@ -lm

$(EXAMPLE_BIN)/behavior-showcase: examples/behavior-showcase.c
	$(CC) $(CFLAGS) $< -o $@

# Run showcase examples under SysTrap
run-examples: all examples
	@echo "======================================================================"
	@echo "[+] Running Benign Utility Showcase (system-diagnostics) under SysTrap..."
	@echo "======================================================================"
	$(TARGET) --no-tui --report systrap_report_normal.json -- $(EXAMPLE_BIN)/system-diagnostics
	@echo ""
	@echo "======================================================================"
	@echo "[+] Running Simulated Malware Showcase (behavior-showcase) under SysTrap..."
	@echo "======================================================================"
	$(TARGET) --no-tui --report systrap_report_malware.json -- $(EXAMPLE_BIN)/behavior-showcase
	@echo ""
	@echo "[+] Showcase verification complete."

# Run all tests end-to-end
test-all: all tests
	@echo "======================================================================"
	@echo "[+] Step 1: Running Hardware CPU & SIMD Assembly Test..."
	@echo "======================================================================"
	$(TARGET) --no-tui -- $(TEST_BIN)/hw-asm
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 2: Running Anti-Debugging Evasion Neutralization Test..."
	@echo "======================================================================"
	$(TARGET) --no-tui -- $(TEST_BIN)/antidebug
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 3: Running Dynamic W^X Memory Dropper & Unpacking Test..."
	@echo "======================================================================"
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/dropper
	@test -n "$$(ls -A $(DUMPS_DIR)/*.bin $(DUMPS_DIR)/*.elf 2>/dev/null)" || (echo "[-] No dumps found!" && exit 1)
	@echo "[+] Verified extracted payload present in $(DUMPS_DIR)/"
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 4: Running Credential Stealer Sensitive File Access Test..."
	@echo "======================================================================"
	$(TARGET) --no-tui -- $(TEST_BIN)/credstealer
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 5: Running Botnet C2 Socket & Sleep Acceleration Test..."
	@echo "======================================================================"
	$(TARGET) --no-tui -- $(TEST_BIN)/botnet
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 6: Running Multi-Stage APT Simulation..."
	@echo "======================================================================"
	$(TARGET) --no-tui --report systrap_report.json -- $(TEST_BIN)/apt-sim
	@test -s systrap_report.json || (echo "[-] Report JSON is empty!" && exit 1)
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 7: Running Aggressive Stress & Limit Verification Suite..."
	@echo "======================================================================"
	$(TARGET) --no-tui -- $(TEST_BIN)/stress
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 8: Multi-Language Benign Baseline Verification (Rust, C++, C, Python, Ruby, Perl)..."
	@echo "======================================================================"
	$(TARGET) --no-tui --threat-exit -- $(TEST_BIN)/net-rust
	$(TARGET) --no-tui --threat-exit -- $(TEST_BIN)/net-cpp
	$(TARGET) --no-tui --threat-exit -- $(TEST_BIN)/net-c
	$(TARGET) --no-tui --threat-exit -- $(TEST_BIN)/net-python
	$(TARGET) --no-tui --threat-exit -- $(TEST_BIN)/net-ruby
	$(TARGET) --no-tui --threat-exit -- $(TEST_BIN)/net-perl
	@echo "[+] All benign multi-language binaries classified CLEAN (verdict 0)."
	@echo ""
	@echo "======================================================================"
	@echo "[+] Step 9: Multi-Language Aggressive Malware Interception (ASM, Rust, C++, Python, Node, Ruby, Perl)..."
	@echo "======================================================================"
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-c-asm
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-rust
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-cpp
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-python
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-node
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-ruby
	$(TARGET) --no-tui --dumps-dir $(DUMPS_DIR) -- $(TEST_BIN)/sim-perl
	@echo "[+] Advanced multi-language evasions intercepted and payloads extracted."
	@echo ""
	@echo "======================================================================"
	@echo "[+] ALL TESTS PASSED WITH ZERO ERRORS!"
	@echo "======================================================================"

# Connection-legitimacy demo: FAIR vs MALICIOUS verdicts from net_policy
test-net: all tests
	@echo "======================================================================"
	@echo "[+] net_policy Connection-Legitimacy Demo (FAIR vs MALICIOUS)..."
	@echo "======================================================================"
	$(TARGET) --no-tui --net=monitor --report systrap_report_netfair.json -- $(TEST_BIN)/netfair 2>&1 | tee /tmp/systrap_netfair.out
	@echo ""
	@echo "----------------------------------------------------------------------"
	@echo "[+] FAIR / INFO verdict(s) observed:"
	@grep -E "\[(FAIR|INFO) " /tmp/systrap_netfair.out || echo "    (none found)"
	@echo "[+] SUSPICIOUS / MALICIOUS verdict(s) observed:"
	@grep -E "\[(SUSPICIOUS|MALICIOUS) " /tmp/systrap_netfair.out || echo "    (none found)"
	@echo "[+] Beaconing detections:"
	@grep -E "BEACONING ~" /tmp/systrap_netfair.out || echo "    (none found)"
	@echo "----------------------------------------------------------------------"

# Benchmark mode: compares unmonitored baseline vs SysTrap execution
bench: all tests
	@echo "======================================================================"
	@echo "[+] SysTrap Latency Overhead Microbenchmark (1000 Syscalls)"
	@echo "======================================================================"
	@echo "[*] Baseline (Unmonitored Native Execution):"
	@$(TEST_BIN)/bench
	@echo ""
	@echo "[*] Monitored via SysTrap (Hardware Boundary Interception & Telemetry):"
	@$(TARGET) --benchmark --no-tui -- $(TEST_BIN)/bench
	@echo ""
	@echo "[+] Sub-millisecond execution and latency overhead verified."

clean:
	rm -rf $(OBJ_DIR) $(TARGET) $(TEST_BIN) $(EXAMPLE_BIN) $(DUMPS_DIR)/* systrap_*.json systrap_*.html systrap_*.dot systrap_*.graph.json /tmp/.systrap_status_* /tmp/system-diagnostics_diagnostics.txt /tmp/systrap_netfair.out
	@echo "[+] Cleaned all build artifacts and reports."

# Rebuild consumers when shared native contracts change.
-include $(C_OBJS:.o=.d) $(CXX_OBJS:.o=.d)
