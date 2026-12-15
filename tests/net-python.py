#!/usr/bin/env python3
"""
Advanced Benign Python Utility for SysTrap Verification.
Demonstrates:
  - Legitimate system metrics & compute
  - Multi-threaded mathematical processing
  - Standard JSON / file data handling
  - Zero anti-debug evasions, zero W^X transitions
"""
import sys
import os
import json
import threading

def math_worker(worker_id, count):
    primes = []
    for num in range(2, count):
        is_prime = True
        for i in range(2, int(num ** 0.5) + 1):
            if num % i == 0:
                is_prime = False
                break
        if is_prime:
            primes.append(num)
    print(f"[*] Python Worker #{worker_id} computed {len(primes)} primes.")

def main():
    print("[*] [ADV_NORMAL_PYTHON] Benign Python Numerical Processor starting...")

    # 1. Multi-threaded compute
    threads = []
    for i in range(2):
        t = threading.Thread(target=math_worker, args=(i + 1, 2500))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    # 2. JSON data encoding & in-memory validation
    payload = {
        "status": "HEALTHY",
        "service": "telemetry_processor",
        "processed_samples": 10000,
        "integrity_checksum": "0xA8F921B4"
    }
    encoded = json.dumps(payload)
    decoded = json.loads(encoded)
    assert decoded["status"] == "HEALTHY"

    print("[+] [ADV_NORMAL_PYTHON] Processing completed cleanly. Expected verdict: CLEAN.")

if __name__ == '__main__':
    main()
