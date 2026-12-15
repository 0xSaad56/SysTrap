#!/usr/bin/env node
/**
 * Advanced Benign Node.js Utility for SysTrap Verification.
 * Demonstrates:
 *   - Legitimate cryptographic hashing (crypto)
 *   - Standard memory data processing
 *   - Clean event loop completion without evasion
 */
const crypto = require('crypto');

console.log("[*] [ADV_NORMAL_NODE] Benign Node.js Data Processor starting...");

// 1. Legitimate crypto hashing
const hash = crypto.createHash('sha256');
hash.update('SYSTRAP_BENIGN_BASELINE_TEST_NODE_JS');
const digest = hash.digest('hex');
console.log(`[*] Computed SHA-256 Digest: ${digest}`);

// 2. Memory buffers compute
const buf = Buffer.alloc(32768, 0x5A);
let sum = 0;
for (let i = 0; i < buf.length; i++) {
    sum = (sum + buf[i]) % 1000000;
}
console.log(`[*] Buffer accumulator checksum: ${sum}`);

console.log("[+] [ADV_NORMAL_NODE] Processing completed cleanly. Expected verdict: CLEAN.");
process.exit(0);
