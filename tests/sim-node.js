#!/usr/bin/env node
/**
 * Advanced Node.js Malware Simulator for SysTrap Verification.
 * Demonstrates:
 *   - Sensitive file reconnaissance (/etc/shadow)
 *   - Environment anti-analysis inspection (/proc/self/status)
 *   - Network C2 egress beaconing (45.33.32.156:443)
 */
const fs = require('fs');
const net = require('net');

console.log("[*] [ADV_MALWARE_NODE] Advanced Node.js Malware Simulation starting...");

// 1. Anti-Debug Environment Recon
console.log("[*] Node.js probing /proc/self/status...");
try {
    fs.readFileSync('/proc/self/status', 'utf8');
} catch (e) {}

// 2. Sensitive Credential Access Recon
console.log("[*] Node.js probing /etc/shadow...");
try {
    fs.readFileSync('/etc/shadow', 'utf8');
} catch (e) {}

// 3. Outbound Network C2 Egress
console.log("[*] Node.js attempting outbound C2 beacon to 45.33.32.156:443...");
const client = net.createConnection({ host: '45.33.32.156', port: 443, timeout: 100 }, () => {
    client.end();
});
client.on('error', () => {});
client.on('timeout', () => { client.destroy(); });

setTimeout(() => {
    console.log("[+] [ADV_MALWARE_NODE] Node.js malware simulation completed.");
    process.exit(0);
}, 200);
