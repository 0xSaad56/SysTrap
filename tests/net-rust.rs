// Advanced Benign Rust Utility for SysTrap Forensic Verification
use std::thread;

fn hash_worker(id: usize, chunks: Vec<u8>) -> u64 {
    let mut acc: u64 = 0xCBF29CE484222325;
    for &b in &chunks {
        acc ^= b as u64;
        acc = acc.wrapping_mul(0x100000001B3);
    }
    println!("[*] Rust Worker Thread #{} computed hash: 0x{:016X}", id, acc);
    acc
}

fn main() {
    println!("[*] [ADV_NORMAL_RUST] Advanced Benign Multi-Threaded Processor starting...");

    // Parallel legitimate compute threads
    let data = vec![0x42u8; 65536];
    let mut handles = Vec::new();
    for i in 0..4 {
        let chunk = data.clone();
        handles.push(thread::spawn(move || hash_worker(i, chunk)));
    }

    for h in handles {
        let _ = h.join();
    }

    println!("[+] [ADV_NORMAL_RUST] Processing completed cleanly. Verdict expected: CLEAN.");
}
