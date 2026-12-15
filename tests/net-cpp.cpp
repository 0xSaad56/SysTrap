// Advanced Benign Modern C++20 Application for SysTrap Forensic Verification
#include <iostream>
#include <vector>
#include <algorithm>
#include <random>
#include <thread>
#include <chrono>

void sort_worker(int id, size_t count) {
    std::vector<int> data(count);
    std::mt19937_64 rng(1337 + id);
    for (auto &v : data) v = static_cast<int>(rng() % 1000000);

    std::sort(data.begin(), data.end());
    std::cout << "[*] C++ Worker #" << id << " sorted " << count << " elements. Median: " << data[count / 2] << "\n";
}

int main() {
    std::cout << "[*] [ADV_NORMAL_CPP] Modern C++20 High-Performance Compute starting...\n";

    constexpr size_t elements = 50000;
    std::jthread t1(sort_worker, 1, elements);
    std::jthread t2(sort_worker, 2, elements);

    t1.join();
    t2.join();

    std::cout << "[+] [ADV_NORMAL_CPP] Computation completed cleanly without malicious indicators.\n";
    return 0;
}
