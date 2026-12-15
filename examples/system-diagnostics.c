/*
 * ==============================================================================
 * SysTrap Example: Benign Reference Application (normal_app.c)
 * Description: Realistic benign utility performing system resource diagnostics,
 *              mathematical computation, dynamic memory allocation, and standard
 *              file I/O.
 * Expected SysTrap Behavior:
 *   - 0 Evasions Neutralized (No anti-debugging or sleep stalling)
 *   - 0 Payloads Extracted (No dynamic W^X execution)
 *   - 0 High-Severity / Critical Threat Detections
 * ==============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <time.h>
#include <fcntl.h>
#include <unistd.h>

#define DATASET_SIZE 10000
#define REPORT_FILE  "/tmp/normal_app_diagnostics.txt"

/* Comparison function for qsort */
static int compare_doubles(const void *a, const void *b) {
    double diff = *(const double *)a - *(const double *)b;
    if (diff < 0.0) return -1;
    if (diff > 0.0) return 1;
    return 0;
}

/* Sieve of Eratosthenes to count primes */
static size_t compute_primes_count(size_t limit) {
    if (limit < 2) return 0;
    uint8_t *is_prime = (uint8_t *)malloc(limit + 1);
    if (!is_prime) return 0;

    memset(is_prime, 1, limit + 1);
    is_prime[0] = 0;
    is_prime[1] = 0;

    for (size_t p = 2; p * p <= limit; p++) {
        if (is_prime[p]) {
            for (size_t i = p * p; i <= limit; i += p) {
                is_prime[i] = 0;
            }
        }
    }

    size_t count = 0;
    for (size_t i = 2; i <= limit; i++) {
        if (is_prime[i]) count++;
    }

    free(is_prime);
    return count;
}

/* Fast FNV-1a checksum of a file */
static uint32_t compute_file_fnv1a(const char *path, size_t *out_bytes) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;

    uint32_t hash = 2166136261u;
    uint8_t buf[512];
    size_t total = 0;
    size_t bytes = 0;

    while ((bytes = fread(buf, 1, sizeof(buf), f)) > 0) {
        total += bytes;
        for (size_t i = 0; i < bytes; i++) {
            hash ^= buf[i];
            hash *= 16777619u;
        }
    }

    fclose(f);
    if (out_bytes) *out_bytes = total;
    return hash;
}

int main(void) {
    setlinebuf(stdout);
    printf("[*] ========================================================\n");
    printf("[*] Normal App: Benign System Diagnostics & Math Processor  \n");
    printf("[*] ========================================================\n");

    /* ------------------------------------------------------------------ */
    /* Stage 1: Benign System Resource Diagnostics (/proc/meminfo, loadavg)*/
    /* ------------------------------------------------------------------ */
    printf("\n[Stage 1] Querying System Resource Diagnostics...\n");

    long mem_total_kb = 0;
    long mem_free_kb = 0;
    long mem_avail_kb = 0;

    FILE *fmem = fopen("/proc/meminfo", "r");
    if (fmem) {
        char line[256];
        while (fgets(line, sizeof(line), fmem)) {
            if (strncmp(line, "MemTotal:", 9) == 0) {
                sscanf(line, "MemTotal: %ld kB", &mem_total_kb);
            } else if (strncmp(line, "MemFree:", 8) == 0) {
                sscanf(line, "MemFree: %ld kB", &mem_free_kb);
            } else if (strncmp(line, "MemAvailable:", 13) == 0) {
                sscanf(line, "MemAvailable: %ld kB", &mem_avail_kb);
            }
        }
        fclose(fmem);
    }
    printf("[+] Memory: Total=%ld MB, Free=%ld MB, Available=%ld MB\n",
           mem_total_kb / 1024, mem_free_kb / 1024, mem_avail_kb / 1024);

    double load_1 = 0, load_5 = 0, load_15 = 0;
    FILE *fload = fopen("/proc/loadavg", "r");
    if (fload) {
        if (fscanf(fload, "%lf %lf %lf", &load_1, &load_5, &load_15) == 3) {
            printf("[+] System Load Avg: %.2f (1m), %.2f (5m), %.2f (15m)\n",
                   load_1, load_5, load_15);
        }
        fclose(fload);
    }

    /* ------------------------------------------------------------------ */
    /* Stage 2: Dynamic Memory Allocation, Sieve of Eratosthenes & Stats  */
    /* ------------------------------------------------------------------ */
    printf("\n[Stage 2] Performing Dynamic Memory Allocation & Computations...\n");

    double *dataset = (double *)malloc(DATASET_SIZE * sizeof(double));
    if (!dataset) {
        fprintf(stderr, "[-] Memory allocation failed!\n");
        return 1;
    }

    /* Populate dataset with pseudo-random numbers and compute mean/variance */
    uint32_t seed = 0x1337c0de;
    double sum = 0.0;
    for (size_t i = 0; i < DATASET_SIZE; i++) {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        dataset[i] = (double)(seed % 100000) / 100.0;
        sum += dataset[i];
    }

    double mean = sum / DATASET_SIZE;
    double sq_diff_sum = 0.0;
    for (size_t i = 0; i < DATASET_SIZE; i++) {
        double diff = dataset[i] - mean;
        sq_diff_sum += diff * diff;
    }
    double stddev = sqrt(sq_diff_sum / DATASET_SIZE);

    /* Sort dataset */
    qsort(dataset, DATASET_SIZE, sizeof(double), compare_doubles);
    double median = dataset[DATASET_SIZE / 2];

    printf("[+] Processed %d numerical samples:\n", DATASET_SIZE);
    printf("    Mean = %.2f | StdDev = %.2f | Median = %.2f | Min = %.2f | Max = %.2f\n",
           mean, stddev, median, dataset[0], dataset[DATASET_SIZE - 1]);

    free(dataset);

    /* Prime calculation */
    size_t prime_limit = 25000;
    size_t primes_found = compute_primes_count(prime_limit);
    printf("[+] Sieve of Eratosthenes: %zu primes identified below %zu\n",
           primes_found, prime_limit);

    /* ------------------------------------------------------------------ */
    /* Stage 3: Benign Local File I/O & Checksum Verification            */
    /* ------------------------------------------------------------------ */
    printf("\n[Stage 3] Generating Benchmark Report File & Integrity Verification...\n");

    FILE *fout = fopen(REPORT_FILE, "w");
    if (fout) {
        fprintf(fout, "SysTrap Benign Application Diagnostics Report\n");
        fprintf(fout, "Timestamp: %lu\n", (unsigned long)time(NULL));
        fprintf(fout, "Host MemAvailable: %ld MB\n", mem_avail_kb / 1024);
        fprintf(fout, "Dataset Samples: %d\n", DATASET_SIZE);
        fprintf(fout, "Statistical Mean: %.4f\n", mean);
        fprintf(fout, "Statistical StdDev: %.4f\n", stddev);
        fprintf(fout, "Primes Found (<%zu): %zu\n", prime_limit, primes_found);
        fclose(fout);
        printf("[+] Report successfully written to %s\n", REPORT_FILE);
    } else {
        perror("[-] Failed to open report file for writing");
    }

    size_t bytes_verified = 0;
    uint32_t checksum = compute_file_fnv1a(REPORT_FILE, &bytes_verified);
    printf("[+] Integrity verification: Read %zu bytes, FNV-1a checksum = 0x%08X\n",
           bytes_verified, checksum);

    printf("\n[*] ========================================================\n");
    printf("[+] SUCCESS: Benign Application Execution Finished Cleanly\n");
    printf("[*] ========================================================\n");
    return 0;
}
