#include "systrap.h"

ssize_t mem_read(pid_t pid, uintptr_t remote_addr, void *local_buf, size_t len) {
    if (!local_buf || len == 0 || remote_addr == 0) return -1;

    struct iovec local_iov = {
        .iov_base = local_buf,
        .iov_len = len
    };
    struct iovec remote_iov = {
        .iov_base = (void *)remote_addr,
        .iov_len = len
    };

    ssize_t nread = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);
    if (nread > 0) {
        return nread;
    }

    /* Fallback: PTRACE_PEEKDATA word-by-word read */
    size_t bytes_read = 0;
    long *dest = (long *)local_buf;
    size_t words = len / sizeof(long);
    size_t remainder = len % sizeof(long);

    for (size_t i = 0; i < words; i++) {
        errno = 0;
        long val = ptrace(PTRACE_PEEKDATA, pid, (void *)(remote_addr + bytes_read), NULL);
        if (errno != 0) {
            return (bytes_read > 0) ? (ssize_t)bytes_read : -1;
        }
        dest[i] = val;
        bytes_read += sizeof(long);
    }

    if (remainder > 0) {
        errno = 0;
        long val = ptrace(PTRACE_PEEKDATA, pid, (void *)(remote_addr + bytes_read), NULL);
        if (errno == 0) {
            memcpy((uint8_t *)local_buf + bytes_read, &val, remainder);
            bytes_read += remainder;
        }
    }

    return (ssize_t)bytes_read;
}

ssize_t mem_read_string(pid_t pid, uintptr_t remote_addr, char *local_buf, size_t max_len) {
    if (!local_buf || max_len == 0 || remote_addr == 0) {
        if (local_buf && max_len > 0) local_buf[0] = '\0';
        return -1;
    }

    size_t total_read = 0;
    size_t chunk_size = 64;

    while (total_read < max_len - 1) {
        size_t to_read = chunk_size;
        if (total_read + to_read > max_len - 1) {
            to_read = max_len - 1 - total_read;
        }

        char chunk[64];
        ssize_t rc = mem_read(pid, remote_addr + total_read, chunk, to_read);
        if (rc <= 0) {
            if (total_read == 0) {
                local_buf[0] = '\0';
                return -1;
            }
            break;
        }

        for (ssize_t i = 0; i < rc; i++) {
            local_buf[total_read] = chunk[i];
            if (chunk[i] == '\0') {
                return (ssize_t)total_read;
            }
            total_read++;
        }

        if (rc < (ssize_t)to_read) {
            break;
        }
    }

    local_buf[total_read] = '\0';
    return (ssize_t)total_read;
}

ssize_t mem_write(pid_t pid, uintptr_t remote_addr, const void *local_buf, size_t len) {
    if (!local_buf || len == 0 || remote_addr == 0) return -1;

    struct iovec local_iov = {
        .iov_base = (void *)local_buf,
        .iov_len = len
    };
    struct iovec remote_iov = {
        .iov_base = (void *)remote_addr,
        .iov_len = len
    };

    ssize_t nwritten = process_vm_writev(pid, &local_iov, 1, &remote_iov, 1, 0);
    if (nwritten > 0) {
        return nwritten;
    }

    /* Fallback: PTRACE_POKEDATA word-by-word */
    size_t bytes_written = 0;
    const long *src = (const long *)local_buf;
    size_t words = len / sizeof(long);
    size_t remainder = len % sizeof(long);

    for (size_t i = 0; i < words; i++) {
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(remote_addr + bytes_written), (void *)src[i]) < 0) {
            return (bytes_written > 0) ? (ssize_t)bytes_written : -1;
        }
        bytes_written += sizeof(long);
    }

    if (remainder > 0) {
        errno = 0;
        long current = ptrace(PTRACE_PEEKDATA, pid, (void *)(remote_addr + bytes_written), NULL);
        if (errno == 0) {
            memcpy(&current, (const uint8_t *)local_buf + bytes_written, remainder);
            if (ptrace(PTRACE_POKEDATA, pid, (void *)(remote_addr + bytes_written), (void *)current) == 0) {
                bytes_written += remainder;
            }
        }
    }

    return (ssize_t)bytes_written;
}

ssize_t mem_write_string(pid_t pid, uintptr_t remote_addr, const char *str) {
    if (!str || remote_addr == 0) return -1;
    size_t len = strlen(str) + 1; /* Include null terminator */
    return mem_write(pid, remote_addr, str, len);
}
