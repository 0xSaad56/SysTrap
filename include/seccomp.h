#ifndef SYSTRAP_SECCOMP_NOTIFY_H
#define SYSTRAP_SECCOMP_NOTIFY_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __linux__
#include <linux/seccomp.h>
#include <linux/filter.h>
#endif

#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif

#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#endif

/* Check if the host kernel supports SECCOMP_RET_USER_NOTIF */
int seccomp_notify_is_supported(void);

/* Build and install a BPF filter with SECCOMP_FILTER_FLAG_NEW_LISTENER.
 * Sensitive syscalls (mprotect, execve, execveat, connect, ptrace, nanosleep)
 * trigger SECCOMP_RET_USER_NOTIF; benign calls execute at native hardware speed.
 * Returns listener file descriptor >= 0 on success, or -1 on failure/unsupported. */
int seccomp_notify_install_listener(void);

/* Zero-overhead supervision dispatcher: receives and handles one notification */
int seccomp_notify_handle_one(int listener_fd);

#endif /* SYSTRAP_SECCOMP_NOTIFY_H */
