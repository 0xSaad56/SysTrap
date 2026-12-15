#include "seccomp.h"
#include "systrap.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>

#ifndef SECCOMP_IOCTL_NOTIF_RECV
struct seccomp_notif {
    __u64 id;
    __u32 pid;
    __u32 flags;
    struct seccomp_data data;
};

struct seccomp_notif_resp {
    __u64 id;
    __s64 val;
    __s32 error;
    __u32 flags;
};

#define SECCOMP_IOC_MAGIC '!'
#define SECCOMP_IOCTL_NOTIF_RECV _IOWR(SECCOMP_IOC_MAGIC, 0, struct seccomp_notif)
#define SECCOMP_IOCTL_NOTIF_SEND _IOWR(SECCOMP_IOC_MAGIC, 1, struct seccomp_notif_resp)
#define SECCOMP_IOCTL_NOTIF_ID_VALID _IOR(SECCOMP_IOC_MAGIC, 2, __u64)
#endif

int seccomp_notify_is_supported(void) {
    /* SECCOMP_FILTER_FLAG_NEW_LISTENER is available starting in Linux 5.0+ */
    long ret = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                       SECCOMP_FILTER_FLAG_NEW_LISTENER, NULL);
    if (ret < 0 && errno == EFAULT) {
        return 1; /* Supported: rejected only because filter prog pointer is NULL */
    }
    return 0;
}

int seccomp_notify_install_listener(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) {
        return -1;
    }

    /* BPF filter:
     * Check if syscall is one of:
     * - mprotect
     * - execve
     * - execveat
     * - connect
     * - ptrace
     * - nanosleep
     * If matched, return SECCOMP_RET_USER_NOTIF (send to supervisor listener_fd).
     * Else, return SECCOMP_RET_ALLOW (execute at native hardware speed with 0 ptrace overhead!).
     */
    struct sock_filter filter[] = {
        /* Load syscall number into accumulator */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),

        /* Test sensitive syscall numbers */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_mprotect, 6, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 5, 0),
#ifdef __NR_execveat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 4, 0),
#else
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 322, 4, 0),
#endif
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_ptrace, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_nanosleep, 1, 0),

        /* Default: Zero-overhead pass-through */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

        /* Match: Divert to user notification listener */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF)
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter
    };

    long listener_fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    if (listener_fd < 0) {
        return -1;
    }
    return (int)listener_fd;
}

int seccomp_notify_handle_one(int listener_fd) {
    if (listener_fd < 0) return -1;

    struct seccomp_notif req;
    memset(&req, 0, sizeof(req));

    if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
        if (errno == EINTR || errno == EAGAIN) return 0;
        return -1;
    }

    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = req.id;
    resp.flags = 0;
    resp.val = 0;
    resp.error = 0;

    /* Verify if the notification request is still valid before responding */
    if (ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &req.id) == 0) {
        /* Forward call response */
        ioctl(listener_fd, SECCOMP_IOCTL_NOTIF_SEND, &resp);
        return 1;
    }

    return 0;
}
