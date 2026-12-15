#ifndef ANTI_DEBUG_RULES_H
#define ANTI_DEBUG_RULES_H

#include <stdbool.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>

#define ANTI_DEBUG_PATH_STATUS  "/proc/self/status"
#define ANTI_DEBUG_PATH_WCHAN   "/proc/self/wchan"
#define ANTI_DEBUG_PATH_MAPS    "/proc/self/maps"

static inline bool is_anti_debug_ptrace(long syscall_nr, unsigned long rdi) {
    if (syscall_nr == __NR_ptrace) {
        /* PTRACE_TRACEME = 0 */
        if (rdi == PTRACE_TRACEME) {
            return true;
        }
    }
    return false;
}

static inline bool is_anti_debug_path(const char *path) {
    if (!path) return false;
    if (strstr(path, "/proc/") != NULL) {
        if (strstr(path, "/status") != NULL ||
            strstr(path, "/wchan") != NULL ||
            strstr(path, "/cmdline") != NULL) {
            return true;
        }
    }
    return false;
}

static inline bool is_anti_vm_path(const char *path) {
    if (!path) return false;
    if (strstr(path, "/proc/cpuinfo") != NULL) return true;
    if (strstr(path, "/sys/class/dmi/id/") != NULL) return true;
    if (strstr(path, "/sys/devices/virtual/dmi/id/") != NULL) return true;
    if (strstr(path, "/sys/firmware/dmi/") != NULL) return true;
    return false;
}

static inline bool is_container_indicator_path(const char *path) {
    if (!path) return false;
    if (strcmp(path, "/.dockerenv") == 0) return true;
    if (strcmp(path, "/.containerenv") == 0) return true;
    if (strstr(path, "/proc/1/cgroup") != NULL) return true;
    return false;
}

static inline bool is_self_deletion_path(const char *path, const char *target_exe) {
    if (!path) return false;
    if (strstr(path, "/proc/self/exe") != NULL) return true;
    if (target_exe && strstr(path, target_exe) != NULL) return true;
    return false;
}

static inline bool is_sleep_stalling(long syscall_nr) {
    if (syscall_nr == __NR_nanosleep) return true;
#ifdef __NR_clock_nanosleep
    if (syscall_nr == __NR_clock_nanosleep) return true;
#endif
    return false;
}

#endif /* ANTI_DEBUG_RULES_H */
