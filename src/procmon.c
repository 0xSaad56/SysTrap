#include "systrap.h"
#include "graph.h"

#define MAX_PROC_NODES 256
#define MAX_C2_ENTRIES 128

static proc_node_t s_proc_tree[MAX_PROC_NODES];
static size_t s_proc_count = 0;
static c2_socket_entry_t s_c2_entries[MAX_C2_ENTRIES];
static size_t s_c2_count = 0;
static pthread_mutex_t s_proc_lock = PTHREAD_MUTEX_INITIALIZER;

void limon_init(void) {
    pthread_mutex_lock(&s_proc_lock);
    memset(s_proc_tree, 0, sizeof(s_proc_tree));
    s_proc_count = 0;
    memset(s_c2_entries, 0, sizeof(s_c2_entries));
    s_c2_count = 0;
    pthread_mutex_unlock(&s_proc_lock);
}

void limon_register_root(pid_t root_pid) {
    if (root_pid <= 0) return;
    pthread_mutex_lock(&s_proc_lock);
    if (s_proc_count < MAX_PROC_NODES) {
        s_proc_tree[s_proc_count].pid = root_pid;
        s_proc_tree[s_proc_count].ppid = getpid();
        s_proc_tree[s_proc_count].tgid = root_pid;
        s_proc_tree[s_proc_count].is_thread = 0;
        s_proc_tree[s_proc_count].active = 1;
        s_proc_tree[s_proc_count].start_ns = systrap_get_time_ns();
        strncpy(s_proc_tree[s_proc_count].name, "main", sizeof(s_proc_tree[s_proc_count].name) - 1);
        s_proc_tree[s_proc_count].syscall_count = 0;
        s_proc_count++;
    }
    pthread_mutex_unlock(&s_proc_lock);
}

void limon_on_fork(pid_t parent_pid, pid_t child_pid) {
    pthread_mutex_lock(&s_proc_lock);
    for (size_t i = 0; i < s_proc_count; i++) {
        if (s_proc_tree[i].pid == child_pid) {
            s_proc_tree[i].active = 1;
            pthread_mutex_unlock(&s_proc_lock);
            return;
        }
    }
    if (s_proc_count < MAX_PROC_NODES) {
        s_proc_tree[s_proc_count].pid = child_pid;
        s_proc_tree[s_proc_count].ppid = parent_pid;
        s_proc_tree[s_proc_count].tgid = parent_pid;
        s_proc_tree[s_proc_count].is_thread = (parent_pid != child_pid);
        s_proc_tree[s_proc_count].active = 1;
        s_proc_tree[s_proc_count].start_ns = systrap_get_time_ns();
        snprintf(s_proc_tree[s_proc_count].name, sizeof(s_proc_tree[s_proc_count].name),
                 "worker_%d", child_pid);
        s_proc_tree[s_proc_count].syscall_count = 0;
        s_proc_count++;
    }
    pthread_mutex_unlock(&s_proc_lock);
}

void limon_on_thread_name(pid_t tid, const char *name) {
    if (!name || name[0] == '\0') return;
    pthread_mutex_lock(&s_proc_lock);
    for (size_t i = 0; i < s_proc_count; i++) {
        if (s_proc_tree[i].pid == tid) {
            strncpy(s_proc_tree[i].name, name, sizeof(s_proc_tree[i].name) - 1);
            s_proc_tree[i].name[sizeof(s_proc_tree[i].name) - 1] = '\0';
            break;
        }
    }
    pthread_mutex_unlock(&s_proc_lock);
}

void limon_on_exit(pid_t pid) {
    pthread_mutex_lock(&s_proc_lock);
    for (size_t i = 0; i < s_proc_count; i++) {
        if (s_proc_tree[i].pid == pid) {
            s_proc_tree[i].active = 0;
            break;
        }
    }
    pthread_mutex_unlock(&s_proc_lock);
}

int limon_get_process_count(void) {
    pthread_mutex_lock(&s_proc_lock);
    int count = (int)s_proc_count;
    pthread_mutex_unlock(&s_proc_lock);
    return count;
}

void limon_format_tree(char *buf, size_t max_len) {
    if (!buf || max_len == 0) return;
    pthread_mutex_lock(&s_proc_lock);

    size_t offset = 0;
    offset += snprintf(buf + offset, max_len - offset, "Tracked Process & Thread Hierarchy (%zu):\n", s_proc_count);

    for (size_t i = 0; i < s_proc_count && offset < max_len - 128; i++) {
        offset += snprintf(buf + offset, max_len - offset,
                           "  [%s] %-6s PID/TID: %-6d (PPID: %-6d) Name: '%s'\n",
                           s_proc_tree[i].active ? "ACTIVE" : "EXITED",
                           s_proc_tree[i].is_thread ? "THREAD" : "PROC",
                           s_proc_tree[i].pid,
                           s_proc_tree[i].ppid,
                           s_proc_tree[i].name);
    }

    pthread_mutex_unlock(&s_proc_lock);
}

int limon_inspect_connect(pid_t pid, const struct user_regs_struct *regs, char *out_c2, size_t max_len) {
    if (!regs || !out_c2 || max_len == 0) return 0;
    if (regs->orig_rax != __NR_connect) return 0;

    uintptr_t sock_addr_ptr = (uintptr_t)regs->rsi;
    socklen_t addr_len = (socklen_t)regs->rdx;

    if (sock_addr_ptr == 0 || addr_len < sizeof(struct sockaddr_in)) {
        return 0;
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    if (mem_read(pid, sock_addr_ptr, &sin, sizeof(sin)) <= 0) {
        return 0;
    }

    int matched = 0;
    if (sin.sin_family == AF_INET) {
        char ip_str[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &sin.sin_addr, ip_str, sizeof(ip_str))) {
            uint16_t port = ntohs(sin.sin_port);
            snprintf(out_c2, max_len, "%s:%u", ip_str, port);
            matched = 1;
        }
    } else if (sin.sin_family == AF_INET6 && addr_len >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 sin6;
        if (mem_read(pid, sock_addr_ptr, &sin6, sizeof(sin6)) > 0) {
            char ip6_str[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &sin6.sin6_addr, ip6_str, sizeof(ip6_str))) {
                uint16_t port = ntohs(sin6.sin6_port);
                snprintf(out_c2, max_len, "[%s]:%u", ip6_str, port);
                matched = 1;
            }
        }
    }

    if (matched) {
        pthread_mutex_lock(&s_proc_lock);
        if (s_c2_count < MAX_C2_ENTRIES) {
            s_c2_entries[s_c2_count].timestamp_ns = systrap_get_time_ns();
            s_c2_entries[s_c2_count].pid = pid;
            strncpy(s_c2_entries[s_c2_count].endpoint, out_c2, sizeof(s_c2_entries[s_c2_count].endpoint) - 1);
            strncpy(s_c2_entries[s_c2_count].protocol, "TCP/IP", sizeof(s_c2_entries[s_c2_count].protocol) - 1);
            strncpy(s_c2_entries[s_c2_count].state, "ESTABLISHED", sizeof(s_c2_entries[s_c2_count].state) - 1);
            s_c2_count++;
        }
        pthread_mutex_unlock(&s_proc_lock);

        char ip_copy[64] = {0};
        uint16_t port_val = 0;
        char *colon = strrchr(out_c2, ':');
        if (colon) {
            size_t ip_len = (size_t)(colon - out_c2);
            if (ip_len < sizeof(ip_copy)) {
                memcpy(ip_copy, out_c2, ip_len);
                ip_copy[ip_len] = '\0';
            }
            port_val = (uint16_t)atoi(colon + 1);
        }
        forensic_graph_on_c2_connect(pid, ip_copy[0] ? ip_copy : out_c2, port_val, "ESTABLISHED");
    }

    return matched;
}

/* Accessors for UI inspection */
size_t limon_get_tree_copy(proc_node_t *out_nodes, size_t max_nodes) {
    pthread_mutex_lock(&s_proc_lock);
    size_t count = s_proc_count < max_nodes ? s_proc_count : max_nodes;
    for (size_t i = 0; i < count; i++) {
        out_nodes[i] = s_proc_tree[i];
    }
    pthread_mutex_unlock(&s_proc_lock);
    return count;
}

size_t limon_get_c2_copy(c2_socket_entry_t *out_c2, size_t max_c2) {
    pthread_mutex_lock(&s_proc_lock);
    size_t count = s_c2_count < max_c2 ? s_c2_count : max_c2;
    for (size_t i = 0; i < count; i++) {
        out_c2[i] = s_c2_entries[i];
    }
    pthread_mutex_unlock(&s_proc_lock);
    return count;
}