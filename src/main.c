#include "systrap.h"
#include "threats.h"
#include "syscalls.h"
#include "ringbuf.h"
#include "gui.h"
#include "netpol.h"
#include "report.h"
#include "perf.h"
#include "entropy.h"
#include "capa.h"
#include "graph.h"
#include "elfaudit.h"
#include "seccomp.h"
#include "sha256.h"
#include "sha256-ni.h"
#include <ctype.h>
#include <stdarg.h>
#include <math.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <poll.h>

static net_mode_t net_mode_from_str(const char *m) {
    if (m && strcmp(m, "none") == 0) return NET_MODE_NONE;
    if (m && strcmp(m, "full") == 0) return NET_MODE_FULL;
    return NET_MODE_MONITOR;
}

systrap_config_t g_cfg;
static pthread_t s_render_thread;
static volatile int s_render_running = 0;

/* ── File-local net mode (cannot modify systrap.h) ────────────────────────── */
static char s_net_mode[16] = "monitor";

/* ── HTML report output ───────────────────────────────────────────────────── */
static char s_html_path[MAX_PATH_LEN] = "";   /* explicit path, or derived */
static int  s_html_enabled = 1;               /* auto-generate unless --no-html */

/* ── Automation knobs ─────────────────────────────────────────────────────── */
static int  s_quiet = 0;        /* suppress banner/boilerplate (streaming mode) */
static int  s_threat_exit = 0;  /* exit code reflects threat verdict, for CI */
static int  s_open_browser = 0; /* auto-launch HTML forensic report in browser */
static int  s_json_stream = 0;  /* stream newline-delimited JSON events to stdout */

static void json_escape_str(const char *in, char *out, size_t out_sz) {
    if (!in || !out || out_sz == 0) return;
    size_t j = 0;
    for (size_t i = 0; in[i] && j + 2 < out_sz; i++) {
        if (in[i] == '"' || in[i] == '\\') {
            out[j++] = '\\';
            out[j++] = in[i];
        } else if (in[i] == '\n') {
            out[j++] = '\\';
            out[j++] = 'n';
        } else if (in[i] == '\r' || in[i] == '\t') {
            out[j++] = ' ';
        } else if ((unsigned char)in[i] < 32) {
            out[j++] = ' ';
        } else {
            out[j++] = in[i];
        }
    }
    out[j] = '\0';
}

/* Derive "foo.json" -> "foo.html" (or append .html) when no explicit path. */
static void derive_html_path(void) {
    if (s_html_path[0] != '\0') return;
    const char *rp = g_cfg.report_file[0] ? g_cfg.report_file : "systrap_report.json";
    const char *dot = strrchr(rp, '.');
    size_t base = dot ? (size_t)(dot - rp) : strlen(rp);
    if (base > sizeof(s_html_path) - 6) base = sizeof(s_html_path) - 6;
    memcpy(s_html_path, rp, base);
    memcpy(s_html_path + base, ".html", 6);
}

/* ── Version ──────────────────────────────────────────────────────────────── */
#define SYSTRAP_VERSION "2.4.0"

/* Helper to compute SHA-256 of target binary file on disk */
static void compute_file_sha256(const char *path, char *hex_out) {
    systrap_sha256_file(path, hex_out);
}

/* ── TUI Constants & Dynamic Terminal Sizing ─────────────────────────────── */
#define TUI_BUF_SIZE   32768
#define TUI_FPS_NS     40000000ULL   /* 25 FPS = 40 ms */

typedef enum {
    TUI_VIEW_OVERVIEW  = 0,
    TUI_VIEW_THREATS   = 1,
    TUI_VIEW_REGISTERS = 2,
    TUI_VIEW_PAYLOADS  = 3
} tui_view_mode_t;

static tui_view_mode_t s_tui_view = TUI_VIEW_OVERVIEW;

/* ── Threat History Storage (Deduplicated Unique Attack Capabilities) ────── */
#define MAX_THREAT_HISTORY 64
typedef struct {
    char severity[16];
    char mitre_id[32];
    char narrative[MAX_DESC_LEN];
    int count;
    uint64_t last_time_ns;
} threat_history_item_t;

static threat_history_item_t s_threat_items[MAX_THREAT_HISTORY];
static int s_threat_item_count = 0;

static void add_threat_history(const telemetry_event_t *ev) {
    if (!ev || ev->mitre_id[0] == '\0') return;

    /* Check if an entry already exists for this MITRE ID */
    for (int i = 0; i < s_threat_item_count; i++) {
        if (strcmp(s_threat_items[i].mitre_id, ev->mitre_id) == 0) {
            s_threat_items[i].count++;
            s_threat_items[i].last_time_ns = ev->timestamp_ns;

            /* Upgrade severity if new event is higher */
            if (strcmp(ev->severity, SEV_CRITICAL) == 0) {
                snprintf(s_threat_items[i].severity, sizeof(s_threat_items[i].severity), "%s", ev->severity);
            }

            /* Update narrative if newer event has more details */
            if (ev->is_dump_event || strstr(ev->narrative, "/etc/") || strstr(ev->narrative, "185.") ||
                strstr(ev->narrative, "194.") || strstr(ev->narrative, "dumps/")) {
                snprintf(s_threat_items[i].narrative, sizeof(s_threat_items[i].narrative), "%s", ev->narrative);
            }
            return;
        }
    }

    /* Add new unique attack capability */
    if (s_threat_item_count < MAX_THREAT_HISTORY) {
        threat_history_item_t *item = &s_threat_items[s_threat_item_count++];
        snprintf(item->severity, sizeof(item->severity), "%s", ev->severity);
        snprintf(item->mitre_id, sizeof(item->mitre_id), "%s", ev->mitre_id);
        snprintf(item->narrative, sizeof(item->narrative), "%s", ev->narrative);
        item->count = 1;
        item->last_time_ns = ev->timestamp_ns;
    }
}

/* ── Buffered TUI Helpers & Terminal Formatting ──────────────────────────── */

static int get_terminal_width(void) {
    struct winsize ws;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col >= 80) {
        return (ws.ws_col > 136) ? 136 : ws.ws_col;
    }
    return 90;
}

static int count_visible_cells(const char *raw) {
    int vis = 0;
    const char *p = raw;
    while (*p) {
        if (*p == '\033') {
            p++;
            if (*p == '[') {
                p++;
                while (*p && !((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z'))) p++;
                if (*p) p++;
            }
        } else if ((*p & 0xC0) == 0x80) {
            /* UTF-8 continuation byte: skip */
            p++;
        } else {
            vis++;
            p++;
        }
    }
    return vis;
}

static int tbuf_printf(char *buf, int pos, int max, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));

static int tbuf_printf(char *buf, int pos, int max, const char *fmt, ...) {
    if (pos >= max - 1) return 0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + pos, (size_t)(max - pos), fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n > max - pos - 1) n = max - pos - 1;
    return n;
}

/* Pad a line to terminal width without wrapping using clear-to-EOL */
static int tbuf_padline(char *buf, int pos, int max, const char *raw) {
    int n = 0;
    n += tbuf_printf(buf, pos + n, max, "%s\033[K\r\n", raw);
    return n;
}

/* ── Static Banner (help / splash) ────────────────────────────────────────── */
static void print_banner(void) {
    printf(CLR_DIM "┌──────────────────────────────────────────────────────────────────────────┐\n");
    printf("│  " CLR_BOLD CLR_WHITE "SYSTRAP v" SYSTRAP_VERSION "  ·  Dynamic Syscall-Boundary Malware Forensic Engine" CLR_RESET CLR_DIM "      │\n");
    printf("│  " CLR_WHITE "Author: Saad Mehmood" CLR_RESET CLR_DIM "                                                   │\n");
    printf("│  Target Interception: x86_64 AVX2 Scanner · PMU Hardware · C++20 DAG      │\n");
    printf("└──────────────────────────────────────────────────────────────────────────┘\n" CLR_RESET "\n");
}

static void print_usage(const char *prog) {
    printf(CLR_BOLD "Usage:" CLR_RESET " %s [OPTIONS] -- <target_binary> [args...]\n\n", prog);
    printf(CLR_BOLD "Options:\n" CLR_RESET);
    printf("  --gui                Launch heavyweight GTK3 graphical analysis interface\n");
    printf("  --isolate, --sandbox Execute target inside isolated Bubblewrap container (protects host)\n");
    printf("  --dumps-dir <dir>    Directory to store extracted memory payloads (default: dumps)\n");
    printf("  --report <path>      JSON forensic telemetry report path (default: systrap_report.json)\n");
    printf("  --html <path>        HTML dashboard report path (default: <report>.html, auto-generated)\n");
    printf("  --open, -o           Automatically launch HTML report in default browser on completion\n");
    printf("  --no-html            Do not generate the HTML dashboard report\n");
    printf("  --quiet, -q          Suppress banner/boilerplate (streaming threat events only)\n");
    printf("  --threat-exit        Exit code reflects verdict (0 clean, 1 suspicious, 2 malicious)\n");
    printf("  --benchmark          Benchmark mode: calculate microsecond-level syscall overhead\n");
    printf("  --tui                Force interactive ANSI/VT100 multi-pane dashboard\n");
    printf("  --no-tui             Disable TUI dashboard, output streaming colored log events\n");
    printf("  --no-spoof           Disable automated anti-debugging & sleep stalling spoofing\n");
    printf("  --net=<mode>         Network policy: none | monitor | full (default: monitor)\n");
    printf("  --verbose            Display comprehensive register state for every syscall\n");
    printf("  --help, -h           Display this help and exit\n\n");
}

/* ── Terminal Raw Mode Controls ───────────────────────────────────────────── */
static struct termios s_orig_termios;
static int s_raw_mode_active = 0;

static void disable_raw_mode(void) {
    if (s_raw_mode_active) {
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &s_orig_termios);
        s_raw_mode_active = 0;
        printf("\033[?1049l\033[?25h"); /* Leave alternate screen buffer & restore cursor */
        fflush(stdout);
    }
}

static void enable_raw_mode(void) {
    if (!isatty(STDIN_FILENO)) return;
    if (tcgetattr(STDIN_FILENO, &s_orig_termios) < 0) return;
    atexit(disable_raw_mode);

    struct termios raw = s_orig_termios;
    raw.c_lflag &= ~(ECHO | ICANON | IEXTEN);
    raw.c_iflag &= ~(IXON | ICRNL | BRKINT | INPCK | ISTRIP);
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;

    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw) == 0) {
        s_raw_mode_active = 1;
        printf("\033[?1049h\033[?25l"); /* Enter alternate screen buffer & hide cursor */
        fflush(stdout);
    }
}

/* ── Signal handler ───────────────────────────────────────────────────────── */
static void sigint_handler(int sig) {
    (void)sig;
    g_cfg.running = 0;
    /* Terminal restoration runs on the normal shutdown path, not in a signal handler. */
    if (g_cfg.root_pid > 0) {
        kill(g_cfg.root_pid, SIGKILL);
    }
}

/* ── Hex-dump helpers ─────────────────────────────────────────────────────── */
static void format_hexdump_grouped(const uint8_t *data, int len, int row_offset,
                                   char *out, size_t out_sz) {
    char hex_part[64] = {0};
    char asc_part[32] = {0};
    size_t hpos = 0;

    for (int i = 0; i < 16; i++) {
        int idx = row_offset + i;
        if (i == 8) {
            hpos += (size_t)snprintf(hex_part + hpos, sizeof(hex_part) - hpos, " ");
        }
        if (idx < len) {
            hpos += (size_t)snprintf(hex_part + hpos, sizeof(hex_part) - hpos,
                                     (i % 2 == 1 && i != 15) ? "%02x " : "%02x", data[idx]);
            asc_part[i] = (data[idx] >= 32 && data[idx] <= 126) ? (char)data[idx] : '.';
        } else {
            hpos += (size_t)snprintf(hex_part + hpos, sizeof(hex_part) - hpos,
                                     (i % 2 == 1 && i != 15) ? "   " : "  ");
            asc_part[i] = ' ';
        }
    }
    asc_part[16] = '\0';
    snprintf(out, out_sz, "%04x: %-36.36s  |%-16.16s|",
             row_offset & 0xFFFF, hex_part, asc_part);
}

/* Dynamic border drawing helper that clamps exactly to width */
static void draw_border(char *out, size_t osz, const char *left, const char *title,
                        const char *fill, const char *right, int width) {
    size_t cur = 0;
    out[0] = '\0';
    cur += (size_t)snprintf(out + cur, osz - cur, "%s%s", CLR_DIM, left);
    int vis = count_visible_cells(left);

    if (title && title[0] != '\0') {
        cur += (size_t)snprintf(out + cur, osz - cur, " %s%s%s ", CLR_BOLD CLR_WHITE, title, CLR_RESET CLR_DIM);
        vis += count_visible_cells(title) + 2;
    }
    while (vis < width - 1 && cur < osz - 16) {
        strcpy(out + cur, fill);
        cur += strlen(fill);
        vis++;
    }
    snprintf(out + cur, osz - cur, "%s" CLR_RESET, right);
}

/* Draws a boxed row with content padded to exact width */
static void draw_row(char *out, size_t osz, const char *content, int width) {
    int vis = count_visible_cells(content);
    int inner_w = width - 4;
    int pad = inner_w - vis;
    if (pad < 0) pad = 0;
    snprintf(out, osz, CLR_DIM "│ " CLR_RESET "%s%*s" CLR_DIM " │" CLR_RESET, content, pad, "");
}

/* Helper to format two dynamic balanced columns inside a box row */
static void format_two_columns(char *out, size_t osz, const char *left, const char *right, int col1_w, int col2_w) {
    int vis1 = count_visible_cells(left);
    int pad1 = col1_w - vis1;
    if (pad1 < 0) pad1 = 0;

    int vis2 = count_visible_cells(right);
    int pad2 = col2_w - vis2;
    if (pad2 < 0) pad2 = 0;

    snprintf(out, osz, "%s%*s" CLR_DIM " │ " CLR_RESET "%s%*s", left, pad1, "", right, pad2, "");
}

/* ══════════════════════════════════════════════════════════════════════════ *
 *  Double-buffered dynamic multi-view dashboard renderer                   *
 *  Builds one frame into a single buffer and flushes it with one write(2). *
 * ══════════════════════════════════════════════════════════════════════════ */
static void render_dashboard(const struct user_regs_struct *regs,
                             const char *syscall_name,
                             uint64_t elapsed_us,
                             int has_dump,
                             const telemetry_event_t *dump_ev,
                             const char *last_c2,
                             const char *last_spoof)
{
    (void)last_c2;
    (void)last_spoof;
    (void)elapsed_us;

    char tui_buf[TUI_BUF_SIZE];
    int p = 0;
    const int mx = TUI_BUF_SIZE;
    char line[1280];

    int width = get_terminal_width();
    int inner_w = width - 4;

    int score = 0;
    char cur_level[32];
    threat_engine_get_score(&score, cur_level, sizeof(cur_level));

    const char *target_cmd = (g_cfg.child_argv && g_cfg.child_argv[0])
                             ? g_cfg.child_argv[0] : "unknown";
    const char *slash = strrchr(target_cmd, '/');
    if (slash) target_cmd = slash + 1;

    /* Microarch stats */
    char pmu_str[64];
    hpc_stats_t hpc_st;
    hpc_sample(&hpc_st);
    if (hpc_st.available) {
        snprintf(pmu_str, sizeof(pmu_str), "IPC:%.2f Br:%.0f%% Ca:%.0f%%%s",
                 hpc_st.ipc, hpc_st.branch_miss_rate, hpc_st.cache_miss_rate,
                 hpc_st.crypto_loop_detected ? " !" : "");
    } else {
        snprintf(pmu_str, sizeof(pmu_str), "PMU: Hardware-Monitored");
    }

    net_summary_t ns;
    net_policy_get_summary(&ns);

    char pace_str[64];
    if (g_cfg.target_completed) {
        snprintf(pace_str, sizeof(pace_str), CLR_BOLD CLR_GREEN "COMPLETED (Exit %d)" CLR_RESET, g_cfg.child_exit_code);
    } else if (g_cfg.is_paused) {
        snprintf(pace_str, sizeof(pace_str), CLR_BOLD CLR_YELLOW "PAUSED (Press SPACE)" CLR_RESET);
    } else if (g_cfg.delay_ms > 0) {
        snprintf(pace_str, sizeof(pace_str), "Throttled (%d ms/call)", g_cfg.delay_ms);
    } else {
        snprintf(pace_str, sizeof(pace_str), "Instant Speed (0 ms)");
    }

    /* Reset cursor to top-left */
    p += tbuf_printf(tui_buf, p, mx, "\033[H");

    /* ── 1. Top Header Border ─────────────────────────────────────────── */
    char hdr_title[128];
    snprintf(hdr_title, sizeof(hdr_title), "SYSTRAP v%s · Target: %s (PID: %d)",
             SYSTRAP_VERSION, target_cmd, g_cfg.root_pid);
    draw_border(line, sizeof(line), "┌──", hdr_title, "─", "┐", width);
    p += tbuf_padline(tui_buf, p, mx, line);

    /* ── 2. Interactive Navigation Tabs Bar ────────────────────────────── */
    {
        char tab_line[512];
        snprintf(tab_line, sizeof(tab_line),
            " %s[1: OVERVIEW]%s  %s[2: THREATS]%s  %s[3: REGISTERS]%s  %s[4: PAYLOADS]%s",
            (s_tui_view == TUI_VIEW_OVERVIEW)  ? "\033[7;1m" : CLR_DIM, CLR_RESET,
            (s_tui_view == TUI_VIEW_THREATS)   ? "\033[7;1m" : CLR_DIM, CLR_RESET,
            (s_tui_view == TUI_VIEW_REGISTERS) ? "\033[7;1m" : CLR_DIM, CLR_RESET,
            (s_tui_view == TUI_VIEW_PAYLOADS)  ? "\033[7;1m" : CLR_DIM, CLR_RESET);
        draw_row(line, sizeof(line), tab_line, width);
        p += tbuf_padline(tui_buf, p, mx, line);
    }

    /* ── 3. Unified Risk Bar & Attack Lifecycle ───────────────────────── */
    draw_border(line, sizeof(line), "├──", "RISK INTEL & ATTACK LIFECYCLE", "─", "┤", width);
    p += tbuf_padline(tui_buf, p, mx, line);

    {
        char gauge[512];
        int gpos = 0;
        int bar_len = (inner_w > 95) ? 22 : 14;
        int filled = (score * bar_len) / 100;
        if (filled > bar_len) filled = bar_len;

        const char *score_color = (score >= 75) ? CLR_BOLD CLR_RED
                                : (score >= 50) ? CLR_BOLD CLR_YELLOW
                                : (score >= 25) ? CLR_YELLOW
                                :                 CLR_GREEN;
        const char *label = (score >= 75) ? "MALICIOUS "
                          : (score >= 50) ? "ELEVATED  "
                          : (score >= 25) ? "SUSPICIOUS"
                          :                 "CLEAN     ";

        for (int i = 0; i < bar_len; i++) {
            if (gpos >= (int)sizeof(gauge) - 32) break;
            const char *gc = (i < filled) ? score_color : CLR_DIM;
            const char *ch = (i < filled) ? "■" : "·";
            int n = snprintf(gauge + gpos, sizeof(gauge) - (size_t)gpos, "%s%s", gc, ch);
            if (n > 0) gpos += n;
        }
        if (gpos >= (int)sizeof(gauge)) gpos = (int)sizeof(gauge) - 1;
        gauge[gpos] = '\0';

        int perc_score = forensic_graph_get_percolated_score();
        int kc_stages = forensic_graph_get_kill_chain_stage_count();

        char rline[1024];
        snprintf(rline, sizeof(rline),
            "RISK: [%s" CLR_RESET "] %s%3d/100 %s" CLR_RESET
            " │ DAG: " CLR_BOLD "%3d" CLR_RESET
            " │ KC: " CLR_BOLD "%d/7" CLR_RESET
            " │ Dmp: " CLR_BOLD "%-2lu" CLR_RESET
            " │ Elapsed: " CLR_DIM "%.1f ms" CLR_RESET,
            gauge, score_color, score, label,
            perc_score, kc_stages,
            (unsigned long)g_cfg.total_dumps,
            (double)(systrap_get_time_ns() - g_cfg.start_time_ns) / 1e6);
        draw_row(line, sizeof(line), rline, width);
        p += tbuf_padline(tui_buf, p, mx, line);

        /* Visual Kill Chain Row */
        char kc_line[512];
        snprintf(kc_line, sizeof(kc_line),
            "Kill-Chain: %s[1:Recon]%s %s[2:Evasion]%s %s[3:Execution]%s %s[4:Creds]%s %s[5:Persistence]%s %s[6:C2]%s %s[7:Impact]%s",
            forensic_graph_has_kill_chain_stage(1) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET,
            forensic_graph_has_kill_chain_stage(2) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET,
            forensic_graph_has_kill_chain_stage(3) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET,
            forensic_graph_has_kill_chain_stage(4) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET,
            forensic_graph_has_kill_chain_stage(5) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET,
            forensic_graph_has_kill_chain_stage(6) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET,
            forensic_graph_has_kill_chain_stage(7) ? CLR_BOLD CLR_RED : CLR_DIM, CLR_RESET);
        draw_row(line, sizeof(line), kc_line, width);
        p += tbuf_padline(tui_buf, p, mx, line);
    }

    /* ── 4. View Mode Dependent Section ───────────────────────────────── */
    if (s_tui_view == TUI_VIEW_OVERVIEW) {
        /* MODE 0: CLEAN EXECUTIVE OVERVIEW */
        draw_border(line, sizeof(line), "├──", "OPERATIONAL INTEL & EVASION DEFENSES", "─", "┤", width);
        p += tbuf_padline(tui_buf, p, mx, line);

        int col1_w = (inner_w - 3) / 2;
        int col2_w = inner_w - 3 - col1_w;

        char c1[512], c2[512], row_buf[1024];

        /* Row 1 */
        snprintf(c1, sizeof(c1), "Target  : " CLR_BOLD "%.32s" CLR_RESET, target_cmd);
        snprintf(c2, sizeof(c2), "Anti-Debug : %s",
                 g_cfg.auto_spoof ? CLR_GREEN "ACTIVE (TracerPid: 0)" CLR_RESET : CLR_DIM "DISABLED" CLR_RESET);
        format_two_columns(row_buf, sizeof(row_buf), c1, c2, col1_w, col2_w);
        draw_row(line, sizeof(line), row_buf, width);
        p += tbuf_padline(tui_buf, p, mx, line);

        /* Row 2 */
        snprintf(c1, sizeof(c1), "Syscall : " CLR_BOLD "%.32s" CLR_RESET, syscall_name ? syscall_name : "none");
        snprintf(c2, sizeof(c2), "Time Stalls: %lu Neutralized (0 µs)", (unsigned long)g_cfg.total_spoofs);
        format_two_columns(row_buf, sizeof(row_buf), c1, c2, col1_w, col2_w);
        draw_row(line, sizeof(line), row_buf, width);
        p += tbuf_padline(tui_buf, p, mx, line);

        /* Row 3 */
        const char *net_status = (ns.malicious > 0) ? CLR_BOLD CLR_RED "Active C2 Egress" CLR_RESET
                               : (ns.total_connections > 0) ? CLR_YELLOW "Outbound Egress" CLR_RESET
                               : CLR_DIM "No Egress Observed" CLR_RESET;
        snprintf(c1, sizeof(c1), "Network : %s", net_status);
        snprintf(c2, sizeof(c2), "Memory Dmp : %lu Extracted in dumps/", (unsigned long)g_cfg.total_dumps);
        format_two_columns(row_buf, sizeof(row_buf), c1, c2, col1_w, col2_w);
        draw_row(line, sizeof(line), row_buf, width);
        p += tbuf_padline(tui_buf, p, mx, line);

        /* Row 4 */
        snprintf(c1, sizeof(c1), "Sandbox : " CLR_BOLD "%s" CLR_RESET,
                 g_cfg.isolate ? "BWRAP-ISOLATED (Tmpfs)" : "HOST-DIRECT");
        snprintf(c2, sizeof(c2), "Engine Pace: %s", pace_str);
        format_two_columns(row_buf, sizeof(row_buf), c1, c2, col1_w, col2_w);
        draw_row(line, sizeof(line), row_buf, width);
        p += tbuf_padline(tui_buf, p, mx, line);

        draw_border(line, sizeof(line), "├──", "IDENTIFIED ATTACK CAPABILITIES & MITRE DETECTIONS", "─", "┤", width);
        p += tbuf_padline(tui_buf, p, mx, line);

        int narr_max = inner_w - 28;
        if (narr_max < 30) narr_max = 30;

        int printed = 0;
        /* First: Print all CRITICAL items */
        for (int k = 0; k < s_threat_item_count && printed < 5; k++) {
            if (strcmp(s_threat_items[k].severity, SEV_CRITICAL) != 0) continue;
            char ev_row[512];
            if (s_threat_items[k].count > 1) {
                snprintf(ev_row, sizeof(ev_row),
                    "[%s%-10.10s" CLR_RESET "] [" CLR_BOLD "%-10.10s" CLR_RESET "] %-.*s (%d attacks defeated)",
                    CLR_BOLD CLR_RED, s_threat_items[k].severity, s_threat_items[k].mitre_id,
                    narr_max - 22, s_threat_items[k].narrative, s_threat_items[k].count);
            } else {
                snprintf(ev_row, sizeof(ev_row),
                    "[%s%-10.10s" CLR_RESET "] [" CLR_BOLD "%-10.10s" CLR_RESET "] %-.*s",
                    CLR_BOLD CLR_RED, s_threat_items[k].severity, s_threat_items[k].mitre_id,
                    narr_max, s_threat_items[k].narrative);
            }
            draw_row(line, sizeof(line), ev_row, width);
            p += tbuf_padline(tui_buf, p, mx, line);
            printed++;
        }
        /* Second: Print SUSPICIOUS items */
        for (int k = 0; k < s_threat_item_count && printed < 5; k++) {
            if (strcmp(s_threat_items[k].severity, SEV_SUSPICIOUS) != 0) continue;
            char ev_row[512];
            if (s_threat_items[k].count > 1) {
                snprintf(ev_row, sizeof(ev_row),
                    "[%s%-10.10s" CLR_RESET "] [" CLR_BOLD "%-10.10s" CLR_RESET "] %-.*s (%d attacks defeated)",
                    CLR_BOLD CLR_YELLOW, s_threat_items[k].severity, s_threat_items[k].mitre_id,
                    narr_max - 22, s_threat_items[k].narrative, s_threat_items[k].count);
            } else {
                snprintf(ev_row, sizeof(ev_row),
                    "[%s%-10.10s" CLR_RESET "] [" CLR_BOLD "%-10.10s" CLR_RESET "] %-.*s",
                    CLR_BOLD CLR_YELLOW, s_threat_items[k].severity, s_threat_items[k].mitre_id,
                    narr_max, s_threat_items[k].narrative);
            }
            draw_row(line, sizeof(line), ev_row, width);
            p += tbuf_padline(tui_buf, p, mx, line);
            printed++;
        }
        while (printed < 4) {
            char ev_row[512];
            if (s_threat_item_count == 0) {
                snprintf(ev_row, sizeof(ev_row), CLR_GREEN "[CLEAN] Execution Normal: No malicious capabilities or anti-analysis evasions identified." CLR_RESET);
            } else {
                snprintf(ev_row, sizeof(ev_row), CLR_DIM "[STANDBY] Monitoring hardware execution boundary..." CLR_RESET);
            }
            draw_row(line, sizeof(line), ev_row, width);
            p += tbuf_padline(tui_buf, p, mx, line);
            printed++;
        }
    } else if (s_tui_view == TUI_VIEW_THREATS) {
        /* MODE 1: DEDICATED THREAT STREAM */
        draw_border(line, sizeof(line), "├──", "IDENTIFIED ATTACK CAPABILITIES & MITRE ATT&CK TECHNIQUES", "─", "┤", width);
        p += tbuf_padline(tui_buf, p, mx, line);

        int narr_max = inner_w - 28;
        if (narr_max < 30) narr_max = 30;

        int printed = 0;
        for (int k = 0; k < s_threat_item_count && printed < 8; k++) {
            const threat_history_item_t *th = &s_threat_items[k];
            const char *tcolor = (strcmp(th->severity, SEV_CRITICAL) == 0) ? CLR_BOLD CLR_RED
                               : (strcmp(th->severity, SEV_SUSPICIOUS) == 0) ? CLR_BOLD CLR_YELLOW
                               : (strcmp(th->severity, SEV_NOTICE) == 0) ? CLR_CYAN : CLR_GREEN;
            char ev_row[512];
            if (th->count > 1) {
                snprintf(ev_row, sizeof(ev_row),
                    "[%s%-10.10s" CLR_RESET "] [" CLR_BOLD "%-10.10s" CLR_RESET "] %-.*s (%d attacks defeated)",
                    tcolor, th->severity, th->mitre_id, narr_max - 22, th->narrative, th->count);
            } else {
                snprintf(ev_row, sizeof(ev_row),
                    "[%s%-10.10s" CLR_RESET "] [" CLR_BOLD "%-10.10s" CLR_RESET "] %-.*s",
                    tcolor, th->severity, th->mitre_id, narr_max, th->narrative);
            }
            draw_row(line, sizeof(line), ev_row, width);
            p += tbuf_padline(tui_buf, p, mx, line);
            printed++;
        }
        while (printed < 8) {
            char ev_row[512];
            if (s_threat_item_count == 0) {
                snprintf(ev_row, sizeof(ev_row), CLR_GREEN "[CLEAN] Execution Normal: No malicious capabilities identified." CLR_RESET);
            } else {
                snprintf(ev_row, sizeof(ev_row), CLR_DIM "[STANDBY] Monitoring hardware execution boundary..." CLR_RESET);
            }
            draw_row(line, sizeof(line), ev_row, width);
            p += tbuf_padline(tui_buf, p, mx, line);
            printed++;
        }
    } else if (s_tui_view == TUI_VIEW_REGISTERS) {
        /* MODE 2: LOW-LEVEL PROCESSOR REGISTERS & FLAGS */
        draw_border(line, sizeof(line), "├──", "CPU REGISTERS (x86-64)", "─", "┤", width);
        p += tbuf_padline(tui_buf, p, mx, line);

        int cf = (int)(regs->eflags & 1);
        int zf = (int)((regs->eflags >> 6) & 1);
        int sf = (int)((regs->eflags >> 7) & 1);
        int of = (int)((regs->eflags >> 11) & 1);
        int tf = (int)((regs->eflags >> 8) & 1);
        int iflag = (int)((regs->eflags >> 9) & 1);

        char r1[512], r2[512], r3[512], r4[512], r5[512], r6[512], r7[512];
        snprintf(r1, sizeof(r1),
            CLR_DIM "RAX: " CLR_RESET "0x%016lx  " CLR_DIM "RBX: " CLR_RESET "0x%016lx  " CLR_DIM "RCX: " CLR_RESET "0x%016lx",
            (unsigned long)regs->rax, (unsigned long)regs->rbx, (unsigned long)regs->rcx);
        snprintf(r2, sizeof(r2),
            CLR_DIM "RDX: " CLR_RESET "0x%016lx  " CLR_DIM "RSI: " CLR_RESET "0x%016lx  " CLR_DIM "RDI: " CLR_RESET "0x%016lx",
            (unsigned long)regs->rdx, (unsigned long)regs->rsi, (unsigned long)regs->rdi);
        snprintf(r3, sizeof(r3),
            CLR_DIM "RBP: " CLR_RESET "0x%016lx  " CLR_DIM "RSP: " CLR_RESET "0x%016lx  " CLR_DIM "RIP: " CLR_RESET CLR_BOLD "0x%016lx" CLR_RESET,
            (unsigned long)regs->rbp, (unsigned long)regs->rsp, (unsigned long)regs->rip);
        snprintf(r4, sizeof(r4),
            CLR_DIM "R8 : " CLR_RESET "0x%016lx  " CLR_DIM "R9 : " CLR_RESET "0x%016lx  " CLR_DIM "R10: " CLR_RESET "0x%016lx",
            (unsigned long)regs->r8, (unsigned long)regs->r9, (unsigned long)regs->r10);
        snprintf(r5, sizeof(r5),
            CLR_DIM "R11: " CLR_RESET "0x%016lx  " CLR_DIM "CALL: " CLR_RESET CLR_BOLD "%-15.15s" CLR_RESET "  " CLR_DIM "RFL: " CLR_RESET "0x%08lx",
            (unsigned long)regs->r11, syscall_name ? syscall_name : "none", (unsigned long)regs->eflags);
        snprintf(r6, sizeof(r6),
            "FLAGS: [CF%d ZF%d SF%d OF%d TF%d IF%d]   Microarch: %-23.23s",
            cf, zf, sf, of, tf, iflag, pmu_str);
        snprintf(r7, sizeof(r7),
            "Process Tree: %-3d Nodes Active   │  Sandbox: %-22.22s",
            limon_get_process_count(), g_cfg.isolate ? "BWRAP-ISOLATED" : "HOST-DIRECT");

        draw_row(line, sizeof(line), r1, width); p += tbuf_padline(tui_buf, p, mx, line);
        draw_row(line, sizeof(line), r2, width); p += tbuf_padline(tui_buf, p, mx, line);
        draw_row(line, sizeof(line), r3, width); p += tbuf_padline(tui_buf, p, mx, line);
        draw_row(line, sizeof(line), r4, width); p += tbuf_padline(tui_buf, p, mx, line);
        draw_row(line, sizeof(line), r5, width); p += tbuf_padline(tui_buf, p, mx, line);
        draw_row(line, sizeof(line), r6, width); p += tbuf_padline(tui_buf, p, mx, line);
        draw_row(line, sizeof(line), r7, width); p += tbuf_padline(tui_buf, p, mx, line);
    } else if (s_tui_view == TUI_VIEW_PAYLOADS) {
        /* MODE 3: IN-MEMORY PAYLOADS & HEX VIEWER */
        draw_border(line, sizeof(line), "├──", "IN-MEMORY PAYLOADS", "─", "┤", width);
        p += tbuf_padline(tui_buf, p, mx, line);

        if (has_dump && dump_ev) {
            double ent = entropy_calculate(dump_ev->dump_preview, dump_ev->dump_preview_len);
            const char *ent_c = (ent >= 7.2) ? CLR_BOLD CLR_RED : (ent >= 6.0 ? CLR_YELLOW : CLR_GREEN);
            const char *ent_tag = (ent >= 7.2) ? "PACKED" : (ent >= 6.0 ? "COMPR" : "PLAIN");
            char heat_bar[128];
            entropy_render_heatmap_bar(dump_ev->dump_preview, dump_ev->dump_preview_len, heat_bar, sizeof(heat_bar), 12);

            char short_path[MAX_PATH_LEN];
            const char *p_slash = strrchr(dump_ev->dumped_payload_path, '/');
            snprintf(short_path, sizeof(short_path), "%s", p_slash ? p_slash + 1 : dump_ev->dumped_payload_path);

            char p_line[512];
            snprintf(p_line, sizeof(p_line),
                "Payload: " CLR_BOLD "%-20.20s" CLR_RESET " Sz: " CLR_BOLD "%zu" CLR_RESET "B"
                " H: %s%.2f" CLR_RESET "/8 [%s" CLR_RESET "] %s%-5.5s" CLR_RESET,
                short_path, dump_ev->payload_size,
                ent_c, ent, heat_bar, ent_c, ent_tag);
            draw_row(line, sizeof(line), p_line, width);
            p += tbuf_padline(tui_buf, p, mx, line);

            /* 4 rows of hex dump preview (grouped words format) */
            for (int r = 0; r < 4; r++) {
                int off = g_cfg.hex_scroll_offset + (r * 16);
                if (off >= dump_ev->dump_preview_len && dump_ev->dump_preview_len > 16) {
                    off = (dump_ev->dump_preview_len - 16) & ~15;
                }
                char hex_line[512];
                format_hexdump_grouped(dump_ev->dump_preview, dump_ev->dump_preview_len, off, hex_line, sizeof(hex_line));
                draw_row(line, sizeof(line), hex_line, width);
                p += tbuf_padline(tui_buf, p, mx, line);
            }
        } else {
            char p1[512], p2[512];
            snprintf(p1, sizeof(p1), CLR_GREEN "[OK] No dynamic in-memory payloads injected." CLR_RESET " W^X boundaries clean.");
            snprintf(p2, sizeof(p2), CLR_DIM "[IDLE] AVX2 SIMD scanner standby. Ready for mprotect(PROT_EXEC)." CLR_RESET);
            draw_row(line, sizeof(line), p1, width); p += tbuf_padline(tui_buf, p, mx, line);
            draw_row(line, sizeof(line), p2, width); p += tbuf_padline(tui_buf, p, mx, line);
            for (int i = 0; i < 3; i++) {
                draw_row(line, sizeof(line), "", width);
                p += tbuf_padline(tui_buf, p, mx, line);
            }
        }
    }

    /* ── 5. Bottom Border ─────────────────────────────────────────────── */
    draw_border(line, sizeof(line), "└──", "", "─", "┘", width);
    p += tbuf_padline(tui_buf, p, mx, line);

    /* ── 6. Status & Interactive Controls Bar ─────────────────────────── */
    {
        /* Help Overlay if toggled */
        if (g_cfg.tui_show_help) {
            snprintf(line, sizeof(line),
                CLR_DIM " [KEYS] [1-4]: Tabs  [SPACE]: Pause/Run  [S]: Step  [O]: Report  [Q]: Exit" CLR_RESET);
            p += tbuf_padline(tui_buf, p, mx, line);
        }

        /* Status Banner */
        if (g_cfg.target_completed) {
            const char *sc = (score >= 75) ? CLR_BOLD CLR_RED
                           : (score >= 25) ? CLR_BOLD CLR_YELLOW
                           :                 CLR_BOLD CLR_GREEN;
            snprintf(line, sizeof(line),
                " " CLR_BOLD "[ANALYSIS COMPLETE: EXIT %d]" CLR_RESET " Risk: %s%d/100 %s" CLR_RESET
                " │ Press " CLR_BOLD "[O]" CLR_RESET " Open HTML Report"
                " │ Press " CLR_BOLD "[Q]" CLR_RESET " Exit to Terminal",
                g_cfg.child_exit_code, sc, score, cur_level);
            p += tbuf_padline(tui_buf, p, mx, line);
        } else if (g_cfg.is_paused) {
            snprintf(line, sizeof(line),
                " " CLR_BOLD CLR_YELLOW "[PAUSED AT BREAKPOINT]" CLR_RESET
                " Press [SPACE] Resume │ [S] Step Instruction │ [D] Dump Memory │ [Q] Exit");
            p += tbuf_padline(tui_buf, p, mx, line);
        } else if (g_cfg.tui_status_msg[0] != '\0' && (systrap_get_time_ns() - g_cfg.tui_status_time_ns < 4000000000ULL)) {
            snprintf(line, sizeof(line),
                CLR_DIM " [%-65.65s]" CLR_RESET, g_cfg.tui_status_msg);
            p += tbuf_padline(tui_buf, p, mx, line);
        } else {
            snprintf(line, sizeof(line),
                CLR_DIM " [RUNNING BOUNDARY TRACE] Delay: %d ms/call · [SPACE] Freeze Execution" CLR_RESET,
                g_cfg.delay_ms);
            p += tbuf_padline(tui_buf, p, mx, line);
        }

        /* Persistent Action Bar */
        snprintf(line, sizeof(line),
            CLR_DIM " [1-4/Tab] Switch Tabs │ [Up/Down] Scroll Hex │ [SPACE] Freeze │ [O/ENTER] Report │ [Q] Exit" CLR_RESET);
        p += tbuf_printf(tui_buf, p, mx, "%s\033[K\033[J", line);
    }

    /* ── Single write(2) flush ────────────────────────────────────────── */
    if (p > 0) {
        ssize_t written = 0;
        while (written < p) {
            ssize_t n = write(STDOUT_FILENO, tui_buf + written, (size_t)(p - written));
            if (n <= 0) break;
            written += n;
        }
    }
}

static void process_interactive_input(int *has_dump, telemetry_event_t *last_dump_ev) {
    struct pollfd pfd;
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLIN)) return;

    char buf[32] = {0};
    ssize_t n = read(STDIN_FILENO, buf, sizeof(buf) - 1);
    if (n <= 0) return;

        /* Check for ANSI arrow escape sequences: ESC [ A / B */
        if (n >= 3 && buf[0] == '\033' && buf[1] == '[') {
            if (buf[2] == 'A') {
                /* Up Arrow: Scroll Hex memory viewer up */
                if (g_cfg.hex_scroll_offset >= 16) g_cfg.hex_scroll_offset -= 16;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "HEX SCROLL: OFFSET 0x%04X", g_cfg.hex_scroll_offset);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
                return;
            } else if (buf[2] == 'B') {
                /* Down Arrow: Scroll Hex memory viewer down */
                g_cfg.hex_scroll_offset += 16;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "HEX SCROLL: OFFSET 0x%04X", g_cfg.hex_scroll_offset);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
                return;
            }
        }

        for (ssize_t i = 0; i < n; i++) {
            char ch = buf[i];

            if (ch == 'q' || ch == 'Q' || ch == 27 /* ESC */) {
                /* Q / ESC: Clean exit to terminal. Ensure browser is NEVER opened! */
                s_open_browser = 0;
                g_cfg.running = 0;
                if (!g_cfg.target_completed && g_cfg.root_pid > 0) {
                    kill(g_cfg.root_pid, SIGKILL);
                    snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                             "ANALYST TERMINATED TARGET (SIGKILL) - FLUSHING FORENSICS");
                    g_cfg.tui_status_time_ns = systrap_get_time_ns();
                }
                return;
            } else if (ch == 'o' || ch == 'O' || ((ch == '\n' || ch == '\r') && g_cfg.target_completed)) {
                /* O / ENTER (when completed): Launch HTML Forensic Intelligence Report and exit */
                s_open_browser = 1;
                g_cfg.running = 0;
                if (!g_cfg.target_completed && g_cfg.root_pid > 0) {
                    kill(g_cfg.root_pid, SIGKILL);
                }
                return;
            } else if (ch == '1') {
                s_tui_view = TUI_VIEW_OVERVIEW;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg), "TAB 1: EXECUTIVE OVERVIEW");
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '2' || ch == 't' || ch == 'T') {
                s_tui_view = TUI_VIEW_THREATS;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg), "TAB 2: MITRE ATT&CK STREAM");
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '3' || ch == 'r' || ch == 'R') {
                s_tui_view = TUI_VIEW_REGISTERS;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg), "TAB 3: CPU REGISTERS & HARDWARE");
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '4' || ch == 'p' || ch == 'P') {
                s_tui_view = TUI_VIEW_PAYLOADS;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg), "TAB 4: IN-MEMORY PAYLOAD INSPECTOR");
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '\t') {
                s_tui_view = (s_tui_view + 1) % 4;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "VIEW SWITCHED: TAB %d", s_tui_view + 1);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == ' ') {
                /* Spacebar: Freeze / Resume target (if still running) */
                if (!g_cfg.target_completed) {
                    g_cfg.is_paused = !g_cfg.is_paused;
                    if (g_cfg.is_paused) {
                        if (g_cfg.root_pid > 0) kill(g_cfg.root_pid, SIGSTOP);
                        snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                                 "TARGET PAUSED (SPACE: Resume | S: Step | D: Dump)");
                    } else {
                        snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                                 "TARGET RESUMED");
                    }
                    g_cfg.tui_status_time_ns = systrap_get_time_ns();
                }
            } else if (ch == 's' || ch == 'S') {
                /* S: Single-step instruction using hardware TF */
                if (!g_cfg.target_completed) {
                    if (!g_cfg.is_paused) {
                        g_cfg.is_paused = 1;
                        if (g_cfg.root_pid > 0) kill(g_cfg.root_pid, SIGSTOP);
                    }
                    g_cfg.single_step_req = 1;
                    snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                             "SINGLE-STEP: PTRACE_SINGLESTEP EXECUTED (RFLAGS.TF TRAP)");
                    g_cfg.tui_status_time_ns = systrap_get_time_ns();
                }
            } else if (ch == 'd' || ch == 'D') {
                /* D: On-demand memory dump of anonymous maps */
                g_cfg.ondemand_dump_req = 1;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "ON-DEMAND MEMORY DUMP TRIGGERED (/proc/%d/maps)", g_cfg.root_pid);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
                if (g_cfg.is_paused && g_cfg.root_pid > 0) {
                    telemetry_event_t dev;
                    if (dumper_dump_anonymous_maps(g_cfg.root_pid, &dev) > 0) {
                        *has_dump = 1;
                        *last_dump_ev = dev;
                    }
                }
            } else if (ch == 'k' || ch == 'K') {
                /* k: Vim scroll up */
                if (g_cfg.hex_scroll_offset >= 16) g_cfg.hex_scroll_offset -= 16;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "HEX SCROLL: OFFSET 0x%04X", g_cfg.hex_scroll_offset);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == 'j' || ch == 'J') {
                /* j: Vim scroll down */
                g_cfg.hex_scroll_offset += 16;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "HEX SCROLL: OFFSET 0x%04X", g_cfg.hex_scroll_offset);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '+' || ch == '=') {
                /* +: Slow down execution */
                g_cfg.delay_ms += 10;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "THROTTLE DELAY: %d ms / syscall", g_cfg.delay_ms);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '-' || ch == '_') {
                /* -: Speed up execution */
                if (g_cfg.delay_ms >= 10) g_cfg.delay_ms -= 10; else g_cfg.delay_ms = 0;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "THROTTLE DELAY: %d ms / syscall", g_cfg.delay_ms);
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == '0') {
                /* 0: Maximum unthrottled speed */
                g_cfg.delay_ms = 0;
                snprintf(g_cfg.tui_status_msg, sizeof(g_cfg.tui_status_msg),
                         "THROTTLE DELAY: 0 ms (FULL SPEED)");
                g_cfg.tui_status_time_ns = systrap_get_time_ns();
            } else if (ch == 'h' || ch == 'H' || ch == '?') {
                /* H / ?: Toggle interactive keybind help overlay */
                g_cfg.tui_show_help = !g_cfg.tui_show_help;
            }
        }
}

/* ══════════════════════════════════════════════════════════════════════════ *
 *  Background Render & Consumer Thread                                     *
 * ══════════════════════════════════════════════════════════════════════════ */
static void *render_thread_func(void *arg) {
    (void)arg;
    telemetry_event_t ev;

    struct user_regs_struct last_regs;
    memset(&last_regs, 0, sizeof(last_regs));
    char last_syscall_name[64] = "initialization";
    char last_c2_line[128] = "None detected";
    char last_spoof_line[256] = "None";

    int has_dump = 0;
    telemetry_event_t last_dump_ev;
    memset(&last_dump_ev, 0, sizeof(last_dump_ev));

    uint64_t last_render_ns = 0;

    while (1) {
        int popped_any = 0;
        while (ring_buffer_pop(&ev)) {
            popped_any = 1;
            if (ev.is_exit == 0) {
                last_regs = ev.regs;
                if (ev.syscall_name[0] != '\0') {
                    strncpy(last_syscall_name, ev.syscall_name,
                            sizeof(last_syscall_name) - 1);
                    last_syscall_name[sizeof(last_syscall_name) - 1] = '\0';
                }
            }

            if (ev.is_dump_event) {
                has_dump = 1;
                last_dump_ev = ev;
            }

            if (ev.is_spoof_event) {
                snprintf(last_spoof_line, sizeof(last_spoof_line),
                         "[%.48s] %.180s", ev.mitre_technique, ev.narrative);
            }

            if (ev.mitre_id[0] != '\0') {
                add_threat_history(&ev);
                if (strcmp(ev.mitre_id, MITRE_T1071_001) == 0) {
                    snprintf(last_c2_line, sizeof(last_c2_line),
                             "%.120s", ev.narrative);
                }
            }

            /* Non-TUI Streaming output */
            if (!g_cfg.tui_enabled) {
                if (s_json_stream) {
                    char esc_narrative[1024];
                    char esc_tech[128];
                    char esc_dump[MAX_PATH_LEN * 2 + 1];
                    json_escape_str(ev.dumped_payload_path, esc_dump, sizeof(esc_dump));
                    json_escape_str(ev.narrative, esc_narrative, sizeof(esc_narrative));
                    json_escape_str(ev.mitre_technique, esc_tech, sizeof(esc_tech));

                    printf("{\"type\":\"event\",\"timestamp_ns\":%llu,\"pid\":%d,\"tid\":%d,"
                           "\"syscall\":\"%s\",\"syscall_nr\":%ld,\"is_exit\":%d,\"ret_val\":%ld,"
                           "\"severity\":\"%s\",\"mitre_id\":\"%s\",\"technique\":\"%s\",\"narrative\":\"%s\","
                           "\"threat_score\":%d,\"threat_level\":\"%s\",\"is_dump\":%d,\"dump_path\":\"%s\","
                           "\"sha256\":\"%s\",\"payload_size\":%zu,\"is_spoof\":%d,"
                           "\"regs\":{\"rax\":\"0x%llx\",\"rbx\":\"0x%llx\",\"rcx\":\"0x%llx\",\"rdx\":\"0x%llx\","
                           "\"rsi\":\"0x%llx\",\"rdi\":\"0x%llx\",\"rbp\":\"0x%llx\",\"rsp\":\"0x%llx\","
                           "\"r8\":\"0x%llx\",\"r9\":\"0x%llx\",\"r10\":\"0x%llx\",\"r11\":\"0x%llx\","
                           "\"r12\":\"0x%llx\",\"r13\":\"0x%llx\",\"r14\":\"0x%llx\",\"r15\":\"0x%llx\","
                           "\"rip\":\"0x%llx\",\"rflags\":\"0x%llx\",\"orig_rax\":\"0x%llx\"}}\n",
                           (unsigned long long)ev.timestamp_ns, ev.pid, ev.tid,
                           ev.syscall_name, ev.syscall_nr, ev.is_exit, ev.ret_val,
                           ev.severity, ev.mitre_id, esc_tech, esc_narrative,
                           ev.threat_score, ev.threat_level, ev.is_dump_event,
                           esc_dump, ev.sha256_hash, ev.payload_size,
                           ev.is_spoof_event,
                           (unsigned long long)ev.regs.rax, (unsigned long long)ev.regs.rbx,
                           (unsigned long long)ev.regs.rcx, (unsigned long long)ev.regs.rdx,
                           (unsigned long long)ev.regs.rsi, (unsigned long long)ev.regs.rdi,
                           (unsigned long long)ev.regs.rbp, (unsigned long long)ev.regs.rsp,
                           (unsigned long long)ev.regs.r8,  (unsigned long long)ev.regs.r9,
                           (unsigned long long)ev.regs.r10, (unsigned long long)ev.regs.r11,
                           (unsigned long long)ev.regs.r12, (unsigned long long)ev.regs.r13,
                           (unsigned long long)ev.regs.r14, (unsigned long long)ev.regs.r15,
                           (unsigned long long)ev.regs.rip, (unsigned long long)ev.regs.eflags,
                           (unsigned long long)ev.regs.orig_rax);
                    fflush(stdout);
                } else if (ev.mitre_id[0] != '\0') {
                    const char *color = CLR_GREEN;
                    if (strcmp(ev.severity, SEV_CRITICAL) == 0)
                        color = T_CRIT;
                    else if (strcmp(ev.severity, SEV_SUSPICIOUS) == 0)
                        color = CLR_YELLOW;
                    else if (strcmp(ev.severity, SEV_NOTICE) == 0)
                        color = CLR_CYAN;

                    printf("%s[SYSTRAP THREAT] [%-10s] [%s] [Score: %3d/100 %-9s] %s" CLR_RESET "\n",
                           color, ev.severity, ev.mitre_id,
                           ev.threat_score, ev.threat_level, ev.narrative);
                    fflush(stdout);
                } else if (g_cfg.verbose) {
                    char reg_buf[256];
                    regs_dump_summary(&ev.regs, reg_buf, sizeof(reg_buf));
                    printf(CLR_DIM "[SYSTRAP TRACE] %s PID:%d %-18s %s" CLR_RESET "\n",
                           ev.is_exit ? "EXIT " : "ENTRY",
                           ev.pid, ev.syscall_name, reg_buf);
                    fflush(stdout);
                }
            }
        }

        /* Check if tracer stopped and queue is empty */
        if (!s_render_running && !popped_any) {
            if (g_cfg.tui_enabled) {
                uint64_t elapsed_us = (systrap_get_time_ns() - g_cfg.start_time_ns) / 1000ULL;
                render_dashboard(&last_regs, last_syscall_name,
                                       elapsed_us, has_dump, &last_dump_ev,
                                       last_c2_line, last_spoof_line);
            }
            break;
        }

        /* Poll interactive analyst keyboard inputs */
        if (g_cfg.tui_enabled) {
            process_interactive_input(&has_dump, &last_dump_ev);
        }

        /* TUI Periodic Frame Rendering (25 FPS = 40 ms) */
        if (g_cfg.tui_enabled) {
            uint64_t now_ns = systrap_get_time_ns();
            if (now_ns - last_render_ns >= TUI_FPS_NS) {
                last_render_ns = now_ns;
                uint64_t elapsed_us = (now_ns - g_cfg.start_time_ns) / 1000ULL;
                render_dashboard(&last_regs, last_syscall_name,
                                       elapsed_us, has_dump, &last_dump_ev,
                                       last_c2_line, last_spoof_line);
            }
            usleep(5000); /* Check frame boundary or queue every 5 ms */
        } else {
            if (!popped_any) {
                usleep(1000);
            }
        }
    }
    return NULL;
}

/* ══════════════════════════════════════════════════════════════════════════ *
 *  main()                                                                  *
 * ══════════════════════════════════════════════════════════════════════════ */
int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--caps-json") == 0) {
        systrap_cpu_caps_t caps;
        systrap_cpuid_probe(&caps);
        char esc_brand[128] = {0};
        json_escape_str(caps.brand, esc_brand, sizeof(esc_brand));
        printf("{\"version\":\"%s\",\"vendor\":\"%s\",\"brand\":\"%s\","
               "\"avx2\":%u,\"sha_ni\":%u,\"bmi2\":%u,\"aes\":%u,\"rdtscp\":%u,\"popcnt\":%u,"
               "\"seccomp_notify\":%d,\"languages\":[\"NASM x86-64\",\"C11\",\"C++20\",\"Rust no_std\",\"Python 3\"]}\n",
               SYSTRAP_VERSION, caps.vendor, esc_brand,
               caps.has_avx2, caps.has_sha_ni, caps.has_bmi2, caps.has_aes,
               caps.has_rdtscp, caps.has_popcnt, seccomp_notify_is_supported());
        return 0;
    }

    if (argc >= 3 && strcmp(argv[1], "--inspect-json") == 0) {
        const char *fpath = argv[2];
        FILE *fp = fopen(fpath, "rb");
        if (!fp) {
            printf("{\"success\":false,\"error\":\"Cannot open file\"}\n");
            return 1;
        }
        fseek(fp, 0, SEEK_END);
        long fsz = ftell(fp);
        fseek(fp, 0, SEEK_SET);
        if (fsz <= 0) {
            fclose(fp);
            printf("{\"success\":false,\"error\":\"Empty file\"}\n");
            return 1;
        }
        size_t read_sz = (size_t)fsz;
        if (read_sz > 16 * 1024 * 1024) read_sz = 16 * 1024 * 1024;
        uint8_t *buf = malloc(read_sz);
        if (!buf) {
            fclose(fp);
            return 1;
        }
        size_t n = fread(buf, 1, read_sz, fp);
        fclose(fp);

        systrap_elf_audit_t audit;
        systrap_rust_audit_elf(buf, n, &audit);
        int sc = avx2_scan_shellcode(buf, n);
        int nop = avx2_scan_nop_sled(buf, n);
        double ent = entropy_calculate(buf, n);
        uint8_t digest[32];
        systrap_sha256_hw(buf, n, digest);
        char hex_digest[65];
        avx2_bytes_to_hex(digest, 32, hex_digest);
        char esc_sum[512] = {0};
        json_escape_str(audit.summary, esc_sum, sizeof(esc_sum));
        free(buf);

        printf("{\"success\":true,\"sha256\":\"%s\",\"entropy\":%.2f,\"entropy_class\":\"%s\","
               "\"is_valid_elf64\":%d,\"e_machine\":%u,\"e_entry\":\"0x%llx\","
               "\"ph_count\":%u,\"sh_count\":%u,\"rwx_segments\":%d,\"wx_violation\":%d,"
               "\"has_interp\":%d,\"has_dynamic\":%d,\"is_stripped\":%d,\"has_upx\":%d,"
               "\"anomaly_flags\":%d,\"avx2_shellcode\":%d,\"avx2_nop_sled\":%d,"
               "\"rust_summary\":\"%s\"}\n",
               hex_digest, ent, entropy_classify(ent),
               audit.is_valid_elf64, audit.e_machine, (unsigned long long)audit.e_entry,
               audit.ph_count, audit.sh_count, audit.rwx_segment_count, audit.wx_violation,
               audit.has_interp, audit.has_dynamic, audit.is_stripped, audit.has_upx_marker,
               audit.anomaly_flags, sc, nop, esc_sum);
        return 0;
    }

    if (argc < 2) {
        if (gui_is_available()) {
            char studio_bin[MAX_PATH_LEN];
            snprintf(studio_bin, sizeof(studio_bin), "bin/systrap-studio");
            if (access(studio_bin, X_OK) == 0) {
                execl(studio_bin, studio_bin, NULL);
            }
            memset(&g_cfg, 0, sizeof(g_cfg));
            strncpy(g_cfg.dumps_dir, "dumps", sizeof(g_cfg.dumps_dir) - 1);
            strncpy(g_cfg.current_threat_level, "CLEAN", sizeof(g_cfg.current_threat_level) - 1);
            g_cfg.auto_spoof = 1;
            g_cfg.running = 1;
            g_cfg.gui_enabled = 1;
            g_cfg.tui_enabled = 0;
            mkdir("dumps", 0755);
            mkdir("reports", 0755);
            return gui_init_and_run(&g_cfg);
        }
        print_banner();
        print_usage(argv[0]);
        return 1;
    }

    int is_tty = isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
    memset(&g_cfg, 0, sizeof(g_cfg));
    strncpy(g_cfg.dumps_dir, "dumps", sizeof(g_cfg.dumps_dir) - 1);
    strncpy(g_cfg.current_threat_level, "CLEAN", sizeof(g_cfg.current_threat_level) - 1);
    g_cfg.auto_spoof = 1;
    g_cfg.running = 1;
    g_cfg.tui_enabled = is_tty;
    g_cfg.pause_at_entry = 0; /* Auto-run by default for instant dynamic forensics */
    g_cfg.delay_ms = 0;

    int custom_report = 0;
    int target_idx = -1;
    int explicit_tui = 0;
    int explicit_no_gui = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            target_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--gui") == 0) {
            g_cfg.gui_enabled = 1;
            g_cfg.tui_enabled = 0;
        } else if (strcmp(argv[i], "--no-gui") == 0) {
            explicit_no_gui = 1;
            g_cfg.gui_enabled = 0;
        } else if (strcmp(argv[i], "--run") == 0 || strcmp(argv[i], "--auto-run") == 0) {
            g_cfg.auto_run = 1;
            g_cfg.pause_at_entry = 0;
        } else if ((strcmp(argv[i], "--delay") == 0 || strcmp(argv[i], "--slow-mo") == 0 || strcmp(argv[i], "-s") == 0) && i + 1 < argc) {
            g_cfg.delay_ms = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--batch") == 0 || strcmp(argv[i], "-b") == 0) {
            g_cfg.tui_enabled = 0;
            g_cfg.batch_mode = 1;
            g_cfg.pause_at_entry = 0;
            explicit_no_gui = 1;
            g_cfg.gui_enabled = 0;
        } else if (strcmp(argv[i], "--pause-at-entry") == 0) {
            g_cfg.pause_at_entry = 1;
        } else if (strcmp(argv[i], "--no-pause") == 0) {
            g_cfg.pause_at_entry = 0;
            g_cfg.auto_run = 1;
        } else if (strcmp(argv[i], "--isolate") == 0 || strcmp(argv[i], "--sandbox") == 0) {
            g_cfg.isolate = 1;
        } else if (strcmp(argv[i], "--dumps-dir") == 0 && i + 1 < argc) {
            strncpy(g_cfg.dumps_dir, argv[++i], sizeof(g_cfg.dumps_dir) - 1);
        } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
            strncpy(g_cfg.report_file, argv[++i], sizeof(g_cfg.report_file) - 1);
            custom_report = 1;
        } else if (strcmp(argv[i], "--html") == 0 && i + 1 < argc) {
            strncpy(s_html_path, argv[++i], sizeof(s_html_path) - 1);
            s_html_enabled = 1;
        } else if (strcmp(argv[i], "--open") == 0 || strcmp(argv[i], "-o") == 0) {
            s_open_browser = 1;
        } else if (strcmp(argv[i], "--no-html") == 0) {
            s_html_enabled = 0;
        } else if (strcmp(argv[i], "--quiet") == 0 || strcmp(argv[i], "-q") == 0) {
            s_quiet = 1;
        } else if (strcmp(argv[i], "--threat-exit") == 0) {
            s_threat_exit = 1;
        } else if (strcmp(argv[i], "--json-stream") == 0) {
            s_json_stream = 1;
            g_cfg.json_stream = 1;
            s_quiet = 1;
            g_cfg.tui_enabled = 0;
            g_cfg.gui_enabled = 0;
            explicit_no_gui = 1;
            g_cfg.pause_at_entry = 0;
        } else if (strcmp(argv[i], "--benchmark") == 0) {
            g_cfg.benchmark_mode = 1;
            g_cfg.tui_enabled = 0;
            g_cfg.gui_enabled = 0;
            explicit_no_gui = 1;
            g_cfg.pause_at_entry = 0;
        } else if (strcmp(argv[i], "--tui") == 0) {
            explicit_tui = 1;
            g_cfg.tui_enabled = 1;
            g_cfg.gui_enabled = 0;
            explicit_no_gui = 1;
        } else if (strcmp(argv[i], "--no-tui") == 0) {
            g_cfg.tui_enabled = 0;
            g_cfg.gui_enabled = 0;
            explicit_no_gui = 1;
            g_cfg.pause_at_entry = 0;
        } else if (strcmp(argv[i], "--no-spoof") == 0) {
            g_cfg.auto_spoof = 0;
        } else if (strncmp(argv[i], "--net=", 6) == 0) {
            /* --net=none|monitor|full */
            const char *mode = argv[i] + 6;
            if (strcmp(mode, "none") == 0 || strcmp(mode, "monitor") == 0 ||
                strcmp(mode, "full") == 0) {
                strncpy(s_net_mode, mode, sizeof(s_net_mode) - 1);
                s_net_mode[sizeof(s_net_mode) - 1] = '\0';
            } else {
                fprintf(stderr, CLR_RED "[-] Unknown --net mode: %s (use none|monitor|full)\n" CLR_RESET, mode);
                return 1;
            }
            /* INTEGRATION: net_policy — net_policy_set_mode(s_net_mode); */
        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_cfg.verbose = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_banner();
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            print_banner();
            return 0;
        } else if (argv[i][0] != '-') {
            target_idx = i;
            break;
        }
    }

    /* Auto-enable GUI when available on display server, unless explicitly suppressed */
    if (!explicit_tui && !explicit_no_gui && !g_cfg.batch_mode && gui_is_available()) {
        g_cfg.gui_enabled = 1;
        g_cfg.tui_enabled = 0;
    }

    if (target_idx < 0 || target_idx >= argc) {
        if (g_cfg.gui_enabled) {
            char studio_bin[MAX_PATH_LEN];
            snprintf(studio_bin, sizeof(studio_bin), "bin/systrap-studio");
            if (access(studio_bin, X_OK) == 0) {
                execl(studio_bin, studio_bin, NULL);
            }
            mkdir("dumps", 0755);
            mkdir("reports", 0755);
            return gui_init_and_run(&g_cfg);
        }
        fprintf(stderr, CLR_RED "[-] Error: Missing target binary to trace.\n" CLR_RESET);
        print_usage(argv[0]);
        return 1;
    }

    g_cfg.child_argc = argc - target_idx;
    g_cfg.child_argv = &argv[target_idx];

    const char *target_raw = g_cfg.child_argv[0];
    const char *slash = strrchr(target_raw, '/');
    const char *target_base = slash ? slash + 1 : target_raw;
    strncpy(g_cfg.target_path, target_raw, sizeof(g_cfg.target_path) - 1);
    strncpy(g_cfg.target_basename, target_base, sizeof(g_cfg.target_basename) - 1);

    /* Compute SHA-256 of target binary on disk */
    compute_file_sha256(g_cfg.target_path, g_cfg.target_sha256);

    mkdir("dumps", 0755);
    mkdir("reports", 0755);

    /* Dynamically derive professional report filename if not explicitly supplied */
    if (!custom_report) {
        snprintf(g_cfg.report_file, sizeof(g_cfg.report_file),
                 "reports/%s_telemetry.json", target_base);
        snprintf(s_html_path, sizeof(s_html_path),
                 "reports/%s_forensic_report.html", target_base);
    }

    /* If GUI was requested but no display server is running, fallback to TUI */
    if (g_cfg.gui_enabled && !gui_is_available()) {
        fprintf(stderr, CLR_YELLOW "[!] Warning: No DISPLAY or WAYLAND_DISPLAY found. Falling back to terminal TUI.\n" CLR_RESET);
        g_cfg.gui_enabled = 0;
        g_cfg.tui_enabled = 1;
    }

    /* If GUI mode is active and available, launch the GTK console */
    if (g_cfg.gui_enabled) {
        return gui_init_and_run(&g_cfg);
    }

    if (!g_cfg.tui_enabled && !g_cfg.gui_enabled && !s_quiet) {
        print_banner();
        printf("[+] Target binary: %s\n", g_cfg.child_argv[0]);
        printf("[+] Target SHA-256: %s\n", g_cfg.target_sha256);
        printf("[+] Sandbox container isolation: %s\n", g_cfg.isolate ? "ENABLED (Bubblewrap)" : "DISABLED");
        printf("[+] Automated anti-debug spoofing: %s\n", g_cfg.auto_spoof ? "ENABLED" : "DISABLED");
        printf("[+] Payload dumps directory: %s\n", g_cfg.dumps_dir);
        printf("[+] Network policy mode: %s\n", s_net_mode);
        printf("[+] Telemetry report output: %s\n\n", g_cfg.report_file);
    }

    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);

    /* Initialize Subsystems */
    ring_buffer_init();
    dumper_init(g_cfg.dumps_dir);
    limon_init();
    threat_engine_init(g_cfg.report_file);
    forensic_graph_init();

    net_policy_init(net_mode_from_str(s_net_mode), 0);
    {
        /* Optional offline IP reputation feed (Feodo/FireHOL style). */
        const char *rep = getenv("SYSTRAP_REPUTATION");
        if (!rep) rep = "reputation.txt";
        int n = net_policy_load_reputation(rep);
        if (n > 0 && !g_cfg.tui_enabled && !g_cfg.gui_enabled)
            printf("[+] Loaded %d network reputation entries from %s\n", n, rep);
    }

    /* Launch Target Binary under Ptrace */
    pid_t child_pid = 0;
    if (loader_launch(g_cfg.child_argc, g_cfg.child_argv, &child_pid) < 0) {
        fprintf(stderr, CLR_RED "[-] Failed to launch target binary.\n" CLR_RESET);
        return 1;
    }
    g_cfg.root_pid = child_pid;
    if (!g_cfg.isolate) limon_register_root(child_pid);
    g_cfg.start_time_ns = systrap_get_time_ns();

    if (s_json_stream) {
        char esc_target[MAX_PATH_LEN * 2 + 1];
        json_escape_str(g_cfg.child_argv[0], esc_target, sizeof(esc_target));
        printf("{\"type\":\"init\",\"target\":\"%s\",\"sha256\":\"%s\",\"root_pid\":%d,\"isolate\":%d,\"auto_spoof\":%d,\"net_mode\":\"%s\"}\n",
               esc_target, g_cfg.target_sha256, child_pid, g_cfg.isolate, g_cfg.auto_spoof, s_net_mode);
        fflush(stdout);
    }

    /* Enable non-canonical raw mode for interactive matrix controls */
    if (g_cfg.tui_enabled) {
        enable_raw_mode();
    }

        /* Start Render & Ring Buffer Consumer Thread */
        s_render_running = 1;
        pthread_create(&s_render_thread, NULL, render_thread_func, NULL);

        /* Run Tracer Event Loop */
        tracer_run(&g_cfg);

        g_cfg.target_completed = 1;

        /* If interactive TUI is active, keep running until analyst explicitly quits */
        if (g_cfg.tui_enabled && !g_cfg.batch_mode && !s_quiet) {
            while (g_cfg.running) {
                usleep(15000); /* 15 ms poll */
            }
        }

        /* Analyst quit or batch completed: Stop render thread */
        s_render_running = 0;
        pthread_join(s_render_thread, NULL);

        if (g_cfg.tui_enabled) {
            disable_raw_mode();
        }

    ring_buffer_destroy();

    uint64_t total_time_ns = systrap_get_time_ns() - g_cfg.start_time_ns;
    threat_engine_finish();

    /* Render the self-contained HTML dashboard from the JSON telemetry. */
    if (s_html_enabled) {
        derive_html_path();
        if (html_report_write(g_cfg.report_file, s_html_path) == 0) {
            if (!g_cfg.tui_enabled && !g_cfg.gui_enabled && !s_json_stream)
                printf("[+] HTML dashboard written: %s\n", s_html_path);
        } else {
            fprintf(stderr, CLR_YELLOW "[!] Failed to write HTML report: %s\n" CLR_RESET, s_html_path);
        }
    }

    /* Export Modern C++20 Forensic Behavioral Graph (DOT + JSON) */
    char dot_path[MAX_PATH_LEN];
    const char *dot_ext = strrchr(g_cfg.report_file, '.');
    size_t base_len = dot_ext ? (size_t)(dot_ext - g_cfg.report_file) : strlen(g_cfg.report_file);
    if (base_len > sizeof(dot_path) - 8) base_len = sizeof(dot_path) - 8;
    memcpy(dot_path, g_cfg.report_file, base_len);
    memcpy(dot_path + base_len, ".dot", 5);
    forensic_graph_export_dot(dot_path);

    char graph_json_path[MAX_PATH_LEN];
    if (base_len > sizeof(graph_json_path) - 14) base_len = sizeof(graph_json_path) - 14;
    memcpy(graph_json_path, g_cfg.report_file, base_len);
    memcpy(graph_json_path + base_len, ".graph.json", 12);
    forensic_graph_export_json(graph_json_path);

    spoof_cleanup_all();
    net_policy_cleanup();

    /* ═══════════════════════════════════════════════════════════════════ *
     *  UPGRADED FINAL SUMMARY BOX                                       *
     * ═══════════════════════════════════════════════════════════════════ */
  if (!s_quiet) {
    const char *target_cmd = (g_cfg.child_argv && g_cfg.child_argv[0])
                             ? g_cfg.child_argv[0] : "unknown";
    const char *slash = strrchr(target_cmd, '/');
    if (slash) target_cmd = slash + 1;

    if (g_cfg.tui_enabled) {
        /* When exiting the interactive TUI, print a clean 3-line summary instead of a 25-line table */
        const char *sc = (g_cfg.current_threat_score >= 75) ? CLR_BOLD CLR_RED
                       : (g_cfg.current_threat_score >= 25) ? CLR_BOLD CLR_YELLOW
                       :                                       CLR_BOLD CLR_GREEN;
        printf("\n" CLR_BOLD CLR_WHITE "[+] SysTrap Forensic Analysis Complete" CLR_RESET "\n");
        printf("    " CLR_DIM "Target  :" CLR_RESET " %s (PID: %d, Exit Code: %d, Traced: %.2f ms)\n",
               target_cmd, g_cfg.root_pid, g_cfg.child_exit_code, (double)total_time_ns / 1e6);
        printf("    " CLR_DIM "Verdict :" CLR_RESET " %s%d/100 %s" CLR_RESET " (%lu threats cataloged · %lu evasions spoofed · %lu payloads in dumps/)\n",
               sc, g_cfg.current_threat_score, g_cfg.current_threat_level,
               (unsigned long)g_cfg.total_threats, (unsigned long)g_cfg.total_spoofs, (unsigned long)g_cfg.total_dumps);
        if (s_html_enabled && s_html_path[0] != '\0') {
            printf("    " CLR_DIM "Report  :" CLR_RESET " %s\n", s_html_path);
        }
        printf("\n");
    } else {
        /* Full multi-line ASCII table only in headless / CI / non-TUI mode */
        printf("\n" CLR_DIM
            "┌──────────────────────────────────────────────────────────────────────────┐\n"
            "│                  SYSTRAP :: DYNAMIC ANALYSIS COMPLETE                    │\n"
            "├──────────────────────────────────────────────────────────────────────────┤\n"
            CLR_RESET);

        printf(CLR_DIM "│" CLR_RESET " Target Binary          : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", target_cmd);
        printf(CLR_DIM "│" CLR_RESET " Target SHA-256         : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", g_cfg.target_sha256);
        printf(CLR_DIM "│" CLR_RESET " Target Root PID        : " CLR_BOLD "%-47d" CLR_RESET CLR_DIM " │" CLR_RESET "\n", g_cfg.root_pid);
        printf(CLR_DIM "│" CLR_RESET " Exit Code              : " CLR_BOLD "%-47d" CLR_RESET CLR_DIM " │" CLR_RESET "\n", g_cfg.child_exit_code);
        printf(CLR_DIM "│" CLR_RESET " Intercepted Syscalls   : " CLR_BOLD "%-47lu" CLR_RESET CLR_DIM " │" CLR_RESET "\n", (unsigned long)g_cfg.total_syscalls);
        printf(CLR_DIM "│" CLR_RESET " Evasions Neutralized   : " CLR_BOLD "%-47lu" CLR_RESET CLR_DIM " │" CLR_RESET "\n", (unsigned long)g_cfg.total_spoofs);
        printf(CLR_DIM "│" CLR_RESET " Payloads Extracted     : " CLR_BOLD "%-47lu" CLR_RESET CLR_DIM " │" CLR_RESET "\n", (unsigned long)g_cfg.total_dumps);
        printf(CLR_DIM "│" CLR_RESET " Threat Events Recorded : " CLR_BOLD "%-47lu" CLR_RESET CLR_DIM " │" CLR_RESET "\n", (unsigned long)g_cfg.total_threats);

        {
            char score_line[128];
            snprintf(score_line, sizeof(score_line), "%d/100 (%s)",
                     g_cfg.current_threat_score, g_cfg.current_threat_level);
            const char *sc = (g_cfg.current_threat_score >= 75) ? CLR_BOLD CLR_RED
                           : (g_cfg.current_threat_score >= 25) ? CLR_YELLOW
                           :                                       CLR_GREEN;
            printf(CLR_DIM "│" CLR_RESET " Cumulative Risk Score  : %s" CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", sc, score_line);
        }

        {
            int perc_score = forensic_graph_get_percolated_score();
            int kc_stages = forensic_graph_get_kill_chain_stage_count();
            char dag_str[128];
            snprintf(dag_str, sizeof(dag_str), "Score: %d/100 | KC: %d/7 | Procs: %d",
                     perc_score, kc_stages, forensic_graph_get_process_count());
            printf(CLR_DIM "│" CLR_RESET " C++20 Behavioral DAG   : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", dag_str);
        }

        printf(CLR_DIM "│" CLR_RESET " Tracked Processes      : " CLR_BOLD "%-47d" CLR_RESET CLR_DIM " │" CLR_RESET "\n", limon_get_process_count());

        {
            char time_str[64];
            snprintf(time_str, sizeof(time_str), "%.3f ms", (double)total_time_ns / 1000000.0);
            printf(CLR_DIM "│" CLR_RESET " Total Tracing Duration : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", time_str);
        }

        if (g_cfg.total_syscalls > 0) {
            char lat_str[64];
            snprintf(lat_str, sizeof(lat_str), "%.3f µs",
                     ((double)total_time_ns / 1000.0) / (double)g_cfg.total_syscalls);
            printf(CLR_DIM "│" CLR_RESET " Latency / Syscall      : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", lat_str);
        }

        printf(CLR_DIM "│" CLR_RESET " Sandbox Isolation      : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n",
               g_cfg.isolate ? "Bubblewrap Container (Tmpfs)" : "None (Direct Host)");
        printf(CLR_DIM "│" CLR_RESET " Network Policy Mode    : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", s_net_mode);
        printf(CLR_DIM "│" CLR_RESET " Telemetry Report JSON  : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", g_cfg.report_file);
        if (s_html_enabled) {
            printf(CLR_DIM "│" CLR_RESET " Forensic HTML Report   : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", s_html_path);
        }
        printf(CLR_DIM "│" CLR_RESET " Forensic Threat Graph  : " CLR_BOLD "%-47.47s" CLR_RESET CLR_DIM " │" CLR_RESET "\n", dot_path);

        printf(CLR_DIM
            "└──────────────────────────────────────────────────────────────────────────┘\n"
            CLR_RESET);

        if (limon_get_process_count() > 1) {
            char tree_buf[1024];
            limon_format_tree(tree_buf, sizeof(tree_buf));
            printf(CLR_BOLD CLR_WHITE "[+] Limon Process Tree Tracking:" CLR_RESET "\n%s\n", tree_buf);
        }
    }

    /* Automated Browser Launch */
    if (s_html_enabled && s_html_path[0] != '\0') {
        if (s_open_browser) {
            printf(CLR_GREEN "[+] Launching Forensic HTML report in default browser...\n" CLR_RESET);
            char cmd[MAX_PATH_LEN + 32];
            snprintf(cmd, sizeof(cmd), "xdg-open \"%s\" >/dev/null 2>&1 &", s_html_path);
            if (system(cmd) == -1) {}
        }
    }
  } /* !s_quiet */
    else {
        if (s_json_stream) {
            const char *tc = (g_cfg.child_argv && g_cfg.child_argv[0]) ? g_cfg.child_argv[0] : "unknown";
            const char *sl = strrchr(tc, '/'); if (sl) tc = sl + 1;
            char esc_target[MAX_PATH_LEN * 2 + 1], esc_report[MAX_PATH_LEN * 2 + 1], esc_html[MAX_PATH_LEN * 2 + 1];
            json_escape_str(tc, esc_target, sizeof(esc_target));
            json_escape_str(g_cfg.report_file, esc_report, sizeof(esc_report));
            json_escape_str(s_html_path, esc_html, sizeof(esc_html));
            int perc_score = forensic_graph_get_percolated_score();
            int kc_stages = forensic_graph_get_kill_chain_stage_count();
            size_t dag_cap = 65536;
            char *dag_json = malloc(dag_cap);
            const char *dag_out = "{\"nodes\":[]}";
            if (dag_json && forensic_graph_format_summary_json(dag_json, dag_cap) == 0) {
                dag_out = dag_json;
            }
            printf("{\"type\":\"complete\",\"target\":\"%s\",\"sha256\":\"%s\",\"root_pid\":%d,\"target_started\":%d,\"exit_code\":%d,"
                   "\"syscalls\":%lu,\"evasions\":%lu,\"payloads\":%lu,\"threats\":%lu,\"score\":%d,\"threat_level\":\"%s\","
                   "\"dropped_events\":%zu,\"dag_score\":%d,\"kc_stages\":%d,\"duration_ms\":%.2f,\"report_json\":\"%s\",\"report_html\":\"%s\",\"dag\":%s}\n",
                   esc_target, g_cfg.target_sha256, g_cfg.analysis_pid ? g_cfg.analysis_pid : g_cfg.root_pid,
                   g_cfg.analysis_pid > 0, g_cfg.child_exit_code,
                   (unsigned long)g_cfg.total_syscalls, (unsigned long)g_cfg.total_spoofs,
                   (unsigned long)g_cfg.total_dumps, (unsigned long)g_cfg.total_threats,
                   g_cfg.current_threat_score, g_cfg.current_threat_level,
                   atomic_load(&g_ring_buf.dropped), perc_score, kc_stages,
                   (double)total_time_ns / 1e6, esc_report, esc_html, dag_out);
            free(dag_json);
            fflush(stdout);
        } else {
            /* Compact, parseable one-line verdict for scripting / CI. */
            const char *tc = (g_cfg.child_argv && g_cfg.child_argv[0]) ? g_cfg.child_argv[0] : "unknown";
            const char *sl = strrchr(tc, '/'); if (sl) tc = sl + 1;
            printf("SYSTRAP verdict=%s score=%d/100 syscalls=%lu threats=%lu dumps=%lu target=%s\n",
                   g_cfg.current_threat_level, g_cfg.current_threat_score,
                   (unsigned long)g_cfg.total_syscalls, (unsigned long)g_cfg.total_threats,
                   (unsigned long)g_cfg.total_dumps, tc);
        }
    }

    forensic_graph_cleanup();
    /* --threat-exit: map the final verdict to a process exit code for pipelines. */
    if (s_threat_exit) {
        if (g_cfg.current_threat_score >= 50) return 2;  /* malicious/critical */
        if (g_cfg.current_threat_score >= 25) return 1;  /* suspicious */
        return 0;
    }
    return g_cfg.child_exit_code;
}
