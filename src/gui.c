#include "systrap.h"
#include "threats.h"
#include "ringbuf.h"
#include "gui.h"
#include "report.h"
#include "netpol.h"
#include "perf.h"
#include "graph.h"
#include "syscalls.h"
#include "sha256.h"

#include <gtk/gtk.h>
#include <gdk/gdk.h>
#include <pthread.h>
#include <sys/wait.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

static void resolve_preset_path(const char *in, char *out, size_t out_len) {
    if (!in || !out || out_len == 0) return;
    struct stat st;
    if (stat(in, &st) == 0) {
        snprintf(out, out_len, "%s", in);
        return;
    }
    char candidate[MAX_PATH_LEN];
    char exe_buf[MAX_PATH_LEN];
    ssize_t len = readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
    if (len > 0) {
        exe_buf[len] = '\0';
        char *dir = dirname(exe_buf);
        char *parent = dirname(dir);
        snprintf(candidate, sizeof(candidate), "%s/%s", parent, in);
        if (stat(candidate, &st) == 0) {
            snprintf(out, out_len, "%s", candidate);
            return;
        }
    }
    snprintf(out, out_len, "%s", in);
}

/* Top Toolbar & File Chooser */
static GtkWidget *s_window = NULL;
static GtkWidget *s_entry_target = NULL;
static GtkWidget *s_combo_presets = NULL;
static GtkWidget *s_btn_browse = NULL;
static GtkWidget *s_btn_start = NULL;
static GtkWidget *s_btn_pause = NULL;
static GtkWidget *s_btn_step = NULL;
static GtkWidget *s_btn_dump = NULL;
static GtkWidget *s_btn_report = NULL;
static GtkWidget *s_btn_reset = NULL;

/* Config Options */
static GtkWidget *s_chk_autospoof = NULL;
static GtkWidget *s_chk_isolate = NULL;
static GtkWidget *s_combo_net = NULL;

/* Status & Intelligence Cards */
static GtkWidget *s_status_badge = NULL;
static GtkWidget *s_lbl_target_info = NULL;
static GtkWidget *s_lbl_syscalls = NULL;
static GtkWidget *s_lbl_spoofs = NULL;
static GtkWidget *s_lbl_dumps = NULL;
static GtkWidget *s_lbl_threats = NULL;
static GtkWidget *s_lbl_threat_score = NULL;
static GtkWidget *s_lbl_killchain = NULL;
static GtkWidget *s_progress_threat = NULL;

/* Post-Analysis Completion Banner */
static GtkWidget *s_infobar = NULL;
static GtkWidget *s_lbl_infobar_msg = NULL;

/* Pane 1: Threat Stream (MITRE ATT&CK) */
static GtkListStore *s_store_threats = NULL;

/* Pane 2: CPU Registers & Stack */
static GtkWidget *s_reg_labels[17]; /* RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP, R8-R15, RIP */
static GtkWidget *s_lbl_rflags = NULL;
static GtkWidget *s_lbl_active_syscall = NULL;
static GtkListStore *s_store_stack = NULL;

/* Pane 3: Process Hierarchy Tree */
static GtkListStore *s_store_procs = NULL;

/* Pane 4: In-Memory Payloads & Hex Inspector */
static GtkWidget *s_combo_dumps = NULL;
static GtkWidget *s_hex_textview = NULL;
static GtkTextBuffer *s_hex_buffer = NULL;
static GtkWidget *s_lbl_hex_title = NULL;

/* Pane 5: Network C2 Monitor */
static GtkListStore *s_store_c2 = NULL;

/* Pane 6: Evasion Console */
static GtkListStore *s_store_evasions = NULL;

/* Engine Threading & State */
static systrap_config_t *s_cfg = NULL;
static pthread_t s_tracer_thread;
static volatile int s_tracer_running = 0;
static int s_analysis_finalized = 0;
static char s_html_report_path[MAX_PATH_LEN] = {0};

/* Quick Presets Catalog */
typedef struct {
    const char *label;
    const char *path;
} preset_item_t;

static const preset_item_t s_presets[] = {
    { "-- Quick Target Presets --", "" },
    { "Rust Malware (RDTSC Evasion, W^X, C2)", "tests/bin/sim-rust" },
    { "Rust Clean Baseline (Computation)", "tests/bin/net-rust" },
    { "Python Malware Sim (Ransomware, Sleep, C2)", "tests/bin/sim-python" },
    { "Python Clean Benchmark (Math & System)", "tests/bin/net-python" },
    { "C + ASM Malware (Hardware Anti-Debug)", "tests/bin/sim-c-asm" },
    { "C Clean Diagnostics (Syscall Trace)", "tests/bin/net-c" },
    { "C++ Dropper (Anonymous W^X Mapping)", "tests/bin/sim-cpp" },
    { "C++ Clean Baseline (OOP Calculations)", "tests/bin/net-cpp" },
    { "Node.js Malware Sim (Stealth Shell)", "tests/bin/sim-node" },
    { "Node.js HTTP Server (Clean Loop)", "tests/bin/net-node" },
    { "Ruby Evasion Sim (Time Stalls & C2)", "tests/bin/sim-ruby" },
    { "Ruby Clean Baseline (Ruby Worker)", "tests/bin/net-ruby" },
    { "Perl Keylogger Sim (Hidden Egress)", "tests/bin/sim-perl" },
    { "Perl Clean Baseline (Math Worker)", "tests/bin/net-perl" },
    { "C Malware Showcase (Kill Chain 7/7)", "examples/bin/behavior-showcase" },
    { "C Normal App Showcase (Clean Utility)", "examples/bin/system-diagnostics" },
    { NULL, NULL }
};

int gui_is_available(void) {
    const char *disp = getenv("DISPLAY");
    const char *wayland = getenv("WAYLAND_DISPLAY");
    return (disp != NULL && disp[0] != '\0') || (wayland != NULL && wayland[0] != '\0');
}

static void apply_dark_theme(void) {
    const char *css =
        "window { background-color: #0d1117; color: #c9d1d9; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 12px; }\n"
        "notebook { background-color: #0d1117; border: none; }\n"
        "notebook tab { background-color: #161b22; color: #8b949e; padding: 7px 16px; border: 1px solid #30363d; border-bottom: none; font-weight: 600; font-size: 11.5px; }\n"
        "notebook tab:checked { background-color: #0d1117; color: #58a6ff; border-top: 2px solid #58a6ff; }\n"
        "treeview { background-color: #0d1117; color: #c9d1d9; font-family: 'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace; font-size: 11px; }\n"
        "treeview:selected { background-color: #1f6feb; color: #ffffff; }\n"
        "treeview header button { background-color: #161b22; color: #58a6ff; border: 1px solid #30363d; font-weight: bold; padding: 4px 6px; font-size: 11px; }\n"
        "textview text { background-color: #0d1117; color: #7ee787; font-family: 'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace; font-size: 11px; }\n"
        "entry { background-color: #0d1117; color: #f0f6fc; border: 1px solid #30363d; border-radius: 6px; padding: 5px 8px; font-family: 'JetBrains Mono', monospace; font-size: 11.5px; }\n"
        "entry:focus { border-color: #58a6ff; }\n"
        "button { background-color: #21262d; color: #f0f6fc; border: 1px solid #30363d; border-radius: 6px; padding: 5px 12px; font-weight: 600; font-size: 11.5px; }\n"
        "button:hover { background-color: #30363d; border-color: #8b949e; }\n"
        "button.btn-primary { background-color: #238636; color: #ffffff; border-color: #2ea043; font-weight: 700; }\n"
        "button.btn-primary:hover { background-color: #2ea043; }\n"
        "button.btn-report { background-color: #1f6feb; color: #ffffff; border-color: #388bfd; font-weight: 700; }\n"
        "button.btn-report:hover { background-color: #388bfd; }\n"
        "progressbar trough { background-color: #21262d; border-radius: 4px; border: 1px solid #30363d; min-height: 12px; }\n"
        "progressbar progress { background-color: #f85149; border-radius: 4px; }\n"
        ".stat-card { background-color: #161b22; border-radius: 6px; padding: 6px 12px; margin: 2px; border: 1px solid #30363d; }\n"
        ".stat-title { font-size: 10px; font-weight: 700; color: #8b949e; letter-spacing: 0.5px; }\n"
        ".stat-val { font-size: 14px; font-weight: 800; color: #f0f6fc; font-family: monospace; }\n"
        ".badge-clean { background-color: #238636; color: #ffffff; font-weight: bold; padding: 3px 10px; border-radius: 4px; }\n"
        ".badge-critical { background-color: #da3633; color: #ffffff; font-weight: bold; padding: 3px 10px; border-radius: 4px; }\n"
        ".badge-suspicious { background-color: #d29922; color: #0d1117; font-weight: bold; padding: 3px 10px; border-radius: 4px; }\n"
        ".badge-running { background-color: #1f6feb; color: #ffffff; font-weight: bold; padding: 3px 10px; border-radius: 4px; }\n"
        ".badge-idle { background-color: #30363d; color: #8b949e; font-weight: bold; padding: 3px 10px; border-radius: 4px; }\n"
        "label.mono { font-family: 'JetBrains Mono', 'Fira Code', 'DejaVu Sans Mono', monospace; font-size: 11px; font-weight: 600; color: #79c0ff; }\n"
        ".banner-box { background-color: #161b22; border: 1px solid #238636; border-left: 5px solid #2ea043; border-radius: 6px; padding: 8px 14px; margin: 4px 6px; }\n";

    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_data(provider, css, -1, NULL);
    GdkScreen *screen = gdk_screen_get_default();
    if (screen) {
        gtk_style_context_add_provider_for_screen(screen, GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    }
    g_object_unref(provider);
}

static void show_gui_error(const char *msg) {
    if (!s_window) return;
    GtkWidget *dialog = gtk_message_dialog_new(GTK_WINDOW(s_window),
                                               GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
                                               GTK_MESSAGE_ERROR,
                                               GTK_BUTTONS_OK,
                                               "%s", msg);
    gtk_dialog_run(GTK_DIALOG(dialog));
    gtk_widget_destroy(dialog);
}

static void open_html_report_in_browser(const char *html_path) {
    if (!html_path || html_path[0] == '\0') return;
    char abs_path[MAX_PATH_LEN];
    if (realpath(html_path, abs_path)) {
        char uri[MAX_PATH_LEN + 16];
        snprintf(uri, sizeof(uri), "file://%s", abs_path);
        GError *err = NULL;
        if (!gtk_show_uri_on_window(GTK_WINDOW(s_window), uri, GDK_CURRENT_TIME, &err)) {
            if (err) {
                g_warning("gtk_show_uri_on_window failed: %s, falling back to xdg-open", err->message);
                g_error_free(err);
            }
            char cmd[MAX_PATH_LEN + 32];
            snprintf(cmd, sizeof(cmd), "xdg-open '%s' >/dev/null 2>&1 &", abs_path);
            if (system(cmd) != 0) {
                (void)0;
            }
        }
    }
}

static void update_target_intel_labels(void) {
    if (!s_lbl_target_info) return;
    const char *path = s_cfg->target_path;
    if (!path || path[0] == '\0') {
        gtk_label_set_text(GTK_LABEL(s_lbl_target_info), "No Target Binary Loaded · Select from presets or browse your filesystem");
        return;
    }
    struct stat st;
    size_t sz = 0;
    if (stat(path, &st) == 0) {
        sz = (size_t)st.st_size;
    }
    char info_buf[MAX_PATH_LEN + 256];
    snprintf(info_buf, sizeof(info_buf),
             "Target: <b>%s</b>  ·  Size: <b>%.1f KB</b>  ·  SHA-256: <tt>%.16s...</tt>  ·  Isolation: <b>%s</b>",
             s_cfg->target_basename,
             (double)sz / 1024.0,
             s_cfg->target_sha256[0] ? s_cfg->target_sha256 : "pending",
             s_cfg->isolate ? "Bubblewrap Container" : "Host-Direct");
    gtk_label_set_markup(GTK_LABEL(s_lbl_target_info), info_buf);
}

static void update_hex_view_from_file(const char *path) {
    if (!path || path[0] == '\0') return;
    FILE *f = fopen(path, "rb");
    if (!f) return;

    uint8_t buf[2048];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);

    if (n == 0) return;

    GString *str = g_string_sized_new(8192);
    for (size_t i = 0; i < n; i += 16) {
        g_string_append_printf(str, "%08lx  ", (unsigned long)i);
        for (size_t j = 0; j < 16; j++) {
            if (i + j < n) {
                g_string_append_printf(str, "%02x ", buf[i + j]);
            } else {
                g_string_append(str, "   ");
            }
            if (j == 7) g_string_append(str, " ");
        }
        g_string_append(str, " |");
        for (size_t j = 0; j < 16 && (i + j) < n; j++) {
            unsigned char c = buf[i + j];
            g_string_append_c(str, (c >= 32 && c <= 126) ? (char)c : '.');
        }
        g_string_append(str, "|\n");
    }

    if (s_hex_buffer) {
        gtk_text_buffer_set_text(s_hex_buffer, str->str, -1);
    }
    if (s_lbl_hex_title) {
        char title_buf[MAX_PATH_LEN + 128];
        snprintf(title_buf, sizeof(title_buf), "Inspecting Dumped Memory Payload: %s (%zu bytes displayed)", path, n);
        gtk_label_set_text(GTK_LABEL(s_lbl_hex_title), title_buf);
    }

    g_string_free(str, TRUE);
}

static void *tracer_worker_thread(void *arg) {
    systrap_config_t *cfg = (systrap_config_t *)arg;

    /* In Linux x86-64, ptrace tracing state is strictly bound to the thread (TID)
     * that forks and attaches the child. Launching inside this dedicated worker
     * thread guarantees waitpid(__WALL) succeeds with zero thread-boundary collision. */
    pid_t child_pid = 0;
    if (loader_launch(cfg->child_argc, cfg->child_argv, &child_pid) < 0) {
        s_tracer_running = 0;
        return NULL;
    }

    cfg->root_pid = child_pid;
    limon_register_root(child_pid);
    cfg->start_time_ns = systrap_get_time_ns();

    tracer_run(cfg);
    s_tracer_running = 0;
    return NULL;
}

int gui_start_analysis(const char *target_path) {
    if (!target_path || target_path[0] == '\0') {
        show_gui_error("Please select a target binary or script to analyze.");
        return -1;
    }

    char resolved_input[MAX_PATH_LEN];
    resolve_preset_path(target_path, resolved_input, sizeof(resolved_input));

    /* Verify file accessibility */
    struct stat st;
    if (stat(resolved_input, &st) != 0) {
        show_gui_error("The specified target file was not found or is inaccessible.");
        return -1;
    }

    /* If a tracer thread is currently active, wait for it */
    if (s_tracer_running) {
        s_cfg->running = 0;
        pthread_join(s_tracer_thread, NULL);
        s_tracer_running = 0;
    }

    /* Resolve paths and target names */
    char resolved[MAX_PATH_LEN];
    if (!realpath(resolved_input, resolved)) {
        snprintf(resolved, sizeof(resolved), "%s", resolved_input);
    }
    const char *slash = strrchr(resolved, '/');
    const char *base = slash ? slash + 1 : resolved;

    snprintf(s_cfg->target_path, sizeof(s_cfg->target_path), "%s", resolved);
    snprintf(s_cfg->target_basename, sizeof(s_cfg->target_basename), "%.127s", base);

    /* Compute SHA-256 */
    systrap_sha256_file(resolved, s_cfg->target_sha256);

    /* Setup output folders & paths */
    if (mkdir("dumps", 0755) != 0 && errno != EEXIST) { (void)0; }
    if (mkdir("reports", 0755) != 0 && errno != EEXIST) { (void)0; }

    snprintf(s_cfg->report_file, sizeof(s_cfg->report_file), "reports/%.200s_telemetry.json", base);
    snprintf(s_html_report_path, sizeof(s_html_report_path), "reports/%.200s_forensic_report.html", base);

    /* Child argv setup */
    static char *s_argv_storage[4] = { NULL, NULL, NULL, NULL };
    free(s_argv_storage[0]);
    s_argv_storage[0] = strdup(resolved);
    s_argv_storage[1] = NULL;
    s_cfg->child_argc = 1;
    s_cfg->child_argv = s_argv_storage;

    /* Options from GUI controls */
    if (s_chk_autospoof) {
        s_cfg->auto_spoof = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(s_chk_autospoof));
    }
    if (s_chk_isolate) {
        s_cfg->isolate = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(s_chk_isolate));
    }
    net_mode_t nmode = NET_MODE_MONITOR;
    if (s_combo_net) {
        int net_idx = gtk_combo_box_get_active(GTK_COMBO_BOX(s_combo_net));
        if (net_idx == 1) nmode = NET_MODE_FULL;
        else if (net_idx == 2) nmode = NET_MODE_NONE;
    }

    /* Reset core stats in s_cfg */
    s_cfg->total_syscalls = 0;
    s_cfg->total_spoofs = 0;
    s_cfg->total_dumps = 0;
    s_cfg->total_threats = 0;
    s_cfg->current_threat_score = 0;
    strncpy(s_cfg->current_threat_level, "CLEAN", sizeof(s_cfg->current_threat_level) - 1);
    s_cfg->running = 1;
    s_cfg->is_paused = 0;
    s_cfg->single_step_req = 0;
    s_cfg->ondemand_dump_req = 0;
    s_cfg->target_completed = 0;
    s_cfg->child_exit_code = 0;
    s_analysis_finalized = 0;

    /* Reset GUI stores */
    gtk_list_store_clear(s_store_procs);
    gtk_list_store_clear(s_store_threats);
    gtk_list_store_clear(s_store_stack);
    gtk_list_store_clear(s_store_c2);
    gtk_list_store_clear(s_store_evasions);
    gtk_text_buffer_set_text(s_hex_buffer, "Awaiting dynamic memory dumps / W^X transitions...\n", -1);
    gtk_label_set_text(GTK_LABEL(s_lbl_hex_title), "Payload Hex & ASCII Inspection (Standby)");

    if (s_combo_dumps) {
        gtk_combo_box_text_remove_all(GTK_COMBO_BOX_TEXT(s_combo_dumps));
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_dumps), "No Extracted Payloads Yet");
        gtk_combo_box_set_active(GTK_COMBO_BOX(s_combo_dumps), 0);
    }

    /* Hide completion banner */
    if (s_infobar) {
        gtk_widget_hide(s_infobar);
    }

    /* Reset all subsystems */
    ring_buffer_init();
    dumper_init(s_cfg->dumps_dir);
    limon_init();
    threat_engine_init(s_cfg->report_file);
    forensic_graph_init();
    net_policy_init(nmode, 0);
    tracer_reset();

    /* Update UI widgets */
    update_target_intel_labels();
    char title_buf[MAX_PATH_LEN + 128];
    snprintf(title_buf, sizeof(title_buf), "SysTrap v2.4 — Dynamic Forensic Console [%s]", base);
    gtk_window_set_title(GTK_WINDOW(s_window), title_buf);

    gtk_label_set_text(GTK_LABEL(s_status_badge), "[ANALYSIS RUNNING - HARDWARE TRAP ACTIVE]");
    gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-idle");
    gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-clean");
    gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-critical");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-running");

    gtk_widget_set_sensitive(s_btn_start, FALSE);
    gtk_widget_set_sensitive(s_btn_pause, TRUE);
    gtk_widget_set_sensitive(s_btn_step, TRUE);
    gtk_widget_set_sensitive(s_btn_dump, TRUE);
    gtk_widget_set_sensitive(s_btn_report, FALSE);

    /* Launch Tracer in Dedicated Background Thread */
    s_tracer_running = 1;
    pthread_create(&s_tracer_thread, NULL, tracer_worker_thread, s_cfg);

    return 0;
}

/* Callbacks */
static void on_btn_browse_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    GtkWidget *dialog = gtk_file_chooser_dialog_new(
        "Select Executable Binary or Script for SysTrap Dynamic Analysis",
        GTK_WINDOW(s_window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Open", GTK_RESPONSE_ACCEPT,
        NULL
    );

    /* Set default folder */
    char cwd[MAX_PATH_LEN];
    if (getcwd(cwd, sizeof(cwd))) {
        gtk_file_chooser_set_current_folder(GTK_FILE_CHOOSER(dialog), cwd);
    }

    /* File Filters */
    GtkFileFilter *filter_all = gtk_file_filter_new();
    gtk_file_filter_set_name(filter_all, "All Supported Targets (*)");
    gtk_file_filter_add_pattern(filter_all, "*");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dialog), filter_all);

    GtkFileFilter *filter_bins = gtk_file_filter_new();
    gtk_file_filter_set_name(filter_bins, "Compiled Binaries (ELF / No Extension)");
    gtk_file_filter_add_pattern(filter_bins, "*");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dialog), filter_bins);

    GtkFileFilter *filter_scripts = gtk_file_filter_new();
    gtk_file_filter_set_name(filter_scripts, "Scripts (*.py, *.js, *.rb, *.pl, *.sh)");
    gtk_file_filter_add_pattern(filter_scripts, "*.py");
    gtk_file_filter_add_pattern(filter_scripts, "*.js");
    gtk_file_filter_add_pattern(filter_scripts, "*.rb");
    gtk_file_filter_add_pattern(filter_scripts, "*.pl");
    gtk_file_filter_add_pattern(filter_scripts, "*.sh");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dialog), filter_scripts);

    if (gtk_dialog_run(GTK_DIALOG(dialog)) == GTK_RESPONSE_ACCEPT) {
        char *filename = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dialog));
        if (filename) {
            gtk_entry_set_text(GTK_ENTRY(s_entry_target), filename);
            strncpy(s_cfg->target_path, filename, sizeof(s_cfg->target_path) - 1);
            const char *slash = strrchr(filename, '/');
            strncpy(s_cfg->target_basename, slash ? slash + 1 : filename, sizeof(s_cfg->target_basename) - 1);
            systrap_sha256_file(filename, s_cfg->target_sha256);
            update_target_intel_labels();
            g_free(filename);
        }
    }
    gtk_widget_destroy(dialog);
}

static void on_combo_presets_changed(GtkComboBox *combo, gpointer data) {
    (void)data;
    int idx = gtk_combo_box_get_active(combo);
    if (idx <= 0) return;
    const char *raw_path = s_presets[idx].path;
    if (raw_path && raw_path[0] != '\0') {
        char resolved[MAX_PATH_LEN];
        resolve_preset_path(raw_path, resolved, sizeof(resolved));
        gtk_entry_set_text(GTK_ENTRY(s_entry_target), resolved);
        snprintf(s_cfg->target_path, sizeof(s_cfg->target_path), "%s", resolved);
        const char *slash = strrchr(resolved, '/');
        snprintf(s_cfg->target_basename, sizeof(s_cfg->target_basename), "%.127s", slash ? slash + 1 : resolved);
        systrap_sha256_file(resolved, s_cfg->target_sha256);
        update_target_intel_labels();
    }
}

static void on_btn_start_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    const char *path = gtk_entry_get_text(GTK_ENTRY(s_entry_target));
    gui_start_analysis(path);
}

static void on_btn_pause_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    if (!s_cfg) return;
    s_cfg->is_paused = !s_cfg->is_paused;
    if (s_cfg->is_paused) {
        gtk_button_set_label(GTK_BUTTON(s_btn_pause), "Resume Trace");
        gtk_label_set_text(GTK_LABEL(s_status_badge), "[TRACE PAUSED - AT BOUNDARY]");
        gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-running");
        gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-suspicious");
    } else {
        gtk_button_set_label(GTK_BUTTON(s_btn_pause), "Pause Trace");
        gtk_label_set_text(GTK_LABEL(s_status_badge), "[ANALYSIS RUNNING - HARDWARE TRAP ACTIVE]");
        gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-suspicious");
        gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-running");
    }
}

static void on_btn_step_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    if (!s_cfg) return;
    s_cfg->single_step_req = 1;
}

static void on_btn_dump_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    if (!s_cfg) return;
    s_cfg->ondemand_dump_req = 1;
}

static void on_btn_report_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    open_html_report_in_browser(s_html_report_path);
}

static void on_btn_reset_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    if (s_tracer_running) {
        s_cfg->running = 0;
        pthread_join(s_tracer_thread, NULL);
        s_tracer_running = 0;
    }
    gtk_label_set_text(GTK_LABEL(s_status_badge), "[READY - SELECT TARGET BINARY OR SCRIPT]");
    gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-running");
    gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-clean");
    gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-critical");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-idle");

    gtk_widget_set_sensitive(s_btn_start, TRUE);
    gtk_widget_set_sensitive(s_btn_pause, FALSE);
    gtk_widget_set_sensitive(s_btn_step, FALSE);
    gtk_widget_set_sensitive(s_btn_dump, FALSE);
    if (s_infobar) gtk_widget_set_visible(s_infobar, FALSE);
}

static void on_combo_dumps_changed(GtkComboBox *combo, gpointer data) {
    (void)data;
    const char *text = gtk_combo_box_text_get_active_text(GTK_COMBO_BOX_TEXT(combo));
    if (text && text[0] == '/') {
        update_hex_view_from_file(text);
    }
}

static void on_window_destroy(GtkWidget *widget, gpointer data) {
    (void)widget;
    (void)data;
    if (s_cfg) s_cfg->running = 0;
    if (s_tracer_running) {
        pthread_join(s_tracer_thread, NULL);
        s_tracer_running = 0;
    }
    gtk_main_quit();
}

/* GUI Background Timer Tick (~33 FPS) */
static gboolean on_gui_timer(gpointer user_data) {
    (void)user_data;
    telemetry_event_t ev;
    int popped_any = 0;

    struct user_regs_struct last_regs;
    int have_regs = 0;
    char last_syscall_str[128] = {0};

    while (ring_buffer_pop(&ev)) {
        popped_any = 1;
        last_regs = ev.regs;
        have_regs = 1;
        if (ev.syscall_name[0] != '\0') {
            snprintf(last_syscall_str, sizeof(last_syscall_str), "%s", ev.syscall_name);
        }

        double elapsed_ms = (double)(ev.timestamp_ns - s_cfg->start_time_ns) / 1000000.0;
        char time_str[32];
        snprintf(time_str, sizeof(time_str), "+%.2f ms", elapsed_ms);

        /* 1. Append to Threat Stream (Pane 1) if MITRE technique present */
        if (ev.mitre_id[0] != '\0') {
            GtkTreeIter iter;
            gtk_list_store_prepend(s_store_threats, &iter);
            char score_str[64];
            snprintf(score_str, sizeof(score_str), "%d/100 (%s)", ev.threat_score, ev.threat_level);
            gtk_list_store_set(s_store_threats, &iter,
                               0, time_str,
                               1, ev.pid,
                               2, ev.severity,
                               3, ev.mitre_id,
                               4, ev.mitre_technique,
                               5, ev.narrative,
                               6, score_str,
                               -1);
        }

        /* 2. Append to Evasion Console (Pane 6) if spoof event */
        if (ev.is_spoof_event) {
            GtkTreeIter iter;
            gtk_list_store_prepend(s_store_evasions, &iter);
            gtk_list_store_set(s_store_evasions, &iter,
                               0, time_str,
                               1, ev.tid,
                               2, ev.mitre_technique,
                               3, ev.narrative,
                               4, "NEUTRALIZED",
                               -1);
        }

        /* 3. Handle Dump Event (Pane 4 Hex Viewer) */
        if (ev.is_dump_event && ev.dumped_payload_path[0] != '\0') {
            if (s_combo_dumps) {
                gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_dumps), ev.dumped_payload_path);
            }
            update_hex_view_from_file(ev.dumped_payload_path);
        }
    }

    /* Update Register Grid & Stack (Pane 2) */
    if (have_regs) {
        char val[32];
        const unsigned long *reg_ptr = (const unsigned long *)&last_regs;
        for (int i = 0; i < 17; i++) {
            snprintf(val, sizeof(val), "0x%016lx", reg_ptr[i]);
            gtk_label_set_text(GTK_LABEL(s_reg_labels[i]), val);
        }

        char rflags_buf[128];
        snprintf(rflags_buf, sizeof(rflags_buf),
                 "RFLAGS: 0x%016lx [TF=%d IF=%d DF=%d OF=%d SF=%d ZF=%d CF=%d]",
                 (unsigned long)last_regs.eflags,
                 (int)((last_regs.eflags >> 8) & 1),
                 (int)((last_regs.eflags >> 9) & 1),
                 (int)((last_regs.eflags >> 10) & 1),
                 (int)((last_regs.eflags >> 11) & 1),
                 (int)((last_regs.eflags >> 7) & 1),
                 (int)((last_regs.eflags >> 6) & 1),
                 (int)(last_regs.eflags & 1));
        gtk_label_set_text(GTK_LABEL(s_lbl_rflags), rflags_buf);

        if (last_syscall_str[0] != '\0' && s_lbl_active_syscall) {
            char sys_buf[128];
            snprintf(sys_buf, sizeof(sys_buf), "Boundary Syscall: %s (ORIG_RAX: %lu)",
                     last_syscall_str, (unsigned long)last_regs.orig_rax);
            gtk_label_set_text(GTK_LABEL(s_lbl_active_syscall), sys_buf);
        }

        /* Live RSP stack dereferencing */
        gtk_list_store_clear(s_store_stack);
        for (int i = 0; i < 12; i++) {
            uintptr_t stack_addr = last_regs.rsp + (i * 8);
            unsigned long word = 0;
            mem_read(last_regs.rip ? (pid_t)s_cfg->root_pid : 0, stack_addr, &word, sizeof(word));
            char offset_str[32];
            snprintf(offset_str, sizeof(offset_str), "RSP+0x%02x", i * 8);
            char addr_str[32];
            snprintf(addr_str, sizeof(addr_str), "0x%016lx", (unsigned long)stack_addr);
            char word_str[32];
            snprintf(word_str, sizeof(word_str), "0x%016lx", word);

            char ascii_str[9] = {0};
            for (int b = 0; b < 8; b++) {
                unsigned char c = (unsigned char)((word >> (b * 8)) & 0xff);
                ascii_str[b] = (c >= 32 && c <= 126) ? (char)c : '.';
            }

            GtkTreeIter iter;
            gtk_list_store_append(s_store_stack, &iter);
            gtk_list_store_set(s_store_stack, &iter,
                               0, offset_str,
                               1, addr_str,
                               2, word_str,
                               3, ascii_str,
                               -1);
        }
    }

    /* Update Top Bar Statistics */
    if (s_cfg && s_lbl_syscalls) {
        char buf[64];
        snprintf(buf, sizeof(buf), "%lu", (unsigned long)s_cfg->total_syscalls);
        gtk_label_set_text(GTK_LABEL(s_lbl_syscalls), buf);

        snprintf(buf, sizeof(buf), "%lu", (unsigned long)s_cfg->total_spoofs);
        gtk_label_set_text(GTK_LABEL(s_lbl_spoofs), buf);

        snprintf(buf, sizeof(buf), "%lu", (unsigned long)s_cfg->total_dumps);
        gtk_label_set_text(GTK_LABEL(s_lbl_dumps), buf);

        snprintf(buf, sizeof(buf), "%lu", (unsigned long)s_cfg->total_threats);
        gtk_label_set_text(GTK_LABEL(s_lbl_threats), buf);

        int score = s_cfg->current_threat_score;
        snprintf(buf, sizeof(buf), "Risk: %d/100 [%s]", score, s_cfg->current_threat_level);
        gtk_label_set_text(GTK_LABEL(s_lbl_threat_score), buf);
        gtk_progress_bar_set_fraction(GTK_PROGRESS_BAR(s_progress_threat), (double)score / 100.0);

        /* MITRE Kill Chain Active Stages */
        int kc_active = 0;
        for (int st = 1; st <= 7; st++) {
            if (forensic_graph_has_kill_chain_stage(st)) kc_active++;
        }
        snprintf(buf, sizeof(buf), "Kill Chain: %d/7 Stages", kc_active);
        gtk_label_set_text(GTK_LABEL(s_lbl_killchain), buf);
    }

    /* Update Process Tree (Pane 3) */
    if (s_store_procs) {
        proc_node_t nodes[64];
        size_t count = limon_get_tree_copy(nodes, 64);
        gtk_list_store_clear(s_store_procs);
        for (size_t i = 0; i < count; i++) {
            GtkTreeIter iter;
            gtk_list_store_append(s_store_procs, &iter);
            gtk_list_store_set(s_store_procs, &iter,
                               0, nodes[i].pid,
                               1, nodes[i].is_thread ? "THREAD" : "PROCESS",
                               2, nodes[i].name,
                               3, nodes[i].ppid,
                               4, nodes[i].active ? "ACTIVE" : "EXITED",
                               -1);
        }
    }

    /* Update C2 Network Sockets (Pane 5) */
    if (s_store_c2) {
        c2_socket_entry_t c2_list[32];
        size_t c2_cnt = limon_get_c2_copy(c2_list, 32);
        gtk_list_store_clear(s_store_c2);
        for (size_t i = 0; i < c2_cnt; i++) {
            GtkTreeIter iter;
            gtk_list_store_append(s_store_c2, &iter);
            double ms = (double)(c2_list[i].timestamp_ns - s_cfg->start_time_ns) / 1000000.0;
            char tstr[32];
            snprintf(tstr, sizeof(tstr), "+%.2f ms", ms);
            gtk_list_store_set(s_store_c2, &iter,
                               0, tstr,
                               1, c2_list[i].pid,
                               2, c2_list[i].protocol,
                               3, c2_list[i].endpoint,
                               4, c2_list[i].state,
                               5, MITRE_T1071_001,
                               -1);
        }
    }

    /* Check if execution completed */
    if (!s_tracer_running && !popped_any && !s_analysis_finalized && s_cfg->start_time_ns > 0) {
        s_analysis_finalized = 1;
        s_cfg->target_completed = 1;

        /* Finalize threat engine and write reports */
        threat_engine_finish();
        html_report_write(s_cfg->report_file, s_html_report_path);

        char dot_path[MAX_PATH_LEN];
        snprintf(dot_path, sizeof(dot_path), "reports/%s_telemetry.dot", s_cfg->target_basename);
        forensic_graph_export_dot(dot_path);

        char graph_json_path[MAX_PATH_LEN];
        snprintf(graph_json_path, sizeof(graph_json_path), "reports/%s_telemetry.graph.json", s_cfg->target_basename);
        forensic_graph_export_json(graph_json_path);

        spoof_cleanup_all();
        net_policy_cleanup();

        /* Update Status Badge */
        int score = s_cfg->current_threat_score;
        char status_txt[128];
        snprintf(status_txt, sizeof(status_txt), "[ANALYSIS COMPLETE - EXIT %d | %d/100 %s]",
                 s_cfg->child_exit_code, score, s_cfg->current_threat_level);
        gtk_label_set_text(GTK_LABEL(s_status_badge), status_txt);

        gtk_style_context_remove_class(gtk_widget_get_style_context(s_status_badge), "badge-running");
        if (score >= 50) {
            gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-critical");
        } else if (score >= 25) {
            gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-suspicious");
        } else {
            gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-clean");
        }

        /* Update buttons */
        gtk_widget_set_sensitive(s_btn_start, TRUE);
        gtk_widget_set_sensitive(s_btn_pause, FALSE);
        gtk_widget_set_sensitive(s_btn_step, FALSE);
        gtk_widget_set_sensitive(s_btn_dump, FALSE);
        gtk_widget_set_sensitive(s_btn_report, TRUE);

        /* Update and reveal banner */
        if (s_infobar && s_lbl_infobar_msg) {
            char banner_txt[512];
            snprintf(banner_txt, sizeof(banner_txt),
                     "Dynamic Analysis Complete for '%s' (Exit Code: %d)  ·  Risk Score: %d/100 [%s]  ·  Forensic Report Ready.",
                     s_cfg->target_basename, s_cfg->child_exit_code, score, s_cfg->current_threat_level);
            gtk_label_set_text(GTK_LABEL(s_lbl_infobar_msg), banner_txt);
            gtk_widget_set_no_show_all(s_infobar, FALSE);
            gtk_widget_show_all(s_infobar);
        }
    }

    return TRUE;
}

int gui_init_and_run(systrap_config_t *cfg) {
    s_cfg = cfg;
    int argc = 1;
    char *dummy_argv[] = { "systrap_gui", NULL };
    char **argv_ptr = dummy_argv;

    if (!gtk_init_check(&argc, &argv_ptr)) {
        fprintf(stderr, "[-] Failed to initialize GTK3 graphical subsystem.\n");
        return -1;
    }

    apply_dark_theme();

    /* Main Window */
    s_window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(s_window), "SysTrap v2.4 — Dynamic Syscall-Boundary Malware Forensic & Processor Interception Console");
    gtk_window_set_default_size(GTK_WINDOW(s_window), 1380, 860);
    g_signal_connect(s_window, "destroy", G_CALLBACK(on_window_destroy), NULL);

    GtkWidget *vbox_main = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(s_window), vbox_main);

    /* ══════════════════════════════════════════════════════════════════════
     * ROW 1: BRAND & FILE CHOOSER TOOLBAR
     * ══════════════════════════════════════════════════════════════════════ */
    GtkWidget *toolbar_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_style_context_add_class(gtk_widget_get_style_context(toolbar_box), "toolbar-box");
    gtk_box_pack_start(GTK_BOX(vbox_main), toolbar_box, FALSE, FALSE, 0);

    GtkWidget *lbl_brand = gtk_label_new(" SYSTRAP v2.4 ");
    gtk_style_context_add_class(gtk_widget_get_style_context(lbl_brand), "badge-running");
    gtk_box_pack_start(GTK_BOX(toolbar_box), lbl_brand, FALSE, FALSE, 4);

    GtkWidget *lbl_target = gtk_label_new("Target:");
    gtk_box_pack_start(GTK_BOX(toolbar_box), lbl_target, FALSE, FALSE, 2);

    s_entry_target = gtk_entry_new();
    gtk_widget_set_size_request(s_entry_target, 380, -1);
    gtk_entry_set_placeholder_text(GTK_ENTRY(s_entry_target), "Path to executable binary or script...");
    gtk_box_pack_start(GTK_BOX(toolbar_box), s_entry_target, TRUE, TRUE, 2);

    s_btn_browse = gtk_button_new_with_label("Browse Target File...");
    g_signal_connect(s_btn_browse, "clicked", G_CALLBACK(on_btn_browse_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(toolbar_box), s_btn_browse, FALSE, FALSE, 2);

    GtkWidget *lbl_preset = gtk_label_new("Quick Presets:");
    gtk_box_pack_start(GTK_BOX(toolbar_box), lbl_preset, FALSE, FALSE, 2);

    s_combo_presets = gtk_combo_box_text_new();
    for (int p = 0; s_presets[p].label != NULL; p++) {
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_presets), s_presets[p].label);
    }
    gtk_combo_box_set_active(GTK_COMBO_BOX(s_combo_presets), 0);
    g_signal_connect(s_combo_presets, "changed", G_CALLBACK(on_combo_presets_changed), NULL);
    gtk_box_pack_start(GTK_BOX(toolbar_box), s_combo_presets, FALSE, FALSE, 2);

    /* ══════════════════════════════════════════════════════════════════════
     * ROW 2: ACTION CONTROLS & ENGINE CONFIGURATION
     * ══════════════════════════════════════════════════════════════════════ */
    GtkWidget *actions_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_start(actions_box, 10);
    gtk_widget_set_margin_end(actions_box, 10);
    gtk_widget_set_margin_top(actions_box, 6);
    gtk_widget_set_margin_bottom(actions_box, 4);
    gtk_box_pack_start(GTK_BOX(vbox_main), actions_box, FALSE, FALSE, 0);

    s_btn_start = gtk_button_new_with_label("Start Dynamic Analysis");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_btn_start), "btn-primary");
    g_signal_connect(s_btn_start, "clicked", G_CALLBACK(on_btn_start_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(actions_box), s_btn_start, FALSE, FALSE, 4);

    s_btn_pause = gtk_button_new_with_label("Pause");
    gtk_widget_set_sensitive(s_btn_pause, FALSE);
    g_signal_connect(s_btn_pause, "clicked", G_CALLBACK(on_btn_pause_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(actions_box), s_btn_pause, FALSE, FALSE, 2);

    s_btn_step = gtk_button_new_with_label("Step (TF)");
    gtk_widget_set_sensitive(s_btn_step, FALSE);
    g_signal_connect(s_btn_step, "clicked", G_CALLBACK(on_btn_step_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(actions_box), s_btn_step, FALSE, FALSE, 2);

    s_btn_dump = gtk_button_new_with_label("Dump Memory");
    gtk_widget_set_sensitive(s_btn_dump, FALSE);
    g_signal_connect(s_btn_dump, "clicked", G_CALLBACK(on_btn_dump_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(actions_box), s_btn_dump, FALSE, FALSE, 2);

    s_btn_report = gtk_button_new_with_label("Open HTML Report");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_btn_report), "btn-report");
    gtk_widget_set_sensitive(s_btn_report, FALSE);
    g_signal_connect(s_btn_report, "clicked", G_CALLBACK(on_btn_report_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(actions_box), s_btn_report, FALSE, FALSE, 2);

    s_btn_reset = gtk_button_new_with_label("Reset");
    g_signal_connect(s_btn_reset, "clicked", G_CALLBACK(on_btn_reset_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(actions_box), s_btn_reset, FALSE, FALSE, 2);

    GtkWidget *sep_actions = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_box_pack_start(GTK_BOX(actions_box), sep_actions, FALSE, FALSE, 4);

    s_chk_autospoof = gtk_check_button_new_with_label("Auto-Spoof Evasions");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(s_chk_autospoof), TRUE);
    gtk_box_pack_start(GTK_BOX(actions_box), s_chk_autospoof, FALSE, FALSE, 4);

    s_chk_isolate = gtk_check_button_new_with_label("Sandbox Container (bwrap)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(s_chk_isolate), FALSE);
    gtk_box_pack_start(GTK_BOX(actions_box), s_chk_isolate, FALSE, FALSE, 4);

    s_combo_net = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_net), "Network: Monitor Egress");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_net), "Network: Deep Heuristics (Full)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_net), "Network: Block All Egress");
    gtk_combo_box_set_active(GTK_COMBO_BOX(s_combo_net), 0);
    gtk_box_pack_start(GTK_BOX(actions_box), s_combo_net, FALSE, FALSE, 4);

    /* ══════════════════════════════════════════════════════════════════════
     * ROW 3: TARGET INTEL & OPERATIONAL STATUS HEADER
     * ══════════════════════════════════════════════════════════════════════ */
    GtkWidget *subbar_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_set_margin_start(subbar_box, 10);
    gtk_widget_set_margin_end(subbar_box, 10);
    gtk_widget_set_margin_top(subbar_box, 4);
    gtk_widget_set_margin_bottom(subbar_box, 4);
    gtk_box_pack_start(GTK_BOX(vbox_main), subbar_box, FALSE, FALSE, 0);

    s_status_badge = gtk_label_new("[READY - SELECT TARGET BINARY OR SCRIPT]");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_status_badge), "badge-idle");
    gtk_box_pack_start(GTK_BOX(subbar_box), s_status_badge, FALSE, FALSE, 4);

    s_lbl_target_info = gtk_label_new("No Target Binary Loaded · Select a target from presets or browse your filesystem");
    gtk_label_set_use_markup(GTK_LABEL(s_lbl_target_info), TRUE);
    gtk_box_pack_start(GTK_BOX(subbar_box), s_lbl_target_info, TRUE, TRUE, 4);

    /* ══════════════════════════════════════════════════════════════════════
     * ROW 3: REAL-TIME METRIC CARDS
     * ══════════════════════════════════════════════════════════════════════ */
    GtkWidget *metrics_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_start(metrics_box, 8);
    gtk_widget_set_margin_end(metrics_box, 8);
    gtk_widget_set_margin_bottom(metrics_box, 6);
    gtk_box_pack_start(GTK_BOX(vbox_main), metrics_box, FALSE, FALSE, 0);

    /* Helper macro to build small stat cards */
    #define MAKE_STAT_CARD(title, widget_ptr, default_val) do { \
        GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2); \
        gtk_style_context_add_class(gtk_widget_get_style_context(card), "stat-card"); \
        GtkWidget *t_lbl = gtk_label_new(title); \
        gtk_style_context_add_class(gtk_widget_get_style_context(t_lbl), "stat-title"); \
        gtk_box_pack_start(GTK_BOX(card), t_lbl, FALSE, FALSE, 0); \
        widget_ptr = gtk_label_new(default_val); \
        gtk_style_context_add_class(gtk_widget_get_style_context(widget_ptr), "stat-val"); \
        gtk_box_pack_start(GTK_BOX(card), widget_ptr, FALSE, FALSE, 0); \
        gtk_box_pack_start(GTK_BOX(metrics_box), card, TRUE, TRUE, 2); \
    } while(0)

    MAKE_STAT_CARD("Syscalls Intercepted", s_lbl_syscalls, "0");
    MAKE_STAT_CARD("Evasions Defeated", s_lbl_spoofs, "0");
    MAKE_STAT_CARD("Payloads Captured", s_lbl_dumps, "0");
    MAKE_STAT_CARD("Threat Events", s_lbl_threats, "0");

    /* Risk Score Gauge Card */
    {
        GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
        gtk_style_context_add_class(gtk_widget_get_style_context(card), "stat-card");
        s_lbl_killchain = gtk_label_new("Kill Chain: 0/7 Stages");
        gtk_style_context_add_class(gtk_widget_get_style_context(s_lbl_killchain), "stat-title");
        gtk_box_pack_start(GTK_BOX(card), s_lbl_killchain, FALSE, FALSE, 0);

        s_lbl_threat_score = gtk_label_new("Risk: 0/100 [CLEAN]");
        gtk_style_context_add_class(gtk_widget_get_style_context(s_lbl_threat_score), "stat-val");
        gtk_box_pack_start(GTK_BOX(card), s_lbl_threat_score, FALSE, FALSE, 0);

        s_progress_threat = gtk_progress_bar_new();
        gtk_widget_set_size_request(s_progress_threat, 140, 6);
        gtk_box_pack_start(GTK_BOX(card), s_progress_threat, FALSE, FALSE, 2);

        gtk_box_pack_start(GTK_BOX(metrics_box), card, TRUE, TRUE, 2);
    }

    /* ══════════════════════════════════════════════════════════════════════
     * POST-ANALYSIS COMPLETION BANNER (Revealed on Completion)
     * ══════════════════════════════════════════════════════════════════════ */
    s_infobar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_style_context_add_class(gtk_widget_get_style_context(s_infobar), "banner-box");
    gtk_box_pack_start(GTK_BOX(vbox_main), s_infobar, FALSE, FALSE, 2);

    s_lbl_infobar_msg = gtk_label_new("Analysis Complete! Forensic intelligence report generated.");
    gtk_box_pack_start(GTK_BOX(s_infobar), s_lbl_infobar_msg, TRUE, TRUE, 4);

    GtkWidget *btn_banner_open = gtk_button_new_with_label("Open HTML Report in Browser");
    gtk_style_context_add_class(gtk_widget_get_style_context(btn_banner_open), "btn-report");
    g_signal_connect(btn_banner_open, "clicked", G_CALLBACK(on_btn_report_clicked), NULL);
    gtk_box_pack_start(GTK_BOX(s_infobar), btn_banner_open, FALSE, FALSE, 4);

    GtkWidget *btn_banner_close = gtk_button_new_with_label("Dismiss");
    g_signal_connect_swapped(btn_banner_close, "clicked", G_CALLBACK(gtk_widget_hide), s_infobar);
    gtk_box_pack_start(GTK_BOX(s_infobar), btn_banner_close, FALSE, FALSE, 4);

    gtk_widget_set_no_show_all(s_infobar, TRUE);
    gtk_widget_hide(s_infobar);

    /* ══════════════════════════════════════════════════════════════════════
     * WORKSPACE NOTEBOOK WITH 6 FORENSIC PANES
     * ══════════════════════════════════════════════════════════════════════ */
    GtkWidget *notebook = gtk_notebook_new();
    gtk_box_pack_start(GTK_BOX(vbox_main), notebook, TRUE, TRUE, 0);

    /* PANE 1: Real-Time MITRE ATT&CK Threat Stream */
    {
        GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
        s_store_threats = gtk_list_store_new(7, G_TYPE_STRING, G_TYPE_INT, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
        GtkWidget *tv = gtk_tree_view_new_with_model(GTK_TREE_MODEL(s_store_threats));

        const char *threat_cols[] = { "Timestamp", "PID", "Severity", "MITRE ID", "ATT&CK Technique", "Forensic Description & Intent", "Risk Score" };
        int widths[] = { 100, 70, 110, 100, 220, 480, 120 };
        for (int i = 0; i < 7; i++) {
            GtkCellRenderer *r = gtk_cell_renderer_text_new();
            GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(threat_cols[i], r, "text", i, NULL);
            gtk_tree_view_column_set_resizable(col, TRUE);
            gtk_tree_view_column_set_min_width(col, widths[i]);
            gtk_tree_view_append_column(GTK_TREE_VIEW(tv), col);
        }
        gtk_container_add(GTK_CONTAINER(sw), tv);
        gtk_notebook_append_page(GTK_NOTEBOOK(notebook), sw, gtk_label_new("Pane 1: MITRE Threat Stream"));
    }

    /* PANE 2: CPU Hardware State & Stack Inspector */
    {
        GtkWidget *paned = gtk_paned_new(GTK_ORIENTATION_VERTICAL);

        GtkWidget *vbox_cpu = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);

        /* Registers Grid */
        GtkWidget *grid = gtk_grid_new();
        gtk_grid_set_row_spacing(GTK_GRID(grid), 4);
        gtk_grid_set_column_spacing(GTK_GRID(grid), 16);
        gtk_widget_set_margin_top(grid, 8);
        gtk_widget_set_margin_bottom(grid, 6);
        gtk_widget_set_margin_start(grid, 14);
        gtk_widget_set_margin_end(grid, 14);

        const char *reg_names[] = {
            "R15", "R14", "R13", "R12", "RBP", "RBX", "R11", "R10",
            "R9",  "R8",  "RAX", "RCX", "RDX", "RSI", "RDI", "ORIG_RAX", "RIP"
        };
        for (int i = 0; i < 17; i++) {
            char lbl_buf[32];
            snprintf(lbl_buf, sizeof(lbl_buf), "%-8s:", reg_names[i]);
            GtkWidget *lbl_name = gtk_label_new(lbl_buf);
            s_reg_labels[i] = gtk_label_new("0x0000000000000000");
            gtk_style_context_add_class(gtk_widget_get_style_context(s_reg_labels[i]), "mono");

            int col = (i / 6) * 2;
            int row = i % 6;
            gtk_grid_attach(GTK_GRID(grid), lbl_name, col, row, 1, 1);
            gtk_grid_attach(GTK_GRID(grid), s_reg_labels[i], col + 1, row, 1, 1);
        }

        s_lbl_rflags = gtk_label_new("RFLAGS: 0x0000000000000206 [TF=0 IF=1 DF=0 OF=0 SF=0 ZF=0 CF=0]");
        gtk_style_context_add_class(gtk_widget_get_style_context(s_lbl_rflags), "mono");
        gtk_grid_attach(GTK_GRID(grid), s_lbl_rflags, 0, 6, 6, 1);

        gtk_box_pack_start(GTK_BOX(vbox_cpu), grid, FALSE, FALSE, 0);

        s_lbl_active_syscall = gtk_label_new("Boundary Syscall: initialization (ORIG_RAX: 0)");
        gtk_style_context_add_class(gtk_widget_get_style_context(s_lbl_active_syscall), "mono");
        gtk_widget_set_margin_start(s_lbl_active_syscall, 14);
        gtk_widget_set_margin_bottom(s_lbl_active_syscall, 4);
        gtk_box_pack_start(GTK_BOX(vbox_cpu), s_lbl_active_syscall, FALSE, FALSE, 0);

        gtk_paned_pack1(GTK_PANED(paned), vbox_cpu, FALSE, FALSE);

        /* Stack Frame Inspector */
        GtkWidget *sw_stack = gtk_scrolled_window_new(NULL, NULL);
        s_store_stack = gtk_list_store_new(4, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
        GtkWidget *tv_stack = gtk_tree_view_new_with_model(GTK_TREE_MODEL(s_store_stack));

        const char *stack_cols[] = { "Stack Offset", "Virtual Address", "Dereferenced Pointer", "ASCII / Symbol" };
        for (int i = 0; i < 4; i++) {
            GtkCellRenderer *r = gtk_cell_renderer_text_new();
            GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(stack_cols[i], r, "text", i, NULL);
            gtk_tree_view_column_set_resizable(col, TRUE);
            gtk_tree_view_append_column(GTK_TREE_VIEW(tv_stack), col);
        }
        gtk_container_add(GTK_CONTAINER(sw_stack), tv_stack);
        gtk_paned_pack2(GTK_PANED(paned), sw_stack, TRUE, TRUE);

        gtk_notebook_append_page(GTK_NOTEBOOK(notebook), paned, gtk_label_new("Pane 2: CPU Registers & Stack"));
    }

    /* PANE 3: Process Hierarchy Tree */
    {
        GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
        s_store_procs = gtk_list_store_new(5, G_TYPE_INT, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_INT, G_TYPE_STRING);
        GtkWidget *tv = gtk_tree_view_new_with_model(GTK_TREE_MODEL(s_store_procs));

        const char *titles[] = { "PID / TID", "Entity Type", "Thread / Proc Name", "Parent PID", "Status" };
        for (int i = 0; i < 5; i++) {
            GtkCellRenderer *r = gtk_cell_renderer_text_new();
            GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(titles[i], r, "text", i, NULL);
            gtk_tree_view_column_set_resizable(col, TRUE);
            gtk_tree_view_append_column(GTK_TREE_VIEW(tv), col);
        }
        gtk_container_add(GTK_CONTAINER(sw), tv);
        gtk_notebook_append_page(GTK_NOTEBOOK(notebook), sw, gtk_label_new("Pane 3: Process Hierarchy"));
    }

    /* PANE 4: In-Memory Payloads & Hex Inspector */
    {
        GtkWidget *vbox_hex = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
        gtk_widget_set_margin_start(vbox_hex, 8);
        gtk_widget_set_margin_end(vbox_hex, 8);
        gtk_widget_set_margin_top(vbox_hex, 6);

        GtkWidget *hex_toolbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
        gtk_box_pack_start(GTK_BOX(vbox_hex), hex_toolbar, FALSE, FALSE, 0);

        GtkWidget *lbl_choose_dump = gtk_label_new("Extracted Payload:");
        gtk_box_pack_start(GTK_BOX(hex_toolbar), lbl_choose_dump, FALSE, FALSE, 2);

        s_combo_dumps = gtk_combo_box_text_new();
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(s_combo_dumps), "No Extracted Payloads Yet");
        gtk_combo_box_set_active(GTK_COMBO_BOX(s_combo_dumps), 0);
        g_signal_connect(s_combo_dumps, "changed", G_CALLBACK(on_combo_dumps_changed), NULL);
        gtk_box_pack_start(GTK_BOX(hex_toolbar), s_combo_dumps, TRUE, TRUE, 2);

        s_lbl_hex_title = gtk_label_new("Awaiting W^X transitions or memory extractions...");
        gtk_box_pack_start(GTK_BOX(vbox_hex), s_lbl_hex_title, FALSE, FALSE, 2);

        GtkWidget *sw_hex = gtk_scrolled_window_new(NULL, NULL);
        s_hex_textview = gtk_text_view_new();
        gtk_text_view_set_editable(GTK_TEXT_VIEW(s_hex_textview), FALSE);
        gtk_text_view_set_monospace(GTK_TEXT_VIEW(s_hex_textview), TRUE);
        s_hex_buffer = gtk_text_view_get_buffer(GTK_TEXT_VIEW(s_hex_textview));
        gtk_text_buffer_set_text(s_hex_buffer, "No extracted memory payload currently loaded.\nExecute W^X transitions or fileless RAM descriptors to populate this view in real-time.\n", -1);
        gtk_container_add(GTK_CONTAINER(sw_hex), s_hex_textview);
        gtk_box_pack_start(GTK_BOX(vbox_hex), sw_hex, TRUE, TRUE, 0);

        gtk_notebook_append_page(GTK_NOTEBOOK(notebook), vbox_hex, gtk_label_new("Pane 4: In-Memory Payloads & Hex"));
    }

    /* PANE 5: Network C2 Monitor */
    {
        GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
        s_store_c2 = gtk_list_store_new(6, G_TYPE_STRING, G_TYPE_INT, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
        GtkWidget *tv = gtk_tree_view_new_with_model(GTK_TREE_MODEL(s_store_c2));

        const char *c2_cols[] = { "Timestamp", "PID", "Protocol", "Remote C2 Endpoint", "Socket State", "MITRE ID" };
        for (int i = 0; i < 6; i++) {
            GtkCellRenderer *r = gtk_cell_renderer_text_new();
            GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(c2_cols[i], r, "text", i, NULL);
            gtk_tree_view_column_set_resizable(col, TRUE);
            gtk_tree_view_append_column(GTK_TREE_VIEW(tv), col);
        }
        gtk_container_add(GTK_CONTAINER(sw), tv);
        gtk_notebook_append_page(GTK_NOTEBOOK(notebook), sw, gtk_label_new("Pane 5: Network C2 Monitor"));
    }

    /* PANE 6: Evasion Console */
    {
        GtkWidget *sw = gtk_scrolled_window_new(NULL, NULL);
        s_store_evasions = gtk_list_store_new(5, G_TYPE_STRING, G_TYPE_INT, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING);
        GtkWidget *tv = gtk_tree_view_new_with_model(GTK_TREE_MODEL(s_store_evasions));

        const char *ev_cols[] = { "Timestamp", "TID", "Evasion Vector", "SysTrap Interception / Neutralization", "Status" };
        for (int i = 0; i < 5; i++) {
            GtkCellRenderer *r = gtk_cell_renderer_text_new();
            GtkTreeViewColumn *col = gtk_tree_view_column_new_with_attributes(ev_cols[i], r, "text", i, NULL);
            gtk_tree_view_column_set_resizable(col, TRUE);
            gtk_tree_view_append_column(GTK_TREE_VIEW(tv), col);
        }
        gtk_container_add(GTK_CONTAINER(sw), tv);
        gtk_notebook_append_page(GTK_NOTEBOOK(notebook), sw, gtk_label_new("Pane 6: Anti-Analysis Evasion Console"));
    }

    gtk_widget_show_all(s_window);

    /* If a target binary was provided via CLI, load and start it automatically */
    if (cfg->child_argv && cfg->child_argv[0] && cfg->child_argv[0][0] != '\0') {
        gtk_entry_set_text(GTK_ENTRY(s_entry_target), cfg->child_argv[0]);
        gui_start_analysis(cfg->child_argv[0]);
    } else {
        /* Default suggested preset ready in target entry */
        char resolved[MAX_PATH_LEN];
        resolve_preset_path("tests/bin/sim-rust", resolved, sizeof(resolved));
        gtk_entry_set_text(GTK_ENTRY(s_entry_target), resolved);
        gtk_combo_box_set_active(GTK_COMBO_BOX(s_combo_presets), 1);
        snprintf(s_cfg->target_path, sizeof(s_cfg->target_path), "%s", resolved);
        const char *slash = strrchr(resolved, '/');
        snprintf(s_cfg->target_basename, sizeof(s_cfg->target_basename), "%.127s", slash ? slash + 1 : resolved);
        systrap_sha256_file(resolved, s_cfg->target_sha256);
        update_target_intel_labels();
    }

    /* Attach Periodic 30ms GUI Renderer Timer */
    g_timeout_add(30, on_gui_timer, NULL);

    /* Enter GTK Event Loop */
    gtk_main();

    /* Clean exit: wait for tracer thread if running */
    if (s_tracer_running) {
        s_cfg->running = 0;
        pthread_join(s_tracer_thread, NULL);
        s_tracer_running = 0;
    }

    return 0;
}
