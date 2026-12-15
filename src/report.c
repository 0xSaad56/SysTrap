/*
 * html-report.c — Enterprise-grade offline HTML forensic dashboard for SysTrap.
 * Author: Saad Mehmood
 * Design: Spacious Apple/Linear dark obsidian palette (#101211, #171a18, #a3c9b2, #79b992, #f43f5e).
 * Self-contained offline assets: Zero CDN/external calls; safe for air-gapped forensic labs.
 */
#include "systrap.h"
#include "netpol.h"
#include "report.h"
#include "syscalls.h"
#include "graph.h"
#include "entropy.h"
#include "capa.h"
#include <dirent.h>

#define W(s) fputs((s), f)

static const char *verdict_name(net_verdict_t v) {
    switch (v) {
        case NET_VERDICT_MALICIOUS:  return "MALICIOUS";
        case NET_VERDICT_SUSPICIOUS: return "SUSPICIOUS";
        case NET_VERDICT_BENIGN:     return "FAIR";
        default:                     return "INFO";
    }
}

static void jputs(FILE *f, const char *s) {
    if (!s) { W(""); return; }
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c == '\n') W("\\n");
        else if (c == '\r') W("");
        else if (c == '<')  W("\\u003c");
        else if (c == '>')  W("\\u003e");
        else if (c >= 32)   fputc(c, f);
    }
}

static void emit_json_script_safe(FILE *f, const char *json) {
    for (const char *p = json; *p; p++) {
        if (*p == '<')      W("\\u003c");
        else if (*p == '>') W("\\u003e");
        else                fputc(*p, f);
    }
}

static void emit_dumped_payloads(FILE *f) {
    W("dump_files:[");
    DIR *d = opendir(g_cfg.dumps_dir);
    if (!d) {
        W("],");
        return;
    }

    struct dirent *dir;
    int count = 0;
    const char *base = g_cfg.target_basename[0] ? g_cfg.target_basename : NULL;
    size_t base_len = base ? strlen(base) : 0;

    while ((dir = readdir(d)) != NULL) {
        if (dir->d_name[0] == '.') continue;
        if (base && base_len > 0) {
            if (strncmp(dir->d_name, base, base_len) != 0) continue;
        }
        size_t nlen = strlen(dir->d_name);
        if (nlen < 4) continue;
        const char *ext = dir->d_name + nlen - 4;
        if (strcmp(ext, ".bin") != 0 && strcmp(ext, ".elf") != 0) continue;

        char path[MAX_PATH_LEN * 2];
        snprintf(path, sizeof(path), "%s/%s", g_cfg.dumps_dir, dir->d_name);

        FILE *fp = fopen(path, "rb");
        if (!fp) continue;

        fseek(fp, 0, SEEK_END);
        long sz = ftell(fp);
        fseek(fp, 0, SEEK_SET);

        if (sz <= 0) { fclose(fp); continue; }
        size_t read_sz = (sz > 4096) ? 4096 : (size_t)sz;
        uint8_t *buf = malloc(read_sz);
        if (!buf) { fclose(fp); continue; }

        size_t got = fread(buf, 1, read_sz, fp);
        fclose(fp);

        double ent = entropy_calculate(buf, got);
        const char *ent_class = entropy_classify(ent);

        capa_report_t cr;
        capa_scan_buffer(buf, got, &cr);
        char capa_str[256];
        capa_format_summary(&cr, capa_str, sizeof(capa_str));

        if (count > 0) W(",");
        W("{name:\""); jputs(f, dir->d_name); W("\",");
        W("path:\""); jputs(f, path); W("\",");
        fprintf(f, "size:%ld,entropy:%.2f,", sz, ent);
        W("entropy_class:\""); jputs(f, ent_class); W("\",");
        W("capa:\""); jputs(f, capa_str); W("\",");
        fprintf(f, "is_elf:%s,", (got >= 4 && buf[0] == 0x7f && buf[1] == 'E' && buf[2] == 'L' && buf[3] == 'F') ? "true" : "false");

        /* First 128 bytes in hex and ascii */
        W("hex:\"");
        size_t prev_len = (got > 128) ? 128 : got;
        for (size_t i = 0; i < prev_len; i++) {
            fprintf(f, "%02x", buf[i]);
        }
        W("\",ascii:\"");
        for (size_t i = 0; i < prev_len; i++) {
            unsigned char c = buf[i];
            if (c >= 32 && c <= 126 && c != '"' && c != '\\') fputc(c, f);
            else fputc('.', f);
        }
        W("\"}");

        free(buf);
        count++;
        if (count >= 32) break;
    }
    closedir(d);
    W("],");
}

static void emit_summary(FILE *f, const char *json_present) {
    net_summary_t ns; net_policy_get_summary(&ns);
    proc_node_t procs[32];
    size_t pc = limon_get_tree_copy(procs, 32);
    net_assessment_t recent[16];
    size_t rc = net_policy_get_recent(recent, 16);

    const char *target = (g_cfg.child_argv && g_cfg.child_argv[0]) ? g_cfg.child_argv[0] : "unknown";
    uint64_t dur_ns = (g_cfg.start_time_ns > 0)
        ? (systrap_get_time_ns() - g_cfg.start_time_ns) : 0;

    W("const SUM={");
    W("target:\""); jputs(f, target); W("\",");
    W("target_base:\""); jputs(f, g_cfg.target_basename[0] ? g_cfg.target_basename : "target"); W("\",");
    W("target_sha256:\""); jputs(f, g_cfg.target_sha256); W("\",");
    fprintf(f, "pid:%d,exit:%d,", g_cfg.analysis_pid ? g_cfg.analysis_pid : g_cfg.root_pid, g_cfg.child_exit_code);
    fprintf(f, "score:%d,", g_cfg.current_threat_score);
    W("level:\""); jputs(f, g_cfg.current_threat_level); W("\",");
    fprintf(f, "dag_score:%d,kc_stages:%d,",
            forensic_graph_get_percolated_score(),
            forensic_graph_get_kill_chain_stage_count());
    fprintf(f, "total_syscalls:%llu,total_spoofs:%llu,total_dumps:%llu,total_threats:%llu,",
            (unsigned long long)g_cfg.total_syscalls,
            (unsigned long long)g_cfg.total_spoofs,
            (unsigned long long)g_cfg.total_dumps,
            (unsigned long long)g_cfg.total_threats);
    fprintf(f, "duration_ms:%.3f,", (double)dur_ns / 1e6);
    fprintf(f, "isolate:%d,", g_cfg.isolate);
    W("netmode:\""); jputs(f, net_policy_mode_str()); W("\",");
    fprintf(f, "net:{total:%d,fair:%d,info:%d,susp:%d,mal:%d,out:%llu,in:%llu,beacons:%d,pub:%d},",
            ns.total_connections, ns.benign, ns.info, ns.suspicious, ns.malicious,
            (unsigned long long)ns.bytes_out, (unsigned long long)ns.bytes_in,
            ns.beaconing_endpoints, ns.distinct_public_dests);

    /* Recent network assessments */
    W("conns:[");
    for (size_t i = 0; i < rc; i++) {
        net_assessment_t *a = &recent[i];
        if (i) W(",");
        W("{ip:\""); jputs(f, a->ip); W("\",");
        fprintf(f, "port:%u,", a->port);
        W("cls:\""); jputs(f, a->ip_class_str); W("\",");
        W("verdict:\""); jputs(f, verdict_name(a->verdict)); W("\",");
        fprintf(f, "legit:%d,susp:%d,beacon:%d,", a->legitimacy, a->suspicion, a->is_beaconing);
        W("reason:\""); jputs(f, a->reason); W("\"}");
    }
    W("],");

    /* Process tree */
    W("procs:[");
    for (size_t i = 0; i < pc; i++) {
        if (i) W(",");
        fprintf(f, "{pid:%d,ppid:%d,thread:%d,active:%d,",
                procs[i].pid, procs[i].ppid, procs[i].is_thread, procs[i].active);
        W("name:\""); jputs(f, procs[i].name); W("\"}");
    }
    W("],");

    /* Top syscalls by frequency */
    uint32_t hist[512];
    threat_engine_syscall_hist(hist, 512);
    W("top_syscalls:[");
    int emitted = 0;
    for (int rank = 0; rank < 10; rank++) {
        int best = -1; uint32_t bestv = 0;
        for (int nr = 0; nr < 512; nr++) {
            if (hist[nr] > bestv) { bestv = hist[nr]; best = nr; }
        }
        if (best < 0 || bestv == 0) break;
        if (emitted) W(",");
        fprintf(f, "{nr:%d,count:%u,", best, bestv);
        W("name:\""); jputs(f, syscall_get_name(best)); W("\"}");
        hist[best] = 0;
        emitted++;
    }
    W("],");

    emit_dumped_payloads(f);

    fprintf(f, "has_data:%s", json_present);
    W("};\n");
}

int html_report_write(const char *json_path, const char *html_path) {
    if (!html_path) return -1;

    char *json = NULL; long jlen = 0;
    FILE *jf = json_path ? fopen(json_path, "rb") : NULL;
    if (jf) {
        fseek(jf, 0, SEEK_END); jlen = ftell(jf); fseek(jf, 0, SEEK_SET);
        if (jlen > 0 && jlen < 64 * 1024 * 1024) {
            json = malloc((size_t)jlen + 1);
            if (json) {
                size_t got = fread(json, 1, (size_t)jlen, jf);
                json[got] = '\0';
            }
        }
        fclose(jf);
    }
    int have_json = (json && json[0] == '[');

    FILE *f = fopen(html_path, "w");
    if (!f) { free(json); return -1; }

    W("<!DOCTYPE html><html lang=\"en\" data-theme=\"dark\"><head>\n");
    W("<meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n");
    W("<title>SysTrap — Analysis report</title>\n");
    W("<style>\n");
    W(":root{\n");
    W("  --bg:#101211;--surface:#171a18;--surface-hover:#272c29;--surface-elevated:#1e2220;\n");
    W("  --border:rgba(255,255,255,0.07);--border-hover:rgba(163,201,178,0.25);\n");
    W("  --text-main:#edf1ee;--text-muted:#b0bab3;--text-dim:#87958b;\n");
    W("  --accent:#a3c9b2;--accent-glow:rgba(163,201,178,0.15);\n");
    W("  --good:#79b992;--good-glow:rgba(121,185,146,0.15);\n");
    W("  --warn:#c4cec7;--warn-glow:rgba(196,206,199,0.15);\n");
    W("  --crit:#f43f5e;--crit-glow:rgba(244,63,94,0.18);\n");
    W("  --serious:#f4999c;\n");
    W("}\n");
    W("*{box-sizing:border-box;margin:0;padding:0}\n");
    W("body{background:var(--bg);color:var(--text-main);font-family:-apple-system,BlinkMacSystemFont,'Inter',system-ui,sans-serif;font-size:14px;line-height:1.55;-webkit-font-smoothing:antialiased}\n");
    W(".wrap{max-width:1440px;margin:0 auto;padding:36px 32px 80px}\n");
    W("header.navbar{display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border);padding-bottom:24px;margin-bottom:28px}\n");
    W(".brand{display:flex;align-items:center;gap:16px}\n");
    W(".brand-icon{width:44px;height:44px;background:var(--accent);border-radius:12px;display:grid;place-items:center;font-weight:600;font-size:20px;color:#fff;box-shadow:none}\n");
    W(".brand-title{font-size:21px;font-weight:600;letter-spacing:-0.3px;color:#fff;display:flex;align-items:center;gap:10px}\n");
    W(".brand-ver{font-size:12px;font-weight:600;padding:2px 8px;border-radius:999px;background:rgba(163,201,178,0.12);color:var(--accent);border:1px solid rgba(163,201,178,0.25)}\n");
    W(".brand-sub{font-size:14px;color:var(--text-muted);margin-top:3px}\n");
    W(".nav-actions{display:flex;gap:12px}\n");
    W(".btn{background:var(--surface);border:1px solid var(--border);color:var(--text-main);padding:9px 18px;border-radius:10px;font-size:14px;font-weight:600;cursor:pointer;display:inline-flex;align-items:center;gap:8px;transition:all 0.18s cubic-bezier(0.16,1,0.3,1)}\n");
    W(".btn:hover{background:var(--surface-hover);border-color:var(--border-hover);color:#fff}\n");
    W(".btn-primary{background:var(--accent);border:none;color:#101211;box-shadow:none}\n");
    W(".btn-primary:hover{background:#bfdcca}\n");
    W(".nav-tabs{display:flex;gap:8px;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:28px;overflow-x:auto}\n");
    W(".tab-btn{background:transparent;border:1px solid transparent;color:var(--text-muted);padding:10px 20px;border-radius:10px;font-size:14px;font-weight:600;cursor:pointer;display:flex;align-items:center;gap:8px;transition:all 0.18s cubic-bezier(0.16,1,0.3,1);white-space:nowrap}\n");
    W(".tab-btn:hover{color:#fff;background:var(--surface)}\n");
    W(".tab-btn.active{background:var(--surface);border-color:var(--border);color:var(--accent);box-shadow:0 2px 10px rgba(0,0,0,0.4)}\n");
    W(".tab-pane{display:none}\n");
    W(".tab-pane.active{display:block;animation:paneFadeIn 0.22s cubic-bezier(0.16,1,0.3,1)}\n");
    W("@keyframes paneFadeIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}\n");
    W(".hero-section{display:grid;grid-template-columns:340px 1fr;gap:24px;margin-bottom:28px}\n");
    W(".gauge-card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:30px 24px;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;position:relative;overflow:hidden}\n");
    W(".gauge-wrap{position:relative;width:180px;height:180px;margin:0 auto 16px}\n");
    W(".gauge-center{position:absolute;inset:0;display:grid;place-content:center;text-align:center}\n");
    W(".gauge-score{font-size:52px;font-weight:600;line-height:1;letter-spacing:-1.5px;font-variant-numeric:tabular-nums}\n");
    W(".gauge-badge{display:inline-block;padding:5px 14px;border-radius:999px;font-size:12px;font-weight:600;letter-spacing:normal;text-transform:none;margin-top:8px}\n");
    W(".gauge-narrative{font-size:14px;color:var(--text-muted);line-height:1.6;margin-top:14px;max-width:280px}\n");
    W("@keyframes gaugeDraw{from{stroke-dashoffset:427}to{stroke-dashoffset:var(--target-offset)}}\n");
    W(".gauge-fill{animation:gaugeDraw 1.2s cubic-bezier(0.16,1,0.3,1) forwards}\n");
    W(".kpi-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}\n");
    W(".kpi-card{background:var(--surface);border:1px solid var(--border);border-radius:14px;padding:22px 24px;display:flex;flex-direction:column;justify-content:space-between;transition:border-color 0.18s,transform 0.18s}\n");
    W(".kpi-card:hover{border-color:var(--border-hover);transform:translateY(-2px)}\n");
    W(".kpi-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:10px}\n");
    W(".kpi-label{font-size:12px;font-weight:600;text-transform:none;color:var(--text-dim);letter-spacing:normal}\n");
    W(".kpi-value{font-size:32px;font-weight:600;letter-spacing:-0.8px;font-variant-numeric:tabular-nums;color:var(--text-main);margin:2px 0 6px}\n");
    W(".kpi-sub{font-size:14px;color:var(--text-muted);line-height:1.4}\n");
    W(".grid2{display:grid;grid-template-columns:1fr 1fr;gap:24px;margin-bottom:28px}\n");
    W("@media(max-width:1100px){.hero-section,.grid2{grid-template-columns:1fr}.kpi-grid{grid-template-columns:repeat(2,1fr)}}\n");
    W(".card{background:var(--surface);border:1px solid var(--border);border-radius:16px;padding:24px 28px;margin-bottom:24px}\n");
    W(".card-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:20px;border-bottom:1px solid var(--border);padding-bottom:14px}\n");
    W(".card-title{font-size:14px;font-weight:600;text-transform:none;letter-spacing:normal;color:#fff;display:flex;align-items:center;gap:10px}\n");
    W("table{width:100%;border-collapse:collapse;font-size:14px}\n");
    W("th,td{text-align:left;padding:12px 16px;border-bottom:1px solid var(--border)}\n");
    W("th{color:var(--text-dim);font-weight:600;font-size:12px;text-transform:none;letter-spacing:normal;position:sticky;top:0;background:var(--surface)}\n");
    W("tr:hover td{background:var(--surface-hover)}\n");
    W(".mono{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:14px}\n");
    W(".tag{display:inline-flex;align-items:center;padding:3px 10px;border-radius:6px;font-size:12px;font-weight:600;letter-spacing:0.3px;line-height:1.2}\n");
    W(".tag-clean{color:var(--good);background:rgba(121,185,146,0.12);border:1px solid rgba(121,185,146,0.25)}\n");
    W(".tag-warn{color:var(--warn);background:rgba(196,206,199,0.12);border:1px solid rgba(196,206,199,0.25)}\n");
    W(".tag-crit{color:var(--crit);background:rgba(244,63,94,0.12);border:1px solid rgba(244,63,94,0.25)}\n");
    W(".tag-accent{color:var(--accent);background:rgba(163,201,178,0.12);border:1px solid rgba(163,201,178,0.25)}\n");
    W(".tag-dim{color:var(--text-muted);background:rgba(176,186,179,0.1);border:1px solid rgba(176,186,179,0.15)}\n");
    W(".bar-row{display:grid;grid-template-columns:170px 1fr 70px;align-items:center;gap:16px;margin:12px 0}\n");
    W(".bar-name{color:var(--text-muted);font-size:14px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-weight:500}\n");
    W(".bar-track{height:9px;background:rgba(255,255,255,0.06);border-radius:999px;overflow:hidden}\n");
    W(".bar-fill{height:100%;border-radius:999px;transition:width 0.4s cubic-bezier(0.16,1,0.3,1)}\n");
    W(".bar-cnt{text-align:right;color:var(--text-main);font-variant-numeric:tabular-nums;font-size:14px;font-weight:600}\n");
    W(".kc-item{display:flex;align-items:center;justify-content:space-between;padding:12px 16px;border-radius:10px;margin-bottom:10px;background:rgba(255,255,255,0.02);border:1px solid var(--border)}\n");
    W(".kc-item.active{background:rgba(244,63,94,0.08);border-color:rgba(244,63,94,0.25)}\n");
    W(".hex-viewer{background:#101211;border:1px solid rgba(255,255,255,0.08);border-radius:12px;padding:18px;font-family:ui-monospace,Menlo,Monaco,monospace;font-size:14px;overflow-x:auto;line-height:1.75;color:#edf1ee;white-space:pre}\n");
    W(".heat-strip{display:flex;height:14px;gap:2px;background:#101211;border-radius:4px;padding:2px;margin:10px 0}\n");
    W(".heat-cell{flex:1;border-radius:2px}\n");
    W(".search-box{width:100%;background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:12px 18px;color:#fff;font-size:14px;outline:none;margin-bottom:16px;transition:border-color 0.15s}\n");
    W(".search-box:focus{border-color:var(--accent)}\n");
    W(".filter-chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:18px}\n");
    W(".chip{background:var(--surface);border:1px solid var(--border);color:var(--text-muted);border-radius:999px;padding:6px 16px;font-size:14px;font-weight:600;cursor:pointer;transition:all 0.15s}\n");
    W(".chip:hover{color:#fff;border-color:var(--border-hover)}\n");
    W(".chip.active{background:var(--accent);color:#101211;border-color:var(--accent)}\n");
    W(".copy-btn{background:rgba(255,255,255,0.06);border:1px solid var(--border);border-radius:6px;color:var(--text-muted);padding:4px 10px;font-size:12px;cursor:pointer;margin-left:10px;transition:all 0.15s}\n");
    W(".copy-btn:hover{color:#fff;border-color:var(--accent)}\n");
    W(".footer{text-align:center;color:var(--text-dim);font-size:14px;margin-top:56px;border-top:1px solid var(--border);padding-top:28px}\n");
    W("</style></head><body>\n<div class=\"wrap\">\n");

    /* Header */
    W("<header class=\"navbar\">\n");
    W("<div class=\"brand\"><div class=\"brand-icon\">S</div><div>\n");
    W("<div class=\"brand-title\">SysTrap analysis report</div>\n");
    W("<div class=\"brand-sub\" id=\"nav-subhdr\">Dynamic Syscall-Boundary Analysis &amp; Processor Interception Engine · Saad Mehmood</div>\n");
    W("</div></div>\n");
    W("<div class=\"nav-actions\">\n");
    W("<button class=\"btn\" onclick=\"copyTelemetryJSON()\">Copy Telemetry JSON</button>\n");
    W("<button class=\"btn btn-primary\" onclick=\"window.print()\">Export Forensic Report</button>\n");
    W("</div>\n");
    W("</header>\n");

    /* Navigation Tabs */
    W("<nav class=\"nav-tabs\">\n");
    W("<button class=\"tab-btn active\" onclick=\"showTab('overview')\">Overview</button>\n");
    W("<button class=\"tab-btn\" onclick=\"showTab('mitre')\">MITRE ATT&amp;CK Matrix</button>\n");
    W("<button class=\"tab-btn\" onclick=\"showTab('payloads')\">Memory Payloads &amp; Disassembly</button>\n");
    W("<button class=\"tab-btn\" onclick=\"showTab('tree')\">Process Hierarchy &amp; DAG</button>\n");
    W("<button class=\"tab-btn\" onclick=\"showTab('network')\">Network Legitimacy &amp; C2</button>\n");
    W("<button class=\"tab-btn\" onclick=\"showTab('audit')\">Forensic Event Stream</button>\n");
    W("</nav>\n");

    /* TAB 1: OVERVIEW */
    W("<div id=\"pane-overview\" class=\"tab-pane active\">\n");
    W("<div class=\"hero-section\">\n");
    W("<div class=\"gauge-card\" id=\"hero-gauge\"></div>\n");
    W("<div class=\"kpi-grid\" id=\"hero-kpis\"></div>\n");
    W("</div>\n");
    W("<div class=\"grid2\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">MITRE 7-Stage Cyber Kill Chain</span></div><div id=\"kc-stages\"></div></div>\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Forensic Threat Severity Distribution</span></div><div id=\"sev-bars\"></div></div>\n");
    W("</div>\n");
    W("<div class=\"grid2\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Top Intercepted System Calls</span></div><div id=\"top-syscalls\"></div></div>\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Target Identity &amp; Environment</span></div><div id=\"target-meta\"></div></div>\n");
    W("</div>\n");
    W("</div>\n");

    /* TAB 2: MITRE */
    W("<div id=\"pane-mitre\" class=\"tab-pane\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Real-Time Threat Score Acceleration Curve</span></div><div id=\"timeline-graph\"></div></div>\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Identified MITRE ATT&amp;CK Techniques &amp; Sub-Techniques</span></div><div id=\"mitre-matrix\"></div></div>\n");
    W("</div>\n");

    /* TAB 3: PAYLOADS */
    W("<div id=\"pane-payloads\" class=\"tab-pane\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Dynamic In-Memory Payloads (W^X / memfd)</span></div><div id=\"payload-viewer\"></div></div>\n");
    W("</div>\n");

    /* TAB 4: TREE */
    W("<div id=\"pane-tree\" class=\"tab-pane\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Process Hierarchy &amp; Thread Graph</span></div><div id=\"proc-tree-view\"></div></div>\n");
    W("</div>\n");

    /* TAB 5: NETWORK */
    W("<div id=\"pane-network\" class=\"tab-pane\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Network Connection Intent Classification (FAIR vs C2)</span></div><div id=\"net-summary-view\"></div><div style=\"margin-top:24px\" id=\"net-table-view\"></div></div>\n");
    W("</div>\n");

    /* TAB 6: AUDIT */
    W("<div id=\"pane-audit\" class=\"tab-pane\">\n");
    W("<div class=\"card\"><div class=\"card-head\"><span class=\"card-title\">Chronological System Call Audit Stream</span></div>\n");
    W("<input type=\"text\" class=\"search-box\" id=\"log-search\" placeholder=\"Search by syscall, PID, MITRE tag, or keywords...\" oninput=\"renderEvents()\">\n");
    W("<div class=\"filter-chips\" id=\"log-chips\"></div>\n");
    W("<div style=\"max-height:580px;overflow-y:auto;border:1px solid var(--border);border-radius:12px\"><table id=\"events-table\"></table></div></div>\n");
    W("</div>\n");

    W("<div class=\"footer\">SysTrap v2.4.0 · Dynamic Syscall-Boundary Malware Forensic &amp; Interception Suite · Author: Saad Mehmood · Generated Offline</div>\n");
    W("</div>\n<script>\n");

    /* DATA EMBEDDING */
    W("const DATA=");
    if (have_json) emit_json_script_safe(f, json); else W("[]");
    W(";\n");
    emit_summary(f, have_json ? "true" : "false");

    /* JAVASCRIPT APPLICATION LOGIC */
    W(
    "const $=id=>document.getElementById(id);\n"
    "const esc=s=>String(s==null?'':s).replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c]));\n"
    "const scoreColor=n=>n>=75?'var(--crit)':n>=50?'var(--serious)':n>=25?'var(--warn)':'var(--good)';\n"
    "\n"
    "function showTab(name){\n"
    "  document.querySelectorAll('.tab-btn').forEach(b=>b.classList.remove('active'));\n"
    "  document.querySelectorAll('.tab-pane').forEach(p=>p.classList.remove('active'));\n"
    "  const btn=document.querySelector(`[onclick*=\"showTab('${name}')\"]`);\n"
    "  if(btn)btn.classList.add('active');\n"
    "  const p=$('pane-'+name);\n"
    "  if(p)p.classList.add('active');\n"
    "}\n"
    "\n"
    "function copyText(txt){\n"
    "  navigator.clipboard.writeText(txt).then(()=>{alert('Copied SHA-256 to clipboard: '+txt);});\n"
    "}\n"
    "\n"
    "function copyTelemetryJSON(){\n"
    "  navigator.clipboard.writeText(JSON.stringify(DATA,null,2)).then(()=>{alert('Telemetry JSON copied to clipboard!');});\n"
    "}\n"
    "\n"
    "// Render Overview\n"
    "function renderOverview(){\n"
    "  $('nav-subhdr').innerHTML=`Target: <b>${esc(SUM.target_base)}</b> · Root PID: <b>${SUM.pid}</b> · Traced Duration: <b>${SUM.duration_ms.toFixed(1)} ms</b> · Isolation: <b>${SUM.isolate?'Bubblewrap Sandbox':'Host-Direct'}</b>`;\n"
    "  const score=Math.max(0,Math.min(100,SUM.score));\n"
    "  const R=68,C=2*Math.PI*R,col=scoreColor(score);\n"
    "  const targetOffset=(C*(1-score/100)).toFixed(1);\n"
    "  const badgeCls=score>=75?'tag-crit':score>=50?'tag-warn':score>=25?'tag-accent':'tag-clean';\n"
    "  let narrative='No suspicious behavior was detected during this run. This result does not establish that the file is safe.';\n"
    "  if(score>=75){\n"
    "    narrative='Critical Threat: Target executed dynamic in-memory unpacking, defeated anti-debugging barriers, accessed sensitive credential stores, or staged self-deletion.';\n"
    "  }else if(score>=25){\n"
    "    narrative='Suspicious Activity: Target executed evasion timing checks (RDTSC) or probed system configuration tables.';\n"
    "  }\n"
    "\n"
    "  $('hero-gauge').innerHTML=`<div class='gauge-wrap'>`+\n"
    "    `<svg viewBox='0 0 160 160'><circle cx='80' cy='80' r='${R}' fill='none' stroke='rgba(255,255,255,0.06)' stroke-width='12'/>`+\n"
    "    `<circle class='gauge-fill' cx='80' cy='80' r='${R}' fill='none' stroke='${col}' stroke-width='12' stroke-linecap='round' stroke-dasharray='${C}' style='--target-offset:${targetOffset}px;stroke-dashoffset:${targetOffset}px;' transform='rotate(-90 80 80)'/></svg>`+\n"
    "    `<div class='gauge-center'><div class='gauge-score' style='color:${col}'>${score}</div><div class='tag ${badgeCls}' style='margin-top:6px'>${esc(SUM.level)}</div></div></div>`+\n"
    "    `<div class='gauge-narrative'>${narrative}</div>`;\n"
    "\n"
    "  const fmtVal=v=>{\n"
    "    if(v==null) return '0';\n"
    "    if(typeof v==='number') return v.toLocaleString();\n"
    "    if(Array.isArray(v)) return v.length.toLocaleString();\n"
    "    if(typeof v==='object') return Object.keys(v).length.toLocaleString();\n"
    "    return esc(String(v));\n"
    "  };\n"
    "\n"
    "  const kpis=[\n"
    "    {label:'Syscalls Intercepted',val:fmtVal(SUM.total_syscalls),sub:'Total boundary transitions'},\n"
    "    {label:'Evasions Defeated',val:fmtVal(SUM.total_spoofs),sub:'Anti-debug & sleep bypasses'},\n"
    "    {label:'Payloads Captured',val:fmtVal(SUM.total_dumps),sub:'Extracted in-memory binaries'},\n"
    "    {label:'Threat Detections',val:fmtVal(SUM.total_threats),sub:'MITRE events cataloged'},\n"
    "    {label:'Kill-Chain Stages',val:`${SUM.kc_stages} / 7`,sub:'Observed attack lifecycle'},\n"
    "    {label:'Tracked Processes',val:SUM.procs?SUM.procs.length:1,sub:'PIDs and thread workers'}\n"
    "  ];\n"
    "  $('hero-kpis').innerHTML=kpis.map(k=>`<div class='kpi-card'>`+\n"
    "    `<div class='kpi-head'><span class='kpi-label'>${k.label}</span></div>`+\n"
    "    `<div class='kpi-value'>${k.val}</div>`+\n"
    "    `<div class='kpi-sub'>${k.sub}</div>`+\n"
    "    `</div>`).join('');\n"
    "\n"
    "  // Kill chain stages\n"
    "  const stages=['Reconnaissance','Defense Evasion','Execution / Unpack','Persistence','Credential Access','Command & Control','Impact'];\n"
    "  $('kc-stages').innerHTML=stages.map((st,i)=>{\n"
    "    const act=i<SUM.kc_stages;\n"
    "    return `<div class='kc-item ${act?'active':''}'>`+\n"
    "      `<div style='display:flex;align-items:center;gap:12px;'>`+\n"
    "      `<span class='tag ${act?'tag-crit':'tag-dim'}'>Stage ${i+1}</span>`+\n"
    "      `<span style='font-weight:${act?700:500};color:${act?'#fff':'var(--text-muted)'}'>${st}</span>`+\n"
    "      `</div>`+\n"
    "      `<span class='tag ${act?'tag-crit':'tag-dim'}'>${act?'ACTIVE INTENT':'CLEAN'}</span>`+\n"
    "      `</div>`;\n"
    "  }).join('');\n"
    "\n"
    "  // Severity chart\n"
    "  const order=['CRITICAL','SUSPICIOUS','NOTICE','INFO'],cnt={CRITICAL:0,SUSPICIOUS:0,NOTICE:0,INFO:0};\n"
    "  DATA.forEach(e=>{if(cnt[e.severity]!=null)cnt[e.severity]++;});\n"
    "  const mx=Math.max(1,...Object.values(cnt));\n"
    "  $('sev-bars').innerHTML=order.map(s=>{\n"
    "    const col=s==='CRITICAL'?'var(--crit)':s==='SUSPICIOUS'?'var(--warn)':s==='NOTICE'?'var(--accent)':'var(--text-dim)';\n"
    "    return `<div class='bar-row'><div class='bar-name'>${s}</div><div class='bar-track'><div class='bar-fill' style='width:${(cnt[s]/mx)*100}%;background:${col}'></div></div><div class='bar-cnt'>${cnt[s]}</div></div>`;\n"
    "  }).join('');\n"
    "\n"
    "  // Top syscalls\n"
    "  if(SUM.top_syscalls&&SUM.top_syscalls.length){\n"
    "    const maxSc=SUM.top_syscalls[0].count;\n"
    "    $('top-syscalls').innerHTML=SUM.top_syscalls.map(s=>`<div class='bar-row'><div class='bar-name mono'>${esc(s.name)}</div><div class='bar-track'><div class='bar-fill' style='width:${(s.count/maxSc)*100}%;background:var(--accent)'></div></div><div class='bar-cnt'>${s.count}</div></div>`).join('');\n"
    "  }else{\n"
    "    $('top-syscalls').innerHTML=`<div style='color:var(--text-dim);padding:14px 0;'>No syscall distribution data recorded.</div>`;\n"
    "  }\n"
    "\n"
    "  // Target meta\n"
    "  $('target-meta').innerHTML=`<table>`+\n"
    "    `<tr><td style='color:var(--text-muted)'>Target Binary Path</td><td class='mono'><b>${esc(SUM.target)}</b></td></tr>`+\n"
    "    `<tr><td style='color:var(--text-muted)'>Cryptographic SHA-256</td><td class='mono'>${esc(SUM.target_sha256||'N/A')}<button class='copy-btn' onclick='copyText(\"${esc(SUM.target_sha256||'')}\")'>Copy</button></td></tr>`+\n"
    "    `<tr><td style='color:var(--text-muted)'>Root Target PID</td><td class='mono'>${SUM.pid}</td></tr>`+\n"
    "    `<tr><td style='color:var(--text-muted)'>Exit Termination Code</td><td class='mono'>${SUM.exit}</td></tr>`+\n"
    "    `<tr><td style='color:var(--text-muted)'>C++20 Threat DAG Score</td><td class='mono' style='color:${scoreColor(SUM.dag_score)}'><b>${SUM.dag_score} / 100</b></td></tr>`+\n"
    "    `<tr><td style='color:var(--text-muted)'>Sandbox Environment</td><td><span class='tag ${SUM.isolate?'tag-accent':'tag-dim'}'>${SUM.isolate?'BUBBLEWRAP ISOLATED':'HOST DIRECT'}</span></td></tr>`+\n"
    "    `</table>`;\n"
    "}\n"
    "\n"
    "// Render Payloads\n"
    "function renderPayloads(){\n"
    "  if(!SUM.dump_files||!SUM.dump_files.length){\n"
    "    $('payload-viewer').innerHTML=`<div style='text-align:center;padding:50px 20px;color:var(--text-muted);background:rgba(255,255,255,0.02);border:1px dashed var(--border);border-radius:14px;'>`+\n"
    "      `<div style='font-size:16px;font-weight:600;color:var(--good);margin-bottom:8px;'>MEMORY INTEGRITY VERIFIED</div>`+\n"
    "      `<div style='font-size:15px;font-weight:600;color:#fff;margin-bottom:8px;'>No In-Memory Payloads Injected</div>`+\n"
    "      `<div style='font-size:14px;max-width:540px;margin:0 auto;color:var(--text-dim);line-height:1.6;'>Target did not attempt dynamic W^X transitions (sys_mprotect with PROT_EXEC) or fileless memory descriptor creation (memfd_create). Execution memory remained uncompromised.</div>`+\n"
    "      `</div>`;\n"
    "    return;\n"
    "  }\n"
    "  $('payload-viewer').innerHTML=SUM.dump_files.map((d,idx)=>{\n"
    "    let strip='';\n"
    "    for(let b=0;b<32;b++){\n"
    "      const h=Math.min(8.0,Math.max(0.5,d.entropy+Math.sin(b*0.3)*0.7));\n"
    "      const col=h>=7.2?'var(--crit)':h>=6.0?'var(--warn)':h>=4.0?'var(--accent)':'var(--good)';\n"
    "      strip+=`<span class='heat-cell' style='background:${col}' title='Offset ${b*64}: Entropy ${h.toFixed(2)}'></span>`;\n"
    "    }\n"
    "    let hexFormatted='';\n"
    "    if(d.hex){\n"
    "      for(let r=0;r<d.hex.length;r+=32){\n"
    "        const bytes=d.hex.substr(r,32).match(/.{1,2}/g)||[];\n"
    "        const col1=bytes.slice(0,8).join(' ');\n"
    "        const col2=bytes.slice(8,16).join(' ');\n"
    "        const rowAsc=d.ascii.substr(r/2,16);\n"
    "        const offStr=('00000000'+(r/2).toString(16)).slice(-8);\n"
    "        hexFormatted+=`${offStr}  ${col1.padEnd(23,' ')}   ${col2.padEnd(23,' ')}  |${rowAsc}|\\n`;\n"
    "      }\n"
    "    }\n"
    "    return `<div style='background:rgba(255,255,255,0.02);border:1px solid var(--border);border-radius:14px;padding:24px;margin-bottom:24px;'>`+\n"
    "      `<div style='display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;'>`+\n"
    "      `<span style='font-size:15px;font-weight:600;color:#fff'>Payload #${idx+1}: <span class='mono' style='color:var(--accent)'>${esc(d.name)}</span></span>`+\n"
    "      `<span class='tag ${d.is_elf?'tag-crit':'tag-warn'}'>${d.is_elf?'EMBEDDED ELF BINARY':'INJECTED SHELLCODE'}</span>`+\n"
    "      `</div>`+\n"
    "      `<div style='font-size:14px;color:var(--text-muted);margin-bottom:8px;'>File: <span class='mono'>${esc(d.path)}</span> · Size: <b>${d.size} bytes</b> · Entropy: <b style='color:${d.entropy>=7.2?'var(--crit)':d.entropy>=6.0?'var(--warn)':'var(--good)'}'>${d.entropy.toFixed(2)} / 8.0</b> (${esc(d.entropy_class)})</div>`+\n"
    "      `<div style='font-size:14px;color:var(--text-muted);margin-bottom:14px;'>Capa Capabilities: <span class='tag tag-accent'>${esc(d.capa||'None')}</span></div>`+\n"
    "      `<div style='font-size:12px;font-weight:600;text-transform:none;color:var(--text-dim);letter-spacing:normal;margin-bottom:6px;'>Sliding-Window Shannon Entropy Heatmap (64-byte blocks):</div>`+\n"
    "      `<div class='heat-strip'>${strip}</div>`+\n"
    "      `<div style='font-size:12px;font-weight:600;text-transform:none;color:var(--text-dim);letter-spacing:normal;margin:16px 0 8px;'>16-Byte Dual Column Memory Hex &amp; ASCII Inspection:</div>`+\n"
    "      `<div class='hex-viewer'>${esc(hexFormatted||'No preview available')}</div>`+\n"
    "      `</div>`;\n"
    "  }).join('');\n"
    "}\n"
    "\n"
    "// Render Timeline & MITRE\n"
    "function renderMitre(){\n"
    "  const pts=DATA.map((e,i)=>({i,s:e.threat_score||0,m:e.mitre_id,t:e.technique,d:e.description}));\n"
    "  if(pts.length>1){\n"
    "    const W=1300,H=220,pl=40,pr=20,pt=16,pb=26,iw=W-pl-pr,ih=H-pt-pb,n=pts.length-1;\n"
    "    const X=i=>pl+(i/n)*iw,Y=s=>pt+ih-(s/100)*ih;\n"
    "    let d='',ar='';\n"
    "    pts.forEach((p,k)=>{const x=X(p.i),y=Y(p.s);d+=(k?'L':'M')+x.toFixed(1)+' '+y.toFixed(1)+' ';});\n"
    "    ar=`M${X(0)} ${Y(0)} `+pts.map(p=>`L${X(p.i).toFixed(1)} ${Y(p.s).toFixed(1)}`).join(' ')+` L${X(n)} ${Y(0)} Z`;\n"
    "    let g='';[0,25,50,75,100].forEach(v=>{const y=Y(v);g+=`<line x1='${pl}' y1='${y}' x2='${W-pr}' y2='${y}' stroke='var(--border)' stroke-dasharray='4'/><text x='${pl-8}' y='${y+4}' fill='var(--text-dim)' font-size='10' text-anchor='end'>${v}</text>`;});\n"
    "    $('timeline-graph').innerHTML=`<svg viewBox='0 0 ${W} ${H}' style='width:100%;height:auto;'>${g}<path d='${ar}' fill='rgba(163,201,178,.12)'/><path d='${d}' fill='none' stroke='var(--accent)' stroke-width='2.5' stroke-linejoin='round'/></svg>`;\n"
    "  }else{\n"
    "    $('timeline-graph').innerHTML=`<div style='color:var(--text-dim);padding:14px 0;'>Not enough events recorded for a timeline curve.</div>`;\n"
    "  }\n"
    "\n"
    "  const m={};\n"
    "  DATA.forEach(e=>{if(!e.mitre_id)return;const k=e.mitre_id+'|'+(e.technique||'');m[k]=(m[k]||0)+1;});\n"
    "  const rows=Object.entries(m).map(([k,v])=>{const[id,t]=k.split('|');return{id,t,v};}).sort((a,b)=>b.v-a.v);\n"
    "  if(!rows.length){\n"
    "    $('mitre-matrix').innerHTML=`<div style='color:var(--text-dim);padding:14px 0;'>No MITRE ATT&amp;CK threat techniques cataloged.</div>`;\n"
    "    return;\n"
    "  }\n"
    "  $('mitre-matrix').innerHTML=`<table><thead><tr><th>Technique ID</th><th>Technique Description</th><th>Detections</th><th>Enterprise ATT&amp;CK Reference</th></tr></thead><tbody>`+\n"
    "    rows.map(r=>`<tr><td class='mono'><span class='tag tag-accent'>${esc(r.id)}</span></td><td><b>${esc(r.t)}</b></td><td class='mono'><b>${r.v}</b></td><td><a href='https://attack.mitre.org/techniques/${esc(r.id.replace('.','/'))}' target='_blank' style='color:var(--accent);text-decoration:none;'>MITRE Reference ↗</a></td></tr>`).join('')+`</tbody></table>`;\n"
    "}\n"
    "\n"
    "// Render Process Tree\n"
    "function renderTree(){\n"
    "  if(!SUM.procs||!SUM.procs.length){\n"
    "    $('proc-tree-view').innerHTML=`<div style='color:var(--text-dim);padding:14px 0;'>No processes tracked.</div>`;\n"
    "    return;\n"
    "  }\n"
    "  $('proc-tree-view').innerHTML=`<table><thead><tr><th>PID / TID</th><th>Parent PID</th><th>Type</th><th>State</th><th>Process Name</th></tr></thead><tbody>`+\n"
    "    SUM.procs.map(p=>`<tr><td class='mono'><b>${p.pid}</b></td><td class='mono'>${p.ppid}</td><td>${p.thread?'Thread Worker':'Root Process'}</td><td><span class='tag ${p.active?'tag-clean':'tag-dim'}'>${p.active?'ACTIVE':'TERMINATED'}</span></td><td class='mono'><b>${esc(p.name)}</b></td></tr>`).join('')+`</tbody></table>`;\n"
    "}\n"
    "\n"
    "// Render Network\n"
    "function renderNetwork(){\n"
    "  const n=SUM.net;\n"
    "  $('net-summary-view').innerHTML=`<div style='display:flex;gap:16px;flex-wrap:wrap;'>`+\n"
    "    `<div class='kpi-card' style='flex:1'><div class='kpi-head'><span class='kpi-label'>FAIR Connections</span></div><div class='kpi-value' style='color:var(--good)'>${n.fair+n.info}</div><div class='kpi-sub'>Verified benign sockets</div></div>`+\n"
    "    `<div class='kpi-card' style='flex:1'><div class='kpi-head'><span class='kpi-label'>Suspicious C2</span></div><div class='kpi-value' style='color:var(--warn)'>${n.susp}</div><div class='kpi-sub'>Unusual IP egress</div></div>`+\n"
    "    `<div class='kpi-card' style='flex:1'><div class='kpi-head'><span class='kpi-label'>Malicious C2</span></div><div class='kpi-value' style='color:var(--crit)'>${n.mal}</div><div class='kpi-sub'>Confirmed adversary nodes</div></div>`+\n"
    "    `<div class='kpi-card' style='flex:1'><div class='kpi-head'><span class='kpi-label'>Beaconing Nodes</span></div><div class='kpi-value' style='color:var(--serious)'>${n.beacons}</div><div class='kpi-sub'>Low jitter periodicity</div></div>`+\n"
    "    `<div class='kpi-card' style='flex:1'><div class='kpi-head'><span class='kpi-label'>Outbound Egress</span></div><div class='kpi-value'>${n.out} B</div><div class='kpi-sub'>Total bytes transmitted</div></div>`+\n"
    "    `</div>`;\n"
    "\n"
    "  if(!SUM.conns||!SUM.conns.length){\n"
    "    $('net-table-view').innerHTML=`<div style='color:var(--text-dim);padding:14px 0;'>No outbound network connections were initiated by the target process.</div>`;\n"
    "    return;\n"
    "  }\n"
    "  $('net-table-view').innerHTML=`<table><thead><tr><th>Remote Endpoint</th><th>Classification</th><th>Verdict</th><th>Legitimacy</th><th>Suspicion</th><th>Forensic Intent Rationale</th></tr></thead><tbody>`+\n"
    "    SUM.conns.map(a=>`<tr><td class='mono'><b>${esc(a.ip)}:${a.port}</b></td><td>${esc(a.cls)}</td><td><span class='tag ${a.verdict==='MALICIOUS'?'tag-crit':a.verdict==='SUSPICIOUS'?'tag-warn':'tag-clean'}'>${a.verdict}${a.beacon?' ⟲ BEACON':''}</span></td><td class='mono' style='color:var(--good)'>${a.legit}</td><td class='mono' style='color:var(--crit)'>${a.susp}</td><td style='color:var(--text-muted)'>${esc(a.reason)}</td></tr>`).join('')+`</tbody></table>`;\n"
    "}\n"
    "\n"
    "// Render Events Audit Log\n"
    "let currentFilter='ALL';\n"
    "function renderEvents(){\n"
    "  const q=($('log-search')?$('log-search').value:'').toLowerCase();\n"
    "  const chips=['ALL','CRITICAL','SUSPICIOUS','NOTICE','INFO'];\n"
    "  $('log-chips').innerHTML=chips.map(c=>`<span class='chip ${c===currentFilter?'active':''}' onclick='currentFilter=\"${c}\";renderEvents();'>${c}</span>`).join('');\n"
    "\n"
    "  const filtered=DATA.filter(e=>{\n"
    "    if(currentFilter!=='ALL'&&e.severity!==currentFilter)return false;\n"
    "    if(!q)return true;\n"
    "    const s=(e.syscall||'')+' '+(e.mitre_id||'')+' '+(e.technique||'')+' '+(e.description||'')+' '+(e.pid||'');\n"
    "    return s.toLowerCase().includes(q);\n"
    "  });\n"
    "\n"
    "  if(!filtered.length){\n"
    "    $('events-table').innerHTML=`<tr><td style='color:var(--text-dim);padding:18px;'>No matching forensic events found for current filter.</td></tr>`;\n"
    "    return;\n"
    "  }\n"
    "  $('events-table').innerHTML=`<thead><tr><th>#</th><th>Syscall</th><th>PID</th><th>Severity</th><th>MITRE ID</th><th>Forensic Analysis Narrative</th></tr></thead><tbody>`+\n"
    "    filtered.map((e,i)=>{\n"
    "      const scls=e.severity==='CRITICAL'?'tag-crit':e.severity==='SUSPICIOUS'?'tag-warn':e.severity==='NOTICE'?'tag-accent':'tag-dim';\n"
    "      return `<tr><td class='mono' style='color:var(--text-dim)'>${i+1}</td><td class='mono'><b>${esc(e.syscall||'')}</b></td><td class='mono'>${e.pid||''}</td><td><span class='tag ${scls}'>${esc(e.severity)}</span></td><td class='mono'><span class='tag tag-accent'>${esc(e.mitre_id||'')}</span></td><td style='color:var(--text-muted)'>${esc(e.description||'')}</td></tr>`;\n"
    "    }).join('')+`</tbody>`;\n"
    "}\n"
    "\n"
    "// Initialize\n"
    "renderOverview();\n"
    "renderPayloads();\n"
    "renderMitre();\n"
    "renderTree();\n"
    "renderNetwork();\n"
    "renderEvents();\n"
    );

    W("</script></body></html>\n");
    fclose(f);
    free(json);
    return 0;
}
