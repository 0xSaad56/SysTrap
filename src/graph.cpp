/**
 * @file forensic-graph.cpp
 * @brief Modern C++20 Behavioral Threat DAG & Cross-Process Kill-Chain Correlation Engine
 *
 * This module leverages Modern C++20 (std::string_view, std::span, unordered associative
 * containers, RAII, and mutex concurrency guards) to build a multi-stage process execution
 * graph. It calculates threat percolation across parent-child process boundaries, tracks
 * the 7-stage MITRE kill chain, and exports forensic Graphviz DOT and JSON graphs.
 *
 * C++20 is strictly targeted here for complex graph topology and multi-stage correlation,
 * where template meta-programming, type-safe standard library containers, and string views
 * provide superior algorithmic speed and memory safety compared to manual C pointer tracking.
 */

#include "graph.h"
#include <iostream>
#include <fstream>
#include <string>
#include <string_view>
#include <span>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <algorithm>
#include <cmath>
#include <sstream>
#include <iomanip>
#include <cstring>
#include <cstdio>

namespace systrap {

struct ThreatNode {
    std::string severity;
    std::string mitre_id;
    std::string technique;
    std::string narrative;
    int score{0};
};

struct NetworkNode {
    std::string ip;
    uint16_t port{0};
    std::string verdict;
};

struct PayloadNode {
    std::string path;
    size_t size{0};
    double entropy{0.0};
    std::string sha256;
};

struct ProcessVertex {
    pid_t pid{0};
    pid_t ppid{0};
    std::string name;
    int exit_code{0};
    bool active{true};
    int local_score{0};

    std::vector<ThreatNode> threats;
    std::vector<NetworkNode> connections;
    std::vector<PayloadNode> payloads;
    std::vector<pid_t> children;
};

class ForensicGraphEngine {
public:
    static ForensicGraphEngine& instance() {
        static ForensicGraphEngine s_instance;
        return s_instance;
    }

    void reset() {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_processes.clear();
        m_roots.clear();
        m_kill_chain_stages.clear();
    }

    void addProcess(pid_t ppid, pid_t pid, std::string_view name) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto& node = m_processes[pid];
        node.pid = pid;
        node.ppid = ppid;
        node.name = std::string(name);
        node.active = true;

        if (ppid > 0 && m_processes.find(ppid) != m_processes.end()) {
            m_processes[ppid].children.push_back(pid);
        } else {
            m_roots.insert(pid);
        }
    }

    void exitProcess(pid_t pid, int exit_code) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto it = m_processes.find(pid);
        if (it != m_processes.end()) {
            it->second.active = false;
            it->second.exit_code = exit_code;
        }
    }

    void addThreat(pid_t pid,
                   std::string_view severity,
                   std::string_view mitre_id,
                   std::string_view technique,
                   std::string_view narrative,
                   int score) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto& node = m_processes[pid];
        if (node.pid == 0) {
            node.pid = pid;
            node.name = "unnamed";
            m_roots.insert(pid);
        }

        node.threats.push_back(ThreatNode{
            std::string(severity),
            std::string(mitre_id),
            std::string(technique),
            std::string(narrative),
            score
        });

        node.local_score = std::max(node.local_score, score);

        // Map technique to Cyber Kill-Chain stages
        classifyKillChainStage(mitre_id);
    }

    void addNetwork(pid_t pid, std::string_view ip, uint16_t port, std::string_view verdict) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto& node = m_processes[pid];
        if (node.pid == 0) {
            node.pid = pid;
            node.name = "unnamed";
            m_roots.insert(pid);
        }

        node.connections.push_back(NetworkNode{
            std::string(ip),
            port,
            std::string(verdict)
        });

        if (verdict == "MALICIOUS") {
            m_kill_chain_stages.insert(6); // C2 stage
        }
    }

    void addPayload(pid_t pid, std::string_view path, size_t size, double entropy, std::string_view sha256) {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto& node = m_processes[pid];
        if (node.pid == 0) {
            node.pid = pid;
            node.name = "unnamed";
            m_roots.insert(pid);
        }

        node.payloads.push_back(PayloadNode{
            std::string(path),
            size,
            entropy,
            std::string(sha256)
        });

        m_kill_chain_stages.insert(3); // Execution / Unpacking stage
    }

    int getPercolatedScore() {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_processes.empty()) return 0;

        int max_score = 0;
        for (pid_t root : m_roots) {
            int score = calculatePercolationRecursive(root);
            max_score = std::max(max_score, score);
        }

        // Also evaluate any disconnected nodes
        for (const auto& [pid, proc] : m_processes) {
            max_score = std::max(max_score, proc.local_score);
        }

        return std::clamp(max_score, 0, 100);
    }

    int getKillChainCount() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return static_cast<int>(m_kill_chain_stages.size());
    }

    bool hasKillChainStage(int stage) {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_kill_chain_stages.count(stage) > 0;
    }

    int getProcessCount() {
        std::lock_guard<std::mutex> lock(m_mutex);
        return static_cast<int>(m_processes.size());
    }

    int getEdgeCount() {
        std::lock_guard<std::mutex> lock(m_mutex);
        int edges = 0;
        for (const auto& [pid, proc] : m_processes) {
            edges += static_cast<int>(proc.children.size());
            edges += static_cast<int>(proc.connections.size());
            edges += static_cast<int>(proc.payloads.size());
        }
        return edges;
    }

    bool exportDot(const std::string& path) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::ofstream ofs(path);
        if (!ofs.is_open()) return false;

        ofs << "digraph SysTrapForensicGraph {\n";
        ofs << "  graph [rankdir=TB, bgcolor=\"#0d0d0d\", fontname=\"Helvetica\", fontcolor=\"#f0efec\"];\n";
        ofs << "  node  [shape=box, style=\"rounded,filled\", fontname=\"Helvetica\", fontcolor=\"#f0efec\"];\n";
        ofs << "  edge  [fontname=\"Helvetica\", fontcolor=\"#898781\", color=\"#3987e5\"];\n\n";

        // Render Process Nodes
        for (const auto& [pid, proc] : m_processes) {
            std::string fillcolor = proc.local_score >= 75 ? "#d03b3b" :
                                    proc.local_score >= 40 ? "#fab219" :
                                    proc.local_score >= 20 ? "#3987e5" : "#1a1a19";

            ofs << "  proc_" << pid << " [label=\""
                << proc.name << "\\nPID: " << pid
                << " | Score: " << proc.local_score << "/100"
                << "\\nThreats: " << proc.threats.size()
                << "\", fillcolor=\"" << fillcolor << "\", color=\"#555555\"];\n";

            // Child process edges
            for (pid_t child_pid : proc.children) {
                ofs << "  proc_" << pid << " -> proc_" << child_pid
                    << " [label=\"forks\", style=\"solid\", color=\"#3987e5\"];\n";
            }

            // Connection edges
            for (size_t i = 0; i < proc.connections.size(); ++i) {
                const auto& conn = proc.connections[i];
                std::string conn_node = "conn_" + std::to_string(pid) + "_" + std::to_string(i);
                std::string c_color = (conn.verdict == "MALICIOUS") ? "#d03b3b" : "#0ca30c";
                ofs << "  " << conn_node << " [shape=ellipse, label=\""
                    << conn.ip << ":" << conn.port << "\\n[" << conn.verdict << "]\","
                    << " fillcolor=\"#222221\", color=\"" << c_color << "\"];\n";
                ofs << "  proc_" << pid << " -> " << conn_node
                    << " [label=\"connect\", color=\"" << c_color << "\", style=\"dashed\"];\n";
            }

            // Memory payload edges
            for (size_t j = 0; j < proc.payloads.size(); ++j) {
                const auto& pay = proc.payloads[j];
                std::string pay_node = "payload_" + std::to_string(pid) + "_" + std::to_string(j);
                ofs << "  " << pay_node << " [shape=note, label=\"Payload: "
                    << pay.size << " bytes\\nH: " << std::fixed << std::setprecision(2) << pay.entropy
                    << "\\nSHA: " << pay.sha256.substr(0, 8) << "...\","
                    << " fillcolor=\"#2a1e35\", color=\"#b854d4\"];\n";
                ofs << "  proc_" << pid << " -> " << pay_node
                    << " [label=\"extracted\", color=\"#b854d4\", style=\"dotted\"];\n";
            }
        }

        ofs << "}\n";
        return true;
    }

    bool exportJson(const std::string& path) {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::ofstream ofs(path);
        if (!ofs.is_open()) return false;

        ofs << "{\n";
        ofs << "  \"forensic_graph\": {\n";
        ofs << "    \"process_count\": " << m_processes.size() << ",\n";
        ofs << "    \"percolated_score\": " << getPercolatedScoreInternal() << ",\n";
        ofs << "    \"kill_chain_stages_observed\": " << m_kill_chain_stages.size() << ",\n";
        ofs << "    \"nodes\": [\n";

        size_t p_idx = 0;
        for (const auto& [pid, proc] : m_processes) {
            ofs << "      {\n";
            ofs << "        \"pid\": " << pid << ",\n";
            ofs << "        \"ppid\": " << proc.ppid << ",\n";
            ofs << "        \"name\": \"" << proc.name << "\",\n";
            ofs << "        \"local_score\": " << proc.local_score << ",\n";
            ofs << "        \"active\": " << (proc.active ? "true" : "false") << ",\n";
            ofs << "        \"threats_count\": " << proc.threats.size() << ",\n";
            ofs << "        \"children\": [";
            for (size_t c = 0; c < proc.children.size(); ++c) {
                ofs << proc.children[c] << (c + 1 < proc.children.size() ? ", " : "");
            }
            ofs << "]\n";
            ofs << "      }" << (++p_idx < m_processes.size() ? ",\n" : "\n");
        }
        ofs << "    ]\n";
        ofs << "  }\n";
        ofs << "}\n";
        return true;
    }

    std::string formatSummaryJson() {
        std::lock_guard<std::mutex> lock(m_mutex);
        std::ostringstream oss;
        oss << "{\"process_count\":" << m_processes.size()
            << ",\"percolated_score\":" << getPercolatedScoreInternal()
            << ",\"kill_chain_stages\":" << m_kill_chain_stages.size()
            << ",\"nodes\":[";
        size_t idx = 0;
        for (const auto& [pid, proc] : m_processes) {
            if (idx++ > 0) oss << ",";
            oss << "{\"pid\":" << pid
                << ",\"ppid\":" << proc.ppid
                << ",\"name\":\"" << escapeJson(proc.name) << "\""
                << ",\"score\":" << proc.local_score
                << ",\"active\":" << (proc.active ? "true" : "false")
                << ",\"exit_code\":" << proc.exit_code
                << ",\"threats\":" << proc.threats.size()
                << ",\"payloads\":" << proc.payloads.size()
                << ",\"conns\":[";
            for (size_t i = 0; i < proc.connections.size(); ++i) {
                if (i > 0) oss << ",";
                oss << "{\"ip\":\"" << escapeJson(proc.connections[i].ip) << "\""
                    << ",\"port\":" << proc.connections[i].port
                    << ",\"verdict\":\"" << escapeJson(proc.connections[i].verdict) << "\"}";
            }

            // Deduplicate threat items by mitre_id (keep highest-scoring details, cap at 16)
            struct AggThreat {
                std::string_view mitre_id;
                std::string_view technique;
                std::string_view severity;
                std::string_view narrative;
                int score{0};
                int count{0};
            };
            std::vector<AggThreat> agg_threats;
            agg_threats.reserve(std::min<size_t>(proc.threats.size(), 16));
            std::unordered_map<std::string_view, size_t> threat_idx;
            for (const auto& t : proc.threats) {
                auto it = threat_idx.find(t.mitre_id);
                if (it == threat_idx.end()) {
                    threat_idx.emplace(t.mitre_id, agg_threats.size());
                    agg_threats.push_back(AggThreat{
                        t.mitre_id,
                        t.technique,
                        t.severity,
                        t.narrative,
                        t.score,
                        1
                    });
                } else {
                    auto& existing = agg_threats[it->second];
                    existing.count++;
                    if (t.score > existing.score) {
                        existing.score = t.score;
                        if (!t.severity.empty()) existing.severity = t.severity;
                        if (!t.technique.empty()) existing.technique = t.technique;
                        if (!t.narrative.empty()) existing.narrative = t.narrative;
                    } else {
                        if (existing.severity.empty() && !t.severity.empty()) existing.severity = t.severity;
                        if (existing.technique.empty() && !t.technique.empty()) existing.technique = t.technique;
                        if (existing.narrative.empty() && !t.narrative.empty()) existing.narrative = t.narrative;
                    }
                }
            }
            std::stable_sort(agg_threats.begin(), agg_threats.end(),
                             [](const AggThreat& a, const AggThreat& b) {
                                 return a.score > b.score;
                             });
            if (agg_threats.size() > 16) {
                agg_threats.resize(16);
            }

            oss << "],\"threat_items\":[";
            for (size_t i = 0; i < agg_threats.size(); ++i) {
                if (i > 0) oss << ",";
                const auto& ti = agg_threats[i];
                oss << "{\"mitre_id\":\"" << escapeJson(ti.mitre_id) << "\""
                    << ",\"technique\":\"" << escapeJson(ti.technique) << "\""
                    << ",\"severity\":\"" << escapeJson(ti.severity) << "\""
                    << ",\"score\":" << ti.score
                    << ",\"count\":" << ti.count
                    << ",\"narrative\":\"" << escapeJson(truncateUtf8Safe(ti.narrative, 140)) << "\"}";
            }

            const size_t pay_limit = std::min<size_t>(proc.payloads.size(), 12);
            oss << "],\"payload_items\":[";
            for (size_t i = 0; i < pay_limit; ++i) {
                if (i > 0) oss << ",";
                const auto& pay = proc.payloads[i];
                double ent = std::isfinite(pay.entropy) ? pay.entropy : 0.0;
                char ebuf[32];
                std::snprintf(ebuf, sizeof(ebuf), "%.4f", ent);
                oss << "{\"path\":\"" << escapeJson(pay.path) << "\""
                    << ",\"size\":" << pay.size
                    << ",\"entropy\":" << ebuf
                    << ",\"sha256\":\"" << escapeJson(pay.sha256) << "\"}";
            }

            oss << "],\"children\":[";
            for (size_t c = 0; c < proc.children.size(); ++c) {
                if (c > 0) oss << ",";
                oss << proc.children[c];
            }
            oss << "]}";
        }
        oss << "]}";
        return oss.str();
    }

private:
    static std::string_view truncateUtf8Safe(std::string_view in, size_t max_bytes) {
        if (in.size() <= max_bytes) return in;
        size_t end = max_bytes;
        while (end > 0 && (static_cast<unsigned char>(in[end]) & 0xC0) == 0x80) {
            --end;
        }
        return in.substr(0, end);
    }

    static std::string escapeJson(std::string_view in) {
        std::string out;
        out.reserve(in.size());
        for (char c : in) {
            if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(c); }
            else if (c == '\n' || c == '\r' || c == '\t') { out.push_back(' '); }
            else if (static_cast<unsigned char>(c) >= 32) { out.push_back(c); }
        }
        return out;
    }
    ForensicGraphEngine() = default;

    int calculatePercolationRecursive(pid_t pid) {
        auto it = m_processes.find(pid);
        if (it == m_processes.end()) return 0;

        int accumulated = it->second.local_score;
        for (pid_t child_pid : it->second.children) {
            int child_score = calculatePercolationRecursive(child_pid);
            // Decay factor gamma = 0.5 for child risk propagation
            accumulated += static_cast<int>(child_score * 0.5);
        }
        return std::min(accumulated, 100);
    }

    int getPercolatedScoreInternal() {
        if (m_processes.empty()) return 0;
        int max_score = 0;
        for (pid_t root : m_roots) {
            max_score = std::max(max_score, calculatePercolationRecursive(root));
        }
        for (const auto& [pid, proc] : m_processes) {
            max_score = std::max(max_score, proc.local_score);
        }
        return std::clamp(max_score, 0, 100);
    }

    void classifyKillChainStage(std::string_view mitre_id) {
        if (mitre_id.starts_with("T1082") || mitre_id.starts_with("T1083")) {
            m_kill_chain_stages.insert(1); // Reconnaissance
        } else if (mitre_id.starts_with("T1497") || mitre_id.starts_with("T1070")) {
            m_kill_chain_stages.insert(2); // Defense Evasion
        } else if (mitre_id.starts_with("T1059") || mitre_id.starts_with("T1027")) {
            m_kill_chain_stages.insert(3); // Execution / Packing
        } else if (mitre_id.starts_with("T1003")) {
            m_kill_chain_stages.insert(4); // Credential Access
        } else if (mitre_id.starts_with("T1055") || mitre_id.starts_with("T1053")) {
            m_kill_chain_stages.insert(5); // Persistence / Injection
        } else if (mitre_id.starts_with("T1071")) {
            m_kill_chain_stages.insert(6); // Command & Control
        } else if (mitre_id.starts_with("T1041") || mitre_id.starts_with("T1486")) {
            m_kill_chain_stages.insert(7); // Exfiltration / Impact
        }
    }

    std::mutex m_mutex;
    std::unordered_map<pid_t, ProcessVertex> m_processes;
    std::unordered_set<pid_t> m_roots;
    std::unordered_set<int> m_kill_chain_stages;
};

} // namespace systrap

extern "C" {

void forensic_graph_init(void) {
    systrap::ForensicGraphEngine::instance().reset();
}

void forensic_graph_on_process_spawn(pid_t ppid, pid_t pid, const char *name) {
    systrap::ForensicGraphEngine::instance().addProcess(ppid, pid, name ? name : "process");
}

void forensic_graph_on_process_exit(pid_t pid, int exit_code) {
    systrap::ForensicGraphEngine::instance().exitProcess(pid, exit_code);
}

void forensic_graph_on_threat_event(pid_t pid,
                                    const char *severity,
                                    const char *mitre_id,
                                    const char *technique,
                                    const char *narrative,
                                    int score) {
    systrap::ForensicGraphEngine::instance().addThreat(
        pid,
        severity ? severity : "INFO",
        mitre_id ? mitre_id : "",
        technique ? technique : "",
        narrative ? narrative : "",
        score
    );
}

void forensic_graph_on_c2_connect(pid_t pid,
                                  const char *ip,
                                  uint16_t port,
                                  const char *verdict) {
    systrap::ForensicGraphEngine::instance().addNetwork(
        pid,
        ip ? ip : "0.0.0.0",
        port,
        verdict ? verdict : "INFO"
    );
}

void forensic_graph_on_payload_dump(pid_t pid,
                                    const char *path,
                                    size_t size,
                                    double entropy,
                                    const char *sha256) {
    systrap::ForensicGraphEngine::instance().addPayload(
        pid,
        path ? path : "",
        size,
        entropy,
        sha256 ? sha256 : ""
    );
}

int forensic_graph_get_percolated_score(void) {
    return systrap::ForensicGraphEngine::instance().getPercolatedScore();
}

int forensic_graph_get_kill_chain_stage_count(void) {
    return systrap::ForensicGraphEngine::instance().getKillChainCount();
}

int forensic_graph_has_kill_chain_stage(int stage) {
    return systrap::ForensicGraphEngine::instance().hasKillChainStage(stage) ? 1 : 0;
}

int forensic_graph_get_process_count(void) {
    return systrap::ForensicGraphEngine::instance().getProcessCount();
}

int forensic_graph_get_edge_count(void) {
    return systrap::ForensicGraphEngine::instance().getEdgeCount();
}

int forensic_graph_export_dot(const char *dot_path) {
    if (!dot_path) return -1;
    return systrap::ForensicGraphEngine::instance().exportDot(dot_path) ? 0 : -1;
}

int forensic_graph_export_json(const char *json_path) {
    if (!json_path) return -1;
    return systrap::ForensicGraphEngine::instance().exportJson(json_path) ? 0 : -1;
}

int forensic_graph_format_summary_json(char *out, size_t max_len) {
    if (!out || max_len == 0) return -1;
    std::string s = systrap::ForensicGraphEngine::instance().formatSummaryJson();
    if (s.size() >= max_len) {
        out[0] = '{'; out[1] = '}'; out[2] = '\0';
        return -1;
    }
    memcpy(out, s.c_str(), s.size() + 1);
    return 0;
}

void forensic_graph_cleanup(void) {
    systrap::ForensicGraphEngine::instance().reset();
}

} // extern "C"
