#ifndef FORENSIC_GRAPH_H
#define FORENSIC_GRAPH_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @file graph.h
 * @brief Modern C++20 Forensic Behavioral Graph & Kill-Chain Analytics Engine
 *
 * Implements a Directed Acyclic Graph (DAG) for tracking multi-process malware
 * execution hierarchies, causal threat propagation, C2 socket hops, and
 * cross-process kill-chain stage progression.
 */

/* Initialize the forensic graph subsystem */
void forensic_graph_init(void);

/* Process lifecycle events */
void forensic_graph_on_process_spawn(pid_t ppid, pid_t pid, const char *name);
void forensic_graph_on_process_exit(pid_t pid, int exit_code);

/* Threat event tracking */
void forensic_graph_on_threat_event(pid_t pid,
                                    const char *severity,
                                    const char *mitre_id,
                                    const char *technique,
                                    const char *narrative,
                                    int score);

/* Network connection tracking */
void forensic_graph_on_c2_connect(pid_t pid,
                                  const char *ip,
                                  uint16_t port,
                                  const char *verdict);

/* Memory payload extraction tracking */
void forensic_graph_on_payload_dump(pid_t pid,
                                    const char *path,
                                    size_t size,
                                    double entropy,
                                    const char *sha256);

/* Analytical queries */
int  forensic_graph_get_percolated_score(void);
int  forensic_graph_get_kill_chain_stage_count(void);
int  forensic_graph_has_kill_chain_stage(int stage);
int  forensic_graph_get_process_count(void);
int  forensic_graph_get_edge_count(void);

/* Graph forensic export (DOT format for Graphviz + JSON summary) */
int  forensic_graph_export_dot(const char *dot_path);
int  forensic_graph_export_json(const char *json_path);
int  forensic_graph_format_summary_json(char *out, size_t max_len);

/* Teardown and memory cleanup */
void forensic_graph_cleanup(void);

#ifdef __cplusplus
}
#endif

#endif /* FORENSIC_GRAPH_H */
