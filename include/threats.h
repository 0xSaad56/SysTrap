#ifndef THREAT_MATRIX_H
#define THREAT_MATRIX_H

#include "systrap.h"

/* MITRE ATT&CK Technique Identifiers */
#define MITRE_T1059_004  "T1059.004" /* Unix Shell Execution */
#define MITRE_T1059      "T1059"     /* Command & Scripting Interpreter: reverse shell / stager */
#define MITRE_T1055_008  "T1055.008" /* Process Injection: Ptrace */
#define MITRE_T1055      "T1055"     /* Process Injection: Memory Remapping & Write */
#define MITRE_T1003_008  "T1003.008" /* OS Credential Dumping */
#define MITRE_T1071_001  "T1071.001" /* Web Protocols / C2 Connection */
#define MITRE_T1070_004  "T1070.004" /* File Deletion / Indicator Removal */
#define MITRE_T1070_006  "T1070.006" /* Indicator Removal: Timestomping */
#define MITRE_T1497_001  "T1497.001" /* Sandbox Evasion: Anti-Debugging / Stalling */
#define MITRE_T1497_002  "T1497.002" /* Anti-VM / Hypervisor Discovery Cloaking */
#define MITRE_T1497_003  "T1497.003" /* Time-Based Evasion: RDTSC Timing Attacks */
#define MITRE_T1027_002  "T1027.002" /* In-Memory Unpacking / Dynamic Execution */
#define MITRE_T1027      "T1027"     /* Dynamic code generation (JIT-like W^X, no ELF) */
#define MITRE_T1620      "T1620"     /* Reflective Code Loading: Fileless Execution */
#define MITRE_T1610      "T1610"     /* Container Discovery & Evasion */
#define MITRE_T1082      "T1082"     /* System Information Discovery */
#define MITRE_T1057      "T1057"     /* Process Discovery */
#define MITRE_T1106      "T1106"     /* Native API Execution */
#define MITRE_T1046      "T1046"     /* Network Service Scanning */
#define MITRE_T1562_001  "T1562.001" /* Impair Defenses */
#define MITRE_T1041      "T1041"     /* Exfiltration Over C2 Channel */
#define MITRE_T1048      "T1048"     /* Exfiltration Over Alternative Protocol */
#define MITRE_T1568_002  "T1568.002" /* Dynamic Resolution: Domain Generation Algorithms */
#define MITRE_T1071      "T1071"     /* Application Layer Protocol (generic C2) */

typedef struct {
    const char *technique_id;
    const char *technique_name;
    const char *tactic;
    const char *default_severity;
} mitre_mapping_t;

static inline const mitre_mapping_t *mitre_get_info(const char *tech_id) {
    static const mitre_mapping_t s_mappings[] = {
        { MITRE_T1059_004, "Unix Shell", "Execution", SEV_SUSPICIOUS },
        { MITRE_T1059,     "Reverse Shell / Stager", "Execution / Command and Control", SEV_CRITICAL },
        { MITRE_T1055_008, "Ptrace System Calls", "Defense Evasion / Privilege Escalation", SEV_CRITICAL },
        { MITRE_T1055,     "Process Memory Injection", "Privilege Escalation / Defense Evasion", SEV_CRITICAL },
        { MITRE_T1003_008, "/etc/shadow Credential Dumping", "Credential Access", SEV_CRITICAL },
        { MITRE_T1071_001, "C2 Web Protocols", "Command and Control", SEV_NOTICE },
        { MITRE_T1070_004, "File Deletion", "Defense Evasion", SEV_SUSPICIOUS },
        { MITRE_T1070_006, "File Timestomping", "Defense Evasion", SEV_SUSPICIOUS },
        { MITRE_T1497_001, "Anti-Debugging & Stalling Evasion", "Defense Evasion", SEV_CRITICAL },
        { MITRE_T1497_002, "Hypervisor / Anti-VM Cloaking", "Defense Evasion", SEV_CRITICAL },
        { MITRE_T1497_003, "RDTSC Timing Attack Defeat", "Defense Evasion", SEV_SUSPICIOUS },
        { MITRE_T1027_002, "Dynamic W^X Unpacking", "Defense Evasion", SEV_CRITICAL },
        { MITRE_T1027,     "Dynamic Code Generation (JIT)", "Execution", SEV_NOTICE },
        { MITRE_T1620,     "Fileless In-RAM Execution", "Execution / Defense Evasion", SEV_CRITICAL },
        { MITRE_T1610,     "Container Evasion", "Discovery / Defense Evasion", SEV_SUSPICIOUS },
        { MITRE_T1082,     "System Information Discovery", "Discovery", SEV_INFO },
        { MITRE_T1057,     "Process Discovery", "Discovery", SEV_INFO },
        { MITRE_T1106,     "Native API Execution", "Execution", SEV_INFO },
        { MITRE_T1562_001, "Impair Defenses", "Defense Evasion", SEV_CRITICAL },
        { MITRE_T1041,     "Exfiltration Over C2 Channel", "Exfiltration", SEV_CRITICAL },
        { MITRE_T1048,     "Exfiltration Over Alternative Protocol", "Exfiltration", SEV_CRITICAL },
        { MITRE_T1568_002, "Domain Generation Algorithm", "Command and Control", SEV_SUSPICIOUS },
        { MITRE_T1046,     "Network Service Scanning", "Discovery", SEV_SUSPICIOUS }
    };
    size_t count = sizeof(s_mappings) / sizeof(s_mappings[0]);
    for (size_t i = 0; i < count; i++) {
        if (strcmp(s_mappings[i].technique_id, tech_id) == 0) {
            return &s_mappings[i];
        }
    }
    return NULL;
}

#endif /* THREAT_MATRIX_H */
