#ifndef SYSTRAP_RUST_INSPECTOR_H
#define SYSTRAP_RUST_INSPECTOR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Memory-safe ELF64 & payload structural audit produced by Rust (`rust_core`).
 * Designed specifically for parsing untrusted/malformed malware binaries
 * without spatial memory-safety risks.
 */
typedef struct {
    int      is_valid_elf64;
    uint16_t e_type;          /* 2=EXEC, 3=DYN (PIE) */
    uint16_t e_machine;       /* 62=EM_X86_64 */
    uint64_t e_entry;
    uint16_t ph_count;
    uint16_t sh_count;
    int      rwx_segment_count; /* PT_LOAD with PF_R|PF_W|PF_X */
    int      wx_violation;      /* Non-zero if any segment has W+X */
    int      has_interp;
    int      has_dynamic;
    int      is_stripped;       /* Zero SHT_SYMTAB sections */
    int      has_upx_marker;    /* "UPX!" found safely */
    int      anomaly_flags;     /* Bitmask: 1=RWX, 2=NoSections, 4=EntryOutsideExec, 8=UPX */
    char     summary[256];
} systrap_elf_audit_t;

void systrap_rust_audit_elf(const uint8_t *data, size_t len, systrap_elf_audit_t *out);

#ifdef __cplusplus
}
#endif

#endif /* SYSTRAP_RUST_INSPECTOR_H */
