#include "systrap.h"

void regs_get(pid_t tid, struct user_regs_struct *regs) {
    if (!regs) return;
    if (ptrace(PTRACE_GETREGS, tid, 0, regs) < 0) {
        memset(regs, 0, sizeof(*regs));
    }
}

void regs_set(pid_t tid, const struct user_regs_struct *regs) {
    if (!regs) return;
    ptrace(PTRACE_SETREGS, tid, 0, regs);
}

void regs_dump_summary(const struct user_regs_struct *regs, char *buf, size_t max_len) {
    if (!regs || !buf || max_len == 0) return;

    char rax_hex[20], rdi_hex[20], rsi_hex[20], rdx_hex[20];
    char r10_hex[20], r8_hex[20],  r9_hex[20],  rfl_hex[20];

    fast_u64_to_hex(regs->orig_rax, rax_hex);
    fast_u64_to_hex(regs->rdi, rdi_hex);
    fast_u64_to_hex(regs->rsi, rsi_hex);
    fast_u64_to_hex(regs->rdx, rdx_hex);
    fast_u64_to_hex(regs->r10, r10_hex);
    fast_u64_to_hex(regs->r8,  r8_hex);
    fast_u64_to_hex(regs->r9,  r9_hex);
    fast_u64_to_hex(regs->eflags, rfl_hex);

    snprintf(buf, max_len,
             "RAX=0x%s RDI=0x%s RSI=0x%s RDX=0x%s R10=0x%s R8=0x%s R9=0x%s RFL=0x%s",
             rax_hex, rdi_hex, rsi_hex, rdx_hex, r10_hex, r8_hex, r9_hex, rfl_hex);
}
