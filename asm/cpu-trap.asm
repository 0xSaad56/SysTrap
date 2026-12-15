; ==============================================================================
; SysTrap: Hardware Trap Control, RFLAGS & CPUID Hardware Capability Probe
; Architecture: x86-64 System V ABI
; ==============================================================================

default rel
section .text

global get_rflags
global set_trap_flag
global clear_trap_flag
global systrap_cpuid_probe

; ------------------------------------------------------------------------------
; uint64_t get_rflags(void)
; Returns the CPU's 64-bit RFLAGS register (status & control switches) to C.
; ------------------------------------------------------------------------------
get_rflags:
    ; You cannot directly "mov rax, rflags", so we push RFLAGS onto the stack
    ; and pop it straight into rax (the return value register).
    pushfq
    pop rax
    ret

; ------------------------------------------------------------------------------
; void set_trap_flag(void)
; Turns ON bit 8 (0x0100 = Trap Flag / TF) in RFLAGS so the CPU pauses after
; every single instruction (hardware single-step mode, raises SIGTRAP).
; ------------------------------------------------------------------------------
set_trap_flag:
    pushfq                          ; Save current RFLAGS onto the stack
    or qword [rsp], 0x0100          ; Force bit 8 (Trap Flag) to 1 using OR
    popfq                           ; Load the updated flags back into the CPU
    ret

; ------------------------------------------------------------------------------
; void clear_trap_flag(void)
; Turns OFF bit 8 (0x0100 = Trap Flag / TF) in RFLAGS to stop single-stepping.
; ------------------------------------------------------------------------------
clear_trap_flag:
    pushfq                          ; Save current RFLAGS onto the stack
    and qword [rsp], ~0x0100        ; Clear bit 8 to 0 using AND with inverted mask
    popfq                           ; Load the updated flags back into the CPU
    ret

; ------------------------------------------------------------------------------
; void systrap_cpuid_probe(systrap_cpu_caps_t *out)
; Layout of systrap_cpu_caps_t (92 bytes):
;   +0  : uint32_t has_avx2
;   +4  : uint32_t has_sha_ni
;   +8  : uint32_t has_bmi2
;   +12 : uint32_t has_aes
;   +16 : uint32_t has_rdtscp
;   +20 : uint32_t has_popcnt
;   +24 : char     vendor[16]
;   +40 : char     brand[52]
; ------------------------------------------------------------------------------
systrap_cpuid_probe:
    ; Safety check: if C passed a NULL pointer in rdi, exit immediately.
    test rdi, rdi
    jz .probe_done

    ; Save rbx and r12 on the stack because System V ABI requires us to preserve
    ; them, and the cpuid instruction overwrites rbx.
    push rbx
    push r12
    mov r12, rdi            ; Keep the C struct pointer safe in r12

    ; Clear the entire 92-byte C struct to 0 (23 * 4 bytes = 92 bytes).
    xor eax, eax
    mov rcx, 23
    rep stosd

    ; --- Block 1: Leaf 0 = Get max supported CPUID leaf + 12-char Vendor Name ---
    ; CPUID writes the vendor string (e.g. "GenuineIntel") into ebx, edx, ecx.
    xor eax, eax
    cpuid
    mov r8d, eax            ; Save max basic leaf number in r8d
    mov dword [r12 + 24], ebx
    mov dword [r12 + 28], edx
    mov dword [r12 + 32], ecx
    mov byte  [r12 + 36], 0 ; Null-terminate vendor string

    ; --- Block 2: Leaf 1 = Check POPCNT (bit 23) and AES-NI (bit 25) in ecx ---
    cmp r8d, 1
    jb .check_ext
    mov eax, 1
    xor ecx, ecx
    cpuid
    bt ecx, 23              ; Test bit 23 -> sets Carry Flag (CF) if supported
    setc byte [r12 + 20]    ; Store 1 or 0 into has_popcnt
    bt ecx, 25
    setc byte [r12 + 12]    ; Store 1 or 0 into has_aes

    ; --- Block 3: Leaf 7 = Check AVX2 (bit 5), BMI2 (bit 8), SHA-NI (bit 29) ---
    cmp r8d, 7
    jb .check_ext
    mov eax, 7
    xor ecx, ecx
    cpuid
    bt ebx, 5
    setc byte [r12 + 0]     ; Store 1 or 0 into has_avx2
    bt ebx, 8
    setc byte [r12 + 8]     ; Store 1 or 0 into has_bmi2
    bt ebx, 29
    setc byte [r12 + 4]     ; Store 1 or 0 into has_sha_ni

.check_ext:
    ; Ask CPU for the highest extended CPUID leaf it supports.
    mov eax, 0x80000000
    cpuid
    mov r8d, eax

    ; --- Block 4: Leaf 0x80000001 = Check RDTSCP instruction (edx bit 27) ---
    cmp r8d, 0x80000001
    jb .probe_pop
    mov eax, 0x80000001
    xor ecx, ecx
    cpuid
    bt edx, 27
    setc byte [r12 + 16]    ; Store 1 or 0 into has_rdtscp

    ; --- Block 5: Leaves 0x80000002..4 = Read 48-byte CPU Brand String ---
    ; Each call returns 16 ASCII characters across eax, ebx, ecx, edx.
    cmp r8d, 0x80000004
    jb .probe_pop

    mov eax, 0x80000002
    cpuid
    mov dword [r12 + 40], eax
    mov dword [r12 + 44], ebx
    mov dword [r12 + 48], ecx
    mov dword [r12 + 52], edx

    mov eax, 0x80000003
    cpuid
    mov dword [r12 + 56], eax
    mov dword [r12 + 60], ebx
    mov dword [r12 + 64], ecx
    mov dword [r12 + 68], edx

    mov eax, 0x80000004
    cpuid
    mov dword [r12 + 72], eax
    mov dword [r12 + 76], ebx
    mov dword [r12 + 80], ecx
    mov dword [r12 + 84], edx
    mov byte  [r12 + 88], 0 ; Null-terminate brand string

.probe_pop:
    ; Restore callee-saved registers before returning to C.
    pop r12
    pop rbx
.probe_done:
    ret
