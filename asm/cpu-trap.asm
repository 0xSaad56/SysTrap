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
; ------------------------------------------------------------------------------
get_rflags:
    pushfq
    pop rax
    ret

; ------------------------------------------------------------------------------
; void set_trap_flag(void)
; ------------------------------------------------------------------------------
set_trap_flag:
    pushfq
    or qword [rsp], 0x0100
    popfq
    ret

; ------------------------------------------------------------------------------
; void clear_trap_flag(void)
; ------------------------------------------------------------------------------
clear_trap_flag:
    pushfq
    and qword [rsp], ~0x0100
    popfq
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
    test rdi, rdi
    jz .probe_done

    push rbx
    push r12
    mov r12, rdi            ; preserve out ptr across cpuid

    ; Zero struct (92 bytes)
    xor eax, eax
    mov rcx, 23             ; 23 * 4 = 92 bytes
    rep stosd

    ; Leaf 0: Max basic leaf + Vendor String (EBX, EDX, ECX)
    xor eax, eax
    cpuid
    mov r8d, eax            ; max basic leaf
    mov dword [r12 + 24], ebx
    mov dword [r12 + 28], edx
    mov dword [r12 + 32], ecx
    mov byte  [r12 + 36], 0

    ; Leaf 1: POPCNT (ECX bit 23), AES-NI (ECX bit 25)
    cmp r8d, 1
    jb .check_ext
    mov eax, 1
    xor ecx, ecx
    cpuid
    bt ecx, 23
    setc byte [r12 + 20]    ; has_popcnt
    bt ecx, 25
    setc byte [r12 + 12]    ; has_aes

    ; Leaf 7 subleaf 0: AVX2 (EBX bit 5), BMI2 (EBX bit 8), SHA-NI (EBX bit 29)
    cmp r8d, 7
    jb .check_ext
    mov eax, 7
    xor ecx, ecx
    cpuid
    bt ebx, 5
    setc byte [r12 + 0]     ; has_avx2
    bt ebx, 8
    setc byte [r12 + 8]     ; has_bmi2
    bt ebx, 29
    setc byte [r12 + 4]     ; has_sha_ni

.check_ext:
    mov eax, 0x80000000
    cpuid
    mov r8d, eax

    ; Leaf 0x80000001: RDTSCP (EDX bit 27)
    cmp r8d, 0x80000001
    jb .probe_pop
    mov eax, 0x80000001
    xor ecx, ecx
    cpuid
    bt edx, 27
    setc byte [r12 + 16]    ; has_rdtscp

    ; Leaves 0x80000002..0x80000004: 48-byte Processor Brand String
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
    mov byte  [r12 + 88], 0

.probe_pop:
    pop r12
    pop rbx
.probe_done:
    ret
