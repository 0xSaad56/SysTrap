#![no_std]
//! SysTrap Memory-Safe Untrusted Binary & Payload Auditor (Rust)
//!
//! Parses untrusted ELF64 headers, program headers (PT_LOAD / RWX flags),
//! section headers, and packer signatures using bounds-checked slice indexing
//! so malformed or intentionally corrupted malware headers cannot cause
//! out-of-bounds reads or memory corruption.

use core::slice;

#[repr(C)]
pub struct SystrapElfAudit {
    pub is_valid_elf64: i32,
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub ph_count: u16,
    pub sh_count: u16,
    pub rwx_segment_count: i32,
    pub wx_violation: i32,
    pub has_interp: i32,
    pub has_dynamic: i32,
    pub is_stripped: i32,
    pub has_upx_marker: i32,
    pub anomaly_flags: i32,
    pub summary: [u8; 256],
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let bytes = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn write_summary(dst: &mut [u8; 256], msg: &[u8]) {
    let n = core::cmp::min(msg.len(), dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&msg[..n]);
    dst[n] = 0;
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

#[unsafe(no_mangle)]
pub extern "C" fn systrap_rust_audit_elf(
    data: *const u8,
    len: usize,
    out: *mut SystrapElfAudit,
) {
    if out.is_null() {
        return;
    }
    let audit = unsafe { &mut *out };
    *audit = SystrapElfAudit {
        is_valid_elf64: 0,
        e_type: 0,
        e_machine: 0,
        e_entry: 0,
        ph_count: 0,
        sh_count: 0,
        rwx_segment_count: 0,
        wx_violation: 0,
        has_interp: 0,
        has_dynamic: 0,
        is_stripped: 1,
        has_upx_marker: 0,
        anomaly_flags: 0,
        summary: [0u8; 256],
    };

    if data.is_null() || len == 0 {
        write_summary(&mut audit.summary, b"Empty buffer");
        return;
    }

    // Clamp slice length defensively
    let safe_len = core::cmp::min(len, 64 * 1024 * 1024);
    let buf = unsafe { slice::from_raw_parts(data, safe_len) };

    // Fast UPX marker check (even on raw unpacked blobs or non-ELF stubs)
    if contains_bytes(&buf[..core::cmp::min(buf.len(), 65536)], b"UPX!") {
        audit.has_upx_marker = 1;
        audit.anomaly_flags |= 8;
    }

    // Validate ELF64 magic: \x7fELF, EI_CLASS == 2 (64-bit), EI_DATA == 1 (LE)
    if buf.len() < 64
        || buf.get(0..4) != Some(&[0x7f, b'E', b'L', b'F'])
        || buf.get(4).copied() != Some(2)
        || buf.get(5).copied() != Some(1)
    {
        write_summary(
            &mut audit.summary,
            if audit.has_upx_marker != 0 {
                b"Raw/Shellcode Blob (UPX packer marker detected)"
            } else {
                b"Non-ELF64 raw code/payload buffer"
            },
        );
        return;
    }

    audit.is_valid_elf64 = 1;
    audit.e_type = read_u16_le(buf, 16).unwrap_or(0);
    audit.e_machine = read_u16_le(buf, 18).unwrap_or(0);
    audit.e_entry = read_u64_le(buf, 24).unwrap_or(0);
    let e_phoff = read_u64_le(buf, 32).unwrap_or(0) as usize;
    let e_shoff = read_u64_le(buf, 40).unwrap_or(0) as usize;
    let e_phentsize = read_u16_le(buf, 54).unwrap_or(0) as usize;
    let e_phnum = read_u16_le(buf, 56).unwrap_or(0);
    let e_shentsize = read_u16_le(buf, 58).unwrap_or(0) as usize;
    let e_shnum = read_u16_le(buf, 60).unwrap_or(0);

    audit.ph_count = e_phnum;
    audit.sh_count = e_shnum;

    let mut entry_in_exec_seg = false;

    // Safely iterate Program Headers (Elf64_Phdr = 56 bytes)
    if e_phentsize >= 56 && e_phnum > 0 && e_phnum <= 256 {
        for idx in 0..(e_phnum as usize) {
            let off = match idx.checked_mul(e_phentsize).and_then(|d| e_phoff.checked_add(d)) {
                Some(v) => v,
                None => break,
            };
            if off.saturating_add(56) > buf.len() {
                break;
            }
            let p_type = read_u32_le(buf, off).unwrap_or(0);
            let p_flags = read_u32_le(buf, off + 4).unwrap_or(0);
            let p_vaddr = read_u64_le(buf, off + 16).unwrap_or(0);
            let p_memsz = read_u64_le(buf, off + 40).unwrap_or(0);

            if p_type == 1 {
                // PT_LOAD
                let pf_x = (p_flags & 1) != 0;
                let pf_w = (p_flags & 2) != 0;
                if pf_w && pf_x {
                    audit.wx_violation = 1;
                    audit.rwx_segment_count += 1;
                    audit.anomaly_flags |= 1;
                }
                if pf_x && audit.e_entry >= p_vaddr && audit.e_entry < p_vaddr.saturating_add(p_memsz) {
                    entry_in_exec_seg = true;
                }
            } else if p_type == 2 {
                audit.has_dynamic = 1;
            } else if p_type == 3 {
                audit.has_interp = 1;
            }
        }
    }

    if audit.e_entry != 0 && audit.ph_count > 0 && !entry_in_exec_seg {
        audit.anomaly_flags |= 4;
    }

    // Safely iterate Section Headers (Elf64_Shdr = 64 bytes) to check symbols
    if e_shnum == 0 || e_shoff == 0 {
        audit.anomaly_flags |= 2;
    } else if e_shentsize >= 64 && e_shnum <= 1024 {
        for idx in 0..(e_shnum as usize) {
            let off = match idx.checked_mul(e_shentsize).and_then(|d| e_shoff.checked_add(d)) {
                Some(v) => v,
                None => break,
            };
            if off.saturating_add(64) > buf.len() {
                break;
            }
            let sh_type = read_u32_le(buf, off + 4).unwrap_or(0);
            if sh_type == 2 {
                // SHT_SYMTAB
                audit.is_stripped = 0;
                break;
            }
        }
    }

    // Format clean deterministic audit summary without alloc
    let mut tmp = [0u8; 256];
    let mut pos = 0usize;
    let push = |tmp: &mut [u8; 256], pos: &mut usize, s: &[u8]| {
        let avail = tmp.len().saturating_sub(1).saturating_sub(*pos);
        let n = core::cmp::min(avail, s.len());
        tmp[*pos..*pos + n].copy_from_slice(&s[..n]);
        *pos += n;
    };

    push(&mut tmp, &mut pos, if audit.e_type == 3 { b"ELF64-PIE" } else { b"ELF64-EXEC" });
    if audit.has_dynamic == 0 {
        push(&mut tmp, &mut pos, b" | STATIC");
    }
    if audit.is_stripped != 0 {
        push(&mut tmp, &mut pos, b" | STRIPPED");
    }
    if audit.wx_violation != 0 {
        push(&mut tmp, &mut pos, b" | RWX-SEGMENT!");
    }
    if audit.has_upx_marker != 0 {
        push(&mut tmp, &mut pos, b" | UPX-PACKED!");
    }
    if (audit.anomaly_flags & 2) != 0 {
        push(&mut tmp, &mut pos, b" | NO-SECTIONS");
    }
    if (audit.anomaly_flags & 4) != 0 {
        push(&mut tmp, &mut pos, b" | ANOMALOUS-ENTRY");
    }
    tmp[pos] = 0;
    audit.summary = tmp;
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! { loop {} }
